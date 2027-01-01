"""Dikdörtgen QR (rMQR, ISO 23941) ve küçük QR (Micro QR): telefonların ve zbar'ın okumadığı kare kodlar."""
import numpy as np

from .qrcoz import ALFA, rs

# sıra = sürüm: (boy, en, sayaç uzunlukları (sayı, harf, bayt, kanji), M blokları, H blokları)
SURUM = [
    (7, 43, (4, 3, 3, 2), (1, 13, 6), (1, 13, 3)), (7, 59, (5, 5, 4, 3), (1, 21, 12), (1, 21, 7)), (7, 77, (6, 5, 5, 4), (1, 32, 20), (1, 32, 10)), (7, 99, (7, 6, 5, 5), (1, 44, 28), (1, 44, 14)),
    (7, 139, (7, 6, 6, 5), (1, 68, 44), (2, 34, 12)), (9, 43, (5, 5, 4, 3), (1, 21, 12), (1, 21, 7)), (9, 59, (6, 5, 5, 4), (1, 33, 21), (1, 33, 11)), (9, 77, (7, 6, 5, 5), (1, 49, 31), (1, 24, 8, 1, 25, 9)),
    (9, 99, (7, 6, 6, 5), (1, 66, 42), (2, 33, 11)), (9, 139, (8, 7, 6, 6), (1, 49, 31, 1, 50, 32), (3, 33, 11)), (11, 27, (4, 4, 3, 2), (1, 15, 7), (1, 15, 5)), (11, 43, (6, 5, 5, 4), (1, 31, 19), (1, 31, 11)),
    (11, 59, (7, 6, 5, 5), (1, 47, 31), (1, 23, 7, 1, 24, 8)), (11, 77, (7, 6, 6, 5), (1, 67, 43), (1, 33, 11, 1, 34, 12)), (11, 99, (8, 7, 6, 6), (1, 44, 28, 1, 45, 29), (1, 44, 14, 1, 45, 15)),
    (11, 139, (8, 7, 7, 6), (2, 66, 42), (3, 44, 14)), (13, 27, (5, 5, 4, 3), (1, 21, 14), (1, 21, 7)), (13, 43, (6, 6, 5, 5), (1, 41, 27), (1, 41, 13)), (13, 59, (7, 6, 6, 5), (1, 60, 38), (2, 30, 10)),
    (13, 77, (7, 7, 6, 6), (1, 42, 26, 1, 43, 27), (1, 42, 14, 1, 43, 15)), (13, 99, (8, 7, 7, 6), (1, 56, 36, 1, 57, 37), (1, 37, 11, 2, 38, 12)), (13, 139, (8, 8, 7, 7), (2, 55, 35, 1, 56, 36), (2, 41, 13, 2, 42, 14)),
    (15, 43, (7, 6, 6, 5), (1, 51, 33), (1, 25, 7, 1, 26, 8)), (15, 59, (7, 7, 6, 5), (1, 74, 48), (2, 37, 13)), (15, 77, (8, 7, 7, 6), (1, 51, 33, 1, 52, 34), (2, 34, 10, 1, 35, 11)), (15, 99, (8, 7, 7, 6), (2, 68, 44), (4, 34, 12)),
    (15, 139, (9, 8, 7, 7), (2, 66, 42, 1, 67, 43), (1, 39, 13, 4, 40, 14)), (17, 43, (7, 6, 6, 5), (1, 60, 39), (1, 30, 10, 1, 31, 11)), (17, 59, (8, 7, 6, 6), (2, 44, 28), (2, 44, 14)), (17, 77, (8, 7, 7, 6), (2, 61, 39), (1, 40, 12, 2, 41, 13)),
    (17, 99, (8, 8, 7, 6), (2, 53, 33, 1, 54, 34), (4, 40, 14)), (17, 139, (9, 8, 8, 7), (4, 58, 38), (2, 38, 12, 4, 39, 13)),
]
HIZA = {27: [], 43: [21], 59: [19, 39], 77: [25, 51], 99: [23, 49, 75], 139: [27, 55, 83, 111]}


def _bch(v):
    k = v << 12
    for i in range(5, -1, -1):
        if k >> i + 12 & 1:
            k ^= 0x1F25 << i
    return v << 12 | k


def _islev(h, w):
    """Veri taşımayan kutular"""
    f = np.zeros((h, w), bool)
    f[0] = f[-1] = f[:, 0] = f[:, -1] = True
    f[:8, :8] = True
    f[-5:, -5:] = True
    f[1, -2] = True
    if h >= 11:
        f[-2, 1] = True
    for x in HIZA[w]:
        f[:3, x - 1:x + 2] = f[-3:, x - 1:x + 2] = True
        f[:, x] = True
    f[1:6, 8:11] = True
    f[1:4, 11] = True
    f[h - 6:h - 1, w - 8:w - 5] = True
    f[h - 6, w - 5:w - 2] = True
    return f


def _yazi(b, uz):
    i, c = 0, b""
    while i + 3 <= len(b):
        k = int(b[i:i + 3], 2)
        i += 3
        if k == 0:
            break
        if k == 7:                                  # karakter takımı (ECI)
            i += 8
            continue
        if k not in (1, 2, 3):
            return c
        u = uz[k - 1]
        m = int(b[i:i + u] or "0", 2)
        i += u
        c, i = _oku(b, i, k, m, c)
        if i > len(b):
            break
    return c


def _oku(b, i, k, m, c):
    """k: 1 sayı, 2 harf ve sayı, 3 bayt"""
    if k == 3:
        c += bytes(int(b[i + 8 * j:i + 8 * j + 8] or "0", 2) for j in range(m) if i + 8 * j + 8 <= len(b))
        return c, i + 8 * m
    boy, gr = ([0, 4, 7, 10], 3) if k == 1 else ([0, 6, 11], 2)
    while m > 0 and i < len(b):
        j = min(gr, m)
        x = int(b[i:i + boy[j]] or "0", 2)
        c += b"%0*d" % (j, x) if k == 1 else (ALFA[x % 45] if j == 1 else ALFA[x // 45 % 45] + ALFA[x % 45]).encode()
        i += boy[j]
        m -= j
    return c, i


def rmqr(q):
    """q: koyu kutular (boy x en) → yazı (bayt) veya None"""
    q = np.asarray(q, bool)
    h, w = q.shape
    s = next((n for n, t in enumerate(SURUM) if t[:2] == (h, w)), None)
    if s is None:
        return None
    sol = [(1 + n % 5, 8 + n // 5) for n in range(18)]
    sag = [(h - 6 + n % 5, w - 8 + n // 5) for n in range(15)] + [(h - 6, w - 5), (h - 6, w - 4), (h - 6, w - 3)]
    puan = []
    for d in (0, 1):
        k = _bch(d << 5 | s)
        puan.append((min(sum(int(q[y]) != (k ^ m) >> n & 1 for n, y in enumerate(yer)) for yer, m in ((sol, 0b011111101010110010), (sag, 0b100000101001111011))), d))
    f = _islev(h, w)
    sira, x, yon = [], w - 2, -1
    while x > 0:
        for y in (range(h - 2, 0, -1) if yon < 0 else range(1, h - 1)):
            sira += [(y, k) for k in (x, x - 1) if k >= 0 and not f[y, k]]
        x, yon = x - 2, -yon
    bit = ["1" if q[y, x] ^ ((y // 2 + x // 3) % 2 == 0) else "0" for y, x in sira]
    kod = [int("".join(bit[i:i + 8]), 2) for i in range(0, len(bit) // 8 * 8, 8)]
    for _, d in sorted(puan):
        t = SURUM[s][3 + d]
        bl = [(t[j + 1], t[j + 2]) for j in range(0, len(t), 3) for _ in range(t[j])]
        if sum(a for a, _ in bl) > len(kod):
            continue
        D, i = [[0] * a for a, _ in bl], 0
        for r in range(max(k for _, k in bl)):
            for j, (_, k) in enumerate(bl):
                if r < k:
                    D[j][r], i = kod[i], i + 1
        for r in range(bl[0][0] - bl[0][1]):
            for j, (_, k) in enumerate(bl):
                D[j][k + r], i = kod[i], i + 1
        v = []
        for (a, k), y in zip(bl, D):
            y = rs(y, a - k)
            if y is None:
                break
            v += y[:k]
        else:
            c = _yazi("".join(f"{z:08b}" for z in v), SURUM[s][2])
            if c:
                return c
    return None


# sürüm: {düzey: (toplam kod, veri kodu)}, veri bitleri
MIKRO = {11: [(5, 3, 20)], 13: [(10, 5, 40), (10, 4, 32)], 15: [(17, 11, 84), (17, 9, 68)], 17: [(24, 16, 128), (24, 14, 112), (24, 10, 80)]}
MSAY = {11: (3,), 13: (4, 3), 15: (5, 4, 4, 3), 17: (6, 5, 5, 4)}


def mikro(q):
    """Micro QR (11, 13, 15, 17 kutu) → yazı (bayt) veya None"""
    q = np.asarray(q, bool)
    n = len(q)
    if n not in MIKRO or q.shape[1] != n:
        return None
    f = np.zeros((n, n), bool)
    f[0] = f[:, 0] = True
    f[:9, :9] = True
    sira, x, yon = [], n - 1, -1
    while x > 0:
        for y in (range(n - 1, -1, -1) if yon < 0 else range(n)):
            sira += [(y, k) for k in (x, x - 1) if not f[y, k]]
        x, yon = x - 2, -yon
    M = [lambda y, x: y // 2 * 0 + y % 2, lambda y, x: (y // 2 + x // 3) % 2, lambda y, x: (y * x % 2 + y * x % 3) % 2, lambda y, x: ((y + x) % 2 + y * x % 3) % 2]
    s = (n - 11) // 2
    for m in M:
        bit = "".join("1" if q[y, x] ^ (m(y, x) == 0) else "0" for y, x in sira)
        for top, _, vb in MIKRO[n][::-1]:          # çok düzeltmeli düzey önce: az düzeltmeli de onu kabul eder
            vk = (vb + 7) // 8
            v = [int(bit[i:min(i + 8, vb)].ljust(8, "0") if vb % 8 == 0 or i + 8 <= vb else bit[i:vb].rjust(8, "0"), 2) for i in range(0, vb, 8)]
            e = [int(bit[i:i + 8], 2) for i in range(vb, vb + (top - vk) * 8, 8)]
            y = rs(v + e, top - vk)
            if y is None or sum(a != b for a, b in zip(y, v + e)) > (top - vk) // 2:
                continue
            b = "".join(f"{z:08b}" for z in y[:vk])
            if vb % 8:
                b = b[:vb - 4] + b[-4:]
            i, c = 0, b""
            while i + s <= len(b):
                k = int(b[i:i + s] or "0", 2) + 1
                i += s
                if k > min(3, len(MSAY[n])):
                    break
                u = MSAY[n][k - 1]
                z = int(b[i:i + u] or "0", 2)
                i += u
                if not z:
                    break
                c, i = _oku(b, i, k, z, c)
                if s == 0:
                    break
            if c:
                return c
    return None


def bul(g):
    """Temiz çizilmiş resimdeki (gri dizi) tek kare kodu kutulara ayırıp okur → (ad, yazı) veya None"""
    a = np.asarray(g) < 128
    for k in (a, ~a):
        sat, sut = np.flatnonzero(k.any(1)), np.flatnonzero(k.any(0))
        if len(sat) < 7 or len(sut) < 11:
            continue
        z = k[sat[0]:sat[-1] + 1, sut[0]:sut[-1] + 1]
        H, W = z.shape
        for w_, h_ in [(t[1], t[0]) for t in SURUM] + [(n, n) for n in MIKRO]:
            e = W / w_
            if e < 1 or abs(H / h_ - e) > max(0.12 * e, 0.6 / h_ * 2):
                continue
            q = z[((np.arange(h_) + 0.5) * H / h_).astype(int)][:, ((np.arange(w_) + 0.5) * W / w_).astype(int)]
            if not (q[0, :7].all() and q[:7, 0].all() and q[2:5, 2:5].all() and not q[1, 1:6].any() and (q[0, 8:] == (np.arange(8, w_) % 2 == 0)).mean() > 0.78):
                continue
            c = mikro(q) if w_ == h_ else rmqr(q)
            if c:
                return ("Micro QR" if w_ == h_ else "rMQR (dikdörtgen QR)"), c
    return None
