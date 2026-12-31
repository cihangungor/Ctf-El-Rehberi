"""Yırtılmış, boyanmış, bir kısmı silinmiş QR kodu çözer: okunamayan kutuları 'bilinmiyor' sayar, hata düzeltme gücünü iki katına çıkarır."""
import numpy as np

# sürüm → (L, M, Q, H): (blok sayısı, toplam kod, veri kodu, ...)
BLOK = {1: [(1, 26, 19), (1, 26, 16), (1, 26, 13), (1, 26, 9)], 2: [(1, 44, 34), (1, 44, 28), (1, 44, 22), (1, 44, 16)], 3: [(1, 70, 55), (1, 70, 44), (2, 35, 17), (2, 35, 13)], 4: [(1, 100, 80), (2, 50, 32), (2, 50, 24), (4, 25, 9)], 5: [(1, 134, 108), (2, 67, 43), (2, 33, 15, 2, 34, 16), (2, 33, 11, 2, 34, 12)],
        6: [(2, 86, 68), (4, 43, 27), (4, 43, 19), (4, 43, 15)], 7: [(2, 98, 78), (4, 49, 31), (2, 32, 14, 4, 33, 15), (4, 39, 13, 1, 40, 14)], 8: [(2, 121, 97), (2, 60, 38, 2, 61, 39), (4, 40, 18, 2, 41, 19), (4, 40, 14, 2, 41, 15)], 9: [(2, 146, 116), (3, 58, 36, 2, 59, 37), (4, 36, 16, 4, 37, 17), (4, 36, 12, 4, 37, 13)],
        10: [(2, 86, 68, 2, 87, 69), (4, 69, 43, 1, 70, 44), (6, 43, 19, 2, 44, 20), (6, 43, 15, 2, 44, 16)], 11: [(4, 101, 81), (1, 80, 50, 4, 81, 51), (4, 50, 22, 4, 51, 23), (3, 36, 12, 8, 37, 13)]}
HIZA = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54]]
EC = {1: 0, 0: 1, 3: 2, 2: 3}                       # biçim bitleri → L, M, Q, H
MASKE = [lambda y, x: (y + x) % 2, lambda y, x: y % 2, lambda y, x: x % 3, lambda y, x: (y + x) % 3, lambda y, x: (y // 2 + x // 3) % 2, lambda y, x: y * x % 2 + y * x % 3, lambda y, x: (y * x % 2 + y * x % 3) % 2, lambda y, x: ((y + x) % 2 + y * x % 3) % 2]
ALFA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

US, LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    US[_i], LOG[_x] = _x, _i
    _x <<= 1
    if _x & 256:
        _x ^= 0x11D
for _i in range(255, 512):
    US[_i] = US[_i - 255]


def _c(a, b):
    return US[LOG[a] + LOG[b]] if a and b else 0


def _deger(p, x):
    y = 0
    for k in p:
        y = _c(y, x) ^ k
    return y


def _carp(p, q):
    r = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            r[i + j] ^= _c(a, b)
    return r


def rs(kod, ec, kayip=()):
    """Reed-Solomon: yerleri bilinen (kayip) ve bilinmeyen hataları düzelt. Olmazsa None"""
    kod, n = list(kod), len(kod)
    kayip = list(kayip)
    if len(kayip) > ec:
        return None
    for i in kayip:
        kod[i] = 0
    S = [_deger(kod, US[i]) for i in range(ec)]
    if not any(S):
        return kod
    # silinme yer polinomu, sonra Berlekamp-Massey (en düşük derece önde)
    lam = [1]
    for i in kayip:
        X = US[n - 1 - i]
        lam = [a ^ b for a, b in zip(lam + [0], [0] + [_c(k, X) for k in lam])]
    B, L = list(lam), len(kayip)
    for r in range(len(kayip), ec):
        d = 0
        for j in range(len(lam)):
            if r - j >= 0:
                d ^= _c(lam[j], S[r - j])
        B = [0] + B
        if d:
            T = [a ^ _c(d, b) for a, b in zip(lam + [0] * (len(B) - len(lam)), B + [0] * (len(lam) - len(B)))]
            if 2 * L <= r + len(kayip):
                t = US[255 - LOG[d]]
                B, L = [_c(k, t) for k in lam], r + len(kayip) + 1 - L
            lam = T
    while lam and not lam[-1]:
        lam.pop()
    if (len(lam) - 1 - len(kayip)) * 2 + len(kayip) > ec:
        return None
    yer = [i for i in range(n) if _deger(lam[::-1], US[(255 - (n - 1 - i)) % 255]) == 0]
    if len(yer) != len(lam) - 1:
        return None
    om = _carp(S, lam)[:ec]
    turev = [lam[i] if i % 2 else 0 for i in range(1, len(lam))]
    for i in yer:
        X = US[n - 1 - i]
        Xt = US[(255 - (n - 1 - i)) % 255]
        p = _deger(turev[::-1], Xt)
        if not p:
            return None
        kod[i] ^= _c(_c(_deger(om[::-1], Xt), X), US[255 - LOG[p]])
    return kod if not any(_deger(kod, US[i]) for i in range(ec)) else None


def _islev(n):
    """Veri taşımayan kutular"""
    f = np.zeros((n, n), bool)
    f[:9, :9] = f[:9, -8:] = f[-8:, :9] = True
    f[6], f[:, 6] = True, True
    s = (n - 17) // 4
    for y in HIZA[s - 1]:
        for x in HIZA[s - 1]:
            if not (y == 6 and x in (6, n - 7) or x == 6 and y == n - 7):
                f[y - 2:y + 3, x - 2:x + 3] = True
    if s >= 7:
        f[:6, -11:-8] = f[-11:-8, :6] = True
    return f


def _bicimler(q, bil):
    """(uzaklık, düzey, maske): en olası biçim bilgisinden başlayarak"""
    n = len(q)
    a = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    b = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    c = []
    for v in range(32):
        k = v << 10
        for i in range(4, -1, -1):
            if k >> i + 10 & 1:
                k ^= 0x537 << i
        w = (v << 10 | k) ^ 0x5412
        bit = [w >> 14 - i & 1 for i in range(15)]
        c.append((min(sum(bil[p] and int(q[p]) != z for p, z in zip(yer, bit)) for yer in (a, b)), EC[v >> 3], v & 7))
    return sorted(c)


def _yazi(v, s):
    """Veri baytları → (yazı, geçerli mi)"""
    b = "".join(f"{x:08b}" for x in v)
    i, c = 0, b""
    while i + 4 <= len(b):
        k = int(b[i:i + 4], 2)
        i += 4
        if k == 0:
            break
        if k == 7:                                  # ECI: karakter takımı
            i += 8
            continue
        if k not in (1, 2, 4):
            return c, False
        u = {1: (10, 12), 2: (9, 11), 4: (8, 16)}[k][s > 9]
        m = int(b[i:i + u] or "0", 2)
        i += u
        if k == 4:
            if i + 8 * m > len(b):
                return c, False
            c += bytes(int(b[i + 8 * j:i + 8 * j + 8], 2) for j in range(m))
            i += 8 * m
        elif k == 1:
            while m > 0:
                j = min(3, m)
                c += b"%0*d" % (j, int(b[i:i + [0, 4, 7, 10][j]] or "0", 2))
                i += [0, 4, 7, 10][j]
                m -= j
        else:
            while m > 0:
                j = min(2, m)
                x = int(b[i:i + [0, 6, 11][j]] or "0", 2)
                if x >= (45 if j == 1 else 2025):
                    return c, False
                c += (ALFA[x] if j == 1 else ALFA[x // 45] + ALFA[x % 45]).encode()
                i += [0, 6, 11][j]
                m -= j
    return c, bool(c)


def coz(q, bil=None, bicim=4):
    """q: koyu kutular (n x n), bil: okunabilen kutular → yazı (bayt) veya None"""
    q = np.asarray(q, bool)
    n = len(q)
    s = (n - 17) // 4
    if s not in BLOK or n != 17 + 4 * s:
        return None
    bil = np.ones((n, n), bool) if bil is None else np.asarray(bil, bool)
    f = _islev(n)
    sira, yon, x = [], -1, n - 1
    while x > 0:
        x -= x == 6
        for y in (range(n - 1, -1, -1) if yon < 0 else range(n)):
            sira += [(y, k) for k in (x, x - 1) if not f[y, k]]
        yon, x = -yon, x - 2
    for _, ec, mk in _bicimler(q, bil)[:bicim]:
        kod, kay = [], []
        for i in range(0, len(sira) // 8 * 8, 8):
            z = sira[i:i + 8]
            kod.append(int("".join("1" if q[y, x] ^ (MASKE[mk](y, x) == 0) else "0" for y, x in z), 2))
            kay.append(sum(not bil[p] for p in z))
        t = BLOK[s][ec]
        bl = [(t[j + 1], t[j + 2]) for j in range(0, len(t), 3) for _ in range(t[j])]
        D, K, i = [[None] * a for a, _ in bl], [[0] * a for a, _ in bl], 0
        for r in range(max(d for _, d in bl)):
            for j, (_, d) in enumerate(bl):
                if r < d:
                    D[j][r], K[j][r] = kod[i], kay[i]
                    i += 1
        e = bl[0][0] - bl[0][1]
        for r in range(e):
            for j, (_, d) in enumerate(bl):
                D[j][d + r], K[j][d + r] = kod[i], kay[i]
                i += 1
        v = []
        for (_, d), k, w in zip(bl, D, K):
            y = None
            sir = sorted((i for i, a in enumerate(w) if a), key=lambda i: -w[i])
            for m in dict.fromkeys((0, len(sir), min(len(sir), e * 3 // 4), min(len(sir), e // 2))):
                y = rs(k, e, sir[:m])
                if y:
                    break
            if y is None:
                break
            v += y[:d]
        else:
            c, tam = _yazi(v, s)
            if tam:
                return c
    return None
