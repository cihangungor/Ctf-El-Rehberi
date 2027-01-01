"""Resimdeki hex dökümünü (xxd, hexdump -C ekran görüntüsü) yeniden dosyaya çevirir.

OCR yüzlerce rakamda mutlaka hata yapar. Oysa soldaki adres sütununda ne yazdığı bellidir (00000000, 00000010, ...):
harflerin resmi oradan öğrenilir, kalan haneler bu örneklerle karşılaştırılarak okunur.
"""
import re

import numpy as np
from PIL import Image


def benzer(t):
    """OCR metni hex dökümüne benziyor mu?"""
    return len(re.findall(r"(?m)^\W{0,3}[0-9a-fOoQlIDS]{6,9}\s?[:;.|]?\s+(?:[0-9a-zA-Z]{2,4}\s+){3,}", t)) >= 2


def _satirlar(f):
    s = f.sum(1) > 0
    k = np.flatnonzero(np.diff(np.r_[0, s.astype(int), 0]))
    return [(a, b) for a, b in zip(k[::2], k[1::2])]


def coz(g):
    """gri dizi → (içerik, şüpheli hane sayısı) veya None"""
    val, say = np.unique(g, return_counts=True)
    zemin = int(val[say.argmax()])
    d = np.abs(g.astype(np.int16) - zemin).astype(np.float32)
    d /= max(1.0, float(np.percentile(d[d > 24], 90)) if (d > 24).any() else 1.0)
    d = np.clip(d, 0, 1)
    f = d > 0.45
    st = [x for x in _satirlar(f) if x[1] - x[0] >= 5]
    if not 2 <= len(st) <= 200:
        return None
    # her satırın ilk sekiz hanesi: sütun aralığı
    def parca(a, b):
        k = np.flatnonzero(np.diff(np.r_[0, (f[a:b].sum(0) > 0).astype(int), 0]))
        return list(zip(k[::2], k[1::2]))
    sol = [parca(a, b) for a, b in st]
    st = [x for x, p in zip(st, sol) if len(p) > 12]
    sol = [p for p in sol if len(p) > 12]
    if len(st) < 2:
        return None
    ar = np.median([(p[n + 1][0] + p[n + 1][1] - p[n][0] - p[n][1]) / 2 for p in sol for n in range(5)])
    x0 = np.median([(p[0][0] + p[0][1]) / 2 for p in sol])
    for _ in range(6):                                  # harf aralığını bütün satıra bakarak incelt
        o = np.array([(a + b) / 2 for p in sol for a, b in p if b - a < 1.3 * ar])
        n = np.round((o - x0) / ar)
        t = (np.abs(o - x0 - n * ar) < 0.3 * ar) & (n < (16 if _ == 0 else 40 if _ == 1 else 999))
        if t.sum() < 10:
            return None
        ar, x0 = np.polyfit(n[t], o[t], 1)
    if ar < 4:
        return None
    en = int((g.shape[1] - x0) / ar + 0.5)
    r0 = []
    for a, b in st:                                     # satırın ilk hanesi 0: üst ve alt çizgiyi verir
        s = np.flatnonzero(f[a:b, max(0, int(x0 - ar / 2)):int(x0 + ar / 2)].sum(1) > 0)
        if not len(s):
            return None
        r0.append((a + s[0], a + s[-1] + 1))
    boy = int(np.median([b - a for a, b in r0]))
    pay = max(2, boy // 4)
    D = np.pad(d, ((pay + 2, pay + 2), (int(ar) + 2, int(ar) + 2)))

    def hucre(r, n):
        y, x = r0[r][0] + 2, int(round(x0 + n * ar - ar / 2)) + int(ar) + 2
        return D[y:y + boy + 2 * pay, x:x + int(round(ar))]

    def coz_(h):
        return np.asarray(Image.fromarray((h * 255).astype(np.uint8)).resize((14, 24), Image.BILINEAR), np.float32) / 255

    dolu = lambda r, n: 0 <= n < en and (hucre(r, n)[:, 1:-1] > 0.45).sum() >= 2

    def uzak(a, b):
        e = 9e9
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                e = min(e, float(((a[2:-2, 2:-2] - b[2 + dy:22 + dy, 2 + dx:12 + dx]) ** 2).sum()))
        return e

    H = {}
    al = lambda r, n: H.setdefault((r, n), coz_(hucre(r, n)))
    L = 0
    while dolu(0, L):
        L += 1
    if not 4 <= L <= 17:
        return None
    sifir = al(0, 0)
    if uzak(sifir, al(0, L - 1)) > 2.5 * max(4.0, max(uzak(sifir, al(0, n)) for n in range(1, min(4, L - 1)))):
        L -= 1                                          # sonda iki nokta var
    sut = [n for n in range(L, en) if dolu(0, n)]
    if sut and sut[0] == L:
        sut = sut[1:]
    sut = sut[:32]
    if len(sut) < 32 or sut[-1] - sut[0] > 49:
        return None
    # adres sütunundan örnekler: k. satır = bas + 16k. Başlangıç bilinmiyorsa 0
    or_ = {}
    for r in range(len(st)):
        for n, h in enumerate(f"{r * 16:0{L}x}"[-L:]):
            if not dolu(r, n):
                return None
            or_.setdefault(h, []).append(al(r, n))
    orn = {h: np.mean(v[:12], 0) for h, v in or_.items()}
    ic = max((uzak(x, orn[h]) for h, v in or_.items() for x in v[:12]), default=0)
    ara = min((uzak(a, b) for h, a in orn.items() for k, b in orn.items() if h != k), default=9e9)
    if ic > max(0.9 * ara, 3.0):
        return None                                     # adresler beklediğim gibi artmıyor
    esik = 9e9 if len(orn) == 16 else max(ic * 1.5, 3.0) if len(orn) < 8 else max(ic * 1.5, 3.0, 0.6 * ara)
    hane, bos, hep = [], [], []
    for r in range(len(st)):
        for n in sut:
            if not dolu(r, n):
                break
            h, u = min(((h, uzak(al(r, n), o)) for h, o in orn.items()), key=lambda x: x[1])
            hep.append(al(r, n))
            hane.append(h if u <= esik else None)
            if u > esik:
                bos.append((len(hane) - 1, al(r, n)))
        else:
            continue
        if r < len(st) - 1:
            return None
    # adreslerde hiç geçmeyen rakamlar (az satırlı dökümde): benzeyenleri kümele
    kume = []
    for k, h in bos:
        for q in kume:
            if uzak(h, q[0]) <= esik * 1.4:
                q[1].append(k)
                break
        else:
            kume.append((h, [k]))
    return hane, kume, [h for h in "0123456789abcdef" if h not in orn], hep, orn, uzak


def oku(g, tess):
    """tess(gri) → OCR metni: yalnızca örneği olmayan rakamlar için oylama"""
    for kat in (1, 2, 3):                               # küçük yazıda harfler birbirine değer: büyütünce ayrılır
        b = g if kat == 1 else np.asarray(Image.fromarray(g).resize((g.shape[1] * kat, g.shape[0] * kat), Image.LANCZOS))
        s = coz(b) if b.size < 40_000_000 else None
        if s:
            g = b
            break
    if not s:
        return None
    hane, kume, kalan, hep, orn, uzak = s
    kume.sort(key=lambda q: -len(q[1]))
    if len(kume) > len(kalan):
        kume = kume[:len(kalan)]
    if len(kume) == 1 and len(kalan) == 1:
        ata = {0: kalan[0]}
    else:
        ata = {}
        if kume:
            oy = {}
            satir = [hane[k:k + 32] for k in range(0, len(hane) - 31, 32)]
            for t in tess(g).split("\n"):
                m = re.match(r"\W{0,3}[\w@]{6,9}\s?[:;.|]?\s+(.+)", t)
                h = re.sub(r"\s", "", m.group(1))[:32].lower().translate(str.maketrans("oqli|sz@", "00111520")) if m else ""
                if len(h) < 32:
                    continue
                puan, st = max(((sum(a == c for a, c in zip(b, h) if a) / max(6, sum(map(bool, b))), k) for k, b in enumerate(satir)), default=(0, 0))
                if puan < 0.6:
                    continue
                for n, q in enumerate(kume):
                    for k in q[1]:
                        if st * 32 <= k < st * 32 + 32 and h[k % 32] in kalan:
                            oy[n, h[k % 32]] = oy.get((n, h[k % 32]), 0) + 1
            for (n, h), _ in sorted(oy.items(), key=lambda x: -x[1]):
                if n not in ata and h not in ata.values():
                    ata[n] = h
            bn, bh = [n for n in range(len(kume)) if n not in ata], [h for h in kalan if h not in ata.values()]
            if len(bn) == 1 == len(bh):
                ata[bn[0]] = bh[0]
    for n, q in enumerate(kume):
        for k in q[1]:
            hane[k] = ata.get(n)
    for n, h in ata.items():                            # artık bütün rakamların örneği var: hepsini baştan karşılaştır
        orn[h] = np.mean([hep[k] for k in kume[n][1]], 0)
    if len(orn) == 16:
        for _ in range(2):
            son = []
            for x in hep:
                a, b = sorted((uzak(x, o), h) for h, o in orn.items())[:2]
                son.append((a[1], a[0] > 0.85 * b[0]))
            for h in orn:
                y = [x for x, (c, kotu) in zip(hep, son) if c == h and not kotu]
                orn[h] = np.mean(y, 0) if y else orn[h]
        hane = [None if kotu else h for h, kotu in son]
        tahmin = [h for h, _ in son]
    else:
        tahmin = hane
    supheli = sum(h is None for h in hane)
    if supheli > len(hane) * 0.05 or len(hane) < 48:
        return None
    t = "".join(h or "0" for h in tahmin)
    return bytes.fromhex(t[:len(t) // 2 * 2]), supheli
