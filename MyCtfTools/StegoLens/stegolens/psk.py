"""PSK31 ve QPSK31: amatör telsizlerin yazı göndermek için kullandığı ses (31, 63 ve 125 hızları)."""
import itertools
import re

import numpy as np

_V = """1010101011 1011011011 1011101101 1101110111 1011101011 1101011111 1011101111 1011111101 1011111111 11101111 11101 1101101111 1011011101 11111 1101110101 1110101011
1011110111 1011110101 1110101101 1110101111 1101011011 1101101011 1101101101 1101010111 1101111011 1101111101 1110110111 1101010101 1101011101 1110111011 1011111011 1101111111
1 111111111 101011111 111110101 111011011 1011010101 1010111011 101111111 11111011 11110111 101101111 111011111 1110101 110101 1010111 110101111
10110111 10111101 11101101 11111111 101110111 101011011 101101011 110101101 110101011 110110111 11110101 110111101 111101101 1010101 111010111 1010101111
1010111101 1111101 11101011 10101101 10110101 1110111 11011011 11111101 101010101 1111111 111111101 101111101 11010111 10111011 11011101 10101011
11010101 111011101 10101111 1101111 1101101 101010111 110110101 101011101 101110101 101111011 1010101101 111110111 111101111 111111011 1010111111 101101101
1011011111 1011 1011111 101111 101101 11 111101 1011011 101011 1101 111101011 10111111 11011 111011 1111 111
111111 110111111 10101 10111 101 110111 1111011 1101011 11011111 1011101 111010101 1010110111 110111011 1010110101 1011010111 1110110101""".split()
VARI = {b: chr(k) for k, b in enumerate(_V)}


def vari_coz(b):
    """Varicode: harfler iki sıfırla ayrılır."""
    return "".join(VARI.get(x, "\ufffd") for x in re.split("00+", b) if x)


def _puan(y):
    if len(y) < 8:
        return 0
    return sum(c.isascii() and (c.isalnum() or c in " _{}.,!?\n") for c in y) / len(y)


def _simge(x, hz, f0, baud):
    """Taşıyıcıyı 0'a indir, simge zamanını genlikten bul, simgeler arası faz farkını döndür."""
    n = np.arange(len(x))
    z = x * np.exp(-2j * np.pi * f0 * n / hz)
    kat = max(1, int(hz / (baud * 32)))
    z = z[:len(z) // kat * kat].reshape(-1, kat).mean(1)
    hz2 = hz / kat
    w = hz2 / baud
    c = np.hanning(int(2 * w) + 1)
    z = np.convolve(z, c / c.sum(), "same")
    a = np.abs(z)
    adim = int((len(z) - 1) / w)
    en = max(np.arange(0, w, w / 16), key=lambda o: a[np.round(o + w * np.arange(adim - 1)).astype(int)].mean())
    k = np.round(en + w * np.arange(adim - 1)).astype(int)
    s = z[k]
    guc = np.abs(s)
    d = s[1:] * np.conj(s[:-1])
    acik = guc[1:] > np.median(guc[guc > guc.max() * 0.1]) * 0.25 if guc.max() > 0 else guc[1:] > 1
    return d, acik


def _viterbi(faz, tablo):
    """K=5, oran 1/2 evrişimli kod (QPSK31). faz: simge başına 0-3 yakınlıkları [n, 4]"""
    n = len(faz)
    puan = np.zeros(16)
    iz = np.zeros((n, 16), np.int8)
    durum = np.arange(16)
    onceki = [np.array([(d >> 1) | (e << 3) for d in range(16)]) for e in (0, 1)]    # d = (eski << 1 | bit) & 15
    cikis = [np.array([tablo[bin(((e << 4) | d) & 0x17).count("1") % 2 * 2 + bin(((e << 4) | d) & 0x19).count("1") % 2] for d in range(16)]) for e in (0, 1)]
    for t in range(n):
        a, b = (puan[onceki[e]] + faz[t][cikis[e]] for e in (0, 1))
        iz[t] = b > a
        puan = np.maximum(a, b)
    d = int(np.argmax(puan))
    bit = []
    for t in range(n - 1, -1, -1):
        bit.append(d & 1)
        d = (d >> 1) | (int(iz[t][d]) << 3)
    return bit[::-1]


def gercek(y):
    """Gürültü ve Mors sesi kısa kodlu harflere (boşluk, e, t, o, n) çözülür: gerçek yazıda kelimeler vardır"""
    y = y.strip()
    k = [w for w in y.split() if len(w) > 1]
    if len(y) < 8 or sum(c.isprintable() or c in "\r\n\t" for c in y) < len(y) * 0.95 or sum(ord(c) > 126 for c in y) > len(y) * 0.05:
        return False
    return sum(map(len, k)) > len(y) * 0.6 and sum(c in " etoanir\n" for c in y) < len(y) * 0.8 and len(set(y)) >= 8


def coz(x, hz):
    """[(kip adı, yazı)]"""
    return [(a, y) for a, y in _coz(x, hz) if gercek(y)]


def _coz(x, hz):
    if hz < 6000 or len(x) < hz * 4:
        return []
    x = np.asarray(x, float)
    n = 1 << 16
    p = np.zeros(n // 2 + 1)
    for a in range(0, max(1, len(x) - n), n):
        q = x[a:a + n]
        p += np.abs(np.fft.rfft(q * np.hanning(len(q)), n)) ** 2
    f = np.fft.rfftfreq(n, 1 / hz)
    p[(f < 200) | (f > 3500)] = 0
    top = p.sum()
    if not top:
        return []
    m = int(np.argmax(np.convolve(p, np.ones(max(3, int(60 * n / hz))), "same")))
    dar = (f > f[m] - 160) & (f < f[m] + 160)
    if p[dar].sum() < top * 0.8:                        # PSK31 çok dar bir sestir
        return []
    orta = float((f * p * dar).sum() / p[dar].sum())
    c = []
    for baud in (31.25, 62.5, 125.0):
        bant = np.sqrt(float(((f - orta) ** 2 * p * dar).sum() / p[dar].sum()))
        if not 0.15 < bant / baud < 1.2:
            continue
        d, acik = _simge(x, hz, orta, baud)
        if acik.sum() < 40:
            continue
        u = d / (np.abs(d) + 1e-9)
        for us, ad in ((2, "PSK"), (4, "QPSK")):
            q = (u[acik] ** us).mean()                  # fazlar üs alınca tek noktada toplanır
            if abs(q) < 0.45:
                continue
            y = u * np.exp(-1j * np.angle(q) / us)
            hepsi = []
            for don in range(us):
                z = y * np.exp(-2j * np.pi * don / us)
                if us == 2:
                    b = "".join("1" if r > 0 else "0" for r in z.real)
                    hepsi.append(vari_coz(b))
                else:
                    faz = np.stack([(z * np.exp(-1j * np.pi / 2 * k)).real for k in range(4)], 1) * acik[:, None]
                    for tablo in ((0, 1, 2, 3), (0, 3, 2, 1), (0, 1, 3, 2), (0, 2, 1, 3)):
                        bit = _viterbi(faz, tablo)
                        for t in (0, 1):
                            hepsi.append(vari_coz("".join(str(k ^ t) for k in bit)))
            en = max(hepsi, key=lambda s: _puan(s.strip("\ufffd")))
            if _puan(en) > 0.8 and len(set(en)) > 5:
                c.append((f"{ad}{baud:.0f}", en.strip("\ufffd \0")))
        if c:
            break
    return c
