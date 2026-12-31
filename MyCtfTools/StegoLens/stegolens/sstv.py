"""SSTV: sesle gönderilen resim. Martin, Scottie, Robot 36/72, PD ve Pasokon (P3, P5, P7) kiplerini çözer."""
import numpy as np

# kod: (ad, genişlik, satır, tür, bir renk taramasının süresi [sn])
KIP = {44: ("Martin M1", 320, 256, "martin", 0.146432), 40: ("Martin M2", 320, 256, "martin", 0.073216), 60: ("Scottie S1", 320, 256, "scottie", 0.138240), 56: ("Scottie S2", 320, 256, "scottie", 0.088064), 76: ("Scottie DX", 320, 256, "scottie", 0.345600),
       8: ("Robot 36", 320, 240, "robot36", 0.088), 12: ("Robot 72", 320, 240, "robot72", 0.138), 93: ("PD50", 320, 256, "pd", 0.09152), 99: ("PD90", 320, 256, "pd", 0.17024), 95: ("PD120", 640, 496, "pd", 0.1216), 98: ("PD160", 512, 400, "pd", 0.195584),
       96: ("PD180", 640, 496, "pd", 0.18304), 97: ("PD240", 640, 496, "pd", 0.24448), 94: ("PD290", 800, 616, "pd", 0.2288),
       113: ("Pasokon P3", 640, 496, "pasokon", 640 / 4800), 114: ("Pasokon P5", 640, 496, "pasokon", 640 / 3200), 115: ("Pasokon P7", 640, 496, "pasokon", 640 / 2400)}


def frekans(x, hz):
    """Her andaki frekans (Hilbert dönüşümüyle), parça parça."""
    n = len(x)
    f = np.empty(n, np.float32)
    b, u = 1 << 18, 2048
    for a in range(0, n, b):
        p = x[max(0, a - u):a + b + u]
        k = np.fft.fft(p)
        m = len(p)
        q = np.fft.fftfreq(m, 1 / hz)
        k[(q < 700) | (q > 2900)] = 0
        z = np.fft.ifft(k)
        d = np.angle(z[1:] * np.conj(z[:-1])) * hz / (2 * np.pi)
        d = np.append(d, d[-1])
        bas = min(a, u)
        f[a:a + b] = d[bas:bas + min(b, n - a)]
    return f


class Ort:
    """Verilen süre aralığında ortalama frekansı hızlıca verir."""

    def __init__(self, f, hz):
        self.t = np.concatenate([[0], np.cumsum(np.clip(f, 1000, 2500), dtype=np.float64)])
        self.hz, self.n = hz, len(f)

    def __call__(self, a, b):
        i = np.clip(np.round(np.asarray(a) * self.hz).astype(np.int64), 0, self.n - 1)
        j = np.clip(np.round(np.asarray(b) * self.hz).astype(np.int64), 1, self.n)
        j = np.maximum(j, i + 1)
        return (self.t[j] - self.t[i]) / (j - i)


def vis_bul(o, sure):
    """(kod, resmin başladığı an): 1900 Hz başlık, 1200 Hz ara, 1900 Hz, sonra 30 ms'lik bitler."""
    t = np.arange(0, max(0, sure - 1), 0.004)
    if not len(t):
        return
    a = np.abs(o(t, t + 0.28) - 1900) < 45
    b = np.abs(o(t + 0.32, t + 0.59) - 1900) < 45
    son = -9
    for s in t[a & b]:
        if s < son + 1:
            continue
        en = None
        for d in np.arange(0, 0.05, 0.002):                      # başlangıç biti: 1200 Hz
            k = s + 0.60 + d
            h = float(o(k + 0.003, k + 0.027))
            if en is None or abs(h - 1200) < en[0]:
                en = (abs(h - 1200), k)
        if en[0] > 70:
            continue
        k = en[1] + 0.030
        q = [float(o(k + 0.03 * j + 0.006, k + 0.03 * j + 0.024)) for j in range(8)]
        bit = [1 if h < 1200 else 0 for h in q]
        kod = sum(x << j for j, x in enumerate(bit[:7]))
        if kod in KIP and sum(bit) % 2 == 0:
            yield kod, k + 0.27
            son = s


def _senk(o, t, sure, ara=0.004):
    """Beklenen eşleme (1200 Hz) darbesinin gerçek yeri."""
    d = t + np.arange(-ara, ara, 0.0003)
    h = o(d, d + sure)
    k = int(np.argmin(h))
    return float(d[k]) if h[k] < 1350 else t


def _tara(o, t, sure, w):
    k = t + sure * np.arange(w) / w
    p = sure / w
    return ((o(k - p * 0.3, k + p * 1.3) - 1500) / 800 * 255).clip(0, 255)


def _ycc(y, r, b):
    r, b = r - 128, b - 128
    return np.stack([y + 1.402 * r, y - 0.344 * b - 0.714 * r, y + 1.772 * b], -1).clip(0, 255).astype(np.uint8)


def coz(x, hz):
    """[(kip adı, resim)]"""
    if len(x) < hz * 8 or hz < 6000:
        return
    # SSTV sürekli tondur: enerji 1100-2400 Hz bandında değilse uğraşma
    p = x[len(x) // 4:len(x) // 4 + 65536]
    g = np.abs(np.fft.rfft(p * np.hanning(len(p)))) ** 2
    q = np.fft.rfftfreq(len(p), 1 / hz)
    if g[(q > 1050) & (q < 2450)].sum() < g.sum() * 0.6:
        return
    o = Ort(frekans(x, hz), hz)
    sure = len(x) / hz
    for kod, t in vis_bul(o, sure):
        ad, w, h, tur, s = KIP[kod]
        im = np.zeros((h, w, 3), np.uint8)
        if tur == "martin":
            for y in range(h):
                if t + s > sure:
                    break
                t = _senk(o, t, 0.004862) + 0.004862 + 0.000572
                for k in (1, 2, 0):
                    im[y, :, k] = _tara(o, t, s, w)
                    t += s + 0.000572
        elif tur == "scottie":
            t += 0.009
            for y in range(h):
                if t + s > sure:
                    break
                b = t + 2 * (0.0015 + s)                         # eşleme darbesi mavi ile kırmızı arasında
                b = _senk(o, b, 0.009)
                im[y, :, 1] = _tara(o, b - 2 * s - 0.0015, s, w)
                im[y, :, 2] = _tara(o, b - s, s, w)
                im[y, :, 0] = _tara(o, b + 0.009 + 0.0015, s, w)
                t = b + 0.009 + 0.0015 + s
        elif tur == "robot36":
            r = [np.full(w, 128.0), np.full(w, 128.0)]
            ys = []
            for y in range(h):
                if t + 0.14 > sure:
                    break
                t = _senk(o, t, 0.009)
                ys.append(_tara(o, t + 0.012, s, w))
                r[y % 2] = np.repeat(_tara(o, t + 0.012 + s + 0.006, 0.044, w // 2), 2)
                if y % 2:
                    im[y - 1] = _ycc(ys[-2], r[0], r[1])
                    im[y] = _ycc(ys[-1], r[0], r[1])
                t += 0.150
        elif tur == "robot72":
            for y in range(h):
                if t + 0.28 > sure:
                    break
                t = _senk(o, t, 0.009)
                a = _tara(o, t + 0.012, s, w)
                r = _tara(o, t + 0.012 + s + 0.006, 0.069, w)
                b = _tara(o, t + 0.012 + s + 0.075 + 0.006, 0.069, w)
                im[y] = _ycc(a, r, b)
                t += 0.300
        elif tur == "pasokon":                           # 25 birim eşleme, sonra K, Y, M: her biri 5 birim ara + 640 birim renk
            u = s / 640
            for y in range(h):
                if t + 3 * s > sure:
                    break
                t = _senk(o, t, 25 * u)
                for k in range(3):
                    im[y, :, k] = _tara(o, t + (30 + 645 * k) * u, s, w)
                t += 1965 * u
        else:
            for y in range(0, h, 2):
                if t + s > sure:
                    break
                t = _senk(o, t, 0.020) + 0.020 + 0.00208
                q = [_tara(o, t + k * s, s, w) for k in range(4)]
                im[y], im[y + 1] = _ycc(q[0], q[1], q[2]), _ycc(q[3], q[1], q[2])
                t += 4 * s
        if im.any():
            yield ad, im
