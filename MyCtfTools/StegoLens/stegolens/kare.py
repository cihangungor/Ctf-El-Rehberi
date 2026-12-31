"""Süslenmiş, bozulmuş veya köşesi silinmiş QR kodu ızgaradan yeniden çizer; belirli aralıktaki piksellerle gizlenmiş resmi çıkarır."""
import numpy as np


def _hedef():
    f = np.zeros((7, 7), bool)
    f[0], f[6], f[:, 0], f[:, 6] = True, True, True, True
    f[2:5, 2:5] = True
    return f


HEDEF = _hedef()


def _cerceve(a):
    """Kenardaki düz boşluğu at: (üst, alt, sol, sağ)"""
    g = a.astype(np.int16)
    z = g[0, 0]
    f = (np.abs(g - z).max(2) > 40) if g.ndim == 3 else np.abs(g - z) > 40
    y, x = np.where(f.any(1))[0], np.where(f.any(0))[0]
    return (y[0], y[-1] + 1, x[0], x[-1] + 1) if len(y) and len(x) else (0, a.shape[0], 0, a.shape[1])


def _ornek(L, n):
    """n x n kutunun ortalarındaki değer"""
    h, w = L.shape
    c = np.empty((5, n, n), np.uint8)
    for k, (dy, dx) in enumerate(((0, 0), (-.18, -.18), (.18, .18), (-.18, .18), (.18, -.18))):
        y = np.clip(((np.arange(n) + .5 + dy) * h / n).astype(int), 0, h - 1)
        x = np.clip(((np.arange(n) + .5 + dx) * w / n).astype(int), 0, w - 1)
        c[k] = L[np.ix_(y, x)]
    return np.median(c, 0), c.max(0).astype(int) - c.min(0)


def qr_izgara(a, en=16):
    """[(açıklama, temiz gri resim)]: QR kodun kutularını tek tek okuyup baştan çizer"""
    a = a[:, :, :3] if a.ndim == 3 else a[:, :, None]
    if min(a.shape[:2]) < 21:
        return []
    c = []
    h, w = a.shape[:2]
    cer = [(0, h, 0, w)]
    k = _cerceve(a)
    if k != cer[0]:
        cer.insert(0, k)
    for u, d, l, r in cer[:1]:                              # çevresinde ince boşluk kalmış olabilir
        for k in (.004, .008, .012, .02, .03, .05):
            x, y = int((r - l) * k), int((d - u) * k)
            cer.append((u + y, d - y, l + x, r - x))
    for u, d, l, r in cer:
        b = a[u:d, l:r]
        if min(b.shape[:2]) < 21 or not 0.93 < b.shape[0] / b.shape[1] < 1.07:
            continue
        renk = b.max(2) - b.min(2)
        kan = [(b.max(2), False), (b.min(2), True)]             # koyu kutular: bütün kanallar koyu; ters renkte: hepsi açık
        for n in range(21, 62, 4):
            if min(b.shape[:2]) < 2 * n and min(b.shape[:2]) != n:
                break
            for L, ters in kan:
                m, oy = _ornek(L, n)
                for e in (12, 24, 56, 96, 128, 176):
                    q = m < e if not ters else m > 255 - e
                    kose = [(q[:7, :7] == HEDEF).mean(), (q[:7, -7:] == HEDEF).mean(), (q[-7:, :7] == HEDEF).mean()]
                    t = np.arange(n - 16) % 2 == 0
                    zaman = min((q[6, 8:n - 8] == t).mean(), (q[8:n - 8, 6] == t).mean())
                    iyi = sum(x > 0.88 for x in kose)
                    if iyi < 2 and not (n >= 25 and zaman > 0.94) or iyi == 2 and zaman < 0.7 or iyi == 3 and zaman < 0.6:
                        continue
                    c.append((-(sum(kose) + zaman), n, ters, q.copy(), oy, _ornek(renk, n)[0], iyi))
    c.sort(key=lambda x: x[0])
    y, gor = [], set()
    for _, n, ters, q, oy, re, iyi in c:
        for yy, xx in ((0, 0), (0, n - 7), (n - 7, 0)):
            y0, y1, x0, x1 = max(0, yy - 1), min(n, yy + 8), max(0, xx - 1), min(n, xx + 8)
            q[y0:y1, x0:x1] = False
            q[yy:yy + 7, xx:xx + 7] = HEDEF
        t = np.arange(n - 16) % 2 == 0
        q[6, 8:n - 8], q[8:n - 8, 6], q[n - 8, 8] = t, t, True
        k = q.tobytes()
        if k in gor:
            continue
        gor.add(k)
        y.append((n, ters, q, oy, re, iyi))
        if len(y) >= en:
            break
    return y


def temiz(q):
    """Kutulardan temiz QR resmi"""
    n = len(q)
    g = np.full((n + 8, n + 8), 255, np.uint8)
    g[4:-4, 4:-4][q] = 0
    return np.kron(g, np.ones((8, 8), np.uint8))


def qr_kurtar(a):
    """Süslü, boyalı, köşesi silinmiş QR kodu çöz → (açıklama, yazı, temiz resim) veya None"""
    from . import qrcoz
    for n, ters, q, oy, re, _ in qr_izgara(a):
        ad = f"QR kodun {n}x{n} kutusunu tek tek oku" + (" (ters renk)" if ters else "")
        r = qrcoz.coz(q)
        if r:
            return ad, r, temiz(q)
        yy, xx = np.mgrid[:n, :n]
        maske = [re > 60, oy > 60, (re > 60) | (oy > 60), re > 30]
        for k in (.2, .3, .4, .5):                      # ortasına resim konmuş
            ic = (abs(yy - n / 2 + .5) < n * k / 2) & (abs(xx - n / 2 + .5) < n * k / 2)
            maske += [ic, ic | (re > 60)]
        for b in maske:
            if 0 < b.sum() < n * n * 0.45:
                r = qrcoz.coz(q, ~b, 2)
                if r:
                    return ad + ", okunamayan kutuları hata düzeltme kodlarıyla tamamla", r, temiz(q)
    return None


def _adim(f, en=16):
    """Fark dizisinde düzenli aralıkla tekrar eden sıçrama: (adım, başlangıç, güç)"""
    if len(f) < 60:
        return None
    iyi = None
    for s in range(2, en + 1):
        n = len(f) // s * s
        o = f[:n].reshape(-1, s).mean(0)
        k = int(o.argmax())
        guc = o[k] / (np.median(np.delete(o, k)) + 1e-6)
        if guc > 1.25 and (iyi is None or guc > iyi[2] * 1.06):  # katları değil en küçük adım
            iyi = (s, k, guc)
    return iyi


def seyrek(a):
    """Her s. satır ve sütundaki pikseller ayrı bir resmin olabilir: [(açıklama, resim)]"""
    if min(a.shape[:2]) < 200 or a.dtype != np.uint8:
        return []
    b = a[:, :, :3].astype(np.float32)
    # pikselin iki komşusunun ortalamasından farkı: araya sokulmuş piksel çevresine uymaz
    dx = np.abs(b[:, 1:-1] - (b[:, :-2] + b[:, 2:]) / 2).mean((0, 2))
    dy = np.abs(b[1:-1] - (b[:-2] + b[2:]) / 2).mean((1, 2))
    x, y = _adim(dx), _adim(dy)
    if not x or not y or x[0] * y[0] < 6:
        return []
    x0, y0 = (x[1] + 1) % x[0], (y[1] + 1) % y[0]
    # sıçrama yalnızca kesişim noktalarında olmalı; yazı satırları ve JPEG kareleri bütün satır boyunca sıçrar
    e = np.abs(b[1:-1, 1:-1] - (b[:-2, 1:-1] + b[2:, 1:-1] + b[1:-1, :-2] + b[1:-1, 2:]) / 4).mean(2)
    k = e[(y0 - 1) % y[0]::y[0], (x0 - 1) % x[0]::x[0]].mean()
    bos = e[(y0 - 1 + y[0] // 2) % y[0]::y[0], (x0 - 1 + x[0] // 2) % x[0]::x[0]].mean()
    st = e[(y0 - 1 + y[0] // 2) % y[0]::y[0], (x0 - 1) % x[0]::x[0]].mean()
    sa = e[(y0 - 1) % y[0]::y[0], (x0 - 1 + x[0] // 2) % x[0]::x[0]].mean()
    if k < 2.5 * max(bos, st, sa, 0.5):
        return []
    r = a[y0::y[0], x0::x[0], :3]
    return [(f"Her {x[0]}. sütun ve {y[0]}. satırdaki pikselleri al ({x0},{y0} noktasından başlayarak)", r)] if min(r.shape[:2]) >= 16 else []
