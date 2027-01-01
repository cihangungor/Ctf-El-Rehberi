"""Resim incelemesi: alt bitler, gizli resim/QR/yazı, saydamlık, palet, GIF kareleri."""
import base64
import io
import os
import re
import struct
from concurrent.futures import ThreadPoolExecutor
from html import unescape

import numpy as np
from PIL import Image, ImageFile, ImageOps

from flaglens.sonraki import SON, Durum

from . import hexresim, kare, rmqr, yapi
from .araclar import calistir, var
from .bitler import IMZALI, bit_dizisi, kaydir_ara, paketle

ImageFile.LOAD_TRUNCATED_IMAGES = True
Image.MAX_IMAGE_PIXELS = 400_000_000
AD = {"r": 0, "g": 1, "b": 2, "a": 3}


def ac(v):
    im = Image.open(io.BytesIO(v))
    im.load()
    return im


def dizi(im):
    """Kanalları bozmadan sayı dizisine çevirir (palet ayrıca döner)."""
    if im.mode == "P":
        return np.asarray(im.convert("RGBA" if "transparency" in im.info else "RGB")), np.asarray(im)
    if im.mode in ("RGB", "RGBA", "L"):
        a = np.asarray(im)
    elif im.mode == "LA":
        a = np.asarray(im.convert("RGBA"))
    elif im.mode == "1":
        a = np.asarray(im.convert("L"))
    elif im.mode.startswith("I"):
        a = np.asarray(im).astype(np.uint16)
    else:
        a = np.asarray(im.convert("RGB"))
    return (a[:, :, None] if a.ndim == 2 else a), None


def _png(a):
    b = io.BytesIO()
    (a if isinstance(a, Image.Image) else Image.fromarray(a)).save(b, "PNG")
    return b.getvalue()


# ==================== alt bitler ====================

def isle(m, i, ad, dz, iki=(True, False), ayrintili=True):
    """0/1 dizisini bayta çevirip arar; bulduklarını kaydeder. Kaç sonuç çıktığını döndürür."""
    n = 0
    for msb in iki:
        for t, x in m.ara.bak(paketle(dz, msb), ayrintili):
            n += 1
            z = ad.replace("{sira}", "msb" if msb else "lsb")
            if t == "metin":
                m.metin(x, i, z)
            elif t == "imza":
                m.not_al(f"{i.kisa()}: {IMZALI[x]}")
            else:
                m.dosya(x, i, z)
    return n


def asallar(n):
    s = np.ones(n, bool)
    s[:2] = False
    for k in range(2, int(n ** 0.5) + 1):
        if s[k]:
            s[k * k::k] = False
    return np.flatnonzero(s)


def fibonacci(n):
    c = [1, 2]
    while c[-1] + c[-2] < n:
        c.append(c[-1] + c[-2])
    return np.array(c)


def lsb_ozel(m, i, a, t, v):
    """Sırayla değil, seçilmiş piksellere veya dosyanın kendi bayt sırasına yazan araçlar."""
    n = a.shape[2]
    if t == "bmp":                                      # BMP'de satırlar alttan başlar ve BGR'dir; çoğu araç bu sırayla yazar
        k = struct.unpack("<I", v[10:14])[0]
        d = np.frombuffer(v[k:k + 60_000_000], np.uint8)
        for bit, cok in ((0, 1), (0, 2), (0, 4), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1), (7, 1)):
            isle(m, i, f"LSB: BMP dosyasının bayt sırasıyla, b{'1-' + str(cok) if cok > 1 else bit + 1},{{sira}}", bit_dizisi(d, bit, cok))
        gen, der, bpp = struct.unpack("<iiHH", v[18:30])[0], abs(struct.unpack("<i", v[22:26])[0]), struct.unpack("<H", v[28:30])[0]
        dolu, tam = (gen * bpp + 7) // 8, (gen * bpp + 31) // 32 * 4
        if tam > dolu and len(d) >= tam * der:          # satır sonlarındaki dolgu baytları
            q = d[:tam * der].reshape(der, tam)[:, dolu:]
            if q.any():
                for ad, w in (("alttan üste", q), ("üstten alta", q[::-1])):
                    for tr, x in m.ara.bak(w.reshape(-1).tobytes()):
                        (m.metin if tr == "metin" else m.dosya)(x, i, f"BMP satır sonu dolgu baytlarını oku ({ad})") if tr != "imza" else None
    if n < 3:
        return
    d = a[:, :, :3].reshape(-1, 3)
    N = min(len(d), 4_000_000)
    p = asallar(N)
    secim = [("asal numaralı pikseller", p), ("asal numaralı pikseller, 1'den sayarak", p - 1)]
    if m.derin:
        k = np.arange(1, int((2 * N) ** 0.5))
        secim += [("Fibonacci numaralı pikseller", fibonacci(N)), ("üçgen sayı numaralı pikseller", k * (k + 1) // 2), ("kare numaralı pikseller", k[k * k < N] ** 2)]
        secim += [(f"her {x}. piksel", np.arange(0, N, x)) for x in range(2, 11)] + [(f"her {x}. piksel, {x}. pikselden başlayarak", np.arange(x - 1, N, x)) for x in range(2, 11)]
    for ad, s in secim:
        s = s[(s >= 0) & (s < N)]
        for kanal, w in (("rgb", d[s].reshape(-1)), ("bgr", d[s][:, ::-1].reshape(-1)), ("r", d[s, 0]), ("g", d[s, 1]), ("b", d[s, 2])):
            isle(m, i, f"LSB: b1,{kanal},{{sira}}, {ad}", w & 1)
    # kanal başına farklı sayıda bit: r3g2b3 gibi
    e = d[:600_000]
    for r, g, b in ((3, 2, 3), (3, 3, 2), (2, 3, 3), (1, 2, 1), (2, 1, 1), (1, 1, 2), (2, 2, 4), (4, 2, 2)):
        for ad, w in (("rgb", ((0, r), (1, g), (2, b))), ("bgr", ((2, b), (1, g), (0, r)))):
            z = np.concatenate([np.stack([(e[:, k] >> q & 1) for q in range(u - 1, -1, -1)], 1) for k, u in w], 1).reshape(-1)
            isle(m, i, f"LSB: r{r}g{g}b{b} (kanal başına farklı bit), {ad},{{sira}}", z, (True,), False)


def lsb(m, i, a, derin):
    """zsteg gibi: kanal sırası × bit × yön × bit sırası. Sonuç adları zsteg ile aynı yazılır (b1,rgb,lsb,xy)."""
    n = a.shape[2]
    kanallar = {1: ["g"], 3: ["rgb", "bgr", "r", "g", "b"], 4: ["rgb", "bgr", "r", "g", "b", "a", "rgba", "abgr"]}.get(n, ["rgb"])
    if n >= 3 and derin:
        kanallar += ["rbg", "grb", "gbr", "brg", "rg", "gb", "rb"] + (["argb", "bgra"] if n == 4 else [])
    if n == 4 and a[:, :, 3].min() == a[:, :, 3].max():
        kanallar = [k for k in kanallar if "a" not in k]
    # (bit, kaç bit birlikte)
    bitler = [(0, 1), (1, 1), (0, 2), (2, 1), (7, 1), (0, 4), (3, 1), (4, 1), (5, 1), (6, 1), (0, 3), (0, 5), (0, 6), (0, 7)] + ([(0, 8)] if n >= 3 else [])
    yonler = [("xy", a), ("yx", a.transpose(1, 0, 2)), ("xY", a[::-1])] + ([("Xy", a[:, ::-1]), ("XY", a[::-1, ::-1])] if derin else [])
    buldu = 0
    for no, (bit, cok) in enumerate(bitler):
        for yon, d in yonler:
            for k in kanallar:
                if not m.vakit() or buldu > (2000 if derin else 200):
                    return
                if yon == "xY" and not derin and (bit or cok > 2 or k not in ("rgb", "bgr", "g")):
                    continue
                sec = [0] if n == 1 else [AD[h] for h in k]
                tam = bit == 0 and cok == 1 and yon in ("xy", "yx") and k in ("g", "rgb", "bgr", "r", "b", "a", "rgba")
                sinir = 60_000_000 if tam else 3_000_000 if derin else 600_000
                s = d[:, :, sec].reshape(-1) if d.shape[0] * d.shape[1] * len(sec) <= sinir else d[:sinir // max(1, d.shape[1] * len(sec)) + 1, :, sec].reshape(-1)
                if cok == 8:                            # piksel değerlerinin kendisi
                    for ek, w in (("", s), (" (255'ten çıkarılmış)", 255 - s)):
                        for t, x in m.ara.bak(w.astype(np.uint8).tobytes(), False):
                            if t == "metin":
                                m.metin(x, i, f"Piksel değerlerini yazı olarak oku: {k},{yon}{ek}")
                    continue
                dz = bit_dizisi(s, bit, cok)
                buldu += isle(m, i, f"LSB: b{'1-' + str(cok) if cok > 1 else bit + 1},{k},{{sira}},{yon}", dz)
                if cok in (2, 4) and yon == "xy":       # alçak bit önce (stegpy böyle yazar)
                    buldu += isle(m, i, f"LSB: b1-{cok},{k},alçak bit önce,{yon}", bit_dizisi(s, bit, cok, True), (False,))
                if tam or no == 0:
                    for kay, msb, x in kaydir_ara(m.ara, dz):
                        m.metin(x, i, f"LSB: b{bit + 1},{k},{'msb' if msb else 'lsb'},{yon} (ilk {kay} bit atlanmış)")


# ==================== gizli görüntüler ====================

def _doku(p):
    """Siyah-beyaz düzlem ne kadar düzenli? Gürültü 0.5, yazı/QR 0.9 ve üstü. En düzenli bölgeye bakar."""
    h, w = p.shape
    es = p[:, 1:] == p[:, :-1]
    en = 0.0
    ay, ax = max(24, h // 6), max(24, w // 6)
    for y in range(0, max(1, h - ay // 2), ay):
        for x in range(0, max(1, w - ax // 2), ax):
            b = p[y:y + ay, x:x + ax]
            o = b.mean() if b.size else 0
            e = es[y:y + ay, x:x + ax]
            if 0.02 < o < 0.98 and e.size:
                en = max(en, float(e.mean()))
    return en


def _ger(g):
    """En koyu → siyah, en açık → beyaz."""
    a, b = float(g.min()), float(g.max())
    return ((g.astype(np.float32) - a) * (255 / (b - a))).astype(np.uint8) if b > a else None


def _esit(g):
    """Histogram eşitleme: birbirine çok yakın renkleri ayırır."""
    h = np.bincount(g.reshape(-1), minlength=256)
    var_ = np.nonzero(h)[0]
    if len(var_) < 2:
        return None
    t = np.zeros(256, np.uint8)
    if len(var_) <= 40:
        t[var_] = np.linspace(0, 255, len(var_)).astype(np.uint8)
    else:
        k = np.cumsum(h)
        t = ((k - k[var_[0]]) * 255 / max(1, k[-1] - k[var_[0]])).clip(0, 255).astype(np.uint8)
    return t[g]


def gorunumler(im, a, palet, kayipli):
    """Gizli yazı veya QR çıkarabilecek görüntüler: [(puan, açıklama, gri dizi)]. Puan büyükse şüpheli."""
    c = []
    n = a.shape[2]
    if a.dtype != np.uint8:
        a = (a >> 8).astype(np.uint8)
    rgb = a[:, :, :3] if n >= 3 else a
    gri = np.asarray(Image.fromarray(rgb if n >= 3 else a[:, :, 0]).convert("L"))
    if n == 4:
        al = a[:, :, 3]
        if al.min() != al.max():
            g = _ger(al)
            c.append((90 if al.min() < 255 else 0, "saydamlık (alfa) kanalı", g))
            c.append((85, "saydam bölgelerin altındaki renkler", _ger(gri) if gri.min() != gri.max() else gri))
        elif al.max() == 0:
            c.append((95, "tamamen saydam resmin renkleri", _ger(gri)))
    if palet is not None:
        s = np.unique(palet)
        if len(s) <= 64 or len(np.unique(rgb.reshape(-1, 3), axis=0)) < len(s):
            t = np.zeros(256, np.uint8)
            t[s] = np.linspace(0, 255, len(s)).astype(np.uint8)
            c.append((92 if len(np.unique(rgb.reshape(-1, 3), axis=0)) < len(s) else 30, "palet numaraları (aynı görünen renkleri ayırır)", t[palet]))
    # baskın renge çok yakın ama aynı olmayan pikseller
    d = rgb.reshape(-1, rgb.shape[2])
    ornek = d[::max(1, len(d) // 200_000)]
    u, say = np.unique(ornek, axis=0, return_counts=True)
    if len(u) > 1 and say.max() > len(ornek) * 0.25:
        b = u[say.argmax()].astype(int)
        f = np.abs(rgb.astype(int) - b).max(2)
        yakin = (f > 0) & (f <= 12)
        if 0.0005 < yakin.mean() < 0.6:
            m = np.where(yakin, 0, 255).astype(np.uint8)
            c.append((88 if not kayipli else 45, "zemin rengine çok yakın renkle yazılanlar", m))
    # bit düzlemleri
    ks = [("kırmızı", 0), ("yeşil", 1), ("mavi", 2)] if n >= 3 else [("gri", 0)]
    if n == 4 and a[:, :, 3].min() != a[:, :, 3].max():
        ks.append(("alfa", 3))
    gorulen = []
    if not kayipli:
        for ad, k in ks:
            onceki = None
            for bit in (3, 2, 1, 0):
                p = (a[:, :, k] >> bit & 1).astype(np.uint8)
                x = _doku(p)
                if x >= 0.72 and (bit == 0 or onceki is not None and x > onceki + 0.04 or bit <= 1):
                    kucuk = p[::max(1, p.shape[0] // 64), ::max(1, p.shape[1] // 64)]
                    if not any(q.shape == kucuk.shape and max((q == kucuk).mean(), (q != kucuk).mean()) > 0.97 for q in gorulen):
                        gorulen.append(kucuk)
                        c.append((60 + 25 * (x - 0.7) + (3 - bit), f"{ad} kanalın {bit + 1}. biti (düzlem {bit})", p * 255))
                onceki = x
    for ad, k in ks[:3]:
        if len(np.unique(a[::4, ::4, k])) > 1:
            g = _esit(a[:, :, k])
            if g is not None:
                c.append((20 + (15 if len(np.unique(a[:, :, k])) < 40 else 0), f"{ad} kanal, karşıtlığı artırılmış", g))
    g = _esit(gri)
    if g is not None:
        c.append((25, "karşıtlığı artırılmış resim", g))
    c.append((40, "resmin kendisi", gri))
    return sorted((x for x in c if x[2] is not None), key=lambda x: -x[0])


def qr_oku(m, resimler):
    """[(anahtar, gri dizi)] → {anahtar: metin}. zbarimg'yi tek seferde çalıştırır; varsa OpenCV'yi de dener."""
    if not var("zbarimg"):
        m.eksik("zbarimg")
    y, ad = [], {}
    for k, g in resimler:
        h, w = g.shape
        kat = max(1, min(8, 400 // max(1, min(h, w))))
        im = Image.fromarray(g)
        if kat > 1:
            im = im.resize((w * kat, h * kat), Image.NEAREST)
        elif max(h, w) > 2200:
            im.thumbnail((2200, 2200))
        for ek, z in (("", im), ("ters renk", ImageOps.invert(im))):
            z = ImageOps.expand(z, 24, 255)
            p = m.gecici.yaz(_png(z), ".png")
            y.append(p)
            ad[p] = (k, ek)
    c = {}
    if var("zbarimg"):
        for j in range(0, len(y), 40):
            cikti = calistir(["zbarimg", "--xml", "-q", *y[j:j + 40]], 60)[0].decode("utf-8", "replace")
            for b in re.split(r"<source href=['\"]", cikti)[1:]:
                p = unescape(b.split("'")[0].split('"')[0])
                d = []
                for q in re.finditer(r"<data([^>]*)>(?:<!\[CDATA\[(.*?)\]\]>|(.*?))</data>", b, re.S):
                    x = unescape(q.group(3) if q.group(2) is None else q.group(2))
                    if "base64" in q.group(1):           # Türkçe harf varsa zbar yazıyı Base64 olarak verir
                        try:
                            h = base64.b64decode(x)
                            if h[:2] in (b"\xff\xfe", b"\xfe\xff"):
                                h = h[2:]
                            x = h.decode("utf-8", "replace") if h.count(b"\0") < len(h) // 4 else h.decode("utf-16", "replace")
                        except ValueError:
                            pass
                    d.append(x)
                if d and p in ad:
                    c.setdefault(ad[p][0], "\n".join(dict.fromkeys(d)))
    try:
        import cv2
        dd = cv2.QRCodeDetector()
        for p in y[:60]:
            if ad[p][0] not in c and m.vakit():
                g = cv2.imread(p, 0)
                if max(g.shape) > 1600:
                    continue
                try:
                    t = dd.detectAndDecode(g)[0]
                except cv2.error:
                    t = ""
                if t:
                    c.setdefault(ad[p][0], t)
    except ImportError:
        pass
    for p in y:
        os.remove(p)
    for k, g in resimler:                               # dikdörtgen QR (rMQR) ve Micro QR: zbar okuyamaz
        r = rmqr.bul(g) if k not in c and g.size < 30_000_000 else None
        if r:
            c[k] = r[1].decode("utf-8", "replace")
            m.not_al(f"{r[0]} buldum. Telefonlar ve çoğu site bunu okuyamaz, kendin denemek istersen 'rMQR' destekleyen bir okuyucu gerekir.")
    return c


def _ocr(m, g, psm, dil, buyut=True):
    h, w = g.shape
    if g.mean() < 110:
        g = 255 - g
    im = Image.fromarray(g)
    kat = 2 if h < 700 and w < 1500 and buyut else 1
    if kat > 1:
        im = im.resize((w * kat, h * kat), Image.LANCZOS)
    elif max(h, w) > 3500:
        im.thumbnail((3500, 3500))
    p = m.gecici.yaz(_png(ImageOps.expand(im, 20, 255) if buyut else im), ".png")
    v = calistir(["tesseract", p, "stdout", "--psm", str(psm), "-l", dil], 45, env={**os.environ, "OMP_THREAD_LIMIT": "1"})[0]
    os.remove(p)
    return v.decode("utf-8", "replace").strip()


def yazi_oku(m, resimler, asil=()):
    """OCR: [(anahtar, gri dizi)] → [(anahtar, metin)]. asil: çizimin içine serpiştirilmiş yazı için bir de olduğu gibi okunur"""
    if not var("tesseract"):
        m.eksik("tesseract")
        return []
    dil = m.ocr_dil()
    isler = [(k, g, 12) for k, g in asil] + [(k, g, psm) for psm in (6, 11) for k, g in resimler]
    with ThreadPoolExecutor(max(2, min(4, os.cpu_count() or 2))) as h:
        return [(k, t) for (k, _, _), t in zip(isler, h.map(lambda x: _ocr(m, x[1], x[2], dil, x[2] != 12) if m.vakit() else "", isler)) if len(re.sub(r"\W", "", t)) >= 3]


def goruntu_bak(m, i, liste, ocr=6, sakla=8):
    """Görünümlerde QR ve yazı arar, en şüphelilerini gozle_bak/ klasörüne koyar. liste: [(puan, açıklama, gri)]"""
    c = qr_oku(m, [(k, g) for k, (_, _, g) in enumerate(liste)])
    for k, t in sorted(c.items(), key=lambda x: liste[x[0]][1] != "resmin kendisi"):
        y = "" if liste[k][1] == "resmin kendisi" else m.sakla(liste[k][2], i, liste[k][1], 100)
        m.metin(t, i, *(() if liste[k][1] == "resmin kendisi" else (f"Şuna bak: {liste[k][1]}",)), "QR kodu oku", dosya=y)
    hx = 0
    for k, t in yazi_oku(m, [(k, g) for k, (_, _, g) in enumerate(liste[:ocr])], [(k, g) for k, (_, ad, g) in enumerate(liste) if ad == "resmin kendisi" and 5000 < g.size < 4_000_000] if ocr else ()):
        ad = liste[k][1]
        if ad == "resmin kendisi" and not hx and hexresim.benzer(t):
            hx = 1
            r = hexresim.oku(liste[k][2], lambda g: _ocr(m, g, 6, m.ocr_dil()))
            if r:
                m.dosya(r[0], i, "Resimdeki hex dökümünü dosyaya çevir")
                if r[1]:
                    m.not_al(f"{i.kisa()}: resimdeki hex dökümünde {r[1]} haneden emin değilim.")
        m.ocr_metni(t, i, () if ad == "resmin kendisi" else (f"Şuna bak: {ad}",), lambda k=k: m.sakla(liste[k][2], i, liste[k][1], 95))
    say = 0
    for k, (puan, ad, g) in enumerate(liste):
        if puan >= 60 and say < sakla:
            m.sakla(g, i, ad, puan)
            say += 1


# ==================== ana akış ====================

def kesik_bolum(m, i, d, ad, h):
    """Yüksekliği küçük yazılmış resim onarılınca altta ortaya çıkan bölüm: yazı oradadır. Kes, büyüt, oku"""
    try:
        im = ac(d)
        if im.mode in ("RGBA", "LA", "PA"):             # saydam zemini beyaz yap
            z = Image.new("RGBA", im.size, "white")
            z.alpha_composite(im.convert("RGBA"))
            im = z
        g = np.asarray(im.convert("L"))[max(0, h - 2):]
    except Exception:
        return
    if g.shape[0] < 8 or im.width < 16:
        return
    val, say = np.unique(g, return_counts=True)
    fark = np.abs(g.astype(int) - int(val[say.argmax()])) > 24
    sat, sut = np.flatnonzero(fark.sum(1) > 0), np.flatnonzero(fark.sum(0) > 0)
    if len(sat) < 4 or len(sut) < 4:
        return
    if fark.mean() < 0.2:                               # düz zeminde yazı: çevresindeki boşluğu at
        g = g[max(0, sat[0] - 12):sat[-1] + 13, max(0, sut[0] - 12):sut[-1] + 13]
    k = max(1, min(6, 1800 // max(1, g.shape[1]), 900 // max(1, g.shape[0])))
    if k > 1:
        g = np.asarray(Image.fromarray(g).resize((g.shape[1] * k, g.shape[0] * k), Image.LANCZOS))
    y = m.sakla(g, i, "resmin kesilmiş bölümü", 100)
    z = int(np.bincount(g.reshape(-1), minlength=256).argmax())
    net = np.where(np.abs(g.astype(int) - z) > 50, 0, 255).astype(np.uint8)          # zemin beyaz, geri kalan siyah
    for a, b in ((0, 16 * k), (len(net) - 16 * k, len(net))):                      # JPG'nin yarım kalan ilk ve son blok sırası
        if ad.startswith("JPG") and len(net) > 60 * k:
            net[a:b] = 255
    okunan = [t.strip() for _, t in yazi_oku(m, [(0, g), (1, net)])]
    for t in okunan:
        m.ocr_metni(t, i, (ad, "Kesilmiş bölümü oku"), lambda: y)
    en = max((x.strip() for t in okunan for x in t.split("\n")), key=lambda x: (("{" in x) + ("}" in x), sum(c.isalnum() for c in x) if len(x) < 200 else 0), default="")
    m.t.kesik.append((y, en))


def incele(m, i, t):
    v = i.v
    if t == "png":
        onar, metin, _, _ = yapi.png_incele(v)
        for ad, d in metin:
            if ad == "not":
                m.not_al(f"{i.kisa()}: {d.decode()}")
            else:
                m.metin(d, i, ad)
        for ad, d in onar:
            m.dosya(d, i, ad, onarim=True)
            if "gerçek boyutunu" in ad:
                kesik_bolum(m, i, d, ad, struct.unpack(">I", v[20:24])[0])
    elif t == "bmp":
        r = yapi.bmp_boyut(v)
        if r:
            m.dosya(r[1], i, r[0], onarim=True, goster=99)
            kesik_bolum(m, i, r[1], r[0], abs(struct.unpack("<i", v[22:26])[0]))
            return
    elif t == "jpg":
        for ad, d in yapi.jpg_metinleri(v):
            m.metin(d, i, ad)
        for ad, k, d in yapi.jpg_yabanci(v)[:20]:
            ne = f"Resmi gösterirken atlanan, tanınmayan {ad} bölümü (bayt {k})"
            m.metin(d, i, ne)
            for w, h, bit, p in yapi.ham_resim(d):
                a = np.frombuffer(p, np.uint8)
                a = np.unpackbits(a).reshape(h, -1)[:, :w] * 255 if bit == 1 else a.reshape(h, w, -1).squeeze()
                b = io.BytesIO()
                Image.fromarray(a).save(b, "PNG")
                m.dosya(b.getvalue(), i, f"{ne}, içindeki {w}x{h} ham resim", goster=97)
                m.resimler.append((f"{i.kisa()}, {ad} bölümü", b.getvalue()))
            if not yapi.ham_resim(d) and len(d) > 15:
                m.dosya(d, i, ne)
    try:
        im = ac(v)
    except Exception:
        m.not_al(f"{i.yer}: resim açılamadı, bozuk olabilir.")
        return
    m.durum(f"{i.kisa()}: {t.upper()} resim, {im.width}x{im.height}")
    kare = getattr(im, "n_frames", 1)
    if kare > 1 and t in ("gif", "png", "webp", "tiff"):
        kareler(m, i, im, kare, t)
        im.seek(0)
    a, palet = dizi(im)
    if t == "bmp" and v[28:30] == b"\x20\0":             # 32 bit BMP: dördüncü baytı da oku
        k, h = struct.unpack("<I", v[10:14])[0], struct.unpack("<i", v[22:26])[0]
        d = np.frombuffer(v, np.uint8, offset=k)[:im.width * im.height * 4]
        if len(d) == im.width * im.height * 4:
            d = d.reshape(im.height, im.width, 4)[:, :, [2, 1, 0, 3]]
            a = d[::-1] if h > 0 else d
    kayipli = t == "jpg" or t == "webp" and b"VP8 " in v[:40]
    if im.width * im.height < 16:
        return
    if palet is not None:
        p = bytes(im.getpalette() or b"")
        for ad, d in (("Palet renklerini yazı olarak oku", p), ("Palet renklerinin alt bitleri", paketle(np.frombuffer(p, np.uint8) & 1) if p else b"")):
            for tr, x in m.ara.bak(d):
                if tr != "imza":
                    (m.metin if tr == "metin" else m.dosya)(x, i, ad)
        if t != "gif" or m.derin:
            lsb(m, i, palet[:, :, None], m.derin)
    liste = gorunumler(im, a, palet, kayipli)
    kucuk_resim(m, i, a)
    if not kayipli:
        k = kutucuk(m, i, a)
        if k is not None:                               # kutular tek tek piksel gibi incelenir
            a, t = k, "png"
    goruntu_bak(m, i, liste, 12 if m.derin else 5, 12 if m.derin else 6)
    izgara_bak(m, i, a)
    if t == "jpg":
        jpg_ozel(m, i, im)
    if not kayipli and t != "gif":
        lsb(m, i, a, m.derin)
        if m.vakit():
            lsb_ozel(m, i, a, t, v)
    elif m.derin and t != "gif":
        lsb(m, i, a, False)


def izgara_bak(m, i, a):
    """Bozuk QR kodu yeniden çiz, aralıklı piksellere gizlenmiş resmi çıkar"""
    if a.dtype != np.uint8 or a.ndim != 3 or a.shape[2] < 1 or a.shape[0] * a.shape[1] > 40_000_000:
        return
    r = np.repeat(a[:, :, :1], 3, 2) if a.shape[2] < 3 else a[:, :, :3]
    if not any(y == i.yer and z and "QR kodu oku" in z[-1] for y, z, *_ in m.t.belgeler.values()):
        q = kare.qr_kurtar(r)
        if q:
            m.durum(f"{i.kisa()}: bozuk QR kod onarıldı")
            m.metin(q[1], i, q[0], "QR kodu oku")
        else:
            q = [x for x in kare.qr_izgara(r, 1) if x[5] >= 2 or (x[3] < 40).mean() > 0.7]     # köşe işareti yoksa ve kutuların içi düz renk değilse QR'a benzeyen bir desendir
            if q:
                m.t.bak(m.t.yaz(os.path.join("gozle_bak", f"{i.guvenli().rsplit('.', 1)[0]}_qr_taslagi.png"), _png(Image.fromarray(kare.temiz(q[0][2])))), f"{i.kisa()}: resimdeki bozuk QR kodun taslağı", 40)
                m.t.bozuk_qr.append(i.yol or i.yer)
    for ad, d in kare.seyrek(r):
        k = max(1, min(6, 900 // max(d.shape[:2])))
        m.dosya(_png(Image.fromarray(np.kron(d, np.ones((k, k, 1), np.uint8)))), i, ad, ad="seyrek_pikseller.png", goster=99)


def kucuk_resim(m, i, a):
    """Çok küçük veya iki renkli resim: pikseller doğrudan veri olabilir."""
    h, w, n = a.shape
    if h * w > 40_000 or a.dtype != np.uint8:
        return
    r = a[:, :, :3].reshape(-1, min(n, 3))
    u = np.unique(r, axis=0)
    if len(u) == 2:
        b = (r == u[1]).all(1).astype(np.uint8)
        for ad, x in (("satır satır", b), ("sütun sütun", b.reshape(h, w).T.reshape(-1))):
            m.metin("".join(map(str, x[:20_000])), i, f"İki renkli pikselleri 0 ve 1 olarak oku ({ad})")
    if h * w <= 4000:
        for ad, x in (("bütün kanallar", r), ("ilk kanal", r[:, 0])):
            b = x.tobytes()
            if sum(32 <= c < 127 for c in b) > len(b) * 0.9:
                m.metin(b, i, f"Piksel değerlerini yazı olarak oku ({ad})")


def jpg_ozel(m, i, im):
    """Yüksekliği küçültülmüş JPG, jsteg, steghide, outguess."""
    v = i.v
    sof, _ = yapi.jpg_bitis(v)
    if sof is not None:
        h, w = struct.unpack(">HH", v[sof + 5:sof + 9])
        try:
            b = np.asarray(ac(v[:sof + 5] + struct.pack(">H", min(65_000, h * 2 + 600)) + v[sof + 7:]).convert("L"))
            alt = b[h - h % 16 + 16:]
            dolu = np.nonzero(alt.std(1) > 1.5)[0]
            if len(dolu) > 24:
                y = h - h % 16 + 16 + int(dolu[-1]) + 1
                d, ad = v[:sof + 5] + struct.pack(">H", y) + v[sof + 7:], f"JPG'nin gerçek yüksekliğini geri getir ({h} yazıyordu, doğrusu yaklaşık {y})"
                m.dosya(d, i, ad, onarim=True)
                kesik_bolum(m, i, d, ad, h - h % 16 + 18)
        except Exception:
            pass
    from . import jpegkat
    try:
        k = jpegkat.katsayilar(v, 60_000 if m.derin else 9_000)
    except Exception:
        k = None
    if k is not None and len(k):
        for ad, d in jpegkat.bitler(k):
            for t, x in m.ara.bak(d):
                if t != "imza":
                    (m.metin if t == "metin" else m.dosya)(x, i, ad)


# ==================== kareler (GIF, APNG) ====================

def kareler(m, i, im, n, t):
    m.durum(f"{i.kisa()}: {n} kare")
    kare, sure = [], []
    for k in range(min(n, 3000 if m.derin else 600)):
        try:
            im.seek(k)
            sure.append(im.info.get("duration", 0))
            kare.append(np.asarray(im.convert("RGB")))
        except Exception:
            break
        if sum(x.nbytes for x in kare[-1:]) * len(kare) > 1_500_000_000:
            break
    if len({int(s) for s in sure}) > 1:
        s = [int(x) for x in sure]
        m.metin(" ".join(str(x // 10) if all(y % 10 == 0 for y in s) else str(x) for x in s), i, "Karelerin gösterim sürelerini oku")
        u = sorted(set(s))
        if len(u) == 2:
            m.metin("".join("01"[u.index(x)] for x in s), i, "Kare sürelerini 0 ve 1 olarak oku")
    kare_bak(m, i, kare)


def kare_bak(m, i, kare, ad="kare", nolar=None):
    """Animasyon veya video kareleri: farklı kareler, birleşik görüntüler, yan yana dizilmiş hal."""
    if len(kare) < 2:
        return
    nolar = nolar or list(range(1, len(kare) + 1))
    gri = [np.asarray(Image.fromarray(k).convert("L")) for k in kare]
    ilk = gri[0].shape
    if all(g.shape == ilk for g in gri):
        nokta_izgarasi(m, i, gri, ad)
    gri = [g if g.shape == ilk else np.asarray(Image.fromarray(g).resize(ilk[::-1])) for g in gri]
    fark = [float(np.abs(g[::2, ::2].astype(int) - gri[0][::2, ::2]).mean()) for g in gri]
    ayri, imza = [], set()
    for k, g in enumerate(gri):
        s = g[::max(1, ilk[0] // 48), ::max(1, ilk[1] // 48)] // 12
        if s.tobytes() not in imza:
            imza.add(s.tobytes())
            ayri.append(k)
    sinir = 400 if m.derin else 80
    # benzeri olmayan kareler önce
    kucuk = [np.asarray(Image.fromarray(g).resize((24, 24))).astype(int) for g in gri]
    yalniz = {k: min((np.abs(kucuk[k] - kucuk[j]).mean() for j in range(max(0, k - 40), min(len(gri), k + 41)) if abs(j - k) > 0), default=0) for k in ayri}
    sirali = sorted(ayri, key=lambda k: -yalniz[k])[:sinir]
    c = qr_oku(m, [(k, gri[k]) for k in sirali])
    for k, x in sorted(c.items()):
        m.metin(x, i, f"{nolar[k]}. {ad}ye bak", "QR kodu oku", dosya=m.sakla(kare[k], i, f"{nolar[k]}. {ad}", 100))
    liste = []
    y = np.stack([g for g in gri[:300]]) if gri[0].size * min(300, len(gri)) < 400_000_000 else np.stack([g[::2, ::2] for g in gri[:300]])
    if max(fark) > 0:
        liste += [(70, f"bütün {ad}lerin en koyu halleri üst üste", y.min(0)), (69, f"bütün {ad}lerin en açık halleri üst üste", y.max(0))]
        d = np.abs(np.diff(y.astype(np.int16), axis=0)).max(0).astype(np.uint8)
        g = _ger(d)
        if g is not None:
            liste.append((66, f"{ad}ler arasında değişen yerler", g))
    h, w = ilk
    if 2 <= len(ayri) <= 120 and h * w <= 400_000:       # parça parça gösterilen yazı: yan yana diz
        z = [gri[k] for k in ayri]
        dolu = np.stack([np.abs(g.astype(int) - int(np.median(g))) > 40 for g in z])
        ys = np.nonzero(dolu.any(0).any(1))[0]
        if len(ys):
            a, b = max(0, ys[0] - 6), min(h, ys[-1] + 7)
            par = []
            for g, q in zip(z, dolu):
                xs = np.nonzero(q.any(0))[0]
                if len(xs):
                    par.append(g[a:b, max(0, xs[0] - 1):xs[-1] + 2])
            if par and sum(p.shape[1] for p in par) < 20_000:
                bos = np.full((b - a, 40), int(np.median(z[0])), np.uint8)
                liste.append((94, f"{ad}ler yan yana", np.hstack([bos] + par + [bos])))
    liste += [(80 if yalniz[k] > 25 and len(gri) > 6 else 20, f"{nolar[k]}. {ad}", gri[k]) for k in sirali[:12 if m.derin else 5]]
    goruntu_bak(m, i, sorted(liste, key=lambda x: -x[0]), 14 if m.derin else 6, 8)


# ==================== iki resmi karşılaştırma ====================

def numarali(adlar):
    """[dosya adları] → aynı ada sahip, sırayla numaralanmış resim kümeleri: [[ad, ...]]"""
    k = {}
    for a in adlar:
        y, s = os.path.split(a)
        e = os.path.splitext(s)
        n = re.findall(r"\d+", e[0])
        if n and e[1].lower() in (".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff", ".ppm"):
            k.setdefault((y, re.sub(r"\d+", "#", e[0]), e[1]), []).append((tuple(map(int, n)), a))
    return [[a for _, a in sorted(d)] for d in k.values() if len(d) >= 4]


def parcalari_birlestir(resimler):
    """Bir resmin sırayla numaralanmış parçaları (yatay, dikey veya ızgara) → [(nasıl, PNG)] ya da None"""
    g = []
    for _, v in resimler[:4000]:
        try:
            g.append(np.asarray(ac(v).convert("RGBA")).astype(np.int16))
        except Exception:
            return None
    n, boy = len(g), {x.shape for x in g}
    if sum(x.shape[0] * x.shape[1] for x in g) > 60_000_000:
        return None
    ek = lambda a, b: float(np.abs(a - b).mean())

    def dik(l_, yon):                                   # yan yana gelen kenarlar ne kadar uyumlu?
        c = [ek(a[:, -1], b[:, 0]) if yon == "y" else ek(a[-1], b[0]) for a, b in zip(l_, l_[1:])]
        return sum(c) / max(1, len(c))
    kar = [g[i] for i in np.random.RandomState(1).permutation(n)]
    aday = []
    if len({x.shape[0] for x in g}) == 1:
        aday.append((dik(g, "y"), dik(kar, "y"), max(x.shape[1] for x in g) <= 12, "yan yana", lambda: np.hstack(g)))
    if len({x.shape[1] for x in g}) == 1:
        aday.append((dik(g, "d"), dik(kar, "d"), max(x.shape[0] for x in g) <= 12, "alt alta", lambda: np.vstack(g)))
    if len(boy) == 1:
        for c in range(2, n // 2 + 1):
            if n % c:
                continue
            for d in ("satır satır", "sütun sütun"):
                s = [g[i * c:i * c + c] for i in range(n // c)] if d[1] == "a" else [g[i::n // c] for i in range(n // c)]
                f = lambda t: (sum(dik(x, "y") for x in t) / len(t) + sum(dik(list(x), "d") for x in zip(*t)) / c) / 2
                t = [kar[i * c:i * c + c] for i in range(n // c)]
                aday.append((f(s), f(t), False, f"{c} sütunlu ızgara, {d}", lambda s=s: np.vstack([np.hstack(x) for x in s])))
    aday = [a for a in aday if a[1] > 0 and (a[0] < a[1] * 0.6 or a[2] and a[0] < a[1])]
    if not aday:
        return None
    c = []
    for a in sorted([a for a in aday if a[2]] or aday, key=lambda a: a[0])[:3]:
        o = io.BytesIO()
        Image.fromarray(a[4]().astype(np.uint8), "RGBA").save(o, "PNG")
        c.append((a[3], o.getvalue()))
    return c


def parcali(m, i, oku, adlar):
    """Arşivdeki veya klasördeki parça resimleri birleştirip incele → işlenen adlar"""
    bitti = set()
    for l_ in numarali(adlar)[:20]:
        try:
            y = parcalari_birlestir([(a, oku(a)) for a in l_])
        except Exception:
            continue
        if y:
            bitti |= set(l_)
            m.durum(f"{i.kisa()}: {len(l_)} parça resim birleştirildi")
            for nasil, r in y:
                m.dosya(r, i, f"{len(l_)} parça resmi numara sırasıyla birleştir ({os.path.basename(l_[0])} ... {os.path.basename(l_[-1])}, {nasil})", ad="birlesik_" + re.sub(r"\d+", "", os.path.splitext(os.path.basename(l_[0]))[0]) + ".png", goster=90)
    return bitti


def karsilastir(m, resimler):
    """Klasördeki aynı boydaki resimler: XOR, fark, toplam. resimler: [(yer, içerik)]"""
    boy = {}
    for yer, v in resimler:
        try:
            im = ac(v).convert("RGB")
        except Exception:
            continue
        g = boy.setdefault(im.size, [])
        if not any((np.asarray(im) == x).all() for _, x in g[:12]):
            g.append((yer, np.asarray(im)))
    for g in boy.values():
        for x in range(len(g)):
            for y in range(x + 1, min(len(g), x + 6)):
                (a1, a), (b1, b) = g[x], g[y]
                if not m.vakit() or (a == b).all():
                    continue
                i = m.sanal(f"{a1} + {b1}")
                m.durum(f"{a1} ile {b1} karşılaştırılıyor")
                f = np.abs(a.astype(int) - b)
                q = a ^ b
                a0, b0 = a, b
                ys, xs = np.flatnonzero(q.any((1, 2))), np.flatnonzero(q.any((0, 2)))
                y0, y1, x0, x1 = max(0, ys[0] - 12), ys[-1] + 13, max(0, xs[0] - 12), xs[-1] + 13
                if (y1 - y0) * (x1 - x0) < a.shape[0] * a.shape[1] * 0.35:      # yalnızca farklı olan bölgeyi göster
                    f, q, a, b = (z[y0:y1, x0:x1] for z in (f, q, a, b))
                if a.shape[0] > a.shape[1] * 1.4 and a.shape[0] < 2500:            # dik duran resim: yazı yan yatmış olabilir
                    for ad, yon in (("sağa", 3), ("sola", 1)):
                        m.sakla(np.rot90(_ger(q.max(2)) if _ger(q.max(2)) is not None else q.max(2), yon), i, f"iki resmin XOR'u, {ad} çevrilmiş", 94)
                liste = [(92, "iki resmin XOR'u", _ger(q.max(2))), (93, "iki resmin farklı olduğu pikseller", np.where(f.max(2) > 0, 0, 255).astype(np.uint8)), (90, "iki resmin farkı", _ger(f.max(2))),
                         (60, "iki resmin toplamı", ((a.astype(int) + b) % 256).max(2).astype(np.uint8)), (60, "iki resmin ortak koyu yerleri (AND)", (a & b).min(2)), (60, "iki resmin birleşimi (OR)", (a | b).max(2))]
                goruntu_bak(m, i, [z for z in liste if z[2] is not None], 6, 4)
                if "bölümü" in a1 + b1:
                    y = m.sakla(np.rot90(_ger(q.max(2)), 1) if a.shape[0] > a.shape[1] * 1.4 and _ger(q.max(2)) is not None else (_ger(q.max(2)) if _ger(q.max(2)) is not None else q.max(2)), i, "gizli bölümün XOR'u", 99)
                    m.t.adim.append(Durum(SON + 0.01, "Resim dosyasında, görüntüleyicilerin atladığı bir bölümde gizli bir resim buldum. Aynı boydaki diğer resimle XOR'ladım", "Çıkan yazıyı harf harf okuyamadım, gürültülü olabilir", f"Resmi aç ve oku: `{y}`", "Yan yatmışsa döndür. Çevrilmiş hâlleri ve farkları aynı klasörde"))
                lsb(m, i, q, False)
                a, b = a0, b0
                f = np.abs(a.astype(int) - b)
                fp = np.nonzero(f.max(2).reshape(-1))[0]
                if 0 < len(fp) < a.shape[0] * a.shape[1] * 0.3:       # değişen piksellerin değerleri ve yerleri
                    for ad, d in (("ikinci resimdeki", b), ("birinci resimdeki", a)):
                        for t, z in m.ara.bak(d.reshape(-1, 3)[fp].reshape(-1).tobytes()):
                            m.metin(z, i, f"Farklı olan piksellerin {ad} değerleri")


# ==================== renkli kutucuklar ====================

def _adim(a, eksen):
    """Resim bu yönde kaç piksellik eşit kutulardan oluşuyor? (1: kutulu değil)"""
    b = np.moveaxis(a, eksen, 0)
    if len(b) < 2:
        return 1
    d = np.flatnonzero((b[1:] != b[:-1]).reshape(len(b) - 1, -1).any(1)) + 1
    return int(np.gcd.reduce(np.append(d, len(b)))) if len(d) else len(b)


def kutucuk(m, i, a):
    """Düz renkli karelerden oluşan resim: her karenin rengi veri olabilir (RGB değerleri, 0/1)"""
    if a.dtype != np.uint8 or a.shape[0] * a.shape[1] > 40_000_000:
        return
    y, x = _adim(a, 0), _adim(a, 1)
    if min(y, x) < 2 or max(y, x) < 4:
        return
    k = a[y // 2::y, x // 2::x]
    h, w, n = k.shape
    if not 6 <= h * w <= 1_000_000 or len(np.unique(k.reshape(-1, n), axis=0)) < 2:
        return
    m.durum(f"{i.kisa()}: {w}x{h} renkli kutucuk")
    on = f"Resimdeki {w}x{h} kutucuğun"
    for yon, s in (("soldan sağa", k), ("yukarıdan aşağı", k.transpose(1, 0, 2))):
        for ad, c in (("RGB", s[:, :, :3]), ("BGR", s[:, :, 2::-1])) if n >= 3 else (("gri", s[:, :, :1]),):
            v = c.reshape(-1).tobytes()
            for ek, d in (("", v), (" (255'ten çıkarılmış)", bytes(255 - z for z in v) if len(v) < 3_000_000 else b"")):
                z = f"{on} {ad} değerlerini sırayla yaz ({yon}){ek}"
                if yapi.tur(d):
                    m.dosya(d, i, z, goster=95)
                elif len(d) >= 6 and sum(32 <= q < 127 or q in b"\r\n\t" for q in d.rstrip(b"\0\xff")) > len(d.rstrip(b"\0\xff")) * 0.9 > 5:
                    m.metin(d.rstrip(b"\0\xff"), i, z)
    kucuk_resim(m, i, k)
    return k if h * w >= 16 else None


def nokta_izgarasi(m, i, gri, ad):
    """Her karede ızgaradaki noktaların yanıp sönmesi: 8 nokta = 1 bayt"""
    if not 6 <= len(gri) <= 5000 or gri[0].size > 1_000_000:
        return
    y = np.stack(gri)
    en, az = y.max(0), y.min(0)
    d = en.astype(int) - az > 90
    if not 0.0005 < d.mean() < 0.95:
        return

    def aralik(p):
        k = np.flatnonzero(np.diff(np.concatenate([[0], p.astype(int), [0]])))
        r = [(int(p0), int(p1)) for p0, p1 in zip(k[::2], k[1::2])]
        return [q for q in r if q[1] - q[0] >= 0.4 * max(b - a for a, b in r)] if r else []
    ys, xs = aralik(d.any(1)), aralik(d.any(0))
    if len(xs) >= 2 and len(ys) >= 1:                  # hiç yanmayan sütun: aralıkları eşitle
        o = [(p + q) / 2 for p, q in xs]
        g = min(np.diff(o))
        bas = o[0] - g if o[0] - g > 0 and o[0] >= 1.3 * g else None
        xs2 = xs if bas is None else [(int(bas - (xs[0][1] - xs[0][0]) / 2), int(bas + (xs[0][1] - xs[0][0]) / 2))] + xs
    else:
        xs2 = xs
    for x in ([xs] if xs2 is xs else [xs, xs2]):
        n = len(x) * len(ys)
        if not 4 <= n <= 64:
            continue
        o = np.array([[[f[(p + q) // 2 - 1:(p + q) // 2 + 2, max(0, (r + s) // 2 - 1):(r + s) // 2 + 2].mean() for r, s in x] for p, q in ys] for f in gri])
        a, b = o.min(), o.max()
        if b - a < 90 or ((o - a > 0.25 * (b - a)) & (b - o > 0.25 * (b - a))).mean() > 0.03:
            continue
        s = (o < (a + b) / 2).astype(np.uint8)          # koyu = 1
        for yon, t in (("soldan sağa", s), ("yukarıdan aşağı", s.transpose(0, 2, 1))):
            for ek, u in (("koyu = 1", t), ("açık = 1", 1 - t)):
                for bs, w in (("", u.reshape(len(gri), -1)), (" sondan başa", u.reshape(len(gri), -1)[:, ::-1])):
                    b8 = np.packbits(w[:, -8:] if n >= 8 else np.pad(w, ((0, 0), (8 - n, 0))), axis=1).reshape(-1).tobytes() if n in (7, 8) else np.packbits(w.reshape(-1)).tobytes()
                    if sum(32 <= z < 127 for z in b8) > len(b8) * 0.9:
                        m.metin(b8, i, f"Her {ad}deki {len(x)}x{len(ys)} noktayı 0 ve 1 olarak oku ({ek}, {yon}{bs})")
