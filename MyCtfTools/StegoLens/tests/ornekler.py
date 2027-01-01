"""StegoLens için gizlenmiş flag'li örnek dosyalar üretir: python3 tests/ornekler.py KLASOR"""
import base64
import bz2
import io
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import wave
import zipfile
import zlib

import numpy as np
from PIL import Image, ImageDraw, ImageFont, PngImagePlugin

R = np.random.default_rng(5)
random.seed(5)
FONT = next((f for f in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf") if os.path.exists(f)), None)
ESIT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"      # eş aralıklı: terminal görüntüsü gibi


def foto(w=640, h=420, tohum=1):
    """Doğal fotoğrafa benzeyen, gürültülü resim."""
    r = np.random.default_rng(tohum)
    k = r.integers(30, 220, (7, 10, 3)).astype(np.uint8)
    a = np.asarray(Image.fromarray(k).resize((w, h), Image.BICUBIC)).astype(int)
    return np.clip(a + r.normal(0, 5, a.shape), 0, 255).astype(np.uint8)


def yazi(m, w=640, h=120, boy=34, zemin=0, renk=255, kip="L"):
    im = Image.new(kip, (w, h), zemin)
    ImageDraw.Draw(im).text((16, h // 2 - boy // 2), m, fill=renk, font=ImageFont.truetype(FONT, boy))
    return im


def qr(m, kutu=6):
    import qrcode
    q = qrcode.QRCode(box_size=kutu, border=4)
    q.add_data(m)
    return q.make_image().convert("L")


def bitler(v, msb=True):
    return np.unpackbits(np.frombuffer(v, np.uint8), bitorder="big" if msb else "little")


def lsb(a, v, kanal=(0, 1, 2), bit=0, dikey=False, msb=True, cok=1):
    """v'yi piksellerin alt bitlerine yazar."""
    a = a.copy()
    s = (a.transpose(1, 0, 2) if dikey else a)
    d = s[:, :, list(kanal)].reshape(-1).copy()
    b = bitler(v, msb)
    if cok == 1:
        d[:len(b)] = d[:len(b)] & ~np.uint8(1 << bit) | b << bit
    else:
        b = np.concatenate([b, np.zeros(-len(b) % cok, np.uint8)]).reshape(-1, cok)
        n = np.zeros(len(b), np.uint8)
        for i in range(cok):
            n = n << 1 | b[:, i]
        d[:len(n)] = d[:len(n)] & ~np.uint8((1 << cok) - 1) | n
    s = s.copy()
    s[:, :, list(kanal)] = d.reshape(s.shape[0], s.shape[1], len(kanal))
    return s.transpose(1, 0, 2) if dikey else s


def png(a, **k):
    b = io.BytesIO()
    (a if isinstance(a, Image.Image) else Image.fromarray(a)).save(b, "PNG", **k)
    return b.getvalue()


def jpg(a, **k):
    b = io.BytesIO()
    (a if isinstance(a, Image.Image) else Image.fromarray(a)).save(b, "JPEG", quality=k.pop("quality", 90), **k)
    return b.getvalue()


def zp(d, sifre=None):
    if sifre:
        t = tempfile.mkdtemp()
        for ad, v in d.items():
            with open(os.path.join(t, ad), "wb") as f:
                f.write(v if isinstance(v, bytes) else v.encode())
        subprocess.run(["7z", "a", "-tzip", "-p" + sifre, "x.zip", *d], cwd=t, stdout=subprocess.DEVNULL, check=True)
        with open(os.path.join(t, "x.zip"), "rb") as f:
            return f.read()
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for ad, v in d.items():
            z.writestr(ad, v)
    return b.getvalue()


def parca(t, v):
    return struct.pack(">I", len(v)) + t + v + struct.pack(">I", zlib.crc32(t + v))


HZ = 22050


def ses(x, hz=HZ, kanal=1):
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(kanal)
        w.setsampwidth(2)
        w.setframerate(hz)
        w.writeframes(np.clip(np.asarray(x), -32767, 32767).astype("<i2").tobytes())
    return b.getvalue()


def ton(f, sn, g=9000, hz=HZ):
    t = np.arange(int(sn * hz)) / hz
    return sum(g * np.sin(2 * np.pi * x * t) for x in (f if isinstance(f, tuple) else (f,)))


def muzik(sn=6, hz=HZ):
    r = np.random.default_rng(3)
    p = [ton((float(r.choice([220, 261.6, 329.6, 392, 440])), float(r.choice([110, 146.8, 164.8]))), 0.5, 3500, hz) for _ in range(int(sn * 2))]
    x = np.concatenate(p)
    return x + r.normal(0, 60, len(x))


MORS = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789{}_", ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. -.--. -.--.- ..--.-".split()))


def mors_ses(m, f=700, b=0.06):
    p = []
    for h in m:
        for i in MORS[h]:
            p += [ton(f, b if i == "." else 3 * b), np.zeros(int(b * HZ))]
        p.append(np.zeros(int(2 * b * HZ)))
    return np.concatenate(p)


def spektro(m, sn=8, hz=HZ):
    """Yazıyı ses frekanslarına çizer."""
    im = np.asarray(yazi(m, 700, 90, 40))[::-1] > 100
    n = int(sn * hz)
    t = np.arange(n) / hz
    x = np.zeros(n)
    for i in range(im.shape[0]):
        g = np.interp(np.arange(n), np.linspace(0, n, im.shape[1]), im[i].astype(float))
        x += g * np.sin(2 * np.pi * (3000 + i * 55) * t + i)
    return x / max(1e-9, np.abs(x).max()) * 6000


def dosyaya(v, son):
    y = tempfile.mktemp(suffix=son)
    with open(y, "wb") as f:
        f.write(v)
    return y


def oku(y):
    with open(y, "rb") as f:
        return f.read()


def steghide(kap, son, m, sifre):
    k, g = dosyaya(kap, son), dosyaya(m.encode(), ".txt")
    subprocess.run(["steghide", "embed", "-cf", k, "-ef", g, "-p", sifre, "-f", "-q"], check=True)
    return oku(k)


def fsk(m):
    x = subprocess.run(["minimodem", "--tx", "1200", "-f", "/tmp/_fsk.wav"], input=m.encode(), check=True)
    del x
    return oku("/tmp/_fsk.wav")


def pdf(icerik=b"", govde="Merhaba dunya", ek=b"", gizli=""):
    n = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>", b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 500 300]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
         None, b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    s = f"BT /F1 24 Tf 40 200 Td ({govde}) Tj ET ".encode() + (f"1 1 1 rg BT /F1 9 Tf 40 100 Td ({gizli}) Tj ET".encode() if gizli else b"")
    z = zlib.compress(s)
    n[3] = b"<</Filter/FlateDecode/Length %d>>stream\n" % len(z) + z + b"\nendstream"
    n += [icerik] if icerik else []
    c, x = b"%PDF-1.4\n", []
    for i, o in enumerate(n, 1):
        x.append(len(c))
        c += b"%d 0 obj" % i + o + b"endobj\n"
    k = len(c)
    c += b"xref\n0 %d\n0000000000 65535 f \n" % (len(n) + 1) + b"".join(b"%010d 00000 n \n" % i for i in x) + b"trailer<</Size %d/Root 1 0 R%s>>\nstartxref\n%d\n%%%%EOF\n" % (len(n) + 1, ek, k)
    return c


def telsiz(m, hz=8000):
    """PSK31 telsiz yazısı"""
    from stegolens.psk import VARI
    V = {c: b for b, c in VARI.items()}
    b = "0" * 32 + "00".join(V[c] for c in m) + "00" + "1" * 20
    n, f, s = hz * 32 // 1000, [1.0], []
    for x in b:
        f.append(-f[-1] if x == "0" else f[-1])
    g = 0.5 - 0.5 * np.cos(np.pi * np.arange(n) / n)
    for u, w in zip(f, f[1:]):
        s.append(u * (1 - g) + w * g)
    s = np.concatenate(s)
    return ses((s * np.cos(2 * np.pi * 1000 * np.arange(len(s)) / hz) * 0.5 + np.random.default_rng(3).normal(0, 0.03, len(s))) * 20000, hz)


class Kablo:
    """Mantık analizörü kaydı üretir: kanallar ve düzeyleri, adım adım"""

    def __init__(self, hiz, *ad, ilk=1):
        self.hiz, self.ad, self.son, self.k = hiz, ad, {a: ilk for a in ad}, {a: [] for a in ad}

    def bekle(self, sn):
        n = max(1, round(sn * self.hiz))
        for a in self.ad:
            self.k[a].append(np.full(n, self.son[a], np.uint8))

    def yaz(self, sn, **d):
        self.son.update(d)
        self.bekle(sn)

    def dizi(self):
        return [np.concatenate(self.k[a]) for a in self.ad]

    def sr(self):
        d = self.dizi()
        v = sum(x << j for j, x in enumerate(d)).astype(np.uint8).tobytes()
        m = f"[global]\nsigrok version=0.5.2\n\n[device 1]\ncapturefile=logic-1\ntotal probes={len(d)}\nsamplerate={self.hiz // 1000} kHz\n" + "".join(f"probe{j + 1}={a}\n" for j, a in enumerate(self.ad)) + "unitsize=1\n"
        return zp({"version": "2", "metadata": m, **{f"logic-1-{j // 4_000_000 + 1}": v[j:j + 4_000_000] for j in range(0, len(v), 4_000_000)}})

    def vcd(self):
        d, h = self.dizi(), "!\"#$%&"
        c = ["$timescale 1 ns $end", "$scope module kayit $end"] + [f"$var wire 1 {h[j]} {a} $end" for j, a in enumerate(self.ad)] + ["$upscope $end", "$enddefinitions $end", "#0 " + " ".join(f"{x[0]}{h[j]}" for j, x in enumerate(d))]
        t = np.flatnonzero(np.any([x[1:] != x[:-1] for x in d], 0)) + 1
        for n in t:
            c.append(f"#{round(n * 1e9 / self.hiz)} " + " ".join(f"{x[n]}{h[j]}" for j, x in enumerate(d) if x[n] != x[n - 1]))
        return ("\n".join(c) + "\n").encode()

    def csv(self):
        d = self.dizi()
        t = np.r_[0, np.flatnonzero(np.any([x[1:] != x[:-1] for x in d], 0)) + 1]
        return ("Time [s]," + ",".join(self.ad) + "\n" + "".join(f"{n / self.hiz:.9f}," + ",".join(str(x[n]) for x in d) + "\n" for n in t)).encode()

    def saleae(self):
        x = self.dizi()[0]
        t = (np.flatnonzero(x[1:] != x[:-1]) + 1) / self.hiz
        return b"<SALEAE>" + struct.pack("<iiIddQ", 0, 0, int(x[0]), 0.0, len(x) / self.hiz, len(t)) + t.astype("<f8").tobytes()


def uart_kaydi(m, baud, hiz, ters=False):
    k = Kablo(hiz, "TX", "D1", ilk=0 if ters else 1)
    k.son["D1"] = 0
    k.bekle(0.002)
    for c in m:
        for b in [0] + [c >> j & 1 for j in range(8)] + [1]:
            k.yaz(1 / baud, TX=b ^ ters)
        k.bekle(0.3 / baud)
    k.bekle(0.002)
    return k


def i2c_kaydi(m, hiz=2_000_000):
    """EEPROM okuma: adres yazılır, yeniden başlanır, içerik okunur"""
    k, y = Kablo(hiz, "SCL", "SDA"), 2.5e-6
    k.bekle(1e-4)

    def bayt(c, onay):
        for b in [c >> j & 1 for j in range(7, -1, -1)] + [onay]:
            k.yaz(y / 2, SDA=b)
            k.yaz(y, SCL=1)
            k.yaz(y / 2, SCL=0)

    def basla():
        k.yaz(y, SDA=1)
        k.yaz(y, SCL=1)
        k.yaz(y, SDA=0)
        k.yaz(y, SCL=0)
    for a in range(0, len(m), 16):
        basla()
        bayt(0xA0, 0)
        bayt(a, 0)
        basla()
        bayt(0xA1, 0)
        p = m[a:a + 16]
        for j, c in enumerate(p):
            bayt(c, int(j == len(p) - 1))
        k.yaz(y, SDA=0)
        k.yaz(y, SCL=1)
        k.yaz(5e-5, SDA=1)
    return k


def spi_kaydi(m, hiz=4_000_000):
    k, y = Kablo(hiz, "CS", "CLK", "MOSI", "MISO"), 1e-6
    k.son.update(CLK=0, MOSI=0, MISO=0)
    k.bekle(1e-4)
    for a in range(0, len(m), 32):
        k.yaz(2 * y, CS=0)
        for c, d in zip(b"\x03" + a.to_bytes(3, "big") + bytes(32), bytes(4) + m[a:a + 32].ljust(32, b"\xff")):
            for j in range(7, -1, -1):
                k.yaz(y, MOSI=c >> j & 1, MISO=d >> j & 1)
                k.yaz(y, CLK=1)
                k.yaz(0.25e-6, CLK=0)
        k.yaz(2 * y, CS=1)
        k.bekle(2e-5)
    return k


def nec_kaydi(tuslar, adres=0x04, hiz=100_000):
    k = Kablo(hiz, "IR")
    k.bekle(0.05)
    for c in tuslar:
        k.yaz(0.009, IR=0)
        k.yaz(0.0045, IR=1)
        for d in (adres, adres ^ 255, c, c ^ 255):
            for j in range(8):
                k.yaz(0.00056, IR=0)
                k.yaz(0.00169 if d >> j & 1 else 0.00056, IR=1)
        k.yaz(0.00056, IR=0)
        k.yaz(0.04, IR=1)
    return k


def teletekst(sayfalar):
    """.t42: {sayfa no: satırlar}. Her paket 42 bayt: Hamming 8/4 adres ve tek eşlikli 40 harf"""
    def ham(x):
        d1, d2, d3, d4 = (x >> j & 1 for j in range(4))
        p = (1 ^ d1 ^ d3 ^ d4, 1 ^ d1 ^ d2 ^ d4, 1 ^ d1 ^ d2 ^ d3)
        b = (p[0], d1, p[1], d2, p[2], d3, 0, d4)
        return sum(y << j for j, y in enumerate(b[:6] + (1 ^ sum(b) & 1, d4)))
    es = lambda v: bytes(c | (0 if bin(c).count("1") & 1 else 128) for c in v)
    c = b""
    for tur in range(3):
        for no, satir in sayfalar.items():
            d, y = no >> 8 & 7, no & 255
            adres = lambda r: bytes([ham(d | (r & 1) << 3), ham(r >> 1)])
            c += adres(0) + bytes(map(ham, (y & 15, y >> 4, 0, 0, 0, 0, 0, 0))) + es(f"PITO TV {no:03X} 01 Oca 21:0{tur}:00".encode().ljust(32))
            for r, z in satir:
                c += adres(r) + es(z.ljust(40)[:40])
    return c


def uret():
    """ad → dosya içeriği (veya {ad: içerik} klasörü). Beklenen flag: STMCTF{ad}"""
    T, A = {}, foto()
    F = lambda ad: "STMCTF{" + ad + "}"

    def ekle(ad, son, v):
        T[ad] = (son, v)
    n = lambda ad: F(ad).encode()
    b64 = lambda ad: base64.b64encode(n(ad))
    # ---- PNG alt bitler
    for ad, k in {"lsb_rgb": {}, "lsb_bgr": dict(kanal=(2, 1, 0)), "lsb_kirmizi": dict(kanal=(0,)), "lsb_mavi_dikey": dict(kanal=(2,), dikey=True), "lsb_rgb_dikey": dict(dikey=True), "lsb_tersbit": dict(msb=False),
                  "lsb_ikinci_bit": dict(bit=1), "lsb_ust_bit": dict(bit=7, kanal=(1,)), "lsb_iki_bit": dict(cok=2), "lsb_dort_bit_yesil": dict(cok=4, kanal=(1,)), "lsb_ucuncu_bit_mavi": dict(bit=2, kanal=(2,))}.items():
        ekle(ad, "png", png(lsb(A, n(ad) + b"\0\0", **k)))
    ekle("lsb_base64", "png", png(lsb(A, b64("lsb_base64") + b"\0")))
    ekle("lsb_uzunluklu", "png", png(lsb(A, struct.pack(">I", len(n("lsb_uzunluklu"))) + n("lsb_uzunluklu"))))
    ekle("lsb_ortada", "png", png(lsb(A, bytes(R.integers(0, 256, 30001, dtype=np.uint8)) + n("lsb_ortada") + b"\0")))
    ekle("lsb_zip", "png", png(lsb(A, zp({"flag.txt": F("lsb_zip")}))))
    ekle("lsb_icinde_png", "png", png(lsb(foto(900, 700), png(qr(F("lsb_icinde_png"), 2)))))
    al = np.dstack([A, np.full(A.shape[:2], 255, np.uint8)])
    ekle("lsb_alfa", "png", png(lsb(al, n("lsb_alfa") + b"\0", kanal=(3,))))
    ekle("lsb_rgba", "png", png(lsb(al, n("lsb_rgba") + b"\0", kanal=(0, 1, 2, 3))))
    b = io.BytesIO()
    Image.fromarray(lsb(A, n("bmp_lsb") + b"\0")).save(b, "BMP")
    ekle("bmp_lsb", "bmp", b.getvalue())
    import qrcode
    q = qrcode.QRCode(error_correction=2, border=3, box_size=10)
    q.add_data(n("qr_boyali").decode())
    q.make()
    im = q.make_image().convert("RGB")
    k = int((3 + len(q.modules) / 2) * 10) - 70
    im.paste((220, 60, 60), (k, k, k + 140, k + 140))
    ekle("qr_boyali", "png", png(np.asarray(im)))
    yy, xx = np.mgrid[:600, :880]
    b = np.stack([120 + 70 * np.sin(xx / 97 + yy / 61), 110 + 60 * np.cos(yy / 83), 140 + 50 * np.sin((xx + yy) / 120)], 2) + np.random.default_rng(4).normal(0, 2, (600, 880, 3))
    b[::5, ::4] = np.asarray(yazi(n("seyrek_piksel").decode(), 220, 120, 16, 235, 10))[:, :, None]
    ekle("seyrek_piksel", "png", png(np.clip(b, 0, 255).astype(np.uint8)))
    b = io.BytesIO()
    yazi(n("bmp_genislik").decode(), 620, 200, 42, 255, 0).save(b, "BMP")
    b = bytearray(b.getvalue())
    b[18:22] = (500).to_bytes(4, "little")
    ekle("bmp_genislik", "bmp", bytes(b))
    ekle("ses_telsiz_yazisi", "wav", telsiz(" de TA1CTF  " + n("ses_telsiz_yazisi").decode() + "  k "))
    d = A.copy()
    d[7, 20:20 + len(n("piksel_degeri")), 0] = np.frombuffer(n("piksel_degeri"), np.uint8)
    ekle("piksel_degeri", "png", png(d))
    # ---- PNG yapısı
    m = PngImagePlugin.PngInfo()
    m.add_text("Comment", b64("png_metin").decode())
    ekle("png_metin", "png", png(A, pnginfo=m))
    m = PngImagePlugin.PngInfo()
    m.add_text("Note", "bos " * 9 + F("png_ztxt"), zip=True)
    ekle("png_ztxt", "png", png(A, pnginfo=m))
    P = png(A)
    ekle("png_sonunda_yazi", "png", P + b"\n" + b64("png_sonunda_yazi"))
    ekle("png_sonunda_zip", "png", P + zp({"gizli.txt": F("png_sonunda_zip")}))
    ekle("png_sonunda_png", "png", P + png(qr(F("png_sonunda_png"))))
    uzun = np.vstack([A, np.asarray(yazi(F("png_yukseklik"), kip="RGB", zemin=(20, 20, 20), renk=(255, 255, 255)))])
    v = png(uzun)
    ekle("png_yukseklik", "png", v[:20] + struct.pack(">I", A.shape[0]) + v[24:])
    h = v[:20] + struct.pack(">I", A.shape[0]) + v[24:29]
    uz2 = np.vstack([A, np.asarray(yazi(F("png_yukseklik_crc"), kip="RGB", zemin=(20, 20, 20), renk=(255, 255, 255)))])
    v = png(uz2)
    h = v[:20] + struct.pack(">I", A.shape[0]) + v[24:29]
    ekle("png_yukseklik_crc", "png", h + struct.pack(">I", zlib.crc32(h[12:29])) + v[33:])
    ekle("png_bozuk_baslik", "png", b"\x00\x00\x00\x00\r\n\x1a\n" + png(yazi(F("png_bozuk_baslik")))[8:])
    v = png(yazi(F("png_bozuk_parca")))
    ekle("png_bozuk_parca", "png", v.replace(b"IDAT", b"idat").replace(b"IHDR", b"IHDX"))
    ekle("png_ozel_parca", "png", P[:33] + parca(b"fLAg", n("png_ozel_parca")[::-1]) + P[33:])
    # ---- gözle görülmeyen resim
    ekle("qr_acik", "png", png(qr(F("qr_acik"))))
    ekle("qr_ters_renk", "png", png(Image.fromarray(255 - np.asarray(qr(F("qr_ters_renk"))))))
    d = foto(900, 700)
    q = np.asarray(qr(F("qr_mavi_bit"), 8)) > 0
    d[50:50 + q.shape[0], 60:60 + q.shape[1], 2] = d[50:50 + q.shape[0], 60:60 + q.shape[1], 2] & 254 | q
    ekle("qr_mavi_bit", "png", png(d))
    q = np.asarray(qr(F("qr_soluk"), 8)) > 0
    ekle("qr_soluk", "png", png(np.where(q, 255, 254).astype(np.uint8)))
    q = np.asarray(qr(F("qr_alfa"), 8))
    ekle("qr_alfa", "png", png(np.dstack([np.full(q.shape + (3,), 255, np.uint8), np.where(q > 0, 255, 250).astype(np.uint8)])))
    y = np.asarray(yazi(F("soluk_yazi"), kip="RGB", zemin=(255, 255, 255), renk=(254, 255, 255)))
    ekle("soluk_yazi", "png", png(y))
    d = foto(760, 420)
    y = np.asarray(yazi(F("bit_duzlemi_yazi"), 760, 420)) > 100
    d[:, :, 0] = d[:, :, 0] & 254 | y
    ekle("bit_duzlemi_yazi", "png", png(d))
    y = np.asarray(yazi(F("seffaf_yazi"), 700, 120))
    ekle("seffaf_yazi", "png", png(np.dstack([np.repeat(y[:, :, None], 3, 2), np.zeros(y.shape, np.uint8)])))
    im = Image.fromarray((np.asarray(yazi(F("palet_yazi"), 640, 120)) > 100).astype(np.uint8) + 7, "P")
    im.putpalette([200, 30, 30] * 256)
    ekle("palet_yazi", "png", png(im))
    im = Image.fromarray(R.integers(0, 30, (80, 80), dtype=np.uint8), "P")
    im.putpalette((n("palet_renkleri") + bytes(range(100)))[:90] + bytes(678))
    ekle("palet_renkleri", "png", png(im))
    k = R.integers(0, 256, (140, 700, 3), dtype=np.uint8)
    y = np.asarray(yazi(F("iki_resim_xor"), 700, 140, kip="RGB", renk=(255, 255, 255)))
    ekle("iki_resim_xor", "", {"a.png": png(k), "b.png": png(k ^ y)})
    d = A.copy()
    y = np.asarray(yazi(F("iki_resim_fark"), 640, 420)) > 100
    d[y] = np.clip(d[y].astype(int) + 2, 0, 255).astype(np.uint8)
    ekle("iki_resim_fark", "", {"asil.png": png(A), "kopya.png": png(d)})
    # ---- JPEG
    J = jpg(A)
    ekle("jpg_yorum", "jpg", jpg(A, comment=b64("jpg_yorum")))
    e = Image.Exif()
    e[0x010E] = F("jpg_exif")[::-1]
    ekle("jpg_exif", "jpg", jpg(A, exif=e))
    ekle("jpg_sonunda_zip", "jpg", J + zp({"f.txt": F("jpg_sonunda_zip")}))
    ekle("jpg_sonunda_parolali_zip", "jpg", jpg(A, comment=b"parola: istanbul34") + zp({"f.txt": F("jpg_sonunda_parolali_zip")}, "istanbul34"))
    ekle("jpg_bozuk_baslik", "jpg", b"\x12\x34\x56\x78" + jpg(yazi(F("jpg_bozuk_baslik"), kip="RGB", renk=(255, 255, 255)))[4:])
    v = jpg(np.vstack([A[:416], np.asarray(yazi(F("jpg_yukseklik"), 640, 128, kip="RGB", zemin=(20, 20, 20), renk=(255, 255, 255)))]))
    i = v.index(b"\xff\xc0")
    ekle("jpg_yukseklik", "jpg", v[:i + 5] + struct.pack(">H", 416) + v[i + 7:])
    ekle("steghide_bos", "jpg", steghide(J, ".jpg", F("steghide_bos"), ""))
    p = dosyaya(steghide(J, ".jpg", F("steghide_ipucu"), "galatasaray1905"), ".jpg")
    subprocess.run(["exiftool", "-q", "-overwrite_original", "-Comment=anahtar kelime: galatasaray1905", p], check=True)
    ekle("steghide_ipucu", "jpg", oku(p))
    p = dosyaya(steghide(J, ".jpg", F("steghide_base64_parola"), "Mor_Kedi!77"), ".jpg")
    subprocess.run(["exiftool", "-q", "-overwrite_original", "-Artist=" + base64.b64encode(b"Mor_Kedi!77").decode(), p], check=True)
    ekle("steghide_base64_parola", "jpg", oku(p))
    ekle("steghide_rockyou", "jpg", steghide(J, ".jpg", F("steghide_rockyou"), "iloveyou"))
    k, g = dosyaya(J, ".jpg"), dosyaya(n("outguess"), ".txt")
    subprocess.run(["outguess", "-d", g, k, k + ".o.jpg"], capture_output=True)
    if os.path.exists(k + ".o.jpg"):
        ekle("outguess", "jpg", oku(k + ".o.jpg"))
    kk = io.BytesIO()
    yazi(F("jpg_kucuk_resim"), 420, 60, 22, kip="RGB", renk=(255, 255, 255)).save(kk, "JPEG", quality=95)
    p, g = dosyaya(J, ".jpg"), dosyaya(kk.getvalue(), ".jpg")
    subprocess.run(["exiftool", "-q", "-overwrite_original", f"-ThumbnailImage<={g}", p], check=True)
    ekle("jpg_kucuk_resim", "jpg", oku(p))
    # ---- GIF
    k = [Image.fromarray(foto(400, 300, i)).convert("P") for i in range(8)]
    z = Image.new("RGB", (400, 300), "white")
    z.paste(qr(F("gif_kare_qr"), 5).convert("RGB").resize((290, 290)), (50, 5))
    k2 = k[:5] + [z.convert("P")] + k[5:]
    b = io.BytesIO()
    k2[0].save(b, "GIF", save_all=True, append_images=k2[1:], duration=60)
    ekle("gif_kare_qr", "gif", b.getvalue())
    b = io.BytesIO()
    s = [Image.fromarray(np.full((40, 40), i % 200, np.uint8)) for i in range(len(n("gif_sureler")))]
    s[0].save(b, "GIF", save_all=True, append_images=s[1:], duration=[c * 10 for c in n("gif_sureler")])
    ekle("gif_sureler", "gif", b.getvalue())
    m = F("gif_parcali")
    s = [yazi(m[i:i + 3], 150, 80, 40) for i in range(0, len(m), 3)]
    b = io.BytesIO()
    s[0].save(b, "GIF", save_all=True, append_images=s[1:], duration=100)
    ekle("gif_parcali", "gif", b.getvalue())
    b = io.BytesIO()
    k[0].save(b, "GIF", comment=b64("gif_yorum"))
    ekle("gif_yorum", "gif", b.getvalue())
    b = io.BytesIO()
    Image.fromarray(lsb(A, n("tiff_lsb") + b"\0")).save(b, "TIFF")
    ekle("tiff_lsb", "tiff", b.getvalue())
    b = io.BytesIO()
    Image.fromarray(lsb(A, n("webp_lsb") + b"\0")).save(b, "WEBP", lossless=True)
    ekle("webp_lsb", "webp", b.getvalue())
    # ---- ses
    M = muzik()
    x = np.clip(M, -30000, 30000).astype(np.int16)
    y = x.copy()
    bt = bitler(n("ses_lsb") + b"\0").astype(np.int16)
    y[:len(bt)] = y[:len(bt)] & ~1 | bt
    ekle("ses_lsb", "wav", ses(y))
    st = np.repeat(x[:, None], 2, 1).copy()
    bt = bitler(n("ses_lsb_sag") + b"\0").astype(np.int16)
    st[:len(bt), 1] = st[:len(bt), 1] & ~1 | bt
    ekle("ses_lsb_sag", "wav", ses(st.reshape(-1), kanal=2))
    # uğultulu tonların arasından yazının olduğu yerler kısılmış
    hz = 22050
    im = Image.new("L", (330, 34), 0)
    yf = next(q for q in ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf") if os.path.exists(q))
    ImageDraw.Draw(im).text((6, 2), F("UGULTU"), 255, font=ImageFont.truetype(yf, 26))
    y = np.asarray(im)
    t = np.arange(hz * 8) / hz
    s_ = np.zeros(len(t))
    for u in range(70):
        g = np.ones(len(t))
        if 18 <= u < 52:
            g = np.repeat(1 - 0.97 * (y[51 - u] > 110), len(t) // y.shape[1] + 1)[:len(t)]
            g = np.convolve(g, np.ones(200) / 200, "same")
        s_ += g * np.sin(2 * np.pi * (600 + 45 * u) * t + u * u)
    ekle("UGULTU", "wav", ses(s_ / np.abs(s_).max() * 26000, hz))
    ekle("ses_spektrum", "wav", ses(M[:len(spektro("a"))] * 0.4 if len(M) < 1 else spektro(F("ses_spektrum")) + np.resize(M, len(spektro("a"))) * 0.2))
    ekle("SESMORS", "wav", ses(mors_ses("STMCTF{SESMORS}")))
    ekle("SESMORSGURULTU", "wav", ses(mors_ses("STMCTF{SESMORSGURULTU}", 850, 0.05) + R.normal(0, 900, len(mors_ses("STMCTF{SESMORSGURULTU}", 850, 0.05)))))
    D = {**{c: (l, h) for r, l in zip(("123A", "456B", "789C", "*0#D"), (697, 770, 852, 941)) for c, h in zip(r, (1209, 1336, 1477, 1633))}}
    tus = " ".join(str(c) for c in n("ses_tus")).replace(" ", "#")
    ekle("ses_tus", "wav", ses(np.concatenate([np.concatenate([ton(D[c], 0.09), np.zeros(int(0.06 * HZ))]) for c in tus])))
    ekle("ses_ters_mors", "wav", ses(mors_ses("STMCTF{SES_TERS_MORS}")[::-1]))
    sag = spektro(F("ses_kanal_farki"))
    ar = np.resize(M, len(sag))
    ekle("ses_kanal_farki", "wav", ses(np.stack([ar, ar + sag * 0.03], 1).reshape(-1), kanal=2))
    ekle("ses_steghide", "wav", steghide(ses(x), ".wav", F("ses_steghide"), ""))
    ekle("ses_modem", "wav", fsk(F("ses_modem") + "\n"))
    ekle("ses_sonunda_zip", "wav", ses(x) + zp({"a.txt": F("ses_sonunda_zip")}))
    p = dosyaya(ses(x), ".wav")
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", p, "-metadata", "comment=" + b64("mp3_etiket").decode(), p + ".mp3"], check=True)
    ekle("mp3_etiket", "mp3", oku(p + ".mp3"))
    g = dosyaya(png(yazi(F("mp3_kapak"), 600, 600)), ".png")
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", p, "-i", g, "-map", "0:a", "-map", "1:v", "-c:v", "copy", "-id3v2_version", "3", "-disposition:v", "attached_pic", p + "2.mp3"], check=True)
    ekle("mp3_kapak", "mp3", oku(p + "2.mp3"))
    # ---- video
    t = tempfile.mkdtemp()
    for i in range(75):
        f = Image.fromarray(foto(480, 320, 50 + i // 25))
        if i == 41:
            f.paste(qr(F("video_tek_kare"), 5).convert("RGB").resize((300, 300)), (90, 10))
        f.save(f"{t}/{i:03d}.png")
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "25", "-i", f"{t}/%03d.png", "-pix_fmt", "yuv420p", "-crf", "20", f"{t}/v.mp4"], check=True)
    ekle("video_tek_kare", "mp4", oku(f"{t}/v.mp4"))
    with open(f"{t}/a.srt", "w") as f:
        f.write("1\n00:00:00,500 --> 00:00:01,500\n" + F("video_altyazi") + "\n")
    os.remove(f"{t}/041.png")
    shutil.copy(f"{t}/040.png", f"{t}/041.png")
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "25", "-i", f"{t}/%03d.png", "-i", f"{t}/a.srt", "-i", dosyaya(ses(spektro(F("video_ses"), 3)), ".wav"), "-map", "0:v", "-map", "1:s", "-pix_fmt", "yuv420p", f"{t}/v.mkv"], check=True)
    ekle("video_altyazi", "mkv", oku(f"{t}/v.mkv"))
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-framerate", "25", "-i", f"{t}/%03d.png", "-i", dosyaya(ses(mors_ses("STMCTF{VIDEOMORS}", b=0.05)), ".wav"), "-pix_fmt", "yuv420p", "-c:a", "aac", f"{t}/m.mp4"], check=True)
    ekle("VIDEOMORS", "mp4", oku(f"{t}/m.mp4"))
    # ---- belge
    ekle("pdf_beyaz_yazi", "pdf", pdf(gizli=F("pdf_beyaz_yazi")))
    ekle("pdf_bilgi", "pdf", pdf(b"<</Author(" + b64("pdf_bilgi") + b")>>", ek=b"/Info 6 0 R"))
    ekle("pdf_ek_dosya", "pdf", pdf(b"<</Type/EmbeddedFile/Filter/FlateDecode/Length %d>>stream\n" % len(zlib.compress(n("pdf_ek_dosya"))) + zlib.compress(n("pdf_ek_dosya")) + b"\nendstream"))
    q = qr(F("pdf_resim"), 4)
    ekle("pdf_resim", "pdf", pdf(b"<</Type/XObject/Subtype/Image/Width %d/Height %d/BitsPerComponent 8/ColorSpace/DeviceGray/Filter/DCTDecode/Length %d>>stream\n" % (*q.size, len(jpg(q))) + jpg(q) + b"\nendstream"))
    W = '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>%s</w:p></w:body></w:document>'
    ct = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>'
    m = F("docx_gizli_yazi")
    ekle("docx_gizli_yazi", "docx", zp({"[Content_Types].xml": ct, "word/document.xml": W % ("<w:r><w:rPr><w:vanish/></w:rPr><w:t>" + "</w:t></w:r><w:r><w:t>".join(m[i:i + 4] for i in range(0, len(m), 4)) + "</w:t></w:r>")}))
    # belgenin altındaki boşluk ve sekmeler "Whitespace" dilinde program: çalışınca yandaki resmin steghide parolasını yazıyor
    pr = "Bos satira iyi bak!"
    ws = "".join("   " + bin(ord(h))[2:].replace("0", " ").replace("1", "\t") + "\n\t\n  " for h in pr) + "\n\n\n"
    par = "".join("<w:p>" + "".join("<w:r><w:tab/></w:r>" if x == "\t" else f'<w:r><w:t xml:space="preserve">{x}</w:t></w:r>' for x in re.findall(r"\t| +", sat)) + "</w:p>" for sat in ws.split("\n"))
    ekle("word_bosluklar", "zip", zp({"notlar.docx": zp({"[Content_Types].xml": ct, "word/document.xml": W % "<w:r><w:t>Toplanti notlari: kantin fiyatlari konusuldu.</w:t></w:r></w:p>" + par + "<w:p>"}), "manzara.jpg": steghide(J, ".jpg", F("word_bosluklar"), pr)}))
    ekle("docx_resim", "docx", zp({"[Content_Types].xml": ct, "word/document.xml": W % "", "word/media/image1.png": png(lsb(A, n("docx_resim") + b"\0"))}))
    ekle("svg_gizli", "svg", '<svg xmlns="http://www.w3.org/2000/svg"><rect width="9" height="9"/><desc>' + b64("svg_gizli").decode() + "</desc></svg>")
    # ---- metin
    duz = "Bugün hava çok güzel. Okula yürüyerek gittik.\n" * 6
    gb = "".join("\u200b" if x == "0" else "\u200c" for x in "".join(f"{c:08b}" for c in n("gorunmez_karakter")))
    ekle("gorunmez_karakter", "txt", (duz[:50] + gb + duz[50:]).encode())
    p = dosyaya(("The quick brown fox jumps over the lazy dog today.\n" * 60).encode(), ".txt")
    subprocess.run(["stegsnow", "-C", "-m", F("stegsnow"), p, p + ".o"], stdout=subprocess.DEVNULL, check=True)
    ekle("stegsnow", "txt", oku(p + ".o"))
    # ---- iç içe
    ekle("ic_ice", "jpg", J + zp({"resim.png": png(lsb(A, base64.b64encode(zp({"son.txt": F("ic_ice")})) + b"\0"))}))
    ekle("resim_base64", "txt", base64.encodebytes(png(qr(F("resim_base64")))))
    ekle("ters_dosya", "bin", png(yazi(F("ters_dosya")))[::-1])
    ekle("xor_dosya", "bin", bytes(np.frombuffer(png(yazi(F("xor_dosya"))), np.uint8) ^ 0x5A))
    ekle("uzantisiz", "", png(lsb(A, n("uzantisiz") + b"\0")))
    # ---- parçalı, gömülü ve resme çekilmiş dosyalar
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "belge.txt"), "w") as f:
        f.write(R.integers(0, 256, 120_000, dtype=np.uint8).tobytes().hex() + "\n" + F("bolunmus_zip") + "\n" + R.integers(0, 256, 30_000, dtype=np.uint8).tobytes().hex() + "\n")
    subprocess.run(["zip", "-q", "-j", "-s", "64k", os.path.join(d, "belge.zip"), os.path.join(d, "belge.txt")], check=True)
    ekle("bolunmus_zip", "zip", zp({x: oku(os.path.join(d, x)) for x in sorted(os.listdir(d)) if x != "belge.txt"}))
    k = b"KAYIT1\0\0" + R.integers(0, 256, 300, dtype=np.uint8).tobytes()
    for m in ("deneme 1: burada bir sey yok", "asil yazi: " + F("gomulu_bz2"), "deneme 3: bos"):
        c = bz2.compress((m + "\n").encode() * 3)
        k += struct.pack("<II", 7, len(c)) + c
    ekle("gomulu_bz2", "bin", k)
    v = zp({"not.txt": "Ekrandan okudun, tebrikler tebrikler tebrikler\n" + F("hex_ekran_goruntusu") + "\n"})
    im = Image.new("RGB", (880, 28 * (len(v) // 16 + 2)), (24, 26, 31))
    for y in range(0, len(v), 16):
        h = v[y:y + 16].hex()
        ImageDraw.Draw(im).text((12, 12 + 28 * (y // 16)), f"{y:08x}: " + " ".join(h[j:j + 4] for j in range(0, len(h), 4)).ljust(41) + "".join(chr(x) if 32 <= x < 127 else "." for x in v[y:y + 16]), fill=(225, 225, 225), font=ImageFont.truetype(ESIT, 20))
    ekle("hex_ekran_goruntusu", "png", png(im))
    # ---- mantık analizörü kayıtları
    ac = lambda m: ("U-Boot 2019.07 (Nov 11 2024)\r\nDRAM: 64 MiB\r\nHit any key to stop autoboot: 0\r\n" + m + "\r\nlogin: ").encode()
    ekle("sinyal_uart", "sr", uart_kaydi(ac(F("sinyal_uart")), 115200, 2_000_000).sr())
    ekle("sinyal_uart_ters", "vcd", uart_kaydi(ac(F("sinyal_uart_ters")), 9600, 500_000, ters=True).vcd())
    ekle("sinyal_uart_saleae", "bin", uart_kaydi(ac(F("sinyal_uart_saleae")), 57600, 4_000_000).saleae())
    ekle("sinyal_i2c", "vcd", i2c_kaydi(b"\x01\x00cihaz-07\x00\x00" + n("sinyal_i2c") + bytes(20)).vcd())
    ekle("sinyal_spi", "csv", spi_kaydi(b"\xff\xff\x00BOOT\x00" + n("sinyal_spi") + b"\xff" * 40).csv())
    ekle("sinyal_nec", "sr", nec_kaydi(n("sinyal_nec")).sr())
    ekle("teletekst_gizli_yazi", "t42", teletekst({0x100: [(2, b"ANA SAYFA"), (5, b"Haberler 200")], 0x237: [(3, b"Yemek tarifleri"), (9, b"Soru: en iyi tatli hangisi?"), (11, b"\x18" + n("teletekst_gizli_yazi").replace(b"{", b"{"))]}))
    # ---- JPG'nin atlanan bölümünde, küçük resimle XOR'lanmış ham resim
    kucuk = np.asarray(Image.fromarray(np.asarray(Image.fromarray(foto(520, 120, 31)).convert("L"))).convert("1")).astype(np.uint8)
    q = np.asarray(yazi(F("jpg_atlanan_bolum"), 520, 120, 26)).copy() > 128
    d = struct.pack(">HH", 520, 120) + np.packbits(kucuk ^ q, axis=1).tobytes()
    ekle("jpg_atlanan_bolum", "jpg", J[:2] + b"\xff\xec" + struct.pack(">H", len(d) + 6) + b"GIZL" + d + J[2:] + png(kucuk * 255))
    # ---- temiz dosyalar: flag yok
    ekle("temiz_foto", "png", png(foto(tohum=77)))
    ekle("temiz_jpg", "jpg", jpg(foto(tohum=78)))
    ekle("temiz_sinyal", "sr", uart_kaydi(ac("her sey yolunda"), 19200, 1_000_000).sr())
    ekle("temiz_ses", "wav", ses(M))
    return T


def yaz(klasor):
    os.makedirs(klasor, exist_ok=True)
    c = {}
    for ad, (son, v) in uret().items():
        y = os.path.join(klasor, ad + ("." + son if son else ""))
        if isinstance(v, dict):
            os.makedirs(y, exist_ok=True)
            for a, w in v.items():
                with open(os.path.join(y, a), "wb") as f:
                    f.write(w)
        else:
            with open(y, "wb") as f:
                f.write(v.encode() if isinstance(v, str) else v)
        c[ad] = y
    return c


if __name__ == "__main__":
    print(len(yaz(sys.argv[1])), "örnek hazır")
