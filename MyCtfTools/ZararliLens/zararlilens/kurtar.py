"""Fidye yazılımının şifrelediği dosyayı geri açma.
Program sanal işlemcide, sahte dosyalarla yürütülür; ne yaptığına bakılıp işlem tersine çevrilir."""
import base64
import bz2
import hashlib
import lzma
import os
import random
import re
import shutil
import struct
import subprocess
import time
import zlib

from reverselens import sifre as S

from . import kripto as K
from .sanaldisk import Disk, taban

BILINEN = set(K.BASLIK) | set(K.METIN) | {"locked"} - {"locked"}


SIKISIK = (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x78\x5e", b"\x1f\x8b", b"BZ", b"\xfd7")


def asil_ad(ad):
    """belge.docx.kilitli → (belge.docx, docx, .kilitli)"""
    ad = re.sub(r"\s*\(\d+\)(?=\.)", "", taban(ad))
    p = ad.split(".")
    for i in range(len(p) - 1, 0, -1):
        if p[i].lower() in BILINEN:
            y = ".".join(p[:i + 1])
            return y, p[i].lower(), ad[len(y):]
    m = re.match(r"(?i)(?:locked|enc|encrypted|crypted|sifreli|kilitli)[_\-.](.+\.(\w+))$", ad)
    if m and m.group(2).lower() in BILINEN:
        return m.group(1), m.group(2).lower(), ""
    if len(p) > 1:
        return ".".join(p[:-1]) + (".txt" if len(p) == 2 else ""), "", "." + p[-1]
    return ad + ".txt", "", ""


def ortak(a, b):
    n = min(len(a), len(b))
    if a[:n] == b[:n]:
        return n
    lo, hi = 0, n
    while hi - lo > 1:
        o = (lo + hi) // 2
        if a[:o] == b[:o]:
            lo = o
        else:
            hi = o
    return lo


# yayımlanmış, herkesin bildiği anahtarlar (ad, yöntem, kip, anahtar, IV)
AILE = [("Jigsaw", "AES", "CBC", bytes.fromhex("3a822c030c05db7708090a0b0c0d0e0d"), bytes([0, 1, 0, 3, 5, 3, 0, 1, 0, 0, 2, 0, 6, 7, 6, 0]))]
UZANTILAR = {"fun": "Jigsaw", "kkk": "Jigsaw", "gws": "Jigsaw", "wncry": "WannaCry", "wcry": "WannaCry", "locky": "Locky", "zepto": "Locky", "cerber": "Cerber", "cerber3": "Cerber", "crypt": "CryptXXX", "xtbl": "Shade", "crysis": "Crysis", "dharma": "Dharma",
             "djvu": "STOP Djvu", "stop": "STOP Djvu", "gdcb": "GandCrab", "krab": "GandCrab", "crab": "GandCrab", "ryk": "Ryuk", "hive": "Hive", "akira": "Akira", "lockbit": "LockBit", "babyk": "Babuk", "babuk": "Babuk", "avos": "AvosLocker", "avos2": "AvosLocker", "conti": "Conti"}


def kullanim(v, ad):
    """Programın içindeki 'Usage: enc.exe -e <input_file> -o <output_file>' yazısından komut satırı seçenekleri"""
    c = []
    for y in (v, v[::2] if b"U\0s\0a\0g\0e\0" in v or b"u\0s\0a\0g\0e\0" in v else b"", v[1::2] if b"U\0s\0a\0g\0e\0" in v or b"u\0s\0a\0g\0e\0" in v else b""):
        for m in re.finditer(rb"(?i)(?:usage|kullan[\x20-\x7e\xc4\xb1]{1,4})[ \t]*:[ \t]*(?:%s|[\w./\\{}\[\]-]+)((?:[ \t]+[^\s\0\"']+)+)", y):
            par, var = [], 0
            for x in m.group(1).decode("latin-1").split():
                if re.search(r"(?i)^[\[(]?--?(?:h|help|v|version|d|dec\w*|decrypt)[\])]?$", x):
                    continue
                if re.fullmatch(r"[<\[({][^|]*[>\])}]|[A-Z_]{3,}|\w*(?:file|dosya)\w*|%s", x):
                    if re.search(r"(?i)key|pass|anahtar|parola|secret|sifre", x):
                        par.append("anahtar")
                    elif re.search(r"(?i)out|c[iı]kt|dest|enc(?!rypt)|hedef|target", x) or var:
                        par.append(ad + ".enc")
                    else:
                        par.append(ad)
                        var = 1
                elif "|" in x:
                    k = x.strip("[](){}<>").split("|")
                    par.append(next((z for z in k if re.search(r"(?i)^-*e", z)), k[0]))
                else:
                    par.append(x.strip("[]()"))
            if var and len(par) <= 10 and par not in c:
                c.append(par)
    return c[:6]


class Kahin:
    """Programın şifreleme işlevi: E(dosya içeriği) → şifreli dosya"""
    def __init__(self, tur, k, i, sure):
        self.tur, self.i, self.k, self.kosu, self.zorla = tur, i, k, 0, {}
        self.arg, self.satir, self.saat, self.tik = [], (), 0, 0
        self.sure, self.hiz = sure, 0.0
        if tur == "makine":
            from . import api
            self.t, self._disk = api.ZTaklit(k), api.disk
        elif tur == "python":
            from reverselens import pykod
            from . import pyortam
            self.t, self._disk = pykod.PyVm(k), pyortam.disk
        else:
            from reverselens import netvm
            from . import netortam
            self.t, self._disk = netvm.NetVm(*k), netortam.disk

    def __call__(self, dosyalar, sure=None):
        """Çalıştır → (yazılan dosyalar, disk, sonuç)"""
        d = Disk(dosyalar, self.saat, self.tik, self.i.v)
        d.zorla = self.zorla
        self.t.disk = d
        self.kosu += 1
        g = b"".join(x + b"\n" for x in self.satir)
        t0 = time.time()
        ek = {"kip": "hizli"} if self.tur == "makine" else {}
        s = self.t.calis(g, list(self.arg), sure=sure or self.sure, sinir=200_000_000, **ek)
        self.hiz = time.time() - t0
        d = self._disk(self.t)
        return d.ciktilar(), d, s


class Kurtarici:
    def __init__(self, m, hedef, prog, anahtarlar, ekler):
        self.m, self.h, self.prog, self.anahtarlar, self.ekler = m, hedef, prog, anahtarlar, ekler
        self.ad, self.uz, self.son = asil_ad(hedef.ad or os.path.basename(hedef.yer))
        self.v = bytes(hedef.v)
        self.bulundu = None                         # (açık dosya, yöntem, ayrıntılar)
        self.notlar, self.bit = [], time.time() + min(m.kalan() * 0.7, 1200 if m.derin else 110)

    def vakit(self):
        return self.bulundu is None and time.time() < self.bit and self.m.vakit()

    def dene(self, v, yontem, ayrinti=(), en=2):
        """Açılan içerik doğruysa bitir"""
        if self.bulundu is not None or not v:
            return self.bulundu is not None
        for w in self._kirp(v):
            p, tur = K.gecerli(w, self.uz, self.m.b.desen)
            if p < en and w[:2] in SIKISIK:             # önce sıkıştırılmış, sonra şifrelenmiş
                for ad, ac in (("Zlib", lambda b: zlib.decompress(b)), ("Gzip", lambda b: zlib.decompress(b, 31)), ("BZip2", bz2.decompress), ("LZMA", lzma.decompress)):
                    try:
                        w, yontem, p = ac(w), f"{yontem}, sonra {ad} ile açıldı", 2
                        tur = K.gecerli(w, self.uz)[1]
                        break
                    except (zlib.error, OSError, ValueError, lzma.LZMAError):
                        continue
            if p >= en:
                self.bulundu = (w, yontem, list(ayrinti), tur)
                return True
        return False

    @staticmethod
    def _kirp(v):
        p = v[-1] if v else 0
        if 0 < p <= 16 and len(v) >= p and v[-p:] == bytes([p]) * p:
            yield v[:-p]
        yield v
        if v[-1:] == b"\0":
            yield v.rstrip(b"\0")

    # ============================================================ ana akış
    def coz(self):
        for tur, k, i in self.prog:
            if not self.vakit():
                break
            if tur == "sabit":                      # Go: yürütülemez, yalnızca anahtarları alınır
                continue
            try:
                q = Kahin(tur, k, i, 6 if not self.m.derin else 40)
            except (ValueError, KeyError, IndexError, struct.error):
                continue
            self.kahinle(q)
            if self.vakit() and tur != "python" and b"\r\n" in self.v and not re.search(rb"(?<!\r)\n", self.v):
                asil, self.v = self.v, self.v.replace(b"\r\n", b"\n")     # Windows'ta metin kipinde yazılmış: her \n önüne \r eklenir
                self.kahinle(q)
                self.v = asil
        if self.vakit():
            self.bilinen_aile()
        if self.vakit():
            self.yalniz_dosya()
        if self.vakit():
            self.anahtar_dene()
        return self.bulundu

    # ============================================================ 0) anahtarı yıllardır bilinen fidye yazılımları
    def bilinen_aile(self):
        for ad, tur, kip, k, iv in AILE:
            if len(self.v) >= 16 and len(self.v) % 16 == 0:
                bas = K.blok(tur, kip, k, iv, self.v[:4096] if len(self.v) > 4096 else self.v)
                if K.basi_iyi(bas, self.uz) or len(self.v) <= 4096 or self.uz in K.METIN:
                    if self.dene(K.blok(tur, kip, k, iv, self.v), f"{ad} fidye yazılımının bilinen anahtarı ({tur}-{kip})", [f"Anahtar: {k.hex()}", f"IV: {iv.hex()}"]):
                        return
        ad = UZANTILAR.get(self.son.lower().lstrip(".")) if self.son else None
        if ad:
            self.notlar.append(f"Uzantısı {ad} fidye yazılımını gösteriyor. Hazır çözücü olabilir: nomoreransom.org (Decryption Tools) sayfasında '{ad}' ara")

    # ============================================================ 1) programı kullanarak
    def kahinle(self, q):
        L = len(self.v)
        if L > 24 << 20:
            return
        n = min(L, 4096) if L > 200_000 else L
        x = random.Random(7).randbytes(n)
        en = None
        ad = self.ad
        for arg, satir in (*((k, ()) for k in kullanim(q.i.v, ad)), ([], ()), ([ad], ()), ([ad, ad + ".enc"], ()), (["."], ()), (["-e", ad], ()), (["encrypt", ad], ()), ([ad, "anahtar"], ()), ([], (ad.encode(),)), ([], (b"1",)), ([], (b"1", ad.encode())), ([], (b"y",)), ([], (b"e",)), ([ad, ad + ".enc", "anahtar"], ())):
            if not self.vakit():
                return
            q.arg, q.satir = arg, satir
            c, d, s = q({ad: x})
            k = self._sec(c, n, s, x)
            if k is not None and (en is None or k[0] > en[0]):
                en = (k[0], arg, satir, k[1])
                if k[0] >= 2:
                    break
        if en is None:
            return
        _, q.arg, q.satir, self.cad = en
        self.m.durum(f"{q.i.kisa()}: şifreleme işlemi sanal ortamda çalıştı, tersine çevriliyor")
        # çıktı metin (hex, Base64) mi?
        self.kod = None
        if re.fullmatch(rb"[0-9a-fA-F\s]{16,}", self.v) and len(self.v.strip()) % 2 == 0:
            self.kod = "hex"
        elif re.fullmatch(rb"[A-Za-z0-9+/\s]{16,}={0,2}\s*", self.v):
            self.kod = "b64"
        y = self.cikti(q, x)
        if y is None:
            return
        if self.kod and self._ham(y[0]) is None:
            self.kod = None
        self.hv = self._ham(self.v) if self.kod else self.v
        if self.kod:
            y = self.cikti(q, x)
        self.boy_ayarla(q, n, y)
        for f in (self.rastgele_yerlestir, self.olaydan, self.kendisi, self.bellek_anahtar, self.kara_kutu, self.zamanla, self.harf_harf):
            if not self.vakit():
                return
            f(q)

    def _ham(self, v):
        try:
            return bytes.fromhex(v.decode()) if self.kod == "hex" else base64.b64decode(re.sub(rb"\s", b"", v), validate=True) if self.kod == "b64" else v
        except (ValueError, UnicodeDecodeError):
            return None

    def _sec(self, c, n, s, x):
        """Yazılan dosyalardan hangisi şifreli hal? → (puan, ad)"""
        en = None
        hedef = taban(self.h.ad or self.h.yer).lower()
        for ad, v in c:
            if len(v) < 8 or v == x or v in (b"ZararliLens sahte indirme",):
                continue
            if len(v) < n * 0.5 or n < 64 and K.metin_mi(v) and re.search(rb"(?i)bitcoin|pay|ransom|encrypt|\xc5\x9fifre|sifrelen", v):
                continue
            p = 1 + (ad.lower() == hedef) + 0.6 * ad.lower().startswith(self.ad.lower()) + (0.5 if len(v) <= n * 2.8 + 600 else -0.5)
            if en is None or p > en[0]:
                en = (p, ad)
        y = bytes(s.cikti)
        if en is None and len(y) >= n * 0.9 and n >= 16 and x not in y:
            en = (0.8, None)
        return en

    def cikti(self, q, x, saat=None):
        """Programın x içeriği için ürettiği şifreli dosya"""
        c, d, s = q({self.ad: x})
        if self.cad is None:
            y = bytes(s.cikti).strip()
        else:
            y = next((v for ad, v in c if ad == self.cad), None)
        if y is not None and getattr(self, "kod", None) and hasattr(self, "hv"):
            y = self._ham(y)
        return None if y is None else (y, d, c)

    def boy_ayarla(self, q, n, y):
        """Çıktısı hedefle aynı boyda olacak girdi boyunu bul"""
        L = len(self.hv)
        self.L = L
        if L > 200_000:                             # büyük dosya: önce küçük parçayla yöntemi öğren
            self.fark = len(y[0]) - n
            self.L = max(1, L - self.fark)
            return
        x = random.Random(7)
        gor = set()
        for _ in range(50):
            f = len(y[0]) - n
            if len(y[0]) == L:
                break
            a = n + (L - len(y[0]))
            while a in gor or a <= 0:
                a = a - 1 if a > 1 else n + len(gor) + 1
                if len(gor) > 60:
                    break
            gor.add(a)
            z = self.cikti(q, x.randbytes(max(a, 1)))
            if z is None or not self.vakit():
                break
            n, y = max(a, 1), z
        f = len(y[0]) - n
        self.L, self.fark = n, f
        self.tam = len(y[0]) == L

    # ------------------------------------------------------------ rastgele üretilen anahtar / IV dosyaya yazılmış mı?
    def rastgele_yerlestir(self, q):
        x = random.Random(8).randbytes(self.L)
        y = self.cikti(q, x)
        if y is None:
            return
        c, d, hepsi = y
        self.rnd = list(d.rnd)
        kayip = []
        for no, r in enumerate(d.rnd[:200]):
            if len(r) < 4 or not any(r):
                continue
            yer = self._yerinde(r, c, self.hv)
            if yer is None:
                for ad, v in hepsi:                 # başka bir dosyaya yazmış: o dosya bize de verilmiş mi?
                    if ad == self.cad:
                        continue
                    for a, w in self.ekler:
                        if taban(a).lower() == ad.lower() or len(w) == len(v) and len(self.ekler) <= 5:
                            yer = self._yerinde(r, v, w)
                            if yer is not None:
                                self.notlar.append(f"Rastgele değer verilen dosyadan alındı: {taban(a)}")
                                break
                    if yer is not None:
                        break
            if yer is not None:
                q.zorla[no] = yer
            else:
                kayip.append((no, r, [ad for ad, v in hepsi if self._yerinde(r, v, v) is not None]))
        if q.zorla or kayip:
            c, d, hepsi = self.cikti(q, x) or (None, d, hepsi)
        self.kayip = kayip

    @staticmethod
    def _yerinde(r, c, gercek):
        """r, c'nin içinde neredeyse gerçek dosyanın aynı yerindeki değeri ver"""
        for f, g in ((lambda b: b, lambda b: b), (lambda b: b.hex().encode(), lambda b: bytes.fromhex(b.decode())), (base64.b64encode, base64.b64decode), (base64.urlsafe_b64encode, base64.urlsafe_b64decode), (lambda b: b[::-1], lambda b: b[::-1])):
            w = f(r)
            k = c.find(w)
            if k >= 0 and k + len(w) <= len(gercek):
                try:
                    return g(gercek[k:k + len(w)])
                except (ValueError, UnicodeDecodeError):
                    return None
            k = c.rfind(w)
            if k >= 0 and len(c) - k <= len(gercek) and k > len(c) // 2:
                a = len(gercek) - (len(c) - k)
                try:
                    return g(gercek[a:a + len(w)])
                except (ValueError, UnicodeDecodeError):
                    return None
        return None

    # ------------------------------------------------------------ program bilinen bir şifre kullanıyor
    def olaydan(self, q):
        x = random.Random(9).randbytes(self.L)
        y = self.cikti(q, x)
        if y is None:
            return
        c, d, _ = y
        self.olay_dene([e for e in d.sifre if not e["coz"]], c)

    def olay_dene(self, ol, c):
        v, k, cik, son = self.hv, 0, bytearray(), None
        ilk = None
        kapsam = 0
        for e in ol:
            if e["ad"] == "Fernet":
                w = next((z for z in re.findall(rb"gAAAAA[\w-]+={0,2}", v)), v)
                try:
                    p = S.fernet(e["k"], w.strip())
                except (ValueError, IndexError):
                    if e["k"] and self._rast(base64.urlsafe_b64decode(e["k"])):
                        self.notlar.append("Program Fernet kullanıyor, anahtar rastgele üretilmiş. Anahtarın yazıldığı dosyayı da ver (genelde key.key).")
                    continue
                self.dene(p, "Fernet (AES-128-CBC + HMAC)", [f"Anahtar: {e['k'].decode()}"], 0)
                if self.bulundu is None:
                    self.bulundu = (p, "Fernet (AES-128-CBC + HMAC)", [f"Anahtar: {e['k'].decode()}"], K.gecerli(p, self.uz)[1])
                return True
            if e["n"] < 1 or not e["c"]:
                continue
            j = c.find(e["c"][:32], k)
            if j < 0 or e["m"] < 8 and len(ol) < 3:
                continue
            ilk = ilk or e
            w = v[j:j + e["m"]] if self.L == len(v) - self.fark and len(v) <= 200_000 else v[j:]
            iv = e["iv"]
            if son is not None and iv == son[0]:    # zincir önceki parçadan sürüyor
                iv = son[1]
            try:
                p = self.ters(e["ad"], e["kip"], e["k"], iv, w)
            except (ValueError, KeyError):
                return False
            son = (e["c"][-16:], w[-16:]) if e["m"] <= 64 else None
            if len(ol) > 1 and e["m"] > e["n"] and p and 0 < p[-1] <= 16:
                p = p[:-p[-1]]
            cik += p
            k = j + e["m"]
            kapsam += e["m"]
            if len(v) > 200_000:
                break
        if ilk is None:
            return False
        ek = v[k:] if kapsam < len(v) * 0.9 and len(v) <= 200_000 and self.fark < 64 else b""    # yalnızca başını şifrelemiş olabilir
        ad = f"{ilk['ad']}" + (f"-{8 * len(ilk['k'])}" if ilk["ad"] == "AES" else "") + (f"-{ilk['kip']}" if ilk["kip"] and ilk["kip"] != ilk["ad"] else "")
        ay = [f"Anahtar: {goster(ilk['k'])}"] + ([f"IV: {goster(ilk['iv'])}"] if any(ilk["iv"]) and ilk["kip"] != "ECB" else [])
        if len(cik) >= 8 and (self.dene(bytes(cik), ad, ay, 1) or ek and self.dene(bytes(cik) + ek, ad + " (dosyanın yalnızca başı şifreli)", ay, 1)):
            return True
        if self._rast(ilk["k"]):
            self.notlar.append(f"Program {ad} kullanıyor ama anahtarı her seferinde rastgele üretiyor ve dosyaya yazmıyor." + (" Anahtarı RSA ile şifreleyip saklıyor, özel anahtar (private key) gerekir." if "rsa" in str(self.m.zr.kayit).lower() else " Anahtarı ağa gönderiyorsa verilen .pcap dosyasında olabilir: o dosyayı da komuta ekle."))
        else:
            self.notlar.append(f"Program {ad} kullanıyor ({ay[0]}) ama verilen dosya bu anahtarla açılmadı. Dosya başka bir sürümle şifrelenmiş olabilir.")
        return False

    def _rast(self, k):
        return any(k and (k in r or r in k) for r in getattr(self, "rnd", ()) if len(r) >= 8)

    @staticmethod
    def ters(ad, kip, k, iv, v):
        if ad == "RC4":
            return S.rc4(k, v)
        if ad == "CHACHA20":
            return K.chacha20(k, iv, v, 1 if kip == "1" else 0)
        if ad == "SALSA20":
            return K.salsa20(k, iv, v)
        if kip == "GCM":
            kip = "CTR"
        if kip == "EAX":
            kip = "CTR"
        if kip in ("CBC", "ECB"):
            v = v[:len(v) - len(v) % (8 if "DES" in ad else 16)]
        return K.blok(ad, kip or "ECB", k, iv, v, True, False)

    # ------------------------------------------------------------ şifreyi kendi koduyla yapıyor: anahtar bellekte
    def bellek_anahtar(self, q):
        if q.tur != "makine" or len(self.hv) < 16:
            return
        kod = b"".join(bytes(b.veri) for b in q.k.bolum)
        tea = any(x in kod for x in (b"\xb9\x79\x37\x9e", b"\x47\x86\xc8\x61", b"\x20\x37\xef\xc6"))
        aes = bytes(S.SB[:16]) in kod or not tea
        if self.cikti(q, random.Random(9).randbytes(min(self.L, 4096))) is None:
            return
        bel = []
        for ad, adr, v in q.t.kalan_bellek():
            if ad == "yığın":
                v = v[-0x12000:]
            if len(v) > 3 << 20:
                v = v[:3 << 20]
            bel.append(v)
        if aes:
            for v in bel:
                if v.count(b"\0") == len(v):
                    continue
                for k in aes_izi(v):
                    yer = v.find(k)
                    iv = [("bellekte", v[a:a + 16]) for a in list(range(max(0, yer - 512), min(len(v) - 16, yer + 1024), 4))]
                    self._aes(k, "bellekteki AES anahtar tablosundan", [(0, ""), (16, ", ilk 16 bayt atlanır")])
                    if self.bulundu:
                        return
                    c, s = self.hv, S.Aes(k)
                    if len(c) >= 32:                # IV bilinmese de ikinci bloktan sonrası açılır
                        d0, d1 = s.coz(c[:16]), K.xor(s.coz(c[16:32]), c[:16])
                        aday = iv + [(a, b) for a, b in self.anahtarlar if len(b) == 16] + [("dosya başlığından hesaplandı", K.xor(d0, b[:16])) for b in K.BASLIK.get(self.uz, []) if len(b) >= 16] + [("tek değer", b"\0" * 16)]
                        for a, w in aday:
                            if self._umut(K.xor(d0, w) + d1) and self.dene(K.blok("AES", "CBC", k, w, c[:len(c) - len(c) % 16], True), f"AES-{8 * len(k)}-CBC", [f"Anahtar: {goster(k)}  (bellekteki AES anahtar tablosundan)", f"IV: {goster(w)}  ({a})"], 2):
                                return
                        if K.metin_mi(d1) and not self.uz or K.metin_mi(d1) and self.uz in K.METIN:
                            self.bulundu = (K.blok("AES", "CBC", k, b"\0" * 16, c[:len(c) - len(c) % 16], True), f"AES-{8 * len(k)}-CBC (IV bulunamadı, ilk 16 bayt bozuk)", [f"Anahtar: {goster(k)}"], "yazı")
                            return
        if tea:
            gor = set()
            for v in [w for ad, w in ((0, x) for x in bel)] + [bytes(b.veri) for b in q.k.bolum if not b.calis and len(b.veri) < 100_000]:
                for i in range(0, len(v) - 16, 4):
                    k = v[i:i + 16]
                    if k in gor or k.count(0) > 8 and len(set(k)) < 5:
                        continue
                    gor.add(k)
                    if len(gor) > 60_000 or not self.vakit():
                        return
                    for tur in ("XTEA", "TEA"):
                        for son in "<>":
                            if self._umut(K.tea(k, self.hv[:8 if self.uz in K.BASLIK else 40], tur, son) + (b"" if self.uz not in K.BASLIK else K.tea(k, self.hv[8:16], tur, son))):
                                if self.dene(K.tea(k, self.hv, tur, son), tur, [f"Anahtar: {goster(k)}  (bellekte bulundu)"], 2):
                                    return

    # ------------------------------------------------------------ aynı işlem ikinci kez uygulanınca açılıyor mu?
    def kendisi(self, q):
        if self.fark:
            return
        y = self.cikti(q, self.hv)
        d = self.cikti(q, y[0]) if y and len(self.hv) < 200_000 else None
        if d and d[0] != self.hv:                       # iki kez uygulayınca başa dönmüyor: yalnızca yazıya benziyordu
            return
        if y and self.dene(y[0], "Aynı işlem ikinci kez uygulanınca açılıyor (XOR gibi)", self._xor_anahtari(self.hv, y[0])):
            return

    @staticmethod
    def _xor_anahtari(a, b):
        ks = K.xor(a[:4096], b[:4096])
        p = periyot(ks)
        return [f"XOR anahtarı: {goster(ks[:p])}"] if p and p <= 64 else []

    # ------------------------------------------------------------ yöntemi bilmeden tersine çevirme
    def kara_kutu(self, q):
        L = self.L
        n = min(L, 2048) if len(self.v) > 200_000 else L
        g = random.Random(11)
        x1, x2, s0 = g.randbytes(n), g.randbytes(n), b"\0" * n
        r = [self.cikti(q, x) for x in (s0, x1, x2)]
        if any(z is None for z in r):
            return
        o0, o1, o2 = (z[0] for z in r)
        if not len(o0) == len(o1) == len(o2) or len(o0) < n:
            return
        f = len(o0) - n
        # sabit başlık / son mu?
        bas = ortak(o1, o2) if f else 0
        bas = min(bas, f)
        govde = lambda o: o[bas:bas + n]
        h = self.hv[bas:bas + L]
        ks = K.xor(govde(o1), x1)
        if ks == K.xor(govde(o2), x2):              # akış şifresi veya XOR
            if len(h) > n:
                p = periyot(ks)
                if p:
                    ks = ks[:p]
                else:
                    y = self.cikti(q, b"\0" * L)
                    ks = y[0][bas:bas + L] if y else ks
                self.dene(K.xor(h, ks), "XOR", [f"XOR anahtarı: {goster(ks[:p or 32])}"], 1)
                return
            p = periyot(ks)
            self.dene(K.xor(h, ks), "XOR" if p and p <= 64 else "XOR (programın ürettiği anahtar dizisiyle)", [f"XOR anahtarı: {goster(ks[:p])}"] if p and p <= 64 else [f"Anahtar dizisinin başı: {ks[:16].hex()}"], 1)
            return
        # zincirleme: her bayt öncekine bağlı
        T = {"^": lambda a, b: a ^ b, "+": lambda a, b: a + b & 255, "-": lambda a, b: a - b & 255}
        for don in (False, True):
            a1, a2, b1, b2, hh = x1, x2, govde(o1), govde(o2), h
            if don:
                a1, a2, b1, b2, hh = (z[::-1] for z in (a1, a2, b1, b2, hh))
            for kay in ("çıktı", "girdi"):
                for op, fn in T.items():
                    for ik, fk in T.items():
                        c = []
                        for a, b in ((a1, b1), (a2, b2)):
                            on = b"\0" + (b if kay == "çıktı" else a)[:-1]
                            c.append(bytes(fk(z, fn(w, o)) for z, w, o in zip(b[1:3000], a[1:3000], on[1:3000])))
                        if c[0] and c[0] == c[1]:
                            self._zincir(q, a1, b1, hh, kay, op, ik, T, don, L)
                            if self.bulundu:
                                return
        # her bayt kendi başına değişiyor (yer değiştirme tablosu), sırası da karışmış olabilir
        if q.hiz * 256 > (self.bit - time.time()) * 0.7:
            return
        tab = []
        for c in range(256):
            y = self.cikti(q, bytes([c]) * n)
            if y is None or len(y[0]) != len(o1) or not self.vakit():
                return
            tab.append(govde(y[0]))
        ters = [dict() for _ in range(n)]
        for c in range(256):
            for i, b in enumerate(tab[c]):
                ters[i].setdefault(b, c)
        if all(tab[x1[i]][i] == govde(o1)[i] for i in range(n)):
            if L > n:
                p = next((p for p in range(1, 1025) if all(tab[c][i] == tab[c][i + p] for c in (0, 1, 77, 200) for i in range(0, min(n - p, 3000)))), 0)
                if not p:
                    return
                w = bytes(ters[i % p].get(b, 63) for i, b in enumerate(h))
            else:
                w = bytes(ters[i].get(b, 63) for i, b in enumerate(h))
            self.dene(w, "Her bayta uygulanan işlem tersine çevrildi", [], 1)
            return
        if L > n or n > 65536:
            return
        a = self.cikti(q, bytes(i & 255 for i in range(n)))
        b = self.cikti(q, bytes(i >> 8 & 255 for i in range(n)))
        if a and b:
            yer = [ters[i].get(u, 0) | ters[i].get(w, 0) << 8 for i, (u, w) in enumerate(zip(govde(a[0]), govde(b[0])))]
            if sorted(yer) == list(range(n)):
                w = bytearray(n)
                for i, j in enumerate(yer):
                    w[j] = ters[i].get(h[i], 63)
                self.dene(bytes(w), "Baytların yeri ve değeri eski haline getirildi", ["Program dosyayı ters çevirmiş" if yer == list(range(n))[::-1] else "Program baytların sırasını karıştırmış"], 1)

    def _zincir(self, q, a, b, h, kay, op, ik, T, don, L):
        """b[i] = f(a[i], önceki): sabitleri çıkar, h'yi aç"""
        n = len(a)
        fn, fk = T[op], T[ik]
        on = b"\0" + (b if kay == "çıktı" else a)[:-1]
        ks = [fk(z, fn(w, o)) for z, w, o in zip(b, a, on)]
        p = periyot(bytes(ks[1:]))
        ters = {"^": lambda z, y: z ^ y, "+": lambda z, y: z - y & 255, "-": lambda z, y: z + y & 255}
        for ilk in ([None] if n > 1 else []) + ([0]):
            w, onceki = bytearray(), 0
            for i, z in enumerate(h):
                k = ks[i] if i < n else ks[1 + (i - 1) % p] if p else 0
                # fk(z, u) = k  →  u
                u = z ^ k if ik == "^" else k - z & 255 if ik == "+" else z - k & 255
                y = ters[op](u, onceki if i else 0)
                w.append(y)
                onceki = z if kay == "çıktı" else y
            if don:
                w = w[::-1]
            if self.dene(bytes(w), f"Zincirleme XOR/toplama: her bayt önceki {'şifreli' if kay == 'çıktı' else 'açık'} bayta bağlı", [], 1):
                return
            ks = [ks[0] ^ 0] + ks[1:]

    # ------------------------------------------------------------ anahtar saate bağlı
    def zamanla(self, q):
        n = min(self.L, 64)
        s0 = b"\0" * n
        q.saat = 1_700_000_000
        a = self.cikti(q, s0)
        if a is None:
            return
        bakti = a[1].bakti
        q.saat = 1_650_000_123
        b = self.cikti(q, s0)
        if b is None or not bakti or a[0] == b[0] and [e["k"] for e in a[1].sifre] == [e["k"] for e in b[1].sifre]:
            q.saat = 0
            return
        bas = max(0, len(a[0]) - n) if not a[1].sifre else 0
        bas = min(bas, self.fark if self.fark > 0 else 0)
        t0 = int(getattr(self.h, "zaman", 0) or 0)
        ad = []
        if self._hizli_saat(q, s0, a[1], b, t0):
            return
        if t0:
            ad.append(t0)
        ad += [int(x) for x in re.findall(r"(?<!\d)1[4-9]\d{8}(?!\d)", (self.h.ad or "") + " ".join(a for a, _ in self.ekler))]
        for i, _ in enumerate(self.prog):
            z = int(getattr(self.prog[i][2], "zaman", 0) or 0)
            if z:
                ad.append(z)
        if not ad:
            self.notlar.append("Program anahtarı saatten (time) üretiyor ama dosyanın değiştirilme tarihi bilinmiyor.")
            return
        self.m.durum(f"anahtar saate bağlı, dosyanın tarihi ({time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(ad[0]))} UTC) çevresindeki saniyeler deneniyor")
        gor = set()

        def sira():
            for r in ((-2, 2), (-7200, 120), (-86400, 7200), (-7 * 86400, 86400)) if self.m.derin else ((-2, 2), (-3600, 60), (-14400, 14400)):
                for t in ad:
                    for k in range(r[1], r[0], -1):
                        if t + k not in gor:
                            gor.add(t + k)
                            yield t + k
        for t in sira():
            if not self.vakit():
                break
            q.saat = t
            y = self.cikti(q, s0)
            if y is None:
                continue
            ol = [e for e in y[1].sifre if not e["coz"]]
            if ol:
                e = ol[0]
                j = max(y[0].find(e["c"][:16]), 0)
                try:
                    p = self.ters(e["ad"], e["kip"], e["k"], e["iv"], self.hv[j:j + 64])
                except (ValueError, KeyError):
                    continue
            else:
                p = K.xor(self.hv[bas:bas + n], y[0][bas:bas + n])
            if K.basi_iyi(p, self.uz) >= 2 or not self.uz and len(p) >= 16 and K.metin_mi(p):
                self.notlar.append(f"Şifreleme saati bulundu: {t} ({time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(t))} UTC)")
                if ol:
                    self.olaydan(q)
                if self.bulundu is None:
                    self.kara_kutu(q)
                if self.bulundu:
                    w, yo, ay, tu = self.bulundu
                    self.bulundu = (w, yo + ", anahtar saatten üretilmiş", ay + [f"Tohum (saat): {t}"], tu)
                    return
                self.notlar.pop()
        q.saat = 0
        if self.bulundu is None:
            self.notlar.append("Program anahtarı saatten (time) üretiyor. Dosyanın tarihinin çevresindeki saniyeler denendi, uymadı. Dosyanın asıl değiştirilme tarihi kaybolmuş olabilir: varsa ZIP'in kendisini ver, tarihler onun içinde durur.")

    def _hizli_saat(self, q, s0, d, b, t0):
        """Python programı: anahtarın saatten nasıl çıktığını öğren, günlerce geriye ve ileriye tara"""
        from . import tarif
        e = next((e for e in b[1].sifre if not e["coz"] and e["ad"] == "AES" and e["kip"] in ("CBC", "ECB")), None)
        if e is None or not getattr(b[1], "rlog", None):
            return False
        f = tarif.ogren(b[1].rlog, b[1].__dict__.get("bicim", []), 1_650_000_123, bytes(e["k"]))
        if f is None:
            return False
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.notlar.append("Anahtar saatten üretiliyor. Hızlı denemek için: sudo apt install -y python3-cryptography")
            return False
        j = b[0].find(bytes(e["c"][:16]))
        if j < 0:
            return False
        iv = self.hv[j - 16:j] if j >= 16 and b[0][j - 16:j] == bytes(e["iv"] or b"")[:16] else bytes(e["iv"] or b"")

        def basi(k):
            try:
                p = self.ters("AES", e["kip"], k, iv, self.hv[j:j + 4096 if len(self.hv) - j > 4096 else None])
            except (ValueError, KeyError):
                return False
            if len(self.hv) - j <= 4096 and p and 0 < p[-1] <= 16:
                p = p[:-p[-1]]
            return K.basi_iyi(p, self.uz) >= 2 or len(p) >= 8 and K.metin_mi(p) or K.basi_iyi(p, self.uz) >= 1 and len(p) >= 16
        mer = [x for x in [t0] + [tarif.derlenme(bytes(i.v)) for _, _, i in self.prog] + [tarif.derlenme(x) for x in getattr(self.m, "exeler", ())] if x]
        mer = list(dict.fromkeys(mer))
        if not mer:
            mer = [int(time.time()) - 86400]
        self.m.durum("anahtar saate bağlı: dosyanın ve programın tarihi çevresindeki bütün saniyeler deneniyor (birkaç dakika sürebilir)")
        t = tarif.tara(f, mer, self.hv, j, e["kip"], 400 if self.m.derin else 45, time.time() + max(5, (self.bit - time.time()) * 0.85), basi)
        if t is not None:
            k = f(t)
            self.dene(self.ters("AES", e["kip"], k, iv, self.hv[j:]), f"AES-{e['kip']}, anahtar şifreleme saatinden üretilmiş", [f"Anahtar: {goster(k.rstrip(bytes(1)))}", f"Tohum (saat): {t} ({time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(t))}, programın çalıştığı bilgisayarın saati)"], 1)
            if self.bulundu:
                return True
        else:
            self.notlar.append("Anahtar şifreleme saatinden üretiliyor. Dosyanın ve programın tarihine yakın günler denendi, uymadı. deep daha çok gün dener.")
        return False

    # ------------------------------------------------------------ küçük dosyada harf harf arama
    def harf_harf(self, q):
        h, L = self.hv, self.L
        if L > (400 if not self.m.derin else 5000) or q.hiz * 40 * L > (self.bit - time.time()):
            return
        sira = list(dict.fromkeys(b" eaionrtlskdmuybz_{}.,0123456789" + bytes(range(97, 123)) + b"\n\r" + bytes(range(65, 91)) + bytes(range(33, 127)) + bytes(range(256))))
        bil = next((b for b in K.BASLIK.get(self.uz, [])), b"")
        w = bytearray(b"A" * L)
        y = self.cikti(q, bytes(w))
        if y is None:
            return
        iyi = ortak(y[0], h)
        for i in range(L):
            onc, buldu = iyi, None
            for c in ([bil[i]] if i < len(bil) else []) + sira:
                w[i] = c
                y = self.cikti(q, bytes(w))
                if y is None or not self.vakit():
                    return
                k = ortak(y[0], h)
                if k > iyi or y[0] == h:
                    iyi, buldu = k, c
                    # bir sonraki bayt rastlantıyla tutmuş olabilir, sorun değil
                    break
            if buldu is None:
                if iyi == onc and i < iyi - max(self.fark, 0):
                    w[i] = 65
                    continue
                return
            w[i] = buldu
            if y[0] == h:
                break
        self.dene(bytes(w), "Şifreli dosyayla karşılaştırarak harf harf bulundu", [], 1)

    # ============================================================ 2) program olmadan
    def yalniz_dosya(self):
        """Bilinen dosya başlığından XOR anahtarı"""
        v = self.v
        bas = K.BASLIK.get(self.uz, []) or [b for t in ("png", "jpg", "pdf", "docx", "exe", "doc", "7z", "sqlite") for b in K.BASLIK[t][:1]]
        for b in bas:
            if len(b) < 2 or len(v) < 16:
                continue
            ks = K.xor(v[:len(b)], b[:len(v)])
            if not any(ks):
                return                                  # dosya zaten şifresiz
            for p in range(1, len(ks) + 1):
                if p == len(ks) and self.uz not in K.BASLIK:
                    break                               # tekrar etmeyen anahtar her başlığa uyar, kanıt değil
                if all(ks[i] == ks[i % p] for i in range(len(ks))):
                    self.dene(K.xor(v, ks[:p]), "XOR (anahtar dosya başlığından hesaplandı)", [f"XOR anahtarı: {goster(ks[:p])}"], 3 if p > len(ks) // 2 else 2)
                    break
            if self.bulundu:
                return
        # uzun sıfır bölgeleri anahtarı açık eder
        if len(v) >= 2048:
            for p in range(1, 129):
                w = v[:200_000]
                say = {}
                for i in range(0, len(w) - p, p):
                    z = w[i:i + p]
                    say[z] = say.get(z, 0) + 1
                k, n = max(say.items(), key=lambda t: t[1])
                if n > 3 and n * p > len(w) * 0.02:
                    for kk in {k, bytes(c ^ 32 for c in k)}:
                        if self.dene(K.xor(v, kk), "XOR (anahtar tekrar eden bölümlerden bulundu)", [f"XOR anahtarı: {goster(kk)}"], 3):
                            return
        if self.uz in K.METIN or not self.uz:
            for k in range(1, 256):
                w = K.xor(v, bytes([k]))
                if self.m.b.desen.search(w) and K.metin_mi(w):
                    self.dene(w, "XOR (tek bayt)", [f"XOR anahtarı: {goster(bytes([k]))}"], 3)

        if (self.uz in K.METIN or not self.uz) and len(v) >= 40 and self.bulundu is None:
            self._xor_istatistik(v)

    def _xor_istatistik(self, v):
        """Anahtarı bilinmeyen tekrarlı XOR, açık hali yazı: her sütunun en olası anahtarı"""
        from flaglens import dil
        puan = [0] * 256
        for c in range(256):
            puan[c] = 12 if c == 32 else 9 if chr(c) in "aeinrlkdto" else 7 if chr(c) in "sumybzghcpvf" else 3 if 97 <= c < 123 else 2 if 65 <= c < 91 or c in b".,\n'" else 1 if 48 <= c < 58 else 0 if 32 < c < 127 or c == 13 else -4 if c in (0xC3, 0xC4, 0xC5) or 0x80 <= c < 0xC0 else -30
        w, en = v[:6000], []
        for p in range(1, min(41, len(w) // 6)):
            k, top = bytearray(), 0
            for s in range(p):
                sut = w[s::p]
                a = max(range(256), key=lambda k_: sum(puan[c ^ k_] for c in sut))
                k.append(a)
                top += sum(puan[c ^ a] for c in sut)
            en.append((top / len(w) - p * 9 / len(w), bytes(k)))
        for _, k in sorted(en, reverse=True)[:4]:
            y = K.xor(v, k)
            if K.metin_mi(y) and any(k) and (dil.anlam(y.decode("utf-8", "replace")) >= 0.5 or self.m.b.desen.search(y)):
                p = next(p for p in range(1, len(k) + 1) if k == (k[:p] * len(k))[:len(k)])
                self.dene(y, "XOR (anahtar harf sıklığından bulundu)", [f"XOR anahtarı: {goster(k[:p])}"], 2)
                return

    # ============================================================ 3) programdaki yazıları anahtar olarak dene
    def anahtar_dene(self):
        v = self.v
        if len(v) < 8:
            return
        self.m.durum("programdaki yazılar ve sayı dizileri anahtar olarak deneniyor")
        ad = self.anahtarlar
        if v[:8] == b"Salted__":                    # openssl enc
            for a, k in ad:
                if a[0] != "'":
                    continue
                for oz, n in (("sha256", 32), ("md5", 32), ("md5", 16), ("sha256", 16), ("pbkdf2", 32)):
                    if oz == "pbkdf2":
                        z = hashlib.pbkdf2_hmac("sha256", k, v[8:16], 10000, 48)
                        kk, iv = z[:32], z[32:]
                    else:
                        kk, iv = K.evp_anahtar(k, v[8:16], n, 16, oz)
                    p = K.blok("AES", "CBC", kk, iv, v[16:80], True)
                    if K.basi_iyi(p, self.uz) >= 2 or K.metin_mi(p.rstrip(bytes(range(1, 17)))) and len(v) < 5000:
                        if self.dene(K.blok("AES", "CBC", kk, iv, v[16:], True), f"openssl enc -aes-{n * 8}-cbc" + (" -pbkdf2" if oz == "pbkdf2" else f" -md {oz}"), [f"Parola: {k.decode('latin-1')}"], 2):
                            return
                if not self.vakit():
                    return
        for t in (re.search(rb"gAAAAA[\w-]{60,}={0,2}", v),):
            if t:
                for a, k in ad:
                    for kk in (k, base64.urlsafe_b64encode(k.ljust(32, b"\0")[:32]), base64.urlsafe_b64encode(hashlib.sha256(k).digest())):
                        try:
                            p = S.fernet(kk, t.group(0))
                        except (ValueError, IndexError):
                            continue
                        self.bulundu = (p, "Fernet (AES-128-CBC + HMAC)", [f"Anahtar: {kk.decode()}"], K.gecerli(p, self.uz)[1])
                        return
        if (v[:2] in (b"\x8c\x0d", b"\x8c\x0c") or v[:27] == b"-----BEGIN PGP MESSAGE-----") and shutil.which("gpg"):
            y = self.m.gecici.yaz(v, ".gpg")
            for a, k in [x for x in ad if x[0][0] == "'"][:300 if not self.m.derin else 5000]:
                if not self.vakit():
                    return
                o = subprocess.run(["gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", "--passphrase", k.decode("utf-8", "replace"), "-d", y], capture_output=True, stdin=subprocess.DEVNULL)
                if o.returncode == 0 and o.stdout:
                    self.bulundu = (o.stdout, "gpg -c (parolayla şifreleme)", [f"Parola: {k.decode('utf-8', 'replace')}"], K.gecerli(o.stdout, self.uz)[1])
                    return
        bas = [(0, "")] + [(n, f", ilk {n} bayt atlanır") for n in (16, 8, 12, 32, 4, 24) if len(v) > n + 16]
        for a, k in ad:                             # XOR, RC4
            if not self.vakit():
                return
            for atla, not_ in bas[:3]:
                w = v[atla:atla + 64]
                for yon, p in (("XOR", K.xor(w, k)), ("RC4", S.rc4(k, w))):
                    if self._umut(p):
                        self.dene(K.xor(v[atla:], k) if yon == "XOR" else S.rc4(k, v[atla:]), yon + not_, [f"Anahtar: {a}"], 2)
        gor = set()
        for a, k in ad:
            tur = {}
            for n in (16, 24, 32):
                if len(k) == n:
                    tur[k] = a
            if a[0] == "'" or len(k) not in (16, 24, 32):
                tur[hashlib.sha256(k).digest()] = f"SHA-256({a})"
                tur[hashlib.md5(k).digest()] = f"MD5({a})"
                tur[hashlib.sha256(k).digest()[:16]] = f"SHA-256({a}) ilk 16 bayt"
                tur[hashlib.md5(k).hexdigest().encode()] = f"MD5({a}) hex yazısı"
                if len(k) < 32:
                    tur[k.ljust(32, b"\0")] = f"{a} (sıfırla 32 bayta tamamlanmış)"
                    if len(k) < 16:
                        tur[k.ljust(16, b"\0")] = f"{a} (sıfırla 16 bayta tamamlanmış)"
                elif len(k) > 32:
                    tur[k[:32]] = f"{a} ilk 32 bayt"
            for kk, not2 in tur.items():
                if kk in gor:
                    continue
                gor.add(kk)
                if not self.vakit():
                    return
                self._aes(kk, not2, bas)
                if self.bulundu:
                    return
            if len(k) in (8, 16, 24):
                self._des(k, a, bas)

    def _umut(self, p):
        i = K.basi_iyi(p, self.uz)
        if p[:2] in SIKISIK:
            try:
                return bool(zlib.decompressobj(47).decompress(p)) or len(p) < 200
            except zlib.error:
                return p[:3] == b"BZh" or p[:6] == b"\xfd7zXZ\0"
        return i >= 2 or not self.uz and len(p) >= 24 and K.metin_mi(p)

    def _aes(self, k, a, bas):
        v = self.v
        s = S.Aes(k)
        for atla, not_ in bas[:3]:
            c = v[atla:atla + 48]
            if len(c) < 16:
                continue
            on = v[max(0, atla - 16):atla] if atla >= 16 else b""
            ivler = [("sıfır", b"\0" * 16), ("anahtarın başı", k[:16]), ("MD5(anahtar)", hashlib.md5(k).digest())] + ([("dosyanın başında", on)] if on else []) + self._ivler()
            d0 = s.coz(c[:16])
            d1 = s.coz(c[16:32]) if len(c) >= 32 else b""
            if self._umut(d0 + (d1 or b"")):
                if self.dene(K.blok("AES", "ECB", k, b"", v[atla:len(v) - (len(v) - atla) % 16], True), f"AES-{8 * len(k)}-ECB{not_}", [f"Anahtar: {goster(k)}  ({a})"], 2):
                    return
            p1 = K.xor(d1, c[:16]) if d1 else b""
            for ad, iv in ivler:
                if self._umut(K.xor(d0, iv) + p1):
                    if self.dene(K.blok("AES", "CBC", k, iv, v[atla:len(v) - (len(v) - atla) % 16], True), f"AES-{8 * len(k)}-CBC{not_}", [f"Anahtar: {goster(k)}  ({a})", f"IV: {goster(iv)}  ({ad})"], 2):
                        return
            for ad, iv in ivler[:4 + max(20, 30_000 // max(1, len(self.anahtarlar)))]:
                e = s.sifrele(iv)
                if K.basi_iyi(K.xor(c[:16], e), self.uz) >= 2 or (not self.uz or self.uz in K.METIN) and K.metin_mi(K.xor(c[:16], e)):
                    for kip, seg in (("CTR", 8), ("CFB", 128), ("OFB", 8)):
                        if self.dene(K.blok("AES", kip, k, iv, v[atla:], True, False, seg), f"AES-{8 * len(k)}-{kip}{not_}", [f"Anahtar: {goster(k)}  ({a})", f"IV: {goster(iv)}  ({ad})"], 2):
                            return

    def _ivler(self):
        if not hasattr(self, "iv_"):
            self.iv_ = [(f"programda {ad}", b) for ad, b in self.anahtarlar if len(b) == 16][:max(40, 200_000 // max(1, len(self.anahtarlar)))]
        return self.iv_

    def _des(self, k, a, bas):
        v, ad = self.v, "DES" if len(k) == 8 else "3DES"
        s = S.SIFRE[ad](k)
        for atla, not_ in bas[:3]:
            c = v[atla:atla + 24]
            if len(c) < 16:
                continue
            d = [s.coz(c[i:i + 8]) for i in range(0, len(c) // 8 * 8, 8)]
            ivler = [b"\0" * 8, k[:8]] + ([v[atla - 8:atla]] if atla >= 8 else [])
            for kip, iv in [("ECB", b"")] + [("CBC", x) for x in ivler]:
                p = b"".join(d) if kip == "ECB" else K.xor(b"".join(d), iv + c[:len(d) * 8 - 8])
                if self._umut(p):
                    if self.dene(K.blok(ad, kip, k, iv, v[atla:len(v) - (len(v) - atla) % 8], True), f"{ad}-{kip}{not_}", [f"Anahtar: {goster(k)}  ({a})"], 2):
                        return


def goster(b):
    """Anahtarı hem yazı hem hex göster"""
    b = bytes(b)
    if b and all(32 <= c < 127 for c in b):
        return f"{b.decode()}   (hex {b.hex()})"
    return "hex " + b.hex()


def periyot(ks):
    """Tekrar eden anahtar dizisinin boyu; tekrar etmiyorsa 0"""
    n = len(ks)
    for p in range(1, min(1025, n // 2 + 1)):
        if ks[p:] == ks[:-p]:
            return p
    return 0


def aes_izi(v, sinir=1 << 20):
    """Bellekteki açılmış AES anahtar tablosu → [anahtar]"""
    c, SB = [], S.SB
    v = v[:sinir]
    for i in range(0, len(v) - 176, 4):
        # AES-128: w4 = w0 ^ sub(rot(w3)) ^ 1
        a = v[i:i + 20]
        if a[0] ^ SB[a[13]] ^ 1 == a[16] and a[1] ^ SB[a[14]] == a[17] and a[2] ^ SB[a[15]] == a[18] and a[3] ^ SB[a[12]] == a[19] and any(a):
            k = v[i:i + 16]
            if b"".join(bytes(x) for x in S.Aes(k).w)[:176] == v[i:i + 176]:
                c.append(k)
        if i + 240 <= len(v):
            a = v[i:i + 36]
            if a[0] ^ SB[a[29]] ^ 1 == a[32] and a[1] ^ SB[a[30]] == a[33] and a[2] ^ SB[a[31]] == a[34] and a[3] ^ SB[a[28]] == a[35] and any(a):
                k = v[i:i + 32]
                if b"".join(bytes(x) for x in S.Aes(k).w)[:240] == v[i:i + 240]:
                    c.append(k)
    return list(dict.fromkeys(c))
