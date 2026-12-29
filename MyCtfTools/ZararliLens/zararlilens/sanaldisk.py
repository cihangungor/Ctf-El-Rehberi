"""Sanal disk: taklit edilen program gerçek dosyalara değil buradaki sahte dosyalara dokunur."""
import hashlib
import re

SAATI = 1_700_000_000
VERI_DEGIL = re.compile(r"(?i)\.(?:exe|dll|sys|ini|drv|lnk|ocx|manifest|config|nls|key|pem|pub|lock|pid|bmp_|so(?:\.\d+)*)$")


def taban(ad):
    return re.split(r"[\\/]", ad.rstrip("\\/"))[-1]


class Kayit:
    """Diskteki bir dosya"""
    __slots__ = ("ad", "v", "ilk", "yazildi", "silindi")

    def __init__(self, ad, v, ilk=None):
        self.ad, self.v, self.ilk, self.yazildi, self.silindi = ad, bytearray(v), ilk, False, False


class Disk:
    def __init__(self, dosya=None, saat=0, tik=0, kendi=b""):
        self.ornek = dict(dosya or {})              # {ad: içerik}: programın bulacağı dosyalar
        self._saat, self.tik, self.kendi = saat or SAATI, tik, kendi
        self.zorla, self.bakti = {}, False          # zorla: {kaçıncı rastgele istek: gerçek değer}
        self.kur()

    @property
    def saat(self):
        self.bakti = True
        return self._saat

    def kur(self):
        self.d = {}
        for ad, v in self.ornek.items():
            self.d[ad.lower()] = Kayit(ad, v, bytes(v))
        self.sifre, self.ozet, self.rnd, self.sayac = [], [], [], 0
        self.tutamac, self.sira = {}, 0

    def kopya(self):
        d = Disk(self.ornek, self._saat, self.tik, self.kendi)
        d.zorla = self.zorla
        return d

    # ------------------------------------------------------------ dosyalar
    def bul(self, ad):
        k = self.d.get(taban(ad).lower())
        if k is None and self.ornek and ad and not VERI_DEGIL.search(ad) and "." in taban(ad):
            e = next(iter(self.ornek.items()))      # adını bilmediğimiz başka bir dosyayı soruyor: aynı içeriği ver
            if taban(ad).lower().startswith(e[0].lower()):
                return None                         # "belge.txt.locked": program daha oluşturmadı
            k = self.d[taban(ad).lower()] = Kayit(taban(ad), e[1], bytes(e[1]))
        return None if k is None or k.silindi else k

    def ac(self, ad, oku=True, yaz=False, bosalt=False, olustur=False):
        k = self.bul(ad) if not (bosalt and olustur and taban(ad).lower() not in self.d) else None
        if k is None:
            if not olustur:
                return None
            k = self.d[taban(ad).lower()] = Kayit(taban(ad), b"")
            k.yazildi = True
        elif bosalt:
            k.v = bytearray()
            k.yazildi = True
        return k

    def ac_kip(self, ad, kip):
        """fopen kipi: r, w, a, r+..."""
        kip = kip.replace("b", "").replace("t", "")
        if kip[:1] == "r":
            return self.ac(ad, True, "+" in kip)
        return self.ac(ad, "+" in kip, True, kip[:1] in "wx", True)

    def yazma(self, k, yer, v):
        if len(k.v) < yer:
            k.v += b"\0" * (yer - len(k.v))
        k.v[yer:yer + len(v)] = v
        k.yazildi = True

    def tasi(self, a, b, kopya=False):
        k = self.bul(a)
        if k is None:
            return False
        y = Kayit(taban(b), k.v, None)
        y.yazildi = k.yazildi or kopya
        y.ilk = k.ilk
        self.d[taban(b).lower()] = y
        if not kopya:
            k.silindi = True
        return True

    def sil(self, ad):
        k = self.bul(ad)
        if k:
            k.silindi = True
        return k is not None

    def adlar(self):
        return [k.ad for k in self.d.values() if not k.silindi]

    def ciktilar(self):
        """Programın yazdığı veya değiştirdiği dosyalar"""
        return [(k.ad, bytes(k.v)) for k in self.d.values() if not k.silindi and k.v and (k.yazildi or k.ilk is not None) and bytes(k.v) != k.ilk]

    # ------------------------------------------------------------ rastgele, tutamaç
    def rastgele(self, n):
        """Rastgele istenen baytlar: hep aynı ve tanınabilir, çıktıda nereye yazıldığı bulunabilsin diye"""
        c = b""
        while len(c) < n:
            c += hashlib.sha256(b"zararlilens%d" % self.sayac).digest()
            self.sayac += 1
        c = self.zorla.get(len(self.rnd), c)[:n]
        if len(self.rnd) < 500:
            self.rnd.append(c)
        return c

    def yeni(self, x):
        self.sira += 1
        h = 0x2000 + 4 * self.sira
        self.tutamac[h] = x
        return h

    def kripto(self, ad, kip, anahtar, iv, giris, cikis, coz=False):
        if len(self.sifre) < 2000:
            self.sifre.append({"ad": ad, "kip": kip, "k": bytes(anahtar or b""), "iv": bytes(iv or b""), "g": bytes(giris[:64]), "c": bytes(cikis[:64]), "n": len(giris), "m": len(cikis), "coz": coz})
