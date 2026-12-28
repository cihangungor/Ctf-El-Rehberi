"""Sanal makinelerin (makine kodu, Python, .NET, Java) ortak parçaları."""


class Sonuc:
    __slots__ = ("cikti", "neden", "kiyas", "cmp", "blok", "olay", "adim", "yer", "yazi", "okunan", "cagri", "uretilen", "sure")

    def __init__(self):
        self.cikti, self.neden, self.kiyas, self.cmp, self.blok, self.olay, self.adim, self.yer, self.yazi, self.okunan, self.cagri = bytearray(), "", [], [], set(), [], 0, 0, [], 0, []
        self.uretilen, self.sure = {}, 0.0


class Bitti(Exception):
    """Yürütme sona erdi (exit, süre, adım sınırı)"""


class VmFonkBilgi:
    """Çözücünün gördüğü fonksiyon bilgisi"""
    def __init__(self, ad, adres, adet, jcc=(), yazi=()):
        self.ad, self.adres, self.adet, self.jcc, self.yazi, self.kitap, self.cagiran, self.sabit = ad, adres, adet, list(jcc), list(yazi), False, set(), []


class VmStatik:
    """Statik sınıfının sanal makineler için karşılığı"""
    def __init__(self, fonk, main=0):
        self.fonk, self.main, self.adlar, self.ulasilan = {f.adres: f for f in fonk}, main, {f.adres: f.ad for f in fonk}, set()

    def _kitaplik_isaretle(self):
        pass

    def kullanici(self):
        return sorted(self.fonk.values(), key=lambda f: (f.adres != self.main, f.adres))


def bayt(x):
    if isinstance(x, str):
        return x.encode("utf-8", "surrogatepass")
    return bytes(x)


class Vm:
    """Ortak: girdi, çıktı, karşılaştırma ve üretilen yazı kaydı"""
    kayma = 0
    ana = 0
    vm = True

    def hazirla(self, girdi, arg, sure, sinir, yama):
        import time
        self.s = Sonuc()
        self.girdi, self.gk, self.bos_okuma = bytes(girdi), 0, 0
        self.arg_ = [x.decode("utf-8", "replace") if isinstance(x, bytes) else x for x in (arg or [])]
        self.sinir, self.bitis, self.yama = max(sinir * 2, 200_000), time.time() + max(sure, 0.3), yama or {}

    def yaz(self, y):
        self.s.cikti += bayt(y)
        if len(self.s.cikti) > 200_000:
            raise Bitti("çok fazla çıktı")

    def satir(self):
        """Klavyeden bir satır; bittiyse None"""
        self.s.okunan += 1
        k = self.girdi.find(b"\n", self.gk)
        if self.gk >= len(self.girdi):
            self.bos_okuma += 1
            if self.bos_okuma > 3:
                raise Bitti("girdi bitti")
            return None
        k = len(self.girdi) if k < 0 else k
        x = self.girdi[self.gk:k]
        self.gk = k + 1
        return x.decode("utf-8", "replace")

    def kiyas(self, a, b, yer, ad="=="):
        s = self.s
        if isinstance(a, (str, bytes, bytearray)) and isinstance(b, (str, bytes, bytearray)):
            if len(a) == 1 and len(b) == 1:
                s.cmp.append((yer, ord(a), ord(b), 32))
            elif len(s.kiyas) < 20000:
                s.kiyas.append(("karşılaştırma" if ad == "==" else ad, bayt(a)[:5000], bayt(b)[:5000], yer))
        elif isinstance(a, int) and isinstance(b, int) and len(s.cmp) < 200_000:
            m = 0xFFFFFFFF if -1 << 31 <= a < 1 << 32 and -1 << 31 <= b < 1 << 32 else (1 << 64) - 1
            s.cmp.append((yer, a & m, b & m, 32 if m == 0xFFFFFFFF else 64))
        elif isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)) and 0 < len(a) < 2000 and 0 < len(b) < 2000:
            if all(isinstance(x, int) and 0 <= x < 0x110000 for x in (*a, *b)):
                if all(x < 256 for x in (*a, *b)):
                    s.kiyas.append(("dizi karşılaştırma", bytes(a), bytes(b), yer))
                else:
                    for j, (x, y) in enumerate(zip(a, b)):
                        s.cmp.append((yer + j, x & 0xFFFFFFFF, y & 0xFFFFFFFF, 32))
            elif all(isinstance(x, str) and len(x) < 50 for x in (*a, *b)):
                s.kiyas.append(("dizi karşılaştırma", "".join(a).encode(), "".join(b).encode(), yer))

    def uret(self, x, yer):
        """Programın ürettiği yazı"""
        u = self.s.uretilen
        if isinstance(x, (str, bytes, bytearray)) and 4 <= len(x) <= 5000 and len(u) < 20000:
            try:
                u.setdefault(bayt(x), yer)
            except (UnicodeError, ValueError):
                pass

    def kalan_bellek(self):
        return []
