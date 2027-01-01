"""Windows gölge kopyaları (Volume Shadow Copy, "Önceki sürümler"): diskin geçmişteki hâlini geri kurar.

NTFS bölümünün 0x1e00 adresindeki başlık kataloğu, katalog da her gölge kopyanın deposunu gösterir. Depoda yalnızca
sonradan değişen 16 KB'lık blokların eski hâli durur. Kalan bloklar bugünkü diskten okunur.
"""
import os
import shutil
import struct

from . import zaman

KIMLIK = bytes.fromhex("6b870838 76c1484e b7ae0404 6e6cc752")
BLOK = 16384


class Depo:
    def __init__(self, kimlik, tarih):
        self.kimlik, self.tarih = kimlik, tarih
        self.liste = self.harita = self.onceki = 0
        self.blok, self.ortu, self.ters = {}, {}, {}        # asıl adres → (yer, yönlendirme mi), ek parçalar, yönlendirmeler


class Golge:
    """Bir NTFS bölümündeki gölge kopyalar, en eskiden en yeniye"""

    def __init__(self, yol, bas, boy):
        self.f, self.bas, self.boy, self.depo = open(yol, "rb"), bas, boy, []
        b = self.oku(0x1E00, 128)
        if b[:16] != KIMLIK:
            return
        k, c, gor = struct.unpack_from("<Q", b, 48)[0], {}, set()
        ek = {}
        while k and k not in gor and k < boy and len(gor) < 64:
            gor.add(k)
            b = self.oku(k, BLOK)
            if b[:16] != KIMLIK:
                break
            for i in range(128, BLOK, 128):
                t = struct.unpack_from("<Q", b, i)[0]
                g = b[i + 16:i + 32]
                if t == 2:
                    c[g] = Depo(g, zaman.filetime(struct.unpack_from("<Q", b, i + 48)[0]))
                elif t == 3:
                    ek[g] = (struct.unpack_from("<Q", b, i + 8)[0], struct.unpack_from("<Q", b, i + 48)[0], struct.unpack_from("<Q", b, i + 72)[0])
            k = struct.unpack_from("<Q", b, 40)[0]
        for g, d in c.items():
            if g in ek and d.tarih:
                d.liste, d.harita, d.onceki = ek[g]
                self.depo.append(d)
        self.depo.sort(key=lambda d: d.tarih)

    def oku(self, k, n):
        self.f.seek(self.bas + k)
        return self.f.read(n).ljust(n, b"\0")

    def zincir(self, k, tur):
        gor = set()
        while k and k not in gor and k < self.boy:
            gor.add(k)
            b = self.oku(k, BLOK)
            if b[:16] != KIMLIK or struct.unpack_from("<I", b, 20)[0] != tur:
                return
            yield b[128:]
            k = struct.unpack_from("<Q", b, 40)[0]

    def yukle(self, d):
        """Deponun blok listesi"""
        if d.blok or d.ters:
            return
        for b in self.zincir(d.liste, 3):
            for i in range(0, len(b) - 31, 32):
                asil, gor, yer, bay, pay = struct.unpack_from("<QQQII", b, i)
                if not (asil or gor or yer) or bay & 4:
                    continue
                if bay & 2:                             # bloğun yalnızca bazı 512 baytları
                    d.ortu.setdefault(asil, []).append((yer, pay))
                    continue
                if asil in d.ters:                      # taşınmış bloğun asıl yeri
                    asil = d.ters.pop(asil)
                if bay & 1 and asil == gor:
                    continue
                d.blok[asil] = (gor, True) if bay & 1 else (yer, False)
                if bay & 1:
                    d.ters[gor] = asil

    @staticmethod
    def _bit(h, k):
        n = k // BLOK
        return n // 8 < len(h) and h[n // 8] >> (n & 7) & 1

    def blok_oku(self, n, k, ilk):
        d = self.depo[n]
        son = n + 1 == len(self.depo)
        b = None
        if k in d.blok:
            yer, yon = d.blok[k]
            b = self.blok_oku(n + 1, yer, ilk) if yon and not son else self.oku(yer, BLOK)
        elif not son:
            b = self.blok_oku(n + 1, k, ilk)
        elif k in d.ters or not self._bit(self.bos, k) or self.dolu and not self._bit(self.dolu, k):
            b = self.oku(k, BLOK)
        else:
            b = bytes(BLOK)
        if n == ilk and k in d.ortu:
            b = bytearray(b)
            for yer, pay in d.ortu[k]:
                x = self.oku(yer, BLOK)
                for i in range(32):
                    if pay >> i & 1:
                        b[i * 512:i * 512 + 512] = x[i * 512:i * 512 + 512]
        return bytes(b)

    def cikar(self, n, hedef, kontrol=lambda: True):
        """n. gölge kopyayı ham bölüm dosyası olarak yaz"""
        for d in self.depo[n:]:
            self.yukle(d)
        s = self.depo[-1]
        self.bos = b"".join(self.zincir(s.harita, 6))
        self.dolu = b"".join(self.zincir(s.onceki, 6)) if s.onceki else b""
        ozel = set()
        for d in self.depo[n:]:
            ozel |= set(d.blok) | set(d.ters)
        ozel |= set(self.depo[n].ortu)
        with open(hedef, "wb") as h:
            for k in range(0, self.boy, 1 << 20):
                if not kontrol():
                    return False
                b = None
                u = min(1 << 20, self.boy - k)
                alt = range(k, k + u, BLOK)
                if not any(x in ozel or self._bit(self.bos, x) for x in alt):
                    b = self.oku(k, u)
                else:
                    b = b"".join(self.blok_oku(n, x, n) for x in alt)[:u]
                if b.count(0) == len(b):
                    h.seek(u, 1)
                else:
                    h.write(b)
            h.truncate(self.boy)
        return True

    def kapat(self):
        self.f.close()


def yer_var_mi(klasor, n):
    return shutil.disk_usage(klasor).free > n + (2 << 30)


def adlandir(yol):
    return os.path.join(os.path.dirname(yol) or ".", "golge")
