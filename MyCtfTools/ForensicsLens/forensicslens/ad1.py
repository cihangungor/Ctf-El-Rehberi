"""FTK Imager'ın AD1 (mantıksal imaj) dosyasını okur: klasör ağacı, dosya içerikleri, saatler, hash'ler."""
import datetime as dt
import hashlib
import os
import re
import struct
import zlib

from .imaj import Bolum, Dosya, ImajHatasi

BAS = 512                                               # her parçanın başındaki başlık


def parcalar(yol):
    """x.ad1 → [x.ad1, x.ad2, ...]"""
    m = re.fullmatch(r"(.*\.[aA][dD])1", yol)
    c, n = [yol], 2
    while m and os.path.exists(f"{m.group(1)}{n}"):
        c.append(f"{m.group(1)}{n}")
        n += 1
    return c


class Oge:
    __slots__ = ("yol", "klasor", "boy", "veri", "bilgi", "silik", "akis")


class Ad1:
    def __init__(self, yol):
        with open(yol, "rb") as f:
            b = f.read(4096)
        if b[:7] == b"ADCRYPT":
            raise ImajHatasi("bu AD1 parolayla şifrelenmiş")
        if b[:15] != b"ADSEGMENTEDFILE" or b[512:526] != b"ADLOGICALIMAGE":
            raise ImajHatasi("AD1 başlığı bozuk")
        say = struct.unpack("<I", b[28:32])[0]
        self.p = parcalar(yol)
        self.eksik = max(0, say - len(self.p)) if say < 10_000 else 0
        self.f = [open(y, "rb") for y in self.p]
        self.n = [os.path.getsize(y) - BAS for y in self.p]
        self.surum, _, self.oruntu, _, ilk, uz = struct.unpack("<IIIQQI", b[528:560])
        k = 604 if self.surum >= 4 else 560
        self.kaynak = b[k:k + uz].decode("utf-8", "replace")
        self.ilk = ilk

    def kapat(self):
        for f in self.f:
            f.close()

    def oku(self, k, n):
        c = []
        for f, uz in zip(self.f, self.n):
            if n <= 0:
                break
            if k < uz:
                f.seek(BAS + k)
                b = f.read(min(n, uz - k))
                c.append(b)
                n -= len(b)
                k = 0
            else:
                k -= uz
        return b"".join(c)

    def ogeler(self):
        """Bütün dosya ve klasörler (üretici)"""
        yigin, gor = [(self.ilk, "")], set()
        while yigin:
            k, on = yigin.pop()
            while k and k not in gor and len(gor) < 3_000_000:
                gor.add(k)
                b = self.oku(k, 48)
                if len(b) < 48:
                    break
                sonraki, alt, meta, veri, boy, tur, uz = struct.unpack("<QQQQQII", b)
                if uz > 8192:
                    break
                ad = self.oku(k + 48, uz).decode("utf-8", "replace").replace("/", "_")
                o = Oge()
                o.bilgi = self.ust(meta)
                o.akis = ad if o.bilgi.get((2, 2)) == b"D" else ""      # gizli veri akışı (ADS)
                o.yol = f"{on}{':' if o.akis else '/'}{ad}" if on else ad
                o.silik = tur == 2
                o.boy, o.veri = boy, veri
                o.klasor = tur == 5 or bool(alt) and not boy
                yield o
                if alt:
                    yigin.append((sonraki, on))
                    k, on = alt, o.yol
                else:
                    k = sonraki

    def ust(self, k):
        c = {}
        for _ in range(200):
            if not k:
                break
            b = self.oku(k, 20)
            if len(b) < 20:
                break
            sonraki, kat, anahtar, uz = struct.unpack("<QIII", b)
            c[(kat, anahtar)] = self.oku(k + 20, min(uz, 4096))
            k = sonraki
        return c

    def icerik(self, o):
        """Dosyanın içeriği, parça parça (üretici)"""
        if not o.boy or not o.veri:
            return
        n = struct.unpack("<Q", self.oku(o.veri, 8))[0]
        if n > 100_000_000:
            return
        t = self.oku(o.veri + 8, 8 * (n + 1))
        t = struct.unpack(f"<{len(t) // 8}Q", t[:len(t) // 8 * 8])
        for a, b in zip(t, t[1:]):
            z = self.oku(a, min(b - a, 1 << 24)) if b > a else b""
            try:
                yield zlib.decompress(z)
            except zlib.error:
                yield b"\0" * self.oruntu


def _saat(b):
    m = re.match(rb"(\d{8}T\d{6})", b or b"")
    try:
        return int((dt.datetime.strptime(m.group(1).decode(), "%Y%m%dT%H%M%S") - dt.datetime(1970, 1, 1)).total_seconds()) if m else 0
    except ValueError:
        return 0


def ac(yol, hedef, kontrol=lambda: True):
    """Bütün dosyaları tek ham dosyaya dizer. (Bolum, {dosya no: (konum, boy)}, bilgi satırları, notlar)"""
    a = Ad1(yol)
    b, yer, notlar, k, tut, bozuk = Bolum(0, 0, "AD1 (FTK mantıksal imajı)", "AD1"), {}, [], 0, 0, []
    b.no = 1
    if a.eksik:
        notlar.append(f"AD1'in {a.eksik} parçası eksik (.ad2, .ad3...). Hepsini aynı klasöre koy")
    try:
        with open(hedef, "wb") as h:
            for n, o in enumerate(a.ogeler()):
                y = o.yol.replace("\\", "/")
                m = re.search(r"\[root\]/?", y)
                y = y[m.end():] if m else re.sub(r"^(?:[A-Za-z]:/?)", "", y)
                if not y:
                    continue
                d = Dosya(y, str(n), o.boy, tuple(_saat(o.bilgi.get((5, x))) for x in (7, 8, 0, 9)), b)
                d.klasor, d.silik = o.klasor, o.silik
                d.akis = o.akis or (d.ad.split(":", 1)[1] if ":" in d.ad and not d.klasor else "")
                b.dosyalar.append(d)
                if d.klasor or not o.boy or not kontrol():
                    continue
                bas, x = k, hashlib.md5()
                for p in a.icerik(o):
                    x.update(p)
                    if p.count(0) == len(p):
                        h.seek(len(p), 1)
                    else:
                        h.write(p)
                    k += len(p)
                yer[d.no] = (bas, k - bas)
                asil = o.bilgi.get((1, 0x5001), b"").decode("latin-1").lower()
                if asil:
                    tut += x.hexdigest() == asil
                    if x.hexdigest() != asil:
                        bozuk.append(d.yol)
                e = -k % 512
                h.seek(e, 1)
                k += e
            h.truncate(k)
    finally:
        a.kapat()
    b.boy = k
    if bozuk:
        notlar.append(f"AD1'deki {len(bozuk)} dosyanın hash'i tutmuyor (bozuk veya eksik): {', '.join(bozuk[:3])}")
    return b, yer, [f"AD1 sürümü {a.surum}, {len(a.p)} parça, kaynak: {a.kaynak}"] + ([f"AD1 içindeki hash'ler: {tut} dosya doğru"] if tut else []), notlar
