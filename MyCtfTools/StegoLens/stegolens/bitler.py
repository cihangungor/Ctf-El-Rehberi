"""Alt bitlere (LSB) gizlenmiş veri: resim pikselleri ve ses örnekleri için ortak arama."""
import base64
import re
import zlib

import numpy as np

from . import yapi

OKUNUR = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{8,}")
UZUN = re.compile(rb"[\x20-\x7e]{22,}")
KISA = re.compile(rb"([\x20-\x7e]{4,})\0{6,}")
ARALIK = (0, 1, 2, 4, 8)
IMZALI = {b"OPENSTEGO": "OpenStego ile gizlenmiş. Çözmek için: openstego extract -sf RESIM (parola gerekebilir)", b"stegv3": "stegpy ile gizlenmiş. Çözmek için: stegpy RESIM (parola isterse -p ekle)"}


class Arayici:
    """Çıkarılan baytlarda flag başlangıcı, okunur yazı veya dosya başlığı arar."""

    def __init__(self, bicim):
        self.desenler = []
        for ip in bicim.ipler:
            self.desenler += [ip, ip[::-1], ip.hex().encode(), ip.hex().upper().encode()]
            for h in range(3):
                g = base64.b64encode(b"\0" * h + ip)[(h * 8 + 5) // 6:(h + len(ip)) * 8 // 6]
                if len(g) >= 6:
                    self.desenler.append(g)
        self.desenler = [d for d in dict.fromkeys(self.desenler) if len(d) >= 4]
        self.duz = [d for d in bicim.ipler if len(d) >= 5] or bicim.ipler

    def bak(self, v, ayrintili=True):
        """[(tür, içerik)]: tür 'metin', 'dosya'"""
        c = []
        for a in ARALIK:
            t = yapi.tur(v[a:a + 600])
            if t == "bmp" and not (54 < int.from_bytes(v[a + 2:a + 6], "little") <= len(v) + 4096 and v[a + 6:a + 10] == b"\0" * 4):
                continue
            if t and t not in ("ico", "mp3", "ppm", "mid", "au") and not (a and t == "jpg"):
                d = v[a:]
                b = yapi.bitis(d, t)
                if t == "jpg" and (b is None or yapi.jpg_bitis(d)[0] is None) or t == "gz" and d[3] > 31 or t == "bz2" and d[4:10] != b"1AY&SY":
                    continue
                c.append(("dosya", d[:b] if b else d))
                break
        if not c:
            for a in ARALIK:
                if v[a:a + 1] == b"\x78" and v[a + 1:a + 2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
                    try:
                        z = zlib.decompressobj()
                        x = z.decompress(v[a:], 100_000_000)
                    except zlib.error:
                        continue
                    if len(x) >= 8 and z.eof:
                        c.append(("dosya", x))
                        break
        for k in IMZALI:
            if v[:60].find(k) >= 0:
                c.append(("imza", k))
        m = OKUNUR.search(v[:40])
        if m:
            m = OKUNUR.match(v, m.start())
        if m and (m.start() == 0 and len(m.group(0)) >= 9 or len(m.group(0)) >= 11) and len(set(m.group(0))) >= 5:
            c.append(("metin", m.group(0)))
        else:
            m = KISA.match(v[:400]) if ayrintili else None  # kısa yazı, ardından sıfırlar
            if m and len(set(m.group(1))) >= 3:
                c.append(("metin", m.group(1)))
        for d in self.desenler if ayrintili else self.duz:
            k = v.find(d)
            if k >= 0:
                a = k
                while a > 0 and k - a < 200 and 32 <= v[a - 1] < 127:
                    a -= 1
                b = k
                while b < len(v) and b - k < 3000 and (32 <= v[b] < 127 or v[b] >= 0xC3 or v[b] in b"\n\r\t"):
                    b += 1
                c.append(("metin", v[a:b]))
        if ayrintili:
            for m in UZUN.finditer(v[:200_000]):
                if len(set(m.group(0))) >= 7:
                    c.append(("metin", m.group(0)))
                    if len(c) > 12:
                        break
        return c


def paketle(bit, msb=True):
    return np.packbits(bit, bitorder="big" if msb else "little").tobytes()


def bit_dizisi(d, b, cok=1, ters=False):
    """d: uint8/uint16 dizi. b numaralı bit; cok>1 ise alttaki cok bit (yüksekten alçağa)."""
    if cok == 1:
        return (d >> b & 1).astype(np.uint8)
    return np.stack([(d >> k & 1).astype(np.uint8) for k in (range(cok) if ters else range(cok - 1, -1, -1))], -1).reshape(-1)


def kaydir_ara(ara, bit, sinir=1_600_000):
    """Veri bayt sınırından başlamıyor olabilir: 1-7 bit kaydırıp yalnızca flag başlangıcını arar."""
    b = bit[:sinir]
    for k in range(1, 8):
        for msb in (True, False):
            v = paketle(b[k:], msb)
            for t, x in ara.bak(v, False):
                if t == "metin" and any(d in x for d in ara.duz):
                    yield k, msb, x
