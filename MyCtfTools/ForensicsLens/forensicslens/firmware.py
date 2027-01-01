"""Cihaz yazılımı (firmware) ve flash yongası dökümü: NAND sayfa artıkları, UBI, UBIFS, JFFS2, SquashFS, ESP32.

Bağlamadan, kök yetkisi istemeden dosyaları çıkarır. UBIFS ve JFFS2'de silinen veya üzerine yazılan dosyaların eski hâli de
yongada durur: bütün kayıtlar sürüm numarasına göre okunur.
"""
import math
import os
import re
import struct
import zlib

from stegolens.araclar import calistir, var

DUZEN = [(2048, 64), (512, 16), (4096, 224), (4096, 128), (4096, 256), (4096, 218), (4096, 232), (2048, 128), (2048, 112), (8192, 448), (8192, 640), (8192, 744), (16384, 1280)]
IMZA = re.compile(rb"UBI#\x01|hsqs|sqsh|\x31\x18\x10\x06|\x85\x19[\x01\x02]\xe0|\x19\x85\xe0[\x01\x02]|\xaa\x50[\0\x01]")
BOLUM = "CİHAZ YAZILIMI (firmware)"


# ==================== NAND: sayfa sonlarındaki yedek baytlar ====================
def _ayikla(v, bas, sayfa, yedek, dilim):
    """Her sayfanın sonundaki (dilim varsa her 512 baytın arkasındaki) yedek baytları at"""
    c, n = bytearray(), sayfa + yedek
    if dilim:
        k = sayfa // 512
        for p in range(bas, len(v) - n + 1, n):
            for j in range(k):
                c += v[p + j * (512 + dilim):p + j * (512 + dilim) + 512]
        return bytes(c)
    return b"".join([v[p:p + sayfa] for p in range(bas, len(v) - n + 1, n)])


def _ubi_say(v):
    """Silme bloğu başlarında duran geçerli UBI başlıkları"""
    yer = [m.start() for m in re.finditer(rb"UBI#\x01\0\0\0", v)]
    return sum(zlib.crc32(v[k:k + 60]) ^ 0xFFFFFFFF == struct.unpack_from(">I", v, k + 60)[0] for k in yer if k + 64 <= len(v)), yer


def _deger(v):
    """Ayıklanmış veri ne kadar düzgün: UBI, JFFS2 ve SquashFS başlıkları"""
    p = 0
    yer = [m.start() for m in re.finditer(rb"UBI#\x01\0\0\0", v[:64 << 20])]
    p += 3 * sum(k % 2048 == 0 for k in yer)
    for m in list(re.finditer(rb"\x85\x19[\x01-\x0c][\xe0\x20]|\x19\x85[\xe0\x20][\x01-\x0c]", v[:16 << 20]))[:4000]:
        k = m.start()
        if k % 4 == 0 and len(v) >= k + 12:
            p += _jffs_crc(v, k, "<" if v[k] == 0x85 else ">")
    say = 0
    for m in re.finditer(rb"\x31\x18\x10\x06", v[:32 << 20]):    # sayfa sınırını aşan uzun kayıtların özeti (CRC) tutuyor mu?
        k = m.start()
        if k + 24 <= len(v):
            crc, _, boy = struct.unpack_from("<IQI", v, k + 4)
            if 600 < boy < 200_000 and k + boy <= len(v):
                say += 1
                p += 4 * (zlib.crc32(v[k + 8:k + boy]) ^ 0xFFFFFFFF == crc)
                if say > 400:
                    break
    say = 0
    for m in re.finditer(rb"\x85\x19\x02\xe0|\x19\x85\xe0\x02", v[:32 << 20]):
        k = m.start()
        u = "<" if v[k] == 0x85 else ">"
        if k + 68 <= len(v):
            sik, = struct.unpack_from(u + "I", v, k + 48)
            if 400 < sik < 70_000:
                say += 1
                p += 4 * (_jcrc(v[k + 68:k + 68 + sik]) == struct.unpack_from(u + "I", v, k + 60)[0])
                if say > 400:
                    break
    for m in re.finditer(rb"hsqs|sqsh", v):
        p += 20 if _sqfs_boy(v, m.start()) and _sqfs_duzgun(v, m.start()) else 0
    return p


def nand(v):
    """(ayıklanmış veri, açıklama) veya None"""
    n = len(v)
    if n < 16_000:
        return None
    ham = _deger(v)
    _, yer = _ubi_say(v[:200 << 20])
    fark = 0
    for a, b in zip(yer, yer[1:]):
        fark = math.gcd(fark, b - a)
    aday = []
    for sayfa, yedek in DUZEN:
        b = sayfa + yedek
        baslar = {yer[0] % fark} if yer and fark and fark % b == 0 else {0} | ({n % b} if 0 < n % b < 4096 and n % b != 0 else set())
        if yer and fark and fark % b:
            continue
        for bas in baslar:
            if (n - bas) // b < 32:
                continue
            for dilim in (0, yedek // (sayfa // 512)) if yedek % (sayfa // 512) == 0 or yedek > sayfa // 512 * 16 else (0,):
                for dl in {dilim, 16 if dilim > 16 else dilim}:
                    aday.append((bas, sayfa, yedek, dl))
    en = (ham + 2, None)
    for bas, sayfa, yedek, dilim in aday:
        w = _ayikla(v[:bas + (sayfa + yedek) * (6000 if n > 40 << 20 else 10 ** 9)], bas, sayfa, yedek, dilim)
        p = _deger(w)
        s = [v[q + sayfa:q + sayfa + yedek] for q in range(bas, min(len(v), bas + (sayfa + yedek) * 3000) - sayfa - yedek + 1, sayfa + yedek)]
        s = [(x[:2] if not dilim else x[yedek - 2:]) == b"\xff\xff" for x in s if x.count(255) != len(x)]
        if p and len(s) > 20 and sum(s) > len(s) * 0.95:                  # yedek alan her sayfada FF FF ile başlar (bozuk blok işareti)
            p *= 1.3
        if p > en[0] * 1.15:
            en = (p, (bas, sayfa, yedek, dilim))
    if en[1] is None:
        return None
    bas, sayfa, yedek, dilim = en[1]
    return _ayikla(v, bas, sayfa, yedek, dilim), f"NAND dökümü: {sayfa} baytlık sayfalar arasındaki {yedek} baytlık yedek alanı at" + (f" (her 512 baytın arkasında {dilim} bayt)" if dilim else "") + (f", baştaki {bas} baytı atla" if bas else "")


# ==================== UBI ====================
def ubi(v):
    """{bölüm adı: içerik}"""
    _, yer = _ubi_say(v)
    yer = [k for k in yer if k % 512 == 0]
    if not yer:
        return {}
    blok = 0
    for a, b in zip(yer, yer[1:]):
        blok = math.gcd(blok, b - a)
    blok = blok or len(v) - yer[0]
    c, ad, hiza = {}, {}, {}
    for k in yer:
        vid, veri = struct.unpack_from(">II", v, k + 16)
        h = k + vid
        if v[h:h + 4] != b"UBI!" or not 0 < veri < blok:
            continue
        no, sira = struct.unpack_from(">II", v, h + 8)
        boy, = struct.unpack_from(">I", v, h + 20)
        tur = v[h + 5]
        sq, = struct.unpack_from(">Q", v, h + 40)
        d = v[k + veri:k + blok]
        if no == 0x7FFFEFFF:
            for j in range(0, min(len(d) - 171, 172 * 128), 172):
                u, = struct.unpack_from(">H", d, j + 14)
                if 0 < u < 128 and struct.unpack_from(">I", d, j)[0]:
                    ad[j // 172] = d[j + 16:j + 16 + u].decode("utf-8", "replace")
            continue
        if no > 0x7FFFFFFF - 4096:
            continue
        x = c.setdefault(no, {})
        if sira not in x or x[sira][0] < sq:
            x[sira] = (sq, d[:boy] if tur == 2 and boy else d)
        hiza[no] = blok - veri
    r = {}
    for no, x in sorted(c.items()):
        bos = b"\xff" * hiza[no]
        r[ad.get(no, f"bolum{no}")] = b"".join(x[i][1] if i in x else bos for i in range(max(x) + 1)) if max(x) < 200_000 else b""
    return r


# ==================== LZO ====================
def lzo(v, boy):
    """LZO1X açıcı"""
    try:
        import lzo as _l
        return _l.decompress(v, False, boy)
    except ImportError:
        pass
    c, k, n = bytearray(), 0, len(v)

    def uzun(t, taban):
        nonlocal k
        if t:
            return t
        while v[k] == 0:
            t += 255
            k += 1
        t += v[k] + taban
        k += 1
        return t

    def kopya(uzak, u):
        b = len(c) - uzak
        if b < 0:
            raise ValueError("lzo")
        for j in range(u):
            c.append(c[b + j])
    durum = 0
    if v[0] > 17:
        t = v[0] - 17
        k = 1
        c += v[k:k + t]
        k += t
        durum = min(t, 4)
    while k < n:
        t = v[k]
        k += 1
        if t < 16:
            if durum == 0:
                t = uzun(t, 15) + 3
                c += v[k:k + t]
                k += t
                durum = 4
                continue
            uzak = (v[k] << 2) + (t >> 2) + (1 if durum < 4 else 2049)
            k += 1
            u, son = (2 if durum < 4 else 3), t & 3
        elif t < 32:
            u = uzun(t & 7, 7) + 2
            son = v[k] & 3
            uzak = ((t & 8) << 11) + (v[k] >> 2) + (v[k + 1] << 6)
            k += 2
            if uzak == 0:
                return bytes(c)
            uzak += 0x4000
        elif t < 64:
            u = uzun(t & 31, 31) + 2
            son = v[k] & 3
            uzak = (v[k] >> 2) + (v[k + 1] << 6) + 1
            k += 2
        else:
            uzak = (v[k] << 3) + ((t >> 2) & 7) + 1
            k += 1
            u, son = (t >> 5) + 1, t & 3
        kopya(uzak, u)
        c += v[k:k + son]
        k += son
        durum = son
    return bytes(c)


def zstd(v, boy):
    try:
        from compression import zstd as z
        return z.decompress(v)
    except ImportError:
        o, _, k = calistir(["zstd", "-dc"], 20, v)
        return o if k == 0 else b""


# ==================== ortak: düğümlerden dosya ağacı ====================
class Agac:
    """Ad kayıtları (sürüm, üst, ad, no) ve veri kayıtları (sürüm, konum, içerik) → dosyalar, eski sürümler dahil"""

    def __init__(self, kok):
        self.kok, self.ad, self.veri, self.boy, self.hepsi_ad = kok, {}, {}, {}, {}

    def adlandir(self, surum, ust, ad, no):
        self.hepsi_ad.setdefault((ust, ad), []).append((surum, no))

    def parca(self, no, surum, konum, d):
        self.veri.setdefault(no, []).append((surum, konum, d))

    def yollar(self):
        """{no: (yol, silinmiş mi)}"""
        canli, olu = {}, {}
        for (ust, ad), x in self.hepsi_ad.items():
            x.sort()
            for s, no in x:
                if no:
                    olu[no] = (ust, ad)
            if x[-1][1]:
                canli[x[-1][1]] = (ust, ad)

        def yol(no, der=0):
            if no == self.kok or der > 40:
                return "", False
            t = canli.get(no)
            s = t is None
            t = t or olu.get(no)
            if t is None:
                return f"kayip_{no}", True
            u, us = yol(t[0], der + 1)
            return (u + "/" if u else "") + t[1], s or us
        return {no: yol(no) for no in set(canli) | set(olu) | set(self.veri)}

    def icerik(self, no, silik=False):
        """[(içerik, eski sürüm mü)]"""
        x = sorted(self.veri.get(no, []), key=lambda p: p[0])
        boylar = self.boy.get(no, [])

        def kur(p, boy):
            b = bytearray()
            for _, k, d in p:
                if k > 300_000_000:
                    continue
                if len(b) < k + len(d):
                    b.extend(b"\0" * (k + len(d) - len(b)))
                b[k:k + len(d)] = d
            return bytes(b[:boy] if boy is not None and (boy or not silik) else b)
        son = max(boylar)[1] if boylar else None
        c = [(kur(x, son), False)] if x or son else []
        for k0 in [j for j, p in enumerate(x) if p[1] == 0][1:][:6]:      # dosyanın başı yeniden yazılmış: öncesi eski sürümdür
            s0 = x[k0][0]
            e = [b for s, b in boylar if s < s0 and b]
            c.append((kur(x[:k0], e[-1] if e else None), True))
        return [y for y in c if y[0]]


# ==================== UBIFS ====================
def ubifs(v):
    a = Agac(1)
    for m in re.finditer(rb"\x31\x18\x10\x06", v):
        k = m.start()
        if k % 8 or k + 24 > len(v):
            continue
        crc, sq, boy, tur = struct.unpack_from("<IQIB", v, k + 4)
        if not 24 <= boy <= 200_000 or k + boy > len(v) or tur > 11 or zlib.crc32(v[k + 8:k + boy]) ^ 0xFFFFFFFF != crc:
            continue
        if boy < 56:
            continue
        b = v[k:k + boy]
        no, ek = struct.unpack_from("<II", b, 24)
        if tur == 0:                                    # inode
            buy, = struct.unpack_from("<Q", b, 48)
            a.boy.setdefault(no, []).append((sq, buy))
            u, = struct.unpack_from("<I", b, 112) if len(b) >= 160 else (0,)
            if 0 < u <= 4096 and len(b) >= 160 + u and buy == u:          # kısayol (symlink) gibi küçük içerik
                a.parca(no, sq, 0, b[160:160 + u])
        elif tur == 1:                                  # veri
            buy, tip = struct.unpack_from("<IH", b, 40)
            a.parca(no, sq, (ek & 0x1FFFFFFF) * 4096, _ac(b[48:], {0: 0, 1: 1, 2: 2, 3: 3}.get(tip, 9), buy))
        elif tur == 2:                                  # ad
            hedef, = struct.unpack_from("<Q", b, 40)
            u, = struct.unpack_from("<H", b, 50)
            a.adlandir(sq, no, b[56:56 + u].decode("utf-8", "replace"), hedef & 0xFFFFFFFF)
    return a


def _ac(d, tip, boy):
    """0 düz, 1 LZO, 2 deflate (başlıksız), 3 zstd, 6 zlib, 5 rtime"""
    try:
        if tip == 0:
            return d[:boy] if boy else d
        if tip == 1:
            return lzo(d, boy)
        if tip == 2:
            return zlib.decompress(d, -15)
        if tip == 3:
            return zstd(d, boy)
        if tip == 6:
            return zlib.decompressobj().decompress(d)
        if tip == 5:
            return _rtime(d, boy)
    except (zlib.error, ValueError, IndexError, OSError):
        pass
    except Exception:                                   # lzo kitaplığının kendi hatası
        pass
    return b"\0" * min(boy, 65536)


def _rtime(d, boy):
    son, c, k = [0] * 256, bytearray(), 0
    while len(c) < boy and k + 1 < len(d):
        h, t = d[k], d[k + 1]
        k += 2
        c.append(h)
        b, son[h] = son[h], len(c)
        for j in range(t):
            c.append(c[b + j])
    return bytes(c[:boy])


# ==================== JFFS2 ====================
def _jcrc(b):
    return zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF


def _jffs_crc(v, k, u):
    return _jcrc(v[k:k + 8]) == struct.unpack_from(u + "I", v, k + 8)[0]


def jffs2(v):
    a, say = Agac(1), 0
    u = "<" if v.count(b"\x85\x19\x02\xe0") + v.count(b"\x85\x19\x01\xe0") >= v.count(b"\x19\x85\xe0\x02") + v.count(b"\x19\x85\xe0\x01") else ">"
    for m in re.finditer(rb"\x85\x19[\x01\x02][\xe0\xc0]" if u == "<" else rb"\x19\x85[\xe0\xc0][\x01\x02]", v):
        k = m.start()
        if k % 4 or k + 40 > len(v):
            continue
        tur, boy = struct.unpack_from(u + "HI", v, k + 2)
        if not 20 <= boy <= 200_000 or k + boy > len(v) or not _jffs_crc(v, k, u) and not (v[k + 3] if u == "<" else v[k + 2]) == 0xC0:
            continue
        if tur & 0xFF == 1:
            ust, sur, no = struct.unpack_from(u + "III", v, k + 12)
            n = v[k + 28]
            a.adlandir(sur, ust, v[k + 40:k + 40 + n].decode("utf-8", "replace"), no)
        else:
            no, sur = struct.unpack_from(u + "II", v, k + 12)
            buy, = struct.unpack_from(u + "I", v, k + 28)
            konum, sik, acik = struct.unpack_from(u + "III", v, k + 44)
            a.boy.setdefault(no, []).append((sur, buy))
            if acik:
                a.parca(no, sur, konum, _ac(v[k + 68:k + 68 + sik], {0: 0, 2: 5, 6: 6, 7: 1}.get(v[k + 56], 9), acik))
        say += 1
    return a if say >= 2 else None


# ==================== SquashFS ====================
def _sqfs_boy(v, k):
    u = "<" if v[k:k + 4] == b"hsqs" else ">"
    if k + 96 > len(v):
        return 0
    say, _, blok = struct.unpack_from(u + "III", v, k + 4)
    surum, = struct.unpack_from(u + "H", v, k + 28)
    boy, = struct.unpack_from(u + "Q", v, k + 40)
    return boy if surum == 4 and 0 < say < 10 ** 7 and 4096 <= blok <= 1 << 20 and 96 < boy <= len(v) - k + 4096 else 0


def _sqfs_duzgun(v, k):
    """Kimlik tablosunun adresi dosyanın içinde mi, sıkıştırılmış ilk blok açılıyor mu?"""
    d = v[k + 96:k + 96 + 200_000]
    if d[:1] == b"\x78":
        try:
            return len(zlib.decompressobj().decompress(d)) > 1000
        except zlib.error:
            return False
    return True


# ==================== ESP32 ====================
def esp(v):
    """Bölüm tablosu (0xAA50) → [(ad, tür, başlangıç, boy)]"""
    for k in (0x8000, 0x9000, 0x10000, 0):
        c = []
        while v[k:k + 2] == b"\xaa\x50" and len(c) < 96:
            t, a, bas, boy = struct.unpack_from("<BBII", v, k + 2)
            c.append((v[k + 12:k + 28].split(b"\0")[0].decode("latin-1"), t, a, bas, boy))
            k += 32
        if c and all(b < 64 << 20 and n < 64 << 20 for _, _, _, b, n in c):
            return c
    return []


def nvs(v):
    """ESP32'nin ayar deposu: {ad alanı/anahtar: değer}. Wi-Fi adı ve parolası burada durur. Silinmiş kayıtlar dahil"""
    adlar, c = {}, []
    for s in range(0, len(v) - 4095, 4096):
        if v[s:s + 4] not in (b"\xfe\xff\xff\xff", b"\xfc\xff\xff\xff", b"\xf8\xff\xff\xff"):
            continue
        durum, e = int.from_bytes(v[s + 32:s + 64], "little"), 0
        while e < 126:
            k = s + 64 + 32 * e
            al, tip, uz, parca = v[k:k + 4]
            if tip == 0xFF or uz in (0, 0xFF):
                e += 1
                continue
            if zlib.crc32(v[k:k + 4] + v[k + 8:k + 32], 0xFFFFFFFF) != struct.unpack_from("<I", v, k + 4)[0]:
                e += 1
                continue
            ad, d = v[k + 8:k + 24].split(b"\0")[0].decode("latin-1"), v[k + 24:k + 32]
            silik = durum >> (2 * e) & 3 == 0
            if tip in (0x21, 0x41, 0x42):
                n, = struct.unpack_from("<H", d, 0)
                x = v[k + 32:k + 32 + n]
                y = x.rstrip(b"\0").decode("utf-8", "replace") if tip == 0x21 else x
            elif tip == 0x48:
                y = None
            else:
                y = int.from_bytes(d[:tip & 15], "little", signed=bool(tip & 0x10))
            if al == 0 and isinstance(y, int):
                adlar[y] = ad
            elif y is not None:
                c.append((al, ad, y, silik))
            e += uz
    return [(adlar.get(al, str(al)), ad, y, s) for al, ad, y, s in c]


# ==================== motorun çağırdığı ====================
def bak(m, i):
    """Dosya cihaz yazılımıysa çıkar, True döndür"""
    v, r = i.v, m.r
    if len(v) < 16384 or "firmware" in str(i.zincir[-1:]).lower():
        return False
    ne = ""
    if not IMZA.search(v):
        return False
    x = nand(v)
    if x:
        v, ne = x
        r.ekle(BOLUM, f"{i.kisa()}: {ne}")
        m.t.cikti(os.path.basename(i.yer) + "_ayiklanmis.bin", v[:600_000_000]) if len(v) < 40_000_000 else None
    on = (ne,) if ne else ()
    oldu = False
    u = ubi(v)
    for ad, d in u.items():
        r.ekle(BOLUM, f"{i.kisa()}: UBI bölümü '{ad}', {len(d)} bayt")
        oldu |= _dosya_sistemi(m, i, d, on + (f"UBI bölümü: {ad}",), ad)
    if not u:
        oldu |= _dosya_sistemi(m, i, v, on, "")
    t = esp(v)
    if t and len(t) > 1:
        oldu = True
        r.ekle(BOLUM, f"{i.kisa()}: ESP32 bölüm tablosu: " + ", ".join(f"{a} (0x{b:x}, {n >> 10} KB)" for a, _, _, b, n in t))
        for a, tur, alt, b, n in t:
            d = v[b:b + n]
            if tur == 1 and alt == 2:
                for al, ad, y, silik in nvs(d):
                    s = y if isinstance(y, (str, int)) else (y.rstrip(b"\0").decode("utf-8", "replace") if all(32 <= q < 127 or q == 0 for q in y) else y.hex()[:200])
                    r.ekle(BOLUM, f"ESP32 ayarı (NVS): {al}/{ad} = {s}" + ("   (silinmiş)" if silik else ""))
                    if isinstance(y, bytes) and len(y) > 3 or isinstance(y, str) and len(y) > 2:
                        m.t.metin(y, f"{i.kisa()} ▸ NVS {al}/{ad}", on + ("ESP32 ayar deposunu (NVS) oku",))
                    if "pass" in ad.lower() or "psk" in ad.lower():
                        r.parola(str(s))
    return oldu


def _dosya_sistemi(m, i, v, islem, bolum):
    oldu = False
    for k in [x.start() for x in re.finditer(rb"hsqs|sqsh", v)][:12]:
        n = _sqfs_boy(v, k)
        if n:
            oldu |= _squash(m, i, v[k:k + n + 4096], islem, k)
    if v.count(b"\x31\x18\x10\x06") > 4:
        a = ubifs(v)
        if a.hepsi_ad:
            _agac(m, i, a, islem + ("UBIFS dosyalarını çıkar",), "UBIFS", bolum)
            oldu = True
    if v.count(b"\x85\x19\x02\xe0") + v.count(b"\x19\x85\xe0\x02") > 1:
        a = jffs2(v)
        if a and a.hepsi_ad:
            _agac(m, i, a, islem + ("JFFS2 dosyalarını çıkar",), "JFFS2", bolum)
            oldu = True
    return oldu


def _squash(m, i, v, islem, k):
    if not var("unsquashfs"):
        m.t.eksik.setdefault("squashfs-tools", "SquashFS içindeki dosyaları çıkarma") if hasattr(m.t, "eksik") else None
        m.not_al(f"{i.kisa()}: bayt {k} (0x{k:x}) adresinde SquashFS dosya sistemi var, açmak için: sudo apt install -y squashfs-tools")
        return False
    d = m.gecici.klasor()
    y = m.gecici.yaz(v, ".sqfs")
    calistir(["unsquashfs", "-no-xattrs", "-ignore-errors", "-no-progress", "-d", os.path.join(d, "kok"), y], 120)
    c, s = [], os.path.join(d, "kok")
    for kok, _, ds in os.walk(s):
        for a in ds:
            p = os.path.join(kok, a)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                n = os.path.getsize(p)
                with open(p, "rb") as f:
                    c.append((os.path.relpath(p, s), False, n, f.read(50_000_000)))
            except OSError:
                pass
    if not c:
        m.not_al(f"{i.kisa()}: bayt {k} (0x{k:x}) adresindeki SquashFS açılamadı, üreticiye özel sıkıştırma olabilir. Dene: binwalk -e, sasquatch")
        return False
    _ver(m, i, c, islem + (f"SquashFS dosyalarını çıkar (bayt {k})",), "SquashFS", "")
    return True


def _agac(m, i, a, islem, tur, bolum):
    c = []
    for no, (yol, silik) in a.yollar().items():
        for d, eski in a.icerik(no, silik):
            c.append((yol, silik or eski, len(d), d))
    _ver(m, i, c, islem, tur, bolum)


def _ver(m, i, c, islem, tur, bolum):
    from . import disk, imaj
    r, b = m.r, imaj.Bolum(0, 0, tur)
    c.sort(key=lambda x: x[0])
    sil = [x for x in c if x[1]]
    r.ekle(BOLUM, f"{i.kisa()}: {tur}" + (f" ({bolum})" if bolum else "") + f", {len(c) - len(sil)} dosya" + (f", {len(sil)} silinmiş dosya veya eski sürüm" if sil else ""))
    m.durum(f"{i.kisa()}: {tur} dosya sisteminden {len(c)} dosya çıktı")
    m.t.cikti(f"firmware_{tur}_{bolum or 'dosyalar'}.csv".replace("/", "_"), "durum;yol;boy\n" + "\n".join(f"{'SİLİNMİŞ/ESKİ' if s else 'var'};{y};{n}" for y, s, n, _ in c))
    m.metin("\n".join(y for y, *_ in c)[:2_000_000], m.sanal(i.kisa()), "Cihaz yazılımındaki dosya adları", sozcuk=len(c) < 500)
    im = disk.Imaj(m, i.yer, tur)
    im.b = [b]
    al = []
    for y, s, n, d in c:
        f = imaj.Dosya("/" + y, "0", n, (0, 0, 0, 0), b)
        f.silik = s
        if s:
            r.ekle("SİLİNEN DOSYALAR", f"{y}   {n} bayt ({tur})")
        p = im.puan(f)
        iz = next((u for q, u in disk.IZ if q.search(f.yol)), None)
        if re.search(r"(?i)^(?:etc|www|web|home|root|opt|data|mnt|config|var|usr/local|app|user)/", y):
            p += 3
        if re.search(r"(?i)\.(?:so(?:\.[\d.]+)?|ko|o|a)$|^lib/|busybox$|locale|/man/", y):
            p -= 8
        if len(c) <= 400:
            p += 4
        al.append((p, iz, f, d))
    al.sort(key=lambda x: (-x[0], x[2].yol))
    for p, iz, f, d in al[:3000 if m.derin else 800]:
        if p < 0 or not d.strip(b"\0") or m.oran() > 0.85:
            continue
        yer = f"{f.yol}" + (" (silinmiş veya eski sürüm)" if f.silik else "")
        if iz is not None:
            m.iz(d, f.yol, yer, i.yer)
        m.gorulen.discard((len(d), hash(d)))
        j = m._is(d, f.yol, yer, i.yer, " → ".join(islem + (yer,)))
        if m.disk_say < 1500:
            m.disk_say += 1
            j.yol = m.t.yaz(os.path.join("cikan_dosyalar", "silinen_dosyalar" if f.silik else "firmware", *[x for x in os.path.dirname(f.yol).split("/") if x not in ("", ".", "..")][:12], os.path.basename(f.yol)), d)
        m.ekle(j)
