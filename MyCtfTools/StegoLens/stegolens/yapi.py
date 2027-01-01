"""Dosya yapısı: tür tanıma, bozuk dosyayı onarma, sonuna veya içine eklenmiş dosyaları bulma."""
import bz2
import lzma
import re
import struct
import zlib

import numpy as np

TURLER = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
          (b"\x1f\x8b\x08", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"), (b"II*\x00", "tiff"), (b"MM\x00*", "tiff"), (b"fLaC", "flac"), (b"OggS", "ogg"), (b"ID3", "mp3"), (b"\xff\xfb", "mp3"), (b"\xff\xf3", "mp3"), (b"\xff\xf2", "mp3"),
          (b"\x1a\x45\xdf\xa3", "mkv"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"SQLite format 3\x00", "sqlite"), (b"\x7fELF", "elf"), (b"MZ\x90", "exe"), (b".snd", "au"), (b"MThd", "mid"), (b"FLV\x01", "flv"),
          (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\xa1\xb2\xc3\xd4", "pcap"), (b"\x4d\x3c\xb2\xa1", "pcap"), (b"\xa1\xb2\x3c\x4d", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng"), (b"8BPS", "psd"), (b"\x00\x00\x01\x00", "ico")]
RESIM = {"png", "jpg", "gif", "bmp", "tiff", "webp", "ico", "ppm", "psd"}
SES = {"wav", "mp3", "flac", "ogg", "au", "m4a"}
VIDEO = {"mp4", "mkv", "avi", "flv"}
ARSIV = {"zip", "7z", "rar", "gz", "bz2", "xz", "lzma", "tar", "docx", "xlsx", "pptx", "jar", "odt", "epub"}
UZANTI = {"exe": "exe", "ole": "doc"}


def tur(v):
    """Dosyanın gerçek türü (uzantıya bakmaz)."""
    if v[:4] == b"RIFF" and len(v) > 12:
        return {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}.get(v[8:12])
    if v[4:8] == b"ftyp":
        return "m4a" if v[8:11] == b"M4A" else "webp" if v[8:12] in (b"heic", b"avif") else "mp4"
    if v[:2] == b"BM" and len(v) > 54 and struct.unpack("<I", v[14:18])[0] in (12, 40, 52, 56, 108, 124):
        return "bmp"
    if v[:2] in (b"P1", b"P2", b"P3", b"P4", b"P5", b"P6") and v[2:3] in b" \n\t\r#" and len(v) > 8 and re.match(rb"P\d\s+(?:#.*\s+)*\d+\s+\d+\s", v[:300]):
        return "ppm"
    if v[257:262] == b"ustar":
        return "tar"
    if v[:3] == b"\x5d\0\0" and len(v) > 20 and v[4:5] == b"\0" and v[3] in (0, 1, 2, 4, 8, 16, 32, 64, 128) and v[13] == 0 and (v[5:13] == b"\xff" * 8 or v[9:13] == b"\0" * 4):
        return "lzma"
    for i, ad in TURLER:
        if v.startswith(i):
            if ad == "zip":
                return ofis(v)
            if ad == "bz2" and v[4:10] != b"1AY&SY" or ad == "ico" and not (len(v) > 22 and 0 < v[4] < 30 and v[5] == 0 and v[9:10] == b"\0"):
                return None
            return ad
    return None


def ofis(v):
    b = v[:4000] + v[-20000:]
    for i, ad in ((b"word/", "docx"), (b"xl/", "xlsx"), (b"ppt/", "pptx"), (b"AndroidManifest.xml", "apk"), (b"mimetypeapplication/vnd.oasis", "odt")):
        if i in b:
            return ad
    return "zip"


# ==================== PNG ====================

PARCALAR = [b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs", b"bKGD", b"tIME", b"iCCP", b"eXIf", b"sBIT", b"hIST", b"sPLT", b"acTL", b"fcTL", b"fdAT", b"oFFs", b"caNv", b"vpAg", b"orNT", b"iDOT", b"cICP"]


def png_parcalari(v):
    """[(tür, içerik, CRC doğru mu, konum)] ve bittiği yer."""
    c, k = [], 8
    while k + 12 <= len(v):
        n = struct.unpack(">I", v[k:k + 4])[0]
        t = v[k + 4:k + 8]
        if n > len(v) - k - 12:
            if t == b"IDAT" or c and c[-1][0] == b"IDAT":
                c.append((b"IDAT", v[k + 8:], False, k))
                return c, len(v)
            break
        d = v[k + 8:k + 8 + n]
        c.append((t, d, zlib.crc32(t + d) == struct.unpack(">I", v[k + 8 + n:k + 12 + n])[0], k))
        k += 12 + n
        if t.upper() == b"IEND":
            break
    return c, k


def png_yaz(parcalar):
    return b"\x89PNG\r\n\x1a\n" + b"".join(struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d)) for t, d in parcalar)


def _png_satir(w, h):
    """IHDR'den bir satırın bayt sayısı."""
    bit, renk = h[8], h[9]
    return 1 + (w * bit * {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(renk, 3) + 7) // 8


def png_incele(v):
    """(onarılmış resimler [(işlem, png)], metinler [(işlem, metin)], sonundaki fazlalık, konumu)"""
    p, son = png_parcalari(v)
    onar, metin = [], []
    if v[son:son + 2] == b"\0\0" and v[son + 3:son + 6] == b"\xed\xcd\x01":
        metin.append(("not", b"Camouflage program\xc4\xb1yla gizlenmi\xc5\x9f olabilir (dosyan\xc4\xb1n sonundaki veri)"))
    if not p:
        return onar, metin, b"", 0
    # adı bozulmuş parçalar (IHDX, idat): CRC hangi ada uyuyor?
    yeni, bozuk = [], False
    for t, d, iyi, k in p:
        if not iyi and t not in PARCALAR:
            crc = struct.unpack(">I", v[k + 8 + len(d):k + 12 + len(d)].rjust(4, b"\0"))[0]
            ad = next((a for a in PARCALAR if zlib.crc32(a + d) == crc), None) or next((a for a in PARCALAR if a.upper() == t.upper()), None) or (b"IHDR" if k == 8 and len(d) == 13 else None)
            if ad:
                t, bozuk = ad, True
        elif t not in PARCALAR and t.upper() in (b"IDAT", b"IHDR", b"IEND", b"PLTE") and t not in (b"IDAT",):
            t, bozuk = t.upper(), True
        yeni.append((t, d))
    ihdr = next((d for t, d in yeni if t == b"IHDR" and len(d) == 13), None)
    idat = b"".join(d for t, d in yeni if t == b"IDAT")
    if bozuk and ihdr and idat:
        onar.append(("PNG'nin bozuk parça adlarını düzelt", png_yaz(yeni)))
    if ihdr and idat:
        try:
            z = zlib.decompressobj()
            ham = z.decompress(idat, 400_000_000)
            artik = z.unused_data
        except zlib.error:
            ham, artik = b"", b""
        w, h = struct.unpack(">II", ihdr[:8])
        if ham and ihdr[12] == 0 and not (w and h):         # boyutlar silinmiş
            crc_yer = next((v[k + 21:k + 25] for t, d, _, k in p if d == ihdr), b"")
            en = _png_boyut(ham, ihdr, int.from_bytes(crc_yer, "big"), w)
            if en:
                onar.append((f"PNG'nin silinmiş boyutunu geri getir ({en[0]}x{en[1]})", png_yaz([(t, struct.pack(">II", *en) + ihdr[8:] if t == b"IHDR" else d) for t, d in yeni])))
        elif ham and ihdr[12] == 0 and 0 < w < 100_000:
            satir = _png_satir(w, ihdr)
            dogru = len(ham) // satir
            crc_iyi = next((i for t, d, i, _ in p if d == ihdr), True)
            en = None
            if not crc_iyi:                             # genişlik mi yükseklik mi değiştirilmiş? CRC söyler
                crc = struct.unpack(">I", v[p[0][3] + 21:p[0][3] + 25])[0]
                for x in itertools_genislik(w):
                    y = len(ham) // _png_satir(x, ihdr)
                    if 0 < y < 100_000 and zlib.crc32(b"IHDR" + struct.pack(">II", x, y) + ihdr[8:]) == crc:
                        en = (x, y)
                        break
            if en is None and dogru > h + 1:
                en = (w, dogru)
            if en and en != (w, h):
                b = struct.pack(">II", *en) + ihdr[8:]
                onar.append((f"PNG'nin gerçek boyutunu geri getir ({w}x{h} yazıyordu, doğrusu {en[0]}x{en[1]})", png_yaz([(t, b if t == b"IHDR" else d) for t, d in yeni if t != b"IDAT" or d])))
            fazla = ham[satir * h:] if ihdr[9] in (0, 2, 3, 4, 6) else b""
            if 4 <= len(fazla) and len(fazla) < satir * 2 and fazla.strip(b"\0"):
                metin.append(("PNG'nin piksellerinden sonra gelen fazladan veri", fazla))
            # her satırın başındaki filtre numarası da veri saklayabilir
            f = ham[::satir][:min(h, dogru)]
            if len(set(f)) == 2 and len(f) >= 40:
                a = sorted(set(f))
                metin.append(("PNG satır filtrelerini oku", "".join("01"[a.index(x)] for x in f).encode()))
        if len(artik) > 8:
            metin.append(("PNG'nin sıkıştırılmış verisinin sonundaki fazlalık", artik))
    for t, d in yeni:
        ad = t.decode("latin-1")
        if t == b"tEXt":
            metin.append((f"PNG {ad} parçası", d.replace(b"\0", b": ", 1)))
        elif t == b"zTXt" and b"\0" in d:
            a, b = d.split(b"\0", 1)
            try:
                metin.append((f"PNG {ad} parçası", a + b": " + zlib.decompress(b[1:])))
            except zlib.error:
                metin.append((f"PNG {ad} parçası", d))
        elif t == b"iTXt" and d.count(b"\0") >= 3:
            a, b = d.split(b"\0", 1)
            s = b[2:].split(b"\0", 2)[-1]
            if b[:1] == b"\1":
                try:
                    s = zlib.decompress(s)
                except zlib.error:
                    pass
            metin.append((f"PNG {ad} parçası", a + b": " + s))
        elif t not in PARCALAR and d:
            metin.append((f"PNG'deki özel {ad!r} parçası", d))
    return onar, metin, v[son:], son


def _png_boyut(ham, ihdr, crc, w):
    """Boyutu sıfırlanmış PNG: önce CRC'ye, uymazsa satır başındaki filtre numaralarına bak."""
    olur = []
    for x in [w] if w else range(1, 20_000):
        satir = _png_satir(x, ihdr)
        y, kalan = divmod(len(ham), satir)
        if not y or y > 100_000:
            continue
        if zlib.crc32(b"IHDR" + struct.pack(">II", x, y) + ihdr[8:]) == crc:
            return x, y
        if not kalan and y > 7 and max(ham[::satir]) <= 4:
            olur.append((abs(x / y - 1.5), x, y))
    return min(olur)[1:] if olur else None


def bmp_boyut(v):
    """BMP'nin genişliği veya yüksekliği değiştirilmiş mi? (açıklama, düzeltilmiş dosya) veya None"""
    if len(v) < 58 or struct.unpack("<I", v[14:18])[0] < 40:
        return None
    bas = struct.unpack("<I", v[10:14])[0]
    w, h, _, bpp, tur_ = struct.unpack("<iiHHI", v[18:34])
    if tur_ not in (0, 3) or bpp not in (1, 4, 8, 16, 24, 32) or not 50 < bas < len(v):
        return None
    satir = lambda x: (x * bpp + 31) // 32 * 4
    n = len(v) - bas
    if 0 < w and h and abs(satir(w) * abs(h) - n) <= 4:
        return None
    b = np.frombuffer(v, np.uint8, offset=bas).astype(np.int16)

    def fark(s):                                        # alt alta gelen noktalar ne kadar benziyor?
        q = b[:min(len(b), s * 400) // s * s].reshape(-1, s)
        return float(np.abs(q[1:] - q[:-1]).mean()) if len(q) > 3 else 999.0
    aday = []
    if h and abs(h) < 100_000:
        s = n // abs(h) // 4 * 4
        if s and n - s * abs(h) < max(4, abs(h)) and s * 8 // bpp:
            aday.append((fark(s), s * 8 // bpp, h))
    if 0 < w < 100_000 and n // satir(w) > 3 and n % satir(w) <= 4:
        aday.append((fark(satir(w)), w, n // satir(w)))
    if not aday or min(aday)[0] > 40:                   # ikisi de yanlış: en düzgün görünen satır boyunu ara
        s = min(range(64, min(40_000, n // 8), 4), key=lambda s: float(np.abs(b[s:s + 60_000] - b[:len(b[s:s + 60_000])]).mean()), default=0)
        if s:
            aday.append((fark(s), s * 8 // bpp, n // s))
    if not aday:
        return None
    _, x, y = min(aday)
    if (x, y) == (w, h):
        return None
    return f"BMP'nin gerçek boyutunu geri getir ({w}x{abs(h)} yazıyordu, doğrusu {x}x{abs(y)})", v[:18] + struct.pack("<ii", x, y) + v[26:]


def itertools_genislik(w):
    yield w
    yield from (x for x in range(1, 12_000) if x != w)


# ==================== JPG ====================

def jpg_bitis(v):
    """(SOF konumu, resmin bittiği yer)"""
    k, sof = 2, None
    while k + 4 <= len(v):
        if v[k] != 0xFF:
            k += 1
            continue
        m = v[k + 1]
        if m == 0xD9:
            return sof, k + 2
        if m in (0x00, 0x01, 0xFF) or 0xD0 <= m <= 0xD8:
            k += 1 if m == 0xFF else 2
            continue
        n = struct.unpack(">H", v[k + 2:k + 4])[0]
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            sof = sof or k
        k += 2 + n
        if m == 0xDA:                                   # sıkıştırılmış veri: sonraki gerçek işarete kadar
            while True:
                k = v.find(b"\xff", k)
                if k < 0 or k + 1 >= len(v):
                    return sof, len(v)
                if v[k + 1] == 0 or 0xD0 <= v[k + 1] <= 0xD7:
                    k += 2
                    continue
                break
    return sof, len(v)


BILDIK_APP = re.compile(rb"JFIF\0|JFXX\0|Exif\0|http://ns\.adobe|ICC_PROFILE\0|Photoshop |Adobe|MPF\0|Ducky|JP\x02\x11|JP\0|FPXR\0|AROT|HDR_RI|AVI1|PictureInfo|PICTINFO|\[picture info\]|CIFF|META\0|Meta\0|SEFT|urn:iso|Qualcomm|SAMSUNG", re.I)


def jpg_yabanci(v):
    """Hiçbir programın yazmadığı APP bölümleri: [(adı, konumu, içeriği)]. Resim gösterilirken atlanırlar, içine veri saklanır"""
    k, c = 2, []
    while k + 4 <= len(v) and v[k] == 0xFF and v[k + 1] not in (0xDA, 0xD9):
        n = struct.unpack(">H", v[k + 2:k + 4])[0]
        d = v[k + 4:k + 2 + n]
        if 0xE0 <= v[k + 1] <= 0xEF and len(d) >= 8 and not BILDIK_APP.match(d):
            c.append((f"APP{v[k + 1] - 0xE0}", k, d))
        k += 2 + n
    return c


def ham_resim(d):
    """Kısa bir başlık (en, boy) ve ardından düz pikseller: [(en, boy, bit, piksel baytları)]"""
    c = []
    for k in range(0, min(33, len(d) - 8)):
        for u in (">HH", "<HH", ">II", "<II"):
            b = struct.calcsize(u)
            if k + b > len(d):
                continue
            w, h = struct.unpack_from(u, d, k)
            if not (8 <= w <= 8192 and 8 <= h <= 8192):
                continue
            kalan = len(d) - k - b
            for bit, n in ((1, (w + 7) // 8 * h), (8, w * h), (24, w * h * 3), (32, w * h * 4)):
                if n >= 200 and 0 <= kalan - n <= 16:
                    c.append((w, h, bit, d[len(d) - n:] if kalan - n < 9 and kalan != n and k + b + (kalan - n) <= 32 else d[k + b:k + b + n]))
    return list({(w, h, b): x for *x, in c for w, h, b in [x[:3]]}.values())[:3]


def jpg_metinleri(v):
    k = 2
    while k + 4 <= len(v) and v[k] == 0xFF and v[k + 1] != 0xDA:
        n = struct.unpack(">H", v[k + 2:k + 4])[0]
        if v[k + 1] == 0xFE:
            yield "JPG yorumu (Comment)", v[k + 4:k + 2 + n]
        k += 2 + n


# ==================== Onarma ====================

def onar(v):
    """Türü tanınmayan dosya: ters mi, XOR'lu mu, başlığı mı bozuk? [(işlem, içerik)]"""
    c = []
    if len(v) < 40:
        return c
    t = v[::-1]
    if tur(t) and tur(t) not in ("mp3", "ico", "ppm"):
        c.append(("Dosyayı baştan sona ters çevir", t))
    for bas, en in ((b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", 10), (b"\xff\xd8\xff\xe0\0\x10JFIF\0", 6), (b"%PDF-1.", 4), (b"PK\x03\x04\x14\0", 3), (b"RIFF", 1), (b"GIF89a", 3), (b"7z\xbc\xaf\x27\x1c", 3), (b"\x7fELF", 1)):
        k = bytes(a ^ b for a, b in zip(v, bas))
        for n in range(1, en + 1):
            if any(k[:n]) and all(k[i] == k[i % n] for i in range(len(k))):
                a = k[:n]
                d = xor(v, a)
                if tur(d):
                    y = repr(a.decode()) if a.isascii() and a.decode().isprintable() else "0x" + a.hex()
                    c.append((f"Dosyayı XOR ile çöz (anahtar {y})", d))
                break
    b, tamam = v[:64], None
    i = b.find(b"IHDR")
    if i < 0 and b"IDAT" in v[:100_000] and v[12:16].upper() == b"IHDR":
        i = 12
    if i < 0 and b"IDAT" in v and b"IEND" in v:
        i = 12
    if i >= 4:
        tamam = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + v[i + 4:]
    elif b"JFIF" in b[:24]:
        tamam = b"\xff\xd8\xff\xe0\0\x10" + v[b.index(b"JFIF"):]
    elif b"Exif\0" in b[:24]:
        i = b.index(b"Exif\0")
        tamam = b"\xff\xd8\xff\xe1" + v[i - 2:]
    elif v[-2:] == b"\xff\xd9" and b"\xff\xdb" in v[:2000]:
        tamam = b"\xff\xd8" + v[v.index(b"\xff\xdb"):]
    elif b"WAVE" in b[:16]:
        tamam = b"RIFF" + struct.pack("<I", len(v) - 8) + v[b.index(b"WAVE"):]
    elif b"WEBPVP8" in b[:20]:
        tamam = b"RIFF" + struct.pack("<I", len(v) - 8) + v[b.index(b"WEBP"):]
    elif re.search(rb"8[79]a", b[:6]):
        tamam = b"GIF" + v[re.search(rb"8[79]a", b).start():]
    elif b"%%EOF" in v[-1200:] and b" obj" in v[:3000]:
        tamam = b"%PDF-1.4\n" + v
    elif b"PK\x05\x06" in v[-70_000:] and b"PK\x01\x02" in v:
        i = v.find(b"PK\x01\x02")
        tamam = b"PK\x03\x04" + v[4:i] + v[i:]
    if tamam and tur(tamam):
        c.append(("Bozulmuş dosya başlığını onar", tamam))
    return c


def xor(v, k):
    n = len(v)
    return (int.from_bytes(v, "big") ^ int.from_bytes((k * (n // len(k) + 1))[:n], "big")).to_bytes(n, "big")


# ==================== Sonundaki ve içindeki dosyalar ====================

def bitis(v, t):
    """Dosyanın kendi yapısına göre bittiği yer; bilinmiyorsa None."""
    try:
        if t == "png":
            return png_parcalari(v)[1]
        if t == "jpg":
            return jpg_bitis(v)[1]
        if t in ("wav", "avi", "webp") and v[:4] == b"RIFF":
            n = struct.unpack("<I", v[4:8])[0]
            return min(len(v), 8 + n + n % 2)
        if t == "bmp":
            n = struct.unpack("<I", v[2:6])[0]
            return n if 54 < n <= len(v) else None
        if t == "gif":
            return gif_bitis(v)
        if t in ("zip", "docx", "xlsx", "pptx", "apk", "odt"):
            k = v.rfind(b"PK\x05\x06")
            return k + 22 + struct.unpack("<H", v[k + 20:k + 22])[0] if k >= 0 else None
        if t == "pdf":
            k = v.rfind(b"%%EOF")
            return k + 5 + len(re.match(rb"\s*", v[k + 5:k + 9]).group(0)) if k >= 0 else None
    except (struct.error, IndexError):
        pass
    return None


def gif_bitis(v):
    k = 13 + (3 << (v[10] & 7) + 1 if v[10] & 128 else 0)
    while k < len(v):
        if v[k] == 0x3B:
            return k + 1
        if v[k] == 0x21:
            k += 2
        elif v[k] == 0x2C:
            k += 10 + (3 << (v[k + 9] & 7) + 1 if v[k + 9] & 128 else 0) + 1
        else:
            return None
        while v[k]:
            k += v[k] + 1
        k += 1
    return None


GOMULU = re.compile(rb"\x89PNG\r\n\x1a\n|PK\x03\x04[\x0a\x14\x2d\x33]\x00|%PDF-1|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07|GIF8[79]a|\xff\xd8\xff[\xe0\xe1\xdb\xee]|RIFF....(?:WAVE|AVI |WEBP)|SQLite format 3\0|\x7fELF[\x01\x02]\x01\x01|\x1f\x8b\x08[\x00\x08]....[\x00\x02\x04][\x03\x0b\xff]|\xfd7zXZ\x00|fLaC\0\0\0\x22|OggS\0\x02|ID3[\x02\x03\x04]\0|BZh[1-9](?:1AY&SY|\x17rE8P\x90)|\x5d\0\0[\x01-\x80]\0(?:\xff{8}|.{4}\0{4})\0", re.S)


def sikisik_boy(v, t):
    """Sıkıştırılmış akışın gerçek boyu; açılmıyorsa 0, yarım kalmışsa None."""
    a = {"bz2": bz2.BZ2Decompressor, "xz": lzma.LZMADecompressor, "lzma": lzma.LZMADecompressor, "gz": lambda: zlib.decompressobj(31)}[t]()
    try:
        n = 0
        for k in range(0, len(v), 65536):
            n += len(a.decompress(v[k:k + 65536]))
            if a.eof:
                return k + len(v[k:k + 65536]) - len(a.unused_data)
            if n > 300_000_000:
                break
        return None if n else 0
    except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
        return None if n else 0


def gomulu(v, t):
    """İçine saklanmış dosyalar: [(konum, tür, içerik)]"""
    c, son = [], 0
    for m in GOMULU.finditer(v, 1):
        k = m.start()
        if k < son:
            continue
        d = v[k:]
        x = tur(d)
        if not x or x == "jpg" and t in ("pdf",):
            continue
        if x in ("bz2", "xz", "lzma", "gz"):
            b = sikisik_boy(d, x)
            if b == 0:
                continue
        else:
            b = bitis(d, x)
        if x == "jpg" and (b is None or b < 200 or jpg_bitis(d)[0] is None):
            continue
        if x == "png" and (b is None or b < 60):
            continue
        d = d[:b] if b else d
        c.append((k, x, d))
        if len(c) >= 40:
            break
        son = k + (len(d) if b else 1)
        if x in ("zip", "docx", "xlsx", "pptx", "apk"):
            son = k + len(d)
    return c


def gomulu_zlib(v, sinir=3000):
    """Dosyanın içinde duran küçük sıkıştırılmış yazılar: [(konum, içerik)]"""
    c = []
    for n, m in enumerate(re.finditer(rb"\x78[\x01\x5e\x9c\xda]", v)):
        if n > sinir:
            break
        try:
            z = zlib.decompressobj()
            d = z.decompress(v[m.start():m.start() + 5_000_000], 20_000_000)
        except zlib.error:
            continue
        if len(d) >= 6 and z.eof:
            c.append((m.start(), d))
    return c
