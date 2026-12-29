"""Şifre çözücüler ve 'açılan dosya doğru mu?' denetimi."""
import hashlib
import re
import struct

from reverselens import sifre as S
from stegolens import yapi

_hiz = None


def _kitaplik():
    """Varsa hızlı kitaplık (python3-cryptography); yoksa saf Python yeter, yalnızca yavaştır"""
    global _hiz
    if _hiz is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            Cipher(algorithms.AES(b"\0" * 16), modes.ECB()).encryptor().update(b"\0" * 16)
            _hiz = (Cipher, algorithms, modes)
        except BaseException:                       # bozuk kurulumlar değişik hatalar verir
            _hiz = False
    return _hiz


_saf = S.blok


def blok(ad, kip, k, iv, v, coz=True, dolgu=False, seg=8):
    """reverselens.sifre.blok ile aynı; AES için varsa hızlı kitaplığı kullanır"""
    h = _kitaplik() if ad == "AES" and len(v) > 4096 else None
    if not h or kip == "CFB" and seg not in (8, 128) or kip == "OFB" and len(v) % 16:
        if len(v) <= 2_000_000:
            return _saf(ad, kip, k, iv, v, coz, dolgu, seg)
        parca, c = 1_600_000, bytearray()           # büyük dosya: zincirleme kiplerde parça parça
        if kip not in ("ECB", "CBC") or not coz:
            raise ValueError("çok büyük (hızlı şifre kitaplığı yok): sudo apt install -y python3-cryptography")
        for i in range(0, len(v), parca):
            c += _saf(ad, kip, k, iv, v[i:i + parca], True, False, seg)
            iv = v[i:i + parca][-16:]
        c = bytes(c)
    else:
        Cipher, A, M = h
        iv = bytes(iv or b"").ljust(16, b"\0")[:16]
        md = {"ECB": M.ECB, "CBC": lambda: M.CBC(iv), "CTR": lambda: M.CTR(iv), "OFB": lambda: M.OFB(iv), "CFB": lambda: (M.CFB8 if seg == 8 else M.CFB)(iv)}[kip]()
        q = Cipher(A.AES(bytes(k)), md)
        if not coz and dolgu:
            p = 16 - len(v) % 16
            v = bytes(v) + bytes([p]) * p
        if kip in ("ECB", "CBC") and len(v) % 16:
            raise ValueError("Data must be padded to 16 byte boundary")
        x = q.decryptor() if coz else q.encryptor()
        c = x.update(bytes(v)) + x.finalize()
    if coz and dolgu:
        p = c[-1] if c else 0
        if not 0 < p <= 16 or c[-p:] != bytes([p]) * p:
            raise ValueError("Padding is incorrect.")
        c = c[:-p]
    return c


S.blok = blok


def _dondur(x, n):
    return (x << n | x >> 32 - n) & 0xFFFFFFFF


def _chacha_blok(s, tur=20):
    x = list(s)

    def q(a, b, c, d):
        x[a] = x[a] + x[b] & 0xFFFFFFFF
        x[d] = _dondur(x[d] ^ x[a], 16)
        x[c] = x[c] + x[d] & 0xFFFFFFFF
        x[b] = _dondur(x[b] ^ x[c], 12)
        x[a] = x[a] + x[b] & 0xFFFFFFFF
        x[d] = _dondur(x[d] ^ x[a], 8)
        x[c] = x[c] + x[d] & 0xFFFFFFFF
        x[b] = _dondur(x[b] ^ x[c], 7)
    for _ in range(tur // 2):
        q(0, 4, 8, 12), q(1, 5, 9, 13), q(2, 6, 10, 14), q(3, 7, 11, 15)
        q(0, 5, 10, 15), q(1, 6, 11, 12), q(2, 7, 8, 13), q(3, 4, 9, 14)
    return struct.pack("<16I", *(a + b & 0xFFFFFFFF for a, b in zip(x, s)))


def chacha20(k, nonce, v, sayac=0):
    """nonce: 12 bayt (IETF) veya 8 bayt (asıl ChaCha)"""
    k = k.ljust(32, b"\0")[:32]
    c = bytearray()
    for i in range(0, len(v), 64):
        n = sayac + i // 64
        son = struct.pack("<I", n & 0xFFFFFFFF) + nonce if len(nonce) == 12 else struct.pack("<Q", n) + nonce.ljust(8, b"\0")[:8]
        ks = _chacha_blok(struct.unpack("<16I", b"expand 32-byte k" + k + son))
        c += bytes(a ^ b for a, b in zip(v[i:i + 64], ks))
    return bytes(c)


def salsa20(k, nonce, v):
    k = k.ljust(32, b"\0")[:32]
    e, c = struct.unpack("<4I", b"expand 32-byte k"), bytearray()
    kk = struct.unpack("<8I", k)
    nn = struct.unpack("<2I", nonce.ljust(8, b"\0")[:8])
    for i in range(0, len(v), 64):
        s = [e[0], *kk[:4], e[1], *nn, i // 64, 0, e[2], *kk[4:], e[3]]
        x = list(s)

        def q(a, b, c_, d):
            x[b] ^= _dondur(x[a] + x[d] & 0xFFFFFFFF, 7)
            x[c_] ^= _dondur(x[b] + x[a] & 0xFFFFFFFF, 9)
            x[d] ^= _dondur(x[c_] + x[b] & 0xFFFFFFFF, 13)
            x[a] ^= _dondur(x[d] + x[c_] & 0xFFFFFFFF, 18)
        for _ in range(10):
            q(0, 4, 8, 12), q(5, 9, 13, 1), q(10, 14, 2, 6), q(15, 3, 7, 11)
            q(0, 1, 2, 3), q(5, 6, 7, 4), q(10, 11, 8, 9), q(15, 12, 13, 14)
        c += bytes(a ^ b for a, b in zip(v[i:i + 64], struct.pack("<16I", *(a + b & 0xFFFFFFFF for a, b in zip(x, s)))))
    return bytes(c)


def tea(k, v, tur="TEA", son="<"):
    """TEA / XTEA, ECB"""
    k = struct.unpack(son + "4I", k.ljust(16, b"\0")[:16])
    c, M, D = bytearray(), 0xFFFFFFFF, 0x9E3779B9
    for i in range(0, len(v) // 8 * 8, 8):
        a, b = struct.unpack(son + "2I", v[i:i + 8])
        s = D * 32 & M
        for _ in range(32):
            if tur == "TEA":
                b = b - ((a << 4) + k[2] ^ a + s ^ (a >> 5) + k[3]) & M
                a = a - ((b << 4) + k[0] ^ b + s ^ (b >> 5) + k[1]) & M
                s = s - D & M
            else:
                b = b - (((a << 4 ^ a >> 5) + a) ^ s + k[s >> 11 & 3]) & M
                s = s - D & M
                a = a - (((b << 4 ^ b >> 5) + b) ^ s + k[s & 3]) & M
        c += struct.pack(son + "2I", a, b)
    return bytes(c)


def xor(v, k):
    n = len(v)
    if not k:
        return v
    t = (k * (n // len(k) + 1))[:n]
    return (int.from_bytes(v, "big") ^ int.from_bytes(t, "big")).to_bytes(n, "big") if n else b""


def evp_anahtar(parola, tuz, nk, niv, ozet="md5", tekrar=1):
    """OpenSSL EVP_BytesToKey"""
    d, y = b"", b""
    while len(y) < nk + niv:
        d = d + parola + tuz
        for _ in range(tekrar):
            d = hashlib.new(ozet, d).digest()
        y += d
    return y[:nk], y[nk:nk + niv]


# ==================== doğrulama ====================

BASLIK = {"png": [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"], "jpg": [b"\xff\xd8\xff\xe0\0\x10JFIF\0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb", b"\xff\xd8\xff\xee"], "jpeg": [b"\xff\xd8\xff\xe0\0\x10JFIF\0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb"], "pdf": [b"%PDF-1."], "gif": [b"GIF89a", b"GIF87a"], "zip": [b"PK\x03\x04"], "docx": [b"PK\x03\x04\x14\0"], "xlsx": [b"PK\x03\x04\x14\0"], "pptx": [b"PK\x03\x04\x14\0"], "apk": [b"PK\x03\x04"], "jar": [b"PK\x03\x04"], "odt": [b"PK\x03\x04"], "doc": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"], "xls": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"], "ppt": [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"], "exe": [b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0"], "dll": [b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0"], "7z": [b"7z\xbc\xaf\x27\x1c"], "rar": [b"Rar!\x1a\x07"], "gz": [b"\x1f\x8b\x08"], "bmp": [b"BM"], "wav": [b"RIFF"], "mp3": [b"ID3", b"\xff\xfb"], "mp4": [b"\0\0\0\x18ftyp", b"\0\0\0\x20ftyp", b"\0\0\0\x1cftyp"], "sqlite": [b"SQLite format 3\0"], "db": [b"SQLite format 3\0"], "xml": [b"<?xml version=\"1.0\""], "html": [b"<!DOCTYPE html", b"<html"], "rtf": [b"{\\rtf1"], "elf": [b"\x7fELF"], "bz2": [b"BZh"], "webp": [b"RIFF"], "pcap": [b"\xd4\xc3\xb2\xa1\x02\0\x04\0"], "pcapng": [b"\x0a\x0d\x0d\x0a"], "ico": [b"\0\0\x01\0"]}
METIN = ("txt", "csv", "md", "log", "json", "py", "c", "cpp", "sh", "php", "js", "css", "ini", "conf", "yml", "yaml", "sql", "bat", "ps1", "eml", "html", "xml")
SAGLAM = {"png", "jpg", "jpeg", "pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt", "exe", "dll", "sqlite", "db", "7z", "rar", "gif", "xml", "html", "rtf", "elf", "pcap", "pcapng"}


def metin_mi(v):
    """Tamamı okunur yazı mı?"""
    if len(v) < 6:
        return False
    x = v[:20000]
    if x[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            s = x[:len(x) // 2 * 2].decode("utf-16")
        except UnicodeDecodeError:
            return False
        return len(s) > 4 and sum(ord(c) < 0x250 and (c.isprintable() or c in "\r\n\t") for c in s) > len(s) * 0.9
    try:
        s = x.decode("utf-8") if len(v) <= 20000 else x[:19990].decode("utf-8", "ignore")
    except UnicodeDecodeError:
        try:
            s = x.decode("cp1254")
            if sum(c > 127 for c in x) > len(x) * 0.12:
                return False
        except UnicodeDecodeError:
            return False
    k = sum(c < " " and c not in "\r\n\t\f" or c == "\x7f" for c in s)
    if k > len(s) * 0.005:
        return False
    harf = sum(c.isalnum() or c in " \n\r\t.,_{}-:'\"/" for c in s)
    return harf > len(s) * 0.85 and (len(s) < 25 or len(set(s)) > 4)


def basi_iyi(v, uz=""):
    """İlk baytlar beklenen türe uyuyor mu? 0: hayır, 1: olabilir, 2: kesin"""
    for b in BASLIK.get(uz, ()):
        n = min(len(b), len(v))
        if n >= 2 and v[:n] == b[:n]:
            return 2 if n >= 4 else 1
    if uz in METIN and metin_mi(v[:64]):
        return 2 if len(v) >= 32 else 1
    if uz not in BASLIK and uz not in METIN:
        for t in ("png", "jpg", "pdf", "docx", "doc", "7z", "rar", "sqlite", "exe", "gif", "elf", "xml", "rtf"):
            if any(len(b) >= 6 and v[:len(b)] == b for b in BASLIK[t]):
                return 2
    return 0


def gecerli(v, uz="", desen=None):
    """Açılan dosya gerçekten doğru mu? → (puan 0-3, türü)"""
    if not v:
        return 0, ""
    if desen is not None and desen.search(v) and metin_mi(v[:2000]):
        return 3, "yazı"
    if metin_mi(v):
        return (3 if uz in METIN or len(v) >= 40 else 2), "yazı"
    t = yapi.tur(v) or ""
    p = basi_iyi(v[:64], uz)
    if t or p:
        son = {"png": b"IEND", "jpg": b"\xff\xd9", "pdf": b"%%EOF", "zip": b"PK\x05\x06", "gif": b"\x3b"}
        s = son.get({"docx": "zip", "xlsx": "zip", "pptx": "zip", "apk": "zip", "jpeg": "jpg"}.get(t, t))
        if s and s in v[-4096:]:
            return 3, t or uz
        if t == "exe" or v[:2] == b"MZ":
            e = struct.unpack("<I", v[60:64])[0] if len(v) > 64 else 0
            return (3, "exe") if v[e:e + 4] == b"PE\0\0" else (0, "")
        if s:
            return (1 if p == 2 else 0), t or uz    # başı doğru, sonu bozuk
        return (3 if p == 2 else 2 if t and len(v) > 64 else 0), t or uz
    return 0, ""


def adaylar(yazilar, diziler, sinir=4000):
    """Anahtar olabilecek baytlar: [(açıklama, bayt)]"""
    import base64
    c = {}

    def ek(ad, b):
        if 4 <= len(b) <= 64 and len(set(b)) > 1 and b not in c and len(c) < sinir:
            c[b] = ad
    for s in yazilar:
        b = s if isinstance(s, bytes) else s.encode("utf-8", "replace")
        y = b.decode("utf-8", "replace")
        ek(f"'{y}'", b)
        if re.fullmatch(rb"(?:[0-9a-fA-F]{2}){4,64}", b):
            ek(f"hex '{y}'", bytes.fromhex(y))
        if re.fullmatch(rb"[A-Za-z0-9+/_-]{8,88}={0,2}", b) and len(b) % 4 == 0:
            try:
                ek(f"Base64 '{y}'", base64.b64decode(b.replace(b"-", b"+").replace(b"_", b"/")))
            except ValueError:
                pass
    for ad, b in diziler:
        ek(ad, b)
    return [(a, b) for b, a in c.items()]
