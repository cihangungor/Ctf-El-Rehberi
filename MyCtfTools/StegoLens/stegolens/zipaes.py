"""AES ile şifreli ZIP: Python'un zipfile'ı açamaz. Parola hızlı denenir (dosyaya 7z çağırmadan)."""
import hashlib
import hmac
import struct
import zlib

from flaglens.aes import Aes

from .araclar import calistir, var


def oku(v, u):
    """(tuz, doğrulama, şifreli veri, mac, anahtar boyu, sıkıştırma) veya None"""
    if u.compress_type != 99:
        return None
    e, k = u.extra, None
    while len(e) >= 4:
        t, n = struct.unpack("<HH", e[:4])
        if t == 0x9901 and n >= 7:
            k = e[4:4 + n]
        e = e[4 + n:]
    if not k or k[4] not in (1, 2, 3):
        return None
    n = 8 * (k[4] + 1)
    b = u.header_offset + 30 + sum(struct.unpack("<HH", v[u.header_offset + 26:u.header_offset + 30]))
    d = v[b:b + u.compress_size]
    if len(d) < n // 2 + 12:
        return None
    return d[:n // 2], d[n // 2:n // 2 + 2], d[n // 2 + 2:-10], d[-10:], n, struct.unpack("<H", k[5:7])[0]


def anahtar(s, parola):
    """Parola tutuyorsa anahtarlar, yoksa None (saniyede binlerce deneme)"""
    k = hashlib.pbkdf2_hmac("sha1", parola.encode() if isinstance(parola, str) else parola, s[0], 1000, 2 * s[4] + 2)
    if k[-2:] != s[1] or hmac.new(k[s[4]:-2], s[2], "sha1").digest()[:10] != s[3]:
        return None
    return k[:s[4]]


def ac(s, k):
    """Şifresi çözülmüş ve açılmış içerik"""
    n = (len(s[2]) + 15) // 16
    say = b"".join(struct.pack("<QQ", i, 0) for i in range(1, n + 1))
    if n > 200 and var("openssl"):
        a = calistir(["openssl", "enc", f"-aes-{8 * len(k)}-ecb", "-nopad", "-K", k.hex()], 60, say)[0]
    else:
        x = Aes(k)
        a = b"".join(x.sifrele(say[j:j + 16]) for j in range(0, len(say), 16))
    m = len(s[2])
    d = (int.from_bytes(s[2], "big") ^ int.from_bytes(a[:m], "big")).to_bytes(m, "big") if m else b""
    if s[5] == 8:
        return zlib.decompressobj(-15).decompress(d)
    return d if s[5] == 0 else None
