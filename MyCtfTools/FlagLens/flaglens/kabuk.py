"""Linux ($1$, $5$, $6$, $y$, $2b$) ve Windows (NTLM) parola hash'lerini john olmadan, küçük kelime listesiyle dener."""
import ctypes
import hashlib
import struct
import time

B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def md5crypt(p, tuz):
    """$1$ : MD5 tabanlı eski Linux hash'i"""
    m = hashlib.md5
    b = m(p + tuz + p).digest()
    a = p + b"$1$" + tuz + (b * (len(p) // 16 + 1))[:len(p)]
    n = len(p)
    while n:
        a += b"\0" if n & 1 else p[:1]
        n >>= 1
    d = m(a).digest()
    for i in range(1000):
        d = m((p if i & 1 else d) + (tuz if i % 3 else b"") + (p if i % 7 else b"") + (d if i & 1 else p)).digest()
    c = ""
    for x, y, z in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)):
        v = d[x] << 16 | d[y] << 8 | d[z]
        for _ in range(4):
            c += B64[v & 63]
            v >>= 6
    return c + B64[d[11] & 63] + B64[d[11] >> 6]


def md4(v):
    M = 0xFFFFFFFF
    s = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    n = len(v)
    v += b"\x80" + bytes(-(n + 9) % 64) + struct.pack("<Q", n * 8)
    for o in range(0, len(v), 64):
        x = struct.unpack("<16I", v[o:o + 64])
        a, b, c, d = s
        for tur, (ek, sira, kay) in enumerate(((0, range(16), (3, 7, 11, 19)), (0x5A827999, (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)), (0x6ED9EBA1, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)))):
            for i, k in enumerate(sira):
                f = (b & c | ~b & d, b & c | b & d | c & d, b ^ c ^ d)[tur]
                t = (a + f + x[k] + ek) & M
                r = kay[i % 4]
                a, b, c, d = d, (t << r | t >> 32 - r) & M, b, c
        s = [(p + q) & M for p, q in zip(s, (a, b, c, d))]
    return struct.pack("<4I", *s)


def _libcrypt():
    for ad in ("libcrypt.so.1", "libcrypt.so.2"):
        try:
            f = ctypes.CDLL(ad).crypt
            f.restype, f.argtypes = ctypes.c_char_p, (ctypes.c_char_p, ctypes.c_char_p)
            return f
        except (OSError, AttributeError):
            continue
    return None


def kir(hashler, kelimeler, sure=20):
    """{ad: hash} → {ad: parola}. NTLM 32 hane, Linux $ ile başlar"""
    c, son, f = {}, time.time() + sure, _libcrypt()
    nt = {h.lower(): a for a, h in hashler.items() if len(h) == 32 and "$" not in h}
    kel = [k.encode("utf-8", "replace") if isinstance(k, str) else k for k in dict.fromkeys(kelimeler)]
    for k in kel if nt else ():
        a = nt.get(md4(k.decode("utf-8", "replace").encode("utf-16-le")).hex())
        if a:
            c[a] = k.decode("utf-8", "replace")
        if time.time() > son - sure / 2 or len(c) == len(nt):
            break
    lin = {a: h for a, h in hashler.items() if h.startswith("$")}
    for k in kel if lin else ():
        for a, h in list(lin.items()):
            if time.time() > son:
                return c
            if h.startswith("$1$"):
                p = h.split("$")
                iyi = len(p) == 4 and md5crypt(k, p[2].encode()) == p[3]
            else:
                iyi = bool(f) and b"\0" not in k and f(k, h.encode()) == h.encode()
            if iyi:
                c[a] = k.decode("utf-8", "replace")
                del lin[a]
        if not lin:
            break
    return c
