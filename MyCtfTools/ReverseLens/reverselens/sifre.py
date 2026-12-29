"""AES, DES, 3DES, RC4: sanal makinelerin kullandığı saf Python şifre çözücüler."""
import base64
import hashlib
import hmac
import struct


def _aes_tablo():
    p = q = 1
    s = [0] * 256
    while True:
        p = p ^ (p << 1 & 255) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 0x80:
            q ^= 9
        s[p] = (q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)) & 255 ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    t = [0] * 256
    for i, x in enumerate(s):
        t[x] = i
    return s, t


SB, TB = _aes_tablo()


def _c(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = a << 1 & 255 ^ (0x1B if a & 0x80 else 0)
        b >>= 1
    return r


M9, M11, M13, M14, M2, M3 = ([_c(x, k) for x in range(256)] for k in (9, 11, 13, 14, 2, 3))


class Aes:
    blok = 16

    def __init__(self, k):
        if len(k) not in (16, 24, 32):
            raise ValueError("Incorrect AES key length (%d bytes)" % len(k))
        n = len(k) // 4
        self.tur = n + 6
        w = [list(k[4 * i:4 * i + 4]) for i in range(n)]
        r = 1
        for i in range(n, 4 * (self.tur + 1)):
            t = list(w[-1])
            if i % n == 0:
                t = [SB[x] for x in t[1:] + t[:1]]
                t[0] ^= r
                r = _c(r, 2)
            elif n > 6 and i % n == 4:
                t = [SB[x] for x in t]
            w.append([a ^ b for a, b in zip(w[i - n], t)])
        self.w = [sum(w[4 * i:4 * i + 4], []) for i in range(self.tur + 1)]

    def sifrele(self, b):
        s = [a ^ x for a, x in zip(b, self.w[0])]
        for r in range(1, self.tur + 1):
            s = [SB[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r < self.tur:
                y = []
                for c in range(0, 16, 4):
                    a, b_, c_, d = s[c:c + 4]
                    y += [M2[a] ^ M3[b_] ^ c_ ^ d, a ^ M2[b_] ^ M3[c_] ^ d, a ^ b_ ^ M2[c_] ^ M3[d], M3[a] ^ b_ ^ c_ ^ M2[d]]
                s = y
            s = [a ^ x for a, x in zip(s, self.w[r])]
        return bytes(s)

    def coz(self, b):
        s = [a ^ x for a, x in zip(b, self.w[-1])]
        for r in range(self.tur - 1, -1, -1):
            s = [TB[s[(i - 4 * (i % 4)) % 16]] for i in range(16)]
            s = [a ^ x for a, x in zip(s, self.w[r])]
            if r:
                y = []
                for c in range(0, 16, 4):
                    a, b_, c_, d = s[c:c + 4]
                    y += [M14[a] ^ M11[b_] ^ M13[c_] ^ M9[d], M9[a] ^ M14[b_] ^ M11[c_] ^ M13[d], M13[a] ^ M9[b_] ^ M14[c_] ^ M11[d], M11[a] ^ M13[b_] ^ M9[c_] ^ M14[d]]
                s = y
        return bytes(s)


IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
SON = [IP.index(i) + 1 for i in range(1, 65)]
EP = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
PP = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
KUTU = ["E4D12FB83A6C59070F74E2D1A6CB953841E8D62BFC973A50FC8249175B3EA06D", "F18E6B34972DC05A3D47F28EC01A69B50E7BA4D158C6932FD8A13F42B67C05E9", "A09E63F51DC7B428D709346A285ECBF1D6498F30B12C5AE71AD069874FE3B52C", "7DE3069A1285BC4FD8B56F03472C1AE9A690CB7DF13E52843F06A1D8945BC72E",
        "2C417AB6853FD0E9EB2C47D150FA3986421BAD78F9C5630EB8C71E2D6F09A453", "C1AF92680D34E75BAF427C9561DE0B389EF528C3704A1DB6432C95FABE17608D", "4B2EF08D3C975A61D0B7491AE35C2F8614BDC37EAF6805926BD814A7950FE23C", "D2846FB1A93E50C71FD8A374C56B0E927B419CE206ADF35821E74A8DFC90356B"]


def _p(x, t, n):
    r = 0
    for i in t:
        r = r << 1 | x >> n - i & 1
    return r


class Des:
    blok = 8

    def __init__(self, k):
        if len(k) != 8:
            raise ValueError("Incorrect DES key length (%d bytes)" % len(k))
        x = _p(int.from_bytes(k, "big"), PC1, 64)
        c, d = x >> 28, x & 0xFFFFFFF
        self.k = []
        for s in (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1):
            c, d = (c << s | c >> 28 - s) & 0xFFFFFFF, (d << s | d >> 28 - s) & 0xFFFFFFF
            self.k.append(_p(c << 28 | d, PC2, 56))

    def _is(self, b, anah):
        x = _p(int.from_bytes(b, "big"), IP, 64)
        s, r = x >> 32, x & 0xFFFFFFFF
        for k in anah:
            e, f = _p(r, EP, 32) ^ k, 0
            for i in range(8):
                q = e >> 42 - 6 * i & 63
                f = f << 4 | int(KUTU[i][(q >> 4 & 2 | q & 1) * 16 + (q >> 1 & 15)], 16)
            s, r = r, s ^ _p(f, PP, 32)
        return _p(r << 32 | s, SON, 64).to_bytes(8, "big")

    def sifrele(self, b):
        return self._is(b, self.k)

    def coz(self, b):
        return self._is(b, self.k[::-1])


class UcDes:
    blok = 8

    def __init__(self, k):
        if len(k) not in (16, 24):
            raise ValueError("Not a valid TDES key")
        self.d = [Des(k[:8]), Des(k[8:16]), Des(k[16:24] if len(k) == 24 else k[:8])]

    def sifrele(self, b):
        return self.d[2].sifrele(self.d[1].coz(self.d[0].sifrele(b)))

    def coz(self, b):
        return self.d[0].coz(self.d[1].sifrele(self.d[2].coz(b)))


KULLANILAN = {}                                         # yürütülen programın kullandığı anahtarlar


def _kaydet(*a):
    if len(KULLANILAN) < 300:
        KULLANILAN[a] = 1


def rc4(k, v):
    _kaydet("RC4", "", bytes(x & 255 for x in k), b"", False)
    s, j = list(range(256)), 0
    for i in range(256):
        j = j + s[i] + k[i % len(k)] & 255
        s[i], s[j] = s[j], s[i]
    c, i, j = bytearray(), 0, 0
    for x in v:
        i = i + 1 & 255
        j = j + s[i] & 255
        s[i], s[j] = s[j], s[i]
        c.append(x ^ s[s[i] + s[j] & 255])
    return bytes(c)


SIFRE = {"AES": Aes, "DES": Des, "3DES": UcDes}


def blok(ad, kip, k, iv, v, coz=True, dolgu=False, seg=8):
    """Blok şifre: ECB, CBC, CTR, CFB, OFB"""
    if len(v) > 2_000_000:
        raise ValueError("çok büyük")
    _kaydet(ad, kip, bytes(k), bytes(iv or b""), dolgu)
    s = SIFRE[ad](bytes(k))
    n, c = s.blok, bytearray()
    v, iv = bytes(v), bytes(iv or b"").ljust(n, b"\0")[:n]
    x = lambda a, b: bytes(p ^ q for p, q in zip(a, b))
    if not coz and dolgu:
        p = n - len(v) % n
        v += bytes([p]) * p
    if kip in ("ECB", "CBC") and len(v) % n:
        raise ValueError("Data must be padded to %d byte boundary" % n)
    if kip == "CFB" and seg == 8:
        for b in v:
            y = b ^ s.sifrele(iv)[0]
            c.append(y)
            iv = iv[1:] + bytes([b if coz else y])
        return bytes(c)
    for i in range(0, len(v), n):
        b = v[i:i + n]
        if kip == "ECB":
            c += s.coz(b) if coz else s.sifrele(b)
        elif kip == "CBC":
            if coz:
                c += x(s.coz(b), iv)
                iv = b
            else:
                iv = s.sifrele(x(b, iv))
                c += iv
        elif kip == "CTR":
            c += x(b, s.sifrele(iv))
            iv = (int.from_bytes(iv, "big") + 1 & (1 << 8 * n) - 1).to_bytes(n, "big")
        elif kip == "OFB":
            iv = s.sifrele(iv)
            c += x(b, iv)
        else:
            y = x(b, s.sifrele(iv))
            c += y
            iv = b if coz else y
    c = bytes(c)
    if coz and dolgu:
        p = c[-1] if c else 0
        if not 0 < p <= n or c[-p:] != bytes([p]) * p:
            raise ValueError("Padding is incorrect.")
        c = c[:-p]
    return c


# ==================== Python kütüphanelerinin karşılığı ====================

def crypto(vm, ad):
    from .pykod import Bos, Modul

    class Nes:
        acik = ("decrypt", "encrypt", "iv", "block_size", "IV", "decrypt_and_verify")

        def __init__(self, t, k, kip=1, iv=None, *a, **q):
            self.t, self.k, self.kip = t, vm_b(k), {1: "ECB", 2: "CBC", 3: "CFB", 5: "OFB", 6: "CTR", 11: "CTR"}.get(kip, "ECB")
            iv = iv if iv is not None else q.get("iv", q.get("IV"))
            if self.kip == "CTR":
                iv = (vm_b(q.get("nonce", b"")) + int(q.get("initial_value", 2 if kip == 11 else 0) or 0).to_bytes(16 - len(q.get("nonce", b"")), "big"))
            self.iv = self.IV = vm_b(iv) if iv is not None else None
            self.block_size = SIFRE[t].blok

        def _y(self, v, c):
            y = blok(self.t, self.kip, self.k, self.iv, vm_b(v), c)
            vm.uret(y, vm.s.yer)
            return y

        def decrypt(self, v):
            return self._y(v, True)

        def encrypt(self, v):
            return self._y(v, False)

        def decrypt_and_verify(self, v, *a):
            return self._y(v, True)

    def vm_b(x):
        return x.encode() if isinstance(x, str) else bytes(x)

    class Rc:
        acik = ("decrypt", "encrypt")

        def __init__(self, k, *a, **q):
            self.k = vm_b(k)

        def decrypt(self, v):
            y = rc4(self.k, vm_b(v))
            vm.uret(y, vm.s.yer)
            return y
        encrypt = decrypt
    kip = {"MODE_ECB": 1, "MODE_CBC": 2, "MODE_CFB": 3, "MODE_OFB": 5, "MODE_CTR": 6, "MODE_GCM": 11}
    S = {a: Modul(a, {"new": (lambda *b, _t=t, **q: Nes(_t, *b, **q)), "block_size": SIFRE[t].blok, **kip}) for a, t in (("AES", "AES"), ("DES", "DES"), ("DES3", "3DES"))}
    S["ARC4"] = Modul("ARC4", {"new": lambda *a, **q: Rc(*a, **q)})

    def unpad(v, n, *a):
        p = v[-1] if v else 0
        if not 0 < p <= n or v[-p:] != bytes([p]) * p:
            vm.hata(ValueError, "Padding is incorrect.")
        vm.uret(v[:-p], vm.s.yer)
        return v[:-p]

    def l2b(x, n=0):
        y = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
        vm.uret(y, vm.s.yer)
        return y
    oz = {a: Modul(a, {"new": (lambda v=b"", _a=b, **q: _hash(vm, _a, v))}) for a, b in (("SHA256", "sha256"), ("MD5", "md5"), ("SHA1", "sha1"), ("SHA", "sha1"), ("SHA512", "sha512"))}
    num = Modul("number", {"long_to_bytes": l2b, "bytes_to_long": lambda v: int.from_bytes(vm_b(v), "big"), "inverse": lambda a, m: pow(a, -1, m), "GCD": __import__("math").gcd, "getPrime": lambda n: 65537, "isPrime": lambda n: True})
    return Modul(ad, {"Cipher": Modul("Cipher", S), "Hash": Modul("Hash", oz), "Util": Modul("Util", {"number": num, "Padding": Modul("Padding", {"unpad": unpad, "pad": lambda v, n, *a: v + bytes([n - len(v) % n]) * (n - len(v) % n)}), "Counter": Bos(vm, "Counter")}), "Random": Modul("Random", {"get_random_bytes": lambda n: b"\0" * n, "new": lambda: Bos(vm, "Random")}), "Protocol": Modul("Protocol", {"KDF": Modul("KDF", {"PBKDF2": lambda p, s, dkLen=16, count=1000, *a, **k: hashlib.pbkdf2_hmac("sha1", vm_b(p), vm_b(s), min(count, 200_000), dkLen)})}), "PublicKey": Bos(vm, "PublicKey")})


def _hash(vm, ad, v):
    from .pymodul import Hash
    return Hash(vm, hashlib.new(ad, bytes(v)))


def fernet(k, v):
    k = base64.urlsafe_b64decode(k)
    v = base64.urlsafe_b64decode(v)
    if len(k) != 32 or v[:1] != b"\x80" or not hmac.compare_digest(hmac.new(k[:16], v[:-32], "sha256").digest(), v[-32:]):
        raise ValueError("InvalidToken")
    return blok("AES", "CBC", k[16:], v[9:25], v[25:-32], True, True)


def cryptography(vm, ad):
    from .pykod import Modul

    class F:
        acik = ("decrypt", "encrypt")

        def __init__(self, k):
            self.k = k

        def decrypt(self, v, *a):
            y = fernet(self.k, v)
            vm.uret(y, vm.s.yer)
            return y

        def encrypt(self, v):
            return v
    f = Modul("fernet", {"Fernet": F, "InvalidToken": ValueError})
    fc = lambda k: F(k)
    f.d["Fernet"] = fc
    return Modul(ad, {"fernet": f})


assert struct
