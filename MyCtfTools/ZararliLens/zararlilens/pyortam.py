"""Python programları için sanal ortam: dosya sistemi, şifreleme, ağ, işlem kitaplıklarının zararsız karşılıkları."""
import base64
import hashlib
import hmac
import random
import re
import struct
import time

from reverselens import pykod, pymodul
from reverselens import sifre as S
from reverselens.pykod import Bos, Modul

from . import kripto
from .sanaldisk import Disk, taban

ESKI = pymodul.modul
EV = "/home/kali"


def disk(vm):
    if vm.__dict__.get("disk_s") is not vm.s:       # her yürütmede temiz disk
        vm.disk_s = vm.s
        o = vm.__dict__.get("disk")
        vm.disk_su = o.kopya() if o is not None else Disk()
    return vm.disk_su


def olay(vm, tur, s):
    if len(vm.s.olay) < 5000:
        vm.s.olay.append((tur, str(s)[:2000]))


def bb(x):
    return x.encode("utf-8", "surrogatepass") if isinstance(x, str) else bytes(x)


class Dosya:
    """Sanal diskteki dosya"""
    acik = ("read", "write", "close", "readline", "readlines", "writelines", "flush", "__enter__", "__exit__", "seek", "tell", "truncate", "name", "closed", "readinto")

    def __init__(self, vm, k, kip):
        self.vm, self.kay, self.kip, self.k = vm, k, kip, len(k.v) if "a" in kip else 0
        self.name, self.closed = k.ad, False

    def _t(self, x):
        return x if "b" in self.kip or self.vm.iki else x.decode("utf-8", "replace")

    def read(self, n=-1):
        n = len(self.kay.v) if n is None or n < 0 else n
        x = bytes(self.kay.v[self.k:self.k + n])
        self.k += len(x)
        return self._t(x)

    def readline(self, *_):
        e = self.kay.v.find(b"\n", self.k) + 1 or len(self.kay.v)
        x = bytes(self.kay.v[self.k:e])
        self.k = e
        return self._t(x)

    def readlines(self, *_):
        x = bytes(self.kay.v[self.k:])
        self.k = len(self.kay.v)
        return [self._t(y) for y in x.splitlines(True)]

    def __iter__(self):
        return iter(self.readlines())

    def write(self, x):
        y = bb(x)
        disk(self.vm).yazma(self.kay, self.k, y)
        self.k += len(y)
        self.vm.s.yazi.append(y[:100_000])
        return len(x)

    def writelines(self, x):
        for y in x:
            self.write(y)

    def seek(self, n, kip=0):
        self.k = max(0, [n, self.k + n, len(self.kay.v) + n][kip if kip in (0, 1, 2) else 0])
        return self.k

    def tell(self):
        return self.k

    def truncate(self, n=None):
        del self.kay.v[self.k if n is None else n:]
        self.kay.yazildi = True

    def close(self):
        self.closed = True

    def flush(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True
        return False


def yol_yazi(vm, x):
    y = getattr(x, "d", {}).get("yol") if type(x).__name__ == "Nesne" else None
    return y if isinstance(y, str) else vm.str_(x)


def ac(vm, ad, kip="r", *a, **k):
    ad, kip = yol_yazi(vm, ad), vm.str_(k.get("mode", kip))
    olay(vm, "dosya açma", f"{ad}  ({kip})")
    d = disk(vm)
    if d.kendi and taban(ad) in ("challenge.py", "challenge") and "r" in kip:
        from .sanaldisk import Kayit
        return Dosya(vm, Kayit(ad, d.kendi, d.kendi), kip)
    q = d.ac_kip(ad, kip)
    if q is None:
        if "flag" in ad.lower() and not d.ornek and "r" in kip:
            q = d.ac(ad, True, False, False, True)
            q.v[:], q.yazildi = b"flag.txt iceriginiz burada olur\n", False
        else:
            vm.hata(FileNotFoundError, f"[Errno 2] No such file or directory: '{ad}'")
    return Dosya(vm, q, kip)


pymodul.YERLESIK["open"] = pymodul.YERLESIK["file"] = ac


# ==================== şifreleme ====================

class Sifre:
    """Crypto.Cipher nesnesi"""
    acik = ("encrypt", "decrypt", "encrypt_and_digest", "decrypt_and_verify", "digest", "verify", "update", "iv", "IV", "nonce", "block_size", "key_size", "finalize", "seek")

    def __init__(self, vm, ad, k, kip, iv=None, seg=8, sayac=0, nonce=None):
        self.vm, self.ad, self.k, self.kip, self.seg, self.sayac = vm, ad, k, kip, seg, sayac
        n = 8 if "DES" in ad or ad in ("BLOWFISH", "ARC2") else 16
        if iv is None and kip in ("CBC", "CFB", "OFB"):
            iv = disk(vm).rastgele(n)
        if nonce is None and kip in ("GCM", "EAX", "CTR", "CHACHA20", "SALSA20"):
            nonce = disk(vm).rastgele(16 if kip in ("GCM", "EAX") else 8)
        self.iv = self.IV = iv
        self.nonce, self.block_size, self.ham, self.verilen = nonce, n, b"", 0
        if ad == "AES" and len(k) not in (16, 24, 32):
            vm.hata(ValueError, f"Incorrect AES key length ({len(k)} bytes)")

    def _bas(self):
        """Kipe göre çözücüye verilecek IV"""
        if self.kip == "GCM":
            return self.nonce + b"\0\0\0\2" if len(self.nonce) == 12 else _ghash_bas(self.k, self.nonce)
        if self.kip == "EAX":
            return _omac(self.k, 0, self.nonce)
        if self.kip == "CTR":
            return self.nonce + int(self.sayac).to_bytes(16 - len(self.nonce), "big")
        return self.iv or b""

    def _y(self, v, coz):
        v = bb(v)
        vm = self.vm
        try:
            if self.ad in ("RC4", "CHACHA20", "SALSA20") or self.kip in ("CTR", "GCM", "EAX", "OFB") or self.kip == "CFB":
                h = self.ham + v
                if self.ad == "RC4":
                    y = S.rc4(self.k, h)
                elif self.ad == "CHACHA20":
                    y = kripto.chacha20(self.k, self.nonce, h)
                elif self.ad == "SALSA20":
                    y = kripto.salsa20(self.k, self.nonce, h)
                else:
                    y = kripto.blok(self.ad, "CTR" if self.kip in ("GCM", "EAX") else self.kip, self.k, self._bas(), h, coz, False, self.seg)
                y = y[len(self.ham):]
                self.ham = h
            else:
                iv = self.iv
                if self.kip == "CBC" and self.ham:
                    iv = self.ham
                y = kripto.blok(self.ad, self.kip, self.k, iv, v, coz, False)
                if self.kip == "CBC":
                    self.ham = (v if coz else y)[-self.block_size:]
        except (ValueError, KeyError) as h:
            vm.hata(ValueError, str(h))
        disk(vm).kripto(self.ad, self.kip, self.k, self._bas() if self.kip in ("GCM", "EAX", "CTR") else self.nonce if self.ad in ("CHACHA20", "SALSA20") else iv if self.kip == "CBC" else self.iv, v, y, coz)
        vm.uret(y, vm.s.yer)
        return y

    def encrypt(self, v):
        return self._y(v, False)

    def decrypt(self, v):
        return self._y(v, True)

    def encrypt_and_digest(self, v):
        return self._y(v, False), b"\0" * 16

    def decrypt_and_verify(self, v, *_):
        return self._y(v, True)

    def digest(self):
        return b"\0" * 16

    def verify(self, *_):
        return None

    def update(self, *_):
        return self


def _omac(k, t, v):
    """AES-CMAC (EAX için)"""
    s = S.Aes(k)
    L = int.from_bytes(s.sifrele(b"\0" * 16), "big")

    def iki(x):
        x <<= 1
        return x ^ (1 << 128 | 0x87) if x >> 128 else x
    m = bytes(15) + bytes([t]) + v
    k1 = iki(L)
    k2 = iki(k1)
    if len(m) % 16 == 0:
        m = m[:-16] + (int.from_bytes(m[-16:], "big") ^ k1).to_bytes(16, "big")
    else:
        n = len(m) % 16
        m = m[:-n] + (int.from_bytes(m[-n:] + b"\x80" + bytes(15 - n), "big") ^ k2).to_bytes(16, "big")
    c = b"\0" * 16
    for i in range(0, len(m), 16):
        c = s.sifrele(bytes(a ^ b for a, b in zip(c, m[i:i + 16])))
    return c


def _ghash_bas(k, nonce):
    """GCM: 12 bayttan farklı nonce için ilk sayaç + 1"""
    h = int.from_bytes(S.Aes(k).sifrele(b"\0" * 16), "big")
    v = nonce + b"\0" * (-len(nonce) % 16) + b"\0" * 8 + (8 * len(nonce)).to_bytes(8, "big")
    y = 0
    for i in range(0, len(v), 16):
        x, z, w = y ^ int.from_bytes(v[i:i + 16], "big"), 0, h
        for b in range(127, -1, -1):
            if x >> b & 1:
                z ^= w
            w = w >> 1 ^ (0xE1 << 120 if w & 1 else 0)
        y = z
    j = y.to_bytes(16, "big")
    return j[:12] + (int.from_bytes(j[12:], "big") + 1 & 0xFFFFFFFF).to_bytes(4, "big")


def crypto(vm, ad):
    kip = {"MODE_ECB": 1, "MODE_CBC": 2, "MODE_CFB": 3, "MODE_OFB": 5, "MODE_CTR": 6, "MODE_EAX": 9, "MODE_GCM": 11}
    ters = {v: k[5:] for k, v in kip.items()}

    def yeni(tur):
        def g(k=None, mode=1, *a, **q):
            k = bb(q.get("key", k))
            if tur in ("CHACHA20", "SALSA20", "RC4"):
                return Sifre(vm, tur, k, tur, nonce=bb(q["nonce"]) if q.get("nonce") is not None else None)
            m = ters.get(mode if isinstance(mode, int) else 1, "ECB")
            iv = a[0] if a else q.get("iv", q.get("IV"))
            nn = q.get("nonce", iv if m in ("GCM", "EAX", "CTR") else None)
            sy = q.get("initial_value", 0) or 0
            c = q.get("counter")
            if m == "CTR" and isinstance(c, Modul) and "bas" in c.d:
                nn, sy = c.d["on"], c.d["bas"]
            if isinstance(sy, (bytes, bytearray)):
                sy = int.from_bytes(sy, "big")
            return Sifre(vm, tur, k, m, bb(iv) if iv is not None else None, q.get("segment_size", 8), sy, bb(nn) if nn is not None else None)
        return g
    es = S.crypto(vm, ad)
    d = es.d
    C = {a: Modul(a, {"new": yeni(t), "block_size": 8 if "DES" in t else 16, "key_size": (16, 24, 32), **kip}) for a, t in (("AES", "AES"), ("DES", "DES"), ("DES3", "3DES"), ("ARC4", "RC4"), ("ChaCha20", "CHACHA20"), ("Salsa20", "SALSA20"))}

    class Rsa:
        acik = ("encrypt", "decrypt")

        def encrypt(self, v):
            disk(vm).rsa = True
            olay(vm, "RSA ile şifreleme", f"{len(v)} bayt")
            return disk(vm).rastgele(256)

        def decrypt(self, v, *a):
            return v
    C["PKCS1_OAEP"] = C["PKCS1_v1_5"] = Modul("PKCS1", {"new": lambda *a, **k: Rsa()})
    d["Cipher"] = Modul("Cipher", {**C, "_mode_cbc": Bos(vm, "m")})
    d["Random"] = Modul("Random", {"get_random_bytes": lambda n: disk(vm).rastgele(n), "new": lambda: Modul("r", {"read": lambda n: disk(vm).rastgele(n)}), "random": pymodul.modul(vm, "random")})
    u = d["Util"].d

    def unpad(v, n=16, style="pkcs7", *a, **k):
        if style != "pkcs7":
            return v.rstrip(b"\0") if style == "x923" else v[:v.rfind(b"\x80")]
        p = v[-1] if v else 0
        if not 0 < p <= n or v[-p:] != bytes([p]) * p:
            vm.hata(ValueError, "Padding is incorrect.")
        vm.uret(v[:-p], vm.s.yer)
        return v[:-p]
    u["Padding"] = Modul("Padding", {"unpad": unpad, "pad": lambda v, n=16, *a, **k: v + bytes([n - len(v) % n]) * (n - len(v) % n)})
    u["Counter"] = Modul("Counter", {"new": lambda nbits=128, prefix=b"", initial_value=1, **k: Modul("sayac", {"on": bb(prefix), "bas": initial_value})})
    d["Protocol"] = Modul("Protocol", {"KDF": Modul("KDF", {"PBKDF2": lambda p, s, dkLen=16, count=1000, prf=None, hmac_hash_module=None, **k: hashlib.pbkdf2_hmac(_oz_ad(hmac_hash_module) or "sha1", bb(p), bb(s), min(count, 1_000_000), dkLen), "scrypt": lambda p, s, key_len, N=16384, r=8, p_=1, **k: hashlib.scrypt(bb(p), salt=bb(s), n=min(N, 1 << 17), r=r, p=k.get("p", p_), maxmem=1 << 29, dklen=key_len)})})

    def al(v, *a, **k):
        olay(vm, "RSA anahtarı", bb(v).decode("latin-1")[:1500])
        return Bos(vm, "RSA.key")
    d["PublicKey"] = Modul("PublicKey", {"RSA": Modul("RSA", {"import_key": al, "importKey": al, "generate": lambda *a: Bos(vm, "RSA.key"), "construct": lambda *a: Bos(vm, "RSA.key")})})
    return Modul(ad, d)


def _oz_ad(m):
    return {"SHA256": "sha256", "SHA512": "sha512", "SHA1": "sha1", "MD5": "md5"}.get(getattr(m, "ad", ""), "")


def fernet_kur(k, v, iv, saat):
    h = base64.urlsafe_b64decode(k)
    g = b"\x80" + struct.pack(">Q", saat) + iv + kripto.blok("AES", "CBC", h[16:], iv, v, False, True)
    return base64.urlsafe_b64encode(g + hmac.new(h[:16], g, "sha256").digest())


def cryptography(vm, ad):
    class F:
        acik = ("encrypt", "decrypt")

        def __init__(self, k):
            self.k = bb(k)
            try:
                if len(base64.urlsafe_b64decode(self.k)) != 32:
                    raise ValueError
            except ValueError:
                vm.hata(ValueError, "Fernet key must be 32 url-safe base64-encoded bytes.")

        def encrypt(self, v):
            d = disk(vm)
            y = fernet_kur(self.k, bb(v), d.rastgele(16), d.saat)
            d.kripto("Fernet", "", self.k, b"", bb(v), y)
            return y

        def decrypt(self, v, *a, **k):
            try:
                y = S.fernet(self.k, bb(v))
            except ValueError:
                vm.hata(ValueError, "InvalidToken")
            vm.uret(y, vm.s.yer)
            return y

    def fe(k):
        return F(k)
    fm = Modul("Fernet", {"generate_key": lambda: base64.urlsafe_b64encode(disk(vm).rastgele(32))})

    class Akis:
        acik = ("update", "finalize", "finalize_with_tag", "tag", "authenticate_additional_data")
        tag = b"\0" * 16

        def __init__(self, s, coz):
            self.s, self.coz, self.art = s, coz, b""

        def update(self, v):
            v = self.art + bb(v)
            n = len(v) if self.s.kip not in ("CBC", "ECB") else len(v) // self.s.block_size * self.s.block_size
            self.art = v[n:]
            return self.s._y(v[:n], self.coz) if n else b""

        def finalize(self):
            return b""

        def authenticate_additional_data(self, *_):
            pass

    class Cip:
        acik = ("encryptor", "decryptor")

        def __init__(self, a, m):
            t, k, nn = a.d["t"], a.d["k"], a.d.get("nonce")
            kp, iv = (m.d["m"], m.d["iv"]) if m is not None else (t, None)
            if t == "CHACHA20":
                nn = nn[4:]
            self.a = (vm, "RC4" if t == "ARC4" else t, k, kp, iv if kp not in ("CTR", "GCM") else None, m.d.get("seg", 128) if m is not None else 8, 0, iv if kp in ("CTR", "GCM") else nn)

        def encryptor(self):
            return Akis(Sifre(*self.a), False)

        def decryptor(self):
            return Akis(Sifre(*self.a), True)
    alg = Modul("algorithms", {a: (lambda k, *n, _t=t: Modul("alg", {"t": _t, "k": bb(k), "nonce": n[0] if n else None, "block_size": 64 if "DES" in _t else 128})) for a, t in (("AES", "AES"), ("AES256", "AES"), ("AES128", "AES"), ("TripleDES", "3DES"), ("ARC4", "ARC4"), ("ChaCha20", "CHACHA20"))})
    alg.d["AES"] = lambda k: Modul("alg", {"t": "AES", "k": bb(k), "block_size": 128})
    mod = Modul("modes", {a: (lambda iv=b"", *x, _m=b, _s=s, **q: Modul("mode", {"m": _m, "iv": bb(iv), "seg": _s})) for a, b, s in (("CBC", "CBC", 8), ("ECB", "ECB", 8), ("CTR", "CTR", 8), ("CFB", "CFB", 128), ("CFB8", "CFB", 8), ("OFB", "OFB", 8), ("GCM", "GCM", 8))})

    class Pad:
        acik = ("padder", "unpadder", "update", "finalize")

        def __init__(self, n, ne=None):
            self.n, self.ne, self.v = n // 8, ne, b""

        def padder(self):
            return Pad(self.n * 8, "p")

        def unpadder(self):
            return Pad(self.n * 8, "u")

        def update(self, v):
            self.v += bb(v)
            return b""

        def finalize(self):
            v, n = self.v, self.n
            return v + bytes([n - len(v) % n]) * (n - len(v) % n) if self.ne == "p" else v[:-v[-1]] if v else v

    class Kdf:
        acik = ("derive",)

        def __init__(self, algorithm=None, length=32, salt=b"", iterations=100000, backend=None, **k):
            self.a = (getattr(algorithm, "ad", "sha256"), length, salt or b"", iterations)

        def derive(self, v):
            h, n, t, i = self.a
            return hashlib.pbkdf2_hmac(h, bb(v), t, min(i, 2_000_000), n)
    oz = Modul("hashes", {a: (lambda *_, _a=a: Modul(_a.lower(), {})) for a in ("SHA256", "SHA1", "SHA512", "MD5", "SHA384")})
    aead = Modul("aead", {"AESGCM": lambda k: Modul("gcm", {"encrypt": lambda nn, v, *a: Sifre(vm, "AES", bb(k), "GCM", nonce=bb(nn))._y(v, False) + b"\0" * 16, "decrypt": lambda nn, v, *a: Sifre(vm, "AES", bb(k), "GCM", nonce=bb(nn))._y(v[:-16], True)}), "ChaCha20Poly1305": lambda k: Modul("ccp", {"encrypt": lambda nn, v, *a: _ccp(vm, bb(k), bb(nn), bb(v)) + b"\0" * 16, "decrypt": lambda nn, v, *a: _ccp(vm, bb(k), bb(nn), bb(v)[:-16])})})
    cph = Modul("ciphers", {"Cipher": lambda algorithm, mode=None, backend=None: Cip(algorithm, mode), "algorithms": alg, "modes": mod, "aead": aead})

    def yukle(v, *a, **k):
        olay(vm, "RSA anahtarı", bb(v).decode("latin-1")[:1500])
        return Bos(vm, "RSA.key")
    pr = Modul("primitives", {"ciphers": cph, "padding": Modul("padding", {"PKCS7": Pad}), "hashes": oz, "kdf": Modul("kdf", {"pbkdf2": Modul("pbkdf2", {"PBKDF2HMAC": Kdf})}), "serialization": Modul("serialization", {"load_pem_public_key": yukle, "load_pem_private_key": yukle}), "asymmetric": Bos(vm, "asymmetric")})
    f = Modul("fernet", {"Fernet": _Cagrilir(fe, fm.d), "InvalidToken": ValueError})
    return Modul(ad, {"fernet": f, "hazmat": Modul("hazmat", {"primitives": pr, "backends": Modul("backends", {"default_backend": lambda: None})})})


def _ccp(vm, k, nn, v):
    y = kripto.chacha20(k, nn, v, 1)
    disk(vm).kripto("CHACHA20", "1", k, nn, v, y)
    return y


class _Cagrilir:
    """Hem çağrılan hem de niteliği olan nesne: Fernet(k) ve Fernet.generate_key()"""
    def __init__(self, f, d):
        self.f, self.d, self.acik = f, d, tuple(d)

    def __call__(self, *a, **k):
        return self.f(*a, **k)

    def __getattr__(self, ad):
        try:
            return self.__dict__["d"][ad]
        except KeyError:
            raise AttributeError(ad) from None


# ==================== sistem ====================

PATHLIB = '''
import os as _o
class Path:
    def __init__(self, *a):
        self.yol = "/".join([x.yol if isinstance(x, Path) else x for x in a]) if a else "."
        self.name = _o.path.basename(self.yol)
        self.suffix = _o.path.splitext(self.name)[1]
        self.stem = _o.path.splitext(self.name)[0]
    def __str__(self): return self.yol
    def __repr__(self): return self.yol
    def __fspath__(self): return self.yol
    def __truediv__(self, b): return Path(self.yol, str(b))
    def __eq__(self, b): return str(self) == str(b)
    @property
    def parent(self): return Path(_o.path.dirname(self.yol) or ".")
    def read_bytes(self): return open(self.yol, "rb").read()
    def read_text(self, *a, **k): return open(self.yol, "r").read()
    def write_bytes(self, v): return open(self.yol, "wb").write(v)
    def write_text(self, v, *a, **k): return open(self.yol, "w").write(v)
    def open(self, *a, **k): return open(self.yol, *a, **k)
    def exists(self): return _o.path.exists(self.yol)
    def is_file(self): return _o.path.isfile(self.yol)
    def is_dir(self): return _o.path.isdir(self.yol)
    def iterdir(self): return [Path(self.yol, x) for x in _o.listdir(self.yol)]
    def glob(self, k): return [Path(self.yol, x) for x in _o.listdir(self.yol) if _o._uyar(x, k)]
    def rglob(self, k): return self.glob(k)
    def unlink(self, *a, **k): _o.remove(self.yol)
    def rename(self, b): _o.rename(self.yol, str(b)); return Path(str(b))
    def replace(self, b): _o.rename(self.yol, str(b)); return Path(str(b))
    def with_suffix(self, s): return Path(_o.path.splitext(self.yol)[0] + s)
    def with_name(self, s): return Path(_o.path.dirname(self.yol) or ".", s)
    def absolute(self): return self
    def resolve(self): return self
    def expanduser(self): return self
    def mkdir(self, *a, **k): pass
    def joinpath(self, *a): return Path(self.yol, *a)
    @staticmethod
    def home(): return Path("/home/kali")
    @staticmethod
    def cwd(): return Path(".")
PurePath = PosixPath = WindowsPath = Path
'''


def modul(vm, ad):
    M = lambda d: Modul(ad, d)
    s_ = vm.str_
    y_ = lambda x: yol_yazi(vm, x)

    def ol(tur, bic=lambda *a, **k: ", ".join(vm.repr_(x)[:300] for x in a), don=None):
        def g(*a, **k):
            olay(vm, tur, bic(*a, **k))
            return don
        return g
    if ad == "os":
        es = ESKI(vm, ad)
        e = es.d
        D = lambda: disk(vm)

        def uyar(x, k):
            return re.fullmatch(re.escape(s_(k)).replace(r"\*", ".*").replace(r"\?", "."), x) is not None

        def yur(yol=".", *a, **k):
            return [(y_(yol), [], D().adlar())]

        def sil(x, *a, **k):
            olay(vm, "dosya silme", y_(x))
            if not D().sil(y_(x)):
                vm.hata(FileNotFoundError, y_(x))

        def adla(a, b, *_):
            olay(vm, "dosya adını değiştirme", f"{y_(a)}  →  {y_(b)}")
            if not D().tasi(y_(a), y_(b)):
                vm.hata(FileNotFoundError, y_(a))

        def boy(x):
            k = D().bul(y_(x))
            return len(k.v) if k else 0

        def dizin_mi(x):
            x = y_(x)
            return D().bul(x) is None and "." not in taban(x) or x in (".", "..", "/")
        p = e["path"].d
        p.update({"join": lambda *a: re.sub(r"(?<!:)//+", "/", "/".join(y_(x) for x in a if y_(x))), "exists": lambda x: (olay(vm, "dosya var mı", y_(x)), D().bul(y_(x)) is not None or dizin_mi(x) and not re.search(r"(?i)key|lock", y_(x)))[1], "isfile": lambda x: D().bul(y_(x)) is not None, "isdir": dizin_mi, "basename": lambda x: re.split(r"[\\/]", y_(x))[-1], "dirname": lambda x: y_(x)[:max(y_(x).rfind("/"), y_(x).rfind("\\"), 0)], "abspath": y_, "realpath": y_, "getsize": boy, "splitext": _uzanti(y_), "split": lambda x: (p["dirname"](x), p["basename"](x)), "expanduser": lambda x: y_(x).replace("~", EV), "normpath": y_, "relpath": lambda x, *a: y_(x), "islink": lambda x: False, "sep": "/", "isabs": lambda x: y_(x).startswith("/"), "getmtime": lambda x: float(D().saat), "getctime": lambda x: float(D().saat), "expandvars": lambda x: re.sub(r"%(\w+)%|\$(\w+)", lambda m: ORTAM.get((m.group(1) or m.group(2)).upper(), m.group(0)), y_(x))})

        class St:
            acik = ("st_size", "st_mtime", "st_mode")

            def __init__(self, x):
                self.st_size, self.st_mtime, self.st_mode = boy(x), float(D().saat), 0o100644

        class Gir:
            acik = ("name", "path", "is_file", "is_dir", "stat")

            def __init__(self, a, yol):
                self.name, self.path = a, f"{yol}/{a}"

            def is_file(self, **k):
                return True

            def is_dir(self, **k):
                return False

            def stat(self):
                return St(self.name)

        def ort(x, v=None):
            olay(vm, "ortam değişkeni okuma", s_(x))
            return ORTAM.get(s_(x).upper(), v)
        kom = lambda x, *a, **k: (olay(vm, "komut çalıştırma", s_(x)), 0)[1]
        e.update({"listdir": lambda x=".": D().adlar(), "scandir": lambda x=".": [Gir(a, y_(x)) for a in D().adlar()], "walk": yur, "remove": sil, "unlink": sil, "rename": adla, "replace": adla, "renames": adla, "stat": St, "getcwd": lambda: EV, "chdir": lambda x: None, "urandom": lambda n: D().rastgele(n), "_uyar": uyar, "getenv": ort, "environ": Modul("environ", {"get": ort, **ORTAM}), "system": kom, "startfile": kom, "popen": lambda x, *a: (olay(vm, "komut çalıştırma", s_(x)), Modul("p", {"read": lambda: "", "close": lambda: None, "readlines": lambda: []}))[1], "execv": kom, "execl": lambda *a: olay(vm, "komut çalıştırma", " ".join(map(s_, a[1:] or a))), "fork": lambda: 0, "setsid": lambda: 0, "dup2": lambda *a: olay(vm, "ters kabuk", "girdi ve çıktıyı ağa bağlıyor (os.dup2)"), "kill": ol("işlem kapatma"), "chmod": lambda *a: None, "getlogin": lambda: "kali", "rmdir": lambda *a: None, "removedirs": lambda *a: None, "mkdir": lambda *a, **k: None, "makedirs": lambda *a, **k: None, "O_RDWR": 2})
        e["environ"] = _Ortam(vm, ort)
        return es
    if ad == "glob":
        def ara(k, **q):
            k = y_(k)
            t = re.split(r"[\\/]", k)[-1]
            r = re.escape(t).replace(r"\*", ".*").replace(r"\?", ".")
            on = k[:len(k) - len(t)].replace("**/", "")
            olay(vm, "dosya arama", k)
            return [on + a for a in disk(vm).adlar() if re.fullmatch(r, a)]
        return M({"glob": ara, "iglob": ara})
    if ad == "shutil":
        def kop(a, b, *_, **k):
            a, b = y_(a), y_(b)
            if taban(a) in ("challenge.py", "python3", "challenge"):
                olay(vm, "kendini kopyalama", b)
                if re.search(r"(?i)startup|autostart|init\.d", b):
                    olay(vm, "kalıcılık", f"Kendini başlangıca kopyalıyor: {b}")
            else:
                olay(vm, "dosya kopyalama", f"{a}  →  {b}")
                disk(vm).tasi(a, b, True)
            return b
        return M({"copy": kop, "copyfile": kop, "copy2": kop, "copytree": kop, "move": lambda a, b: (olay(vm, "dosya adını değiştirme", f"{y_(a)}  →  {y_(b)}"), disk(vm).tasi(y_(a), y_(b)))[0], "rmtree": ol("dosya silme"), "which": lambda x: None, "disk_usage": lambda x: (10 ** 11, 10 ** 10, 9 * 10 ** 10), "make_archive": ol("arşivleme", don="arsiv.zip")})
    if ad == "pathlib":
        k = pykod.derle(PATHLIB)
        g = {"__name__": "pathlib", "__builtins__": None}
        vm.kod_no(k)
        vm.yurut(k, g, g)
        return M({a: g[a] for a in ("Path", "PurePath", "PosixPath", "WindowsPath")})
    if ad == "time":
        e = ESKI(vm, ad)
        zaman = lambda x=None: time.gmtime(x if x is not None else disk(vm).saat)
        def bicimle(b, t):
            y = time.strftime(b, t if isinstance(t, (tuple, time.struct_time)) else zaman())
            disk(vm).__dict__.setdefault("bicim", []).append((b, y))
            return y
        bak = lambda: setattr(vm.s, "yer", vm.s.yer) or vm.__dict__.__setitem__("saate_bakti", True) or float(disk(vm).saat)
        e.d.update({"time": bak, "time_ns": lambda: int(bak()) * 10 ** 9, "strftime": lambda b, t=None: bicimle(b, t), "localtime": lambda x=None: tuple(zaman(x)), "gmtime": lambda x=None: tuple(zaman(x)), "ctime": lambda *a: time.asctime(zaman()), "asctime": lambda *a: time.asctime(zaman()), "mktime": lambda t: float(disk(vm).saat)})
        return e
    if ad == "random":
        from .tarif import KayitRnd
        vm.rnd = KayitRnd()
        e = ESKI(vm, ad)
        KayitRnd.kayit = disk(vm).rlog = []
        vm.rnd.seed(int.from_bytes(disk(vm).rastgele(4), "big"))
        e.d["randbytes"] = lambda n: vm.rnd.randbytes(n)
        return e
    if ad == "secrets":
        e = ESKI(vm, ad)
        e.d.update({"token_bytes": lambda n=32: disk(vm).rastgele(n), "token_hex": lambda n=32: disk(vm).rastgele(n).hex(), "token_urlsafe": lambda n=32: base64.urlsafe_b64encode(disk(vm).rastgele(n)).rstrip(b"=").decode(), "SystemRandom": lambda: Modul("sr", {a: getattr(random.Random(1), a) for a in ("choice", "randint", "sample", "choices", "getrandbits", "randrange")})})
        return e
    if ad == "uuid":
        u = lambda: Modul("uuid", {"hex": disk(vm).rastgele(16).hex(), "bytes": disk(vm).rastgele(16)})
        return M({"uuid4": u, "uuid1": u, "getnode": lambda: 0x0242AC110002})
    if ad in ("Crypto", "Cryptodome"):
        return crypto(vm, ad)
    if ad == "cryptography":
        return cryptography(vm, ad)
    if ad == "pyaes":
        class Py:
            acik = ("encrypt", "decrypt")

            def __init__(self, k, kip, iv=None):
                self.s = Sifre(vm, "AES", bb(k), kip, bb(iv) if iv is not None else b"\0" * 16, 8, 1, b"")
                self.encrypt, self.decrypt = self.s.encrypt, self.s.decrypt
        return M({"AESModeOfOperationCTR": lambda k, c=None: Py(k, "CTR"), "AESModeOfOperationCBC": lambda k, iv=None: Py(k, "CBC", iv), "AESModeOfOperationECB": lambda k: Py(k, "ECB")})
    if ad == "socket":
        class So:
            acik = ("connect", "connect_ex", "send", "sendall", "sendto", "recv", "close", "bind", "listen", "accept", "settimeout", "setsockopt", "fileno", "makefile", "shutdown", "recvfrom", "__enter__", "__exit__")
            n = 0

            def connect(self, a):
                olay(vm, "C2 bağlantısı", f"{s_(a[0])}:{s_(a[1])}")
                return 0
            connect_ex = connect

            def bind(self, a):
                olay(vm, "bağlantı bekleme", f"{s_(a[1])} numaralı portu açıp bağlantı bekliyor")

            def _g(self, v, a=None):
                olay(vm, "ağa gönderilen", bb(v).decode("utf-8", "replace"))
                if a:
                    olay(vm, "C2 bağlantısı", f"{s_(a[0])}:{s_(a[1])}  (UDP)")
                return len(v)
            send = sendall = sendto = _g

            def recv(self, n=1024):
                So.n += 1
                if So.n % 4 == 0:
                    raise pymodul.Bitti("ağdan komut bekliyor")
                return b"" if So.n % 2 else b"exit"

            def recvfrom(self, n=1024):
                return self.recv(n), ("10.0.0.1", 4444)

            def accept(self):
                So.n += 1
                if So.n > 5:
                    raise pymodul.Bitti("bağlantı bekliyor")
                return So(), ("10.0.0.1", 50000)

            def fileno(self):
                return 5

            def makefile(self, *a, **k):
                return Bos(vm, "socket.file")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
            close = listen = settimeout = setsockopt = shutdown = lambda self, *a: None
        ip = lambda x: (olay(vm, "alan adı sorgusu", s_(x)), "198.18.0.1")[1]

        def bagla(a, *k, **q):
            o = So()
            o.connect(a)
            return o
        return M({"socket": lambda *a, **k: So(), "create_connection": bagla, "gethostname": lambda: "BILGISAYAR", "gethostbyname": ip, "getaddrinfo": lambda h, p, *a, **k: [(2, 1, 6, "", (ip(h), p))], "getfqdn": lambda *a: "BILGISAYAR", "AF_INET": 2, "SOCK_STREAM": 1, "SOCK_DGRAM": 2, "SOL_SOCKET": 1, "SO_REUSEADDR": 2, "AF_INET6": 10, "error": OSError, "timeout": OSError, "inet_aton": lambda x: bytes(int(q) for q in s_(x).split(".")), "SHUT_RDWR": 2, "IPPROTO_TCP": 6})
    if ad in ("requests", "urllib", "urllib2", "httpx", "wget"):
        class Yn:
            acik = ("content", "text", "status_code", "ok", "json", "read", "iter_content", "raise_for_status", "headers", "decode", "close", "__enter__", "__exit__", "url", "getcode")

            def __init__(self, u):
                self.url, self.content, self.text, self.status_code, self.ok, self.headers = u, b"ZararliLens sahte indirme", "ZararliLens sahte indirme", 200, True, {}

            def json(self):
                return {}

            def read(self, *a):
                return self.content

            def iter_content(self, *a, **k):
                return [self.content]

            def raise_for_status(self):
                pass

            def close(self):
                pass

            def getcode(self):
                return 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def ist(fi):
            def g(u, *a, **k):
                u = s_(u.d["u"]) if isinstance(u, Modul) and "u" in u.d else s_(u)
                olay(vm, "HTTP isteği", f"{fi} {u}")
                b = k.get("headers")
                if isinstance(b, dict):
                    for x, y in b.items():
                        olay(vm, "user-agent" if s_(x).lower() == "user-agent" else "HTTP başlığı", s_(y) if s_(x).lower() == "user-agent" else f"{s_(x)}: {s_(y)}")
                for x in ("data", "json", "files", "params"):
                    if k.get(x) is not None:
                        olay(vm, "ağa gönderilen", vm.repr_(k[x])[:1500])
                return Yn(u)
            return g

        def indir(u, f=None, *a, **k):
            f = f if f is not None else k.get("out")
            olay(vm, "indirme", f"{s_(u)}  →  {y_(f) if f is not None else taban(s_(u))}")
            return (y_(f) if f is not None else taban(s_(u))), {}
        d = {a: ist(a.upper()) for a in ("get", "post", "put", "delete", "head", "patch")} | {"request": lambda fi, u, *a, **k: ist(s_(fi).upper())(u, *a, **k), "exceptions": Modul("exceptions", {"RequestException": OSError, "ConnectionError": OSError, "Timeout": OSError}), "RequestException": OSError}
        d["Session"] = d["session"] = d["Client"] = lambda *a, **k: Modul("Session", {**d, "headers": {}, "close": lambda: None})
        if ad == "wget":
            return M({"download": lambda *a, **k: indir(*a, **k)[0]})
        if ad in ("urllib", "urllib2"):
            import urllib.parse as P
            rq = Modul("request", {"urlopen": lambda u, *a, **k: ist("POST" if a or k.get("data") else "GET")(u), "urlretrieve": indir, "Request": lambda u, *a, **k: (ist("POST" if a or k.get("data") else "GET")(u, headers=k.get("headers")), Modul("rq", {"u": s_(u), "add_header": lambda x, y: olay(vm, "HTTP başlığı", f"{s_(x)}: {s_(y)}")}))[1], "build_opener": lambda *a: Bos(vm, "opener"), "install_opener": lambda *a: None})
            return M({"request": rq, "parse": Modul("parse", {a: getattr(P, a) for a in ("quote", "unquote", "urlencode", "quote_plus", "unquote_plus", "urljoin")}), "error": Modul("error", {"URLError": OSError, "HTTPError": OSError}), **rq.d, "urlencode": P.urlencode, "quote": P.quote})
        return M(d)
    if ad == "subprocess":
        def ko(x, *a, **k):
            olay(vm, "komut çalıştırma", " ".join(map(s_, x)) if isinstance(x, (list, tuple)) else s_(x))
            return Modul("sonuc", {"stdout": b"", "stderr": b"", "returncode": 0, "communicate": lambda *a, **k: (b"", b""), "wait": lambda *a: 0, "poll": lambda: 0, "pid": 1001, "read": lambda: b"", "kill": lambda: None})
        return M({"run": ko, "Popen": ko, "call": lambda *a, **k: (ko(*a, **k), 0)[1], "check_call": lambda *a, **k: (ko(*a, **k), 0)[1], "check_output": lambda *a, **k: (ko(*a, **k), b"")[1], "getoutput": lambda *a: (ko(*a), "")[1], "PIPE": -1, "DEVNULL": -3, "STDOUT": -2, "CREATE_NO_WINDOW": 0x8000000, "STARTUPINFO": lambda: Modul("si", {"dwFlags": 0}), "STARTF_USESHOWWINDOW": 1})
    if ad in ("winreg", "_winreg"):
        kok = {"HKEY_CURRENT_USER": "HKCU", "HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CLASSES_ROOT": "HKCR"}

        class An:
            acik = ("Close", "__enter__", "__exit__")

            def __init__(self, y):
                self.y = y

            def Close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        a_ = lambda x: x.y if isinstance(x, An) else s_(x)

        def acr(k, y="", *a, **q):
            olay(vm, "kayıt defteri açma", f"{a_(k)}\\{s_(y)}")
            return An(f"{a_(k)}\\{s_(y)}")

        def yaz(k, ad_, z, t, v):
            y = f"{a_(k)}\\{s_(ad_)} = {s_(v)}"
            olay(vm, "kayıt defteri yazma", y)
            from .api import KALICI
            if KALICI.search(a_(k) + "\\"):
                olay(vm, "kalıcılık", f"Kayıt defteri: {y}")
        return M({**kok, "OpenKey": acr, "OpenKeyEx": acr, "CreateKey": acr, "CreateKeyEx": acr, "ConnectRegistry": lambda c, k: An(a_(k)), "SetValueEx": yaz, "SetValue": lambda k, y, t, v: yaz(k, y, 0, t, v), "CloseKey": lambda k: None, "QueryValueEx": lambda k, x: vm.hata(FileNotFoundError, "yok"), "DeleteValue": ol("kayıt defteri silme"), "REG_SZ": 1, "REG_DWORD": 4, "REG_BINARY": 3, "REG_EXPAND_SZ": 2, "KEY_ALL_ACCESS": 0xF003F, "KEY_SET_VALUE": 2, "KEY_WRITE": 0x20006, "KEY_READ": 0x20019})
    if ad == "ctypes":
        def dll(ad_):
            def al(x):
                def g(*a, **k):
                    olay(vm, "Windows işlevi", f"{x}({', '.join(vm.repr_(y)[:100] for y in a)})")
                    if re.search(r"VirtualAlloc|WriteProcessMemory|RemoteThread|CreateThread|RtlMoveMemory|QueueUserAPC", x):
                        olay(vm, "bellekte kod çalıştırma", x)
                    if "SystemParametersInfo" in x:
                        olay(vm, "masaüstü resmini değiştirme", ", ".join(vm.repr_(y)[:200] for y in a))
                    if "MessageBox" in x:
                        vm.yaz(" ".join(y for y in a if isinstance(y, str)) + "\n")
                    return 1
                return g
            return _Dll(al)
        w = _Dll(lambda x: dll(x))
        b = ESKI(vm, ad) or Bos(vm, ad)
        d = {"windll": w, "cdll": w, "WinDLL": lambda *a, **k: dll(""), "CDLL": lambda *a, **k: dll(""), "create_string_buffer": lambda x, *a: bytearray(x if isinstance(x, (bytes, bytearray)) else int(x)), "c_char_p": lambda x=None: x, "c_wchar_p": lambda x=None: x, "c_void_p": lambda x=0: x, "c_int": lambda x=0: x, "c_ulong": lambda x=0: x, "byref": lambda x, *a: x, "sizeof": lambda x: 8, "pointer": lambda x: x}
        assert b is not None
        return M(d)
    if ad == "platform":
        return M({"system": lambda: "Windows" if vm.__dict__.get("win_istiyor") else "Linux", "node": lambda: "BILGISAYAR", "machine": lambda: "x86_64", "release": lambda: "10", "platform": lambda *a: "Linux-6.1", "version": lambda: "10.0", "processor": lambda: "x86_64", "uname": lambda: ("Linux", "BILGISAYAR", "6.1", "1", "x86_64", "")})
    if ad == "smtplib":
        class Sm:
            acik = ("login", "sendmail", "starttls", "quit", "send_message", "ehlo", "__enter__", "__exit__", "close")

            def __init__(self, h="", p=25, *a, **k):
                olay(vm, "C2 bağlantısı", f"{s_(h)}:{s_(p)}  (e-posta sunucusu)")

            def login(self, a, b):
                olay(vm, "kullanıcı adı ve parola", f"e-posta: {s_(a)} / {s_(b)}")

            def sendmail(self, a, b, c, *k):
                olay(vm, "ağa gönderilen", f"e-posta {s_(a)} → {s_(b)}: {s_(c)[:500]}")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
            starttls = quit = send_message = ehlo = close = lambda self, *a: None
        return M({"SMTP": Sm, "SMTP_SSL": Sm})
    if ad == "ftplib":
        class Ft:
            acik = ("login", "storbinary", "retrbinary", "quit", "cwd", "connect")

            def __init__(self, h="", ku="", pa="", **k):
                if h:
                    olay(vm, "C2 bağlantısı", f"{s_(h)}:21  (FTP)")
                if ku:
                    self.login(ku, pa)

            def connect(self, h, p=21):
                olay(vm, "C2 bağlantısı", f"{s_(h)}:{p}  (FTP)")

            def login(self, a="", b=""):
                olay(vm, "kullanıcı adı ve parola", f"FTP: {s_(a)} / {s_(b)}")

            def storbinary(self, k, *a):
                olay(vm, "ağa gönderilen", f"FTP {s_(k)}")

            def retrbinary(self, k, *a):
                olay(vm, "indirme", f"FTP {s_(k)}")
            quit = cwd = lambda self, *a: None
        return M({"FTP": Ft, "FTP_TLS": Ft})
    if ad == "pynput" or ad == "keyboard":
        olay(vm, "tuş kaydı", f"klavye tuşlarını dinliyor ({ad})")
        return Bos(vm, ad)
    if ad in ("pyautogui", "PIL", "mss", "pyscreenshot") and ad != "PIL":
        olay(vm, "ekran görüntüsü", ad)
        return Bos(vm, ad)
    if ad == "io":
        def by(v=b""):
            from .sanaldisk import Kayit
            return Dosya(vm, Kayit("bellek", v), "b")

        class Bio(Dosya):
            acik = Dosya.acik + ("getvalue",)

            def getvalue(self):
                return self._t(bytes(self.kay.v))
        from .sanaldisk import Kayit
        assert by
        return M({"BytesIO": lambda v=b"": Bio(vm, Kayit("bellek", v), "b"), "StringIO": lambda v="": Bio(vm, Kayit("bellek", bb(v)), "t"), "open": lambda *a, **k: ac(vm, *a, **k)})
    if ad == "datetime":
        k = pykod.derle(TARIH.replace("SAAT", str(disk(vm).saat)))
        g = {"__name__": "datetime", "__builtins__": None}
        vm.kod_no(k)
        vm.yurut(k, g, g)
        return M({"datetime": g["datetime"], "timedelta": lambda *a, **q: 0, "date": g["datetime"]})
    if ad == "zipfile" or ad == "tarfile" or ad == "pyzipper":
        class Zp:
            acik = ("write", "writestr", "setpassword", "close", "extractall", "namelist", "add", "setencryption", "__enter__", "__exit__")

            def __init__(self, x, *a, **k):
                self.x = x

            def setpassword(self, p):
                olay(vm, "arşiv parolası", bb(p).decode("latin-1"))

            def write(self, x, *a, **k):
                olay(vm, "arşivleme", y_(x))

            def extractall(self, *a, **k):
                if k.get("pwd"):
                    self.setpassword(k["pwd"])

            def namelist(self):
                return []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
            writestr = close = add = setencryption = lambda self, *a, **k: None
        return M({"ZipFile": Zp, "AESZipFile": Zp, "ZIP_DEFLATED": 8, "ZIP_LZMA": 14, "WZ_AES": 3, "open": Zp})
    return ESKI(vm, ad)


TARIH = '''
import time as _t
class datetime:
    def __init__(self, *a): self.t = SAAT
    @staticmethod
    def now(*a): _t.time(); return datetime()
    @staticmethod
    def utcnow(): _t.time(); return datetime()
    @staticmethod
    def today(): _t.time(); return datetime()
    def timestamp(self): return float(self.t)
    def strftime(self, b): return _t.strftime(b)
    def isoformat(self, *a): return _t.strftime("%Y-%m-%dT%H:%M:%S")
    def __str__(self): return _t.strftime("%Y-%m-%d %H:%M:%S")
'''
ORTAM = {"HOME": EV, "USER": "kali", "USERNAME": "kali", "USERPROFILE": "C:\\Users\\kali", "APPDATA": "C:\\Users\\kali\\AppData\\Roaming", "LOCALAPPDATA": "C:\\Users\\kali\\AppData\\Local", "TEMP": "C:\\Users\\kali\\AppData\\Local\\Temp", "TMP": "C:\\Users\\kali\\AppData\\Local\\Temp", "COMPUTERNAME": "BILGISAYAR", "PATH": "/usr/bin", "WINDIR": "C:\\Windows", "PROGRAMDATA": "C:\\ProgramData"}


class _Dll:
    """ctypes.windll.kernel32.X(...)"""
    acik = _hepsi = type("H", (), {"__contains__": lambda s, x: not x.startswith("_")})()

    def __init__(self, f):
        self.__dict__["f"] = f

    def __getattr__(self, ad):
        if ad.startswith("_"):
            raise AttributeError(ad)
        return self.__dict__["f"](ad)


class _Ortam(dict):
    def __init__(self, vm, ort):
        super().__init__(ORTAM)
        self.ort = ort

    def get(self, x, v=None):
        return self.ort(x, v)


def _uzanti(y_):
    def g(x):
        x = y_(x)
        k = x.rfind(".")
        return (x, "") if k <= max(x.rfind("/"), x.rfind("\\")) + 0 or k == 0 else (x[:k], x[k:])
    return g


pymodul.modul = modul
