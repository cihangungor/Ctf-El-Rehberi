"""Python sanal makinesinin yerleşik işlevleri ve güvenli kütüphane karşılıkları."""
import ast
import base64
import binascii
import codecs
import functools
import hashlib
import hmac
import itertools
import math
import operator
import random
import re
import string
import struct
import time
import zlib

from .sanal import Bitti


def _print(vm, *a, **k):
    if k.get("file") is not None and not getattr(k["file"], "ekran", False):
        return
    vm.yaz(vm.str_(k.get("sep", " ") if k.get("sep") is not None else " ").join(vm.str_(x) for x in a) + vm.str_(k.get("end", "\n") if k.get("end") is not None else "\n"))


def _input(vm, soru="", *_):
    vm.yaz(vm.str_(soru))
    x = vm.satir()
    if x is None:
        vm.hata(EOFError, "EOF when reading a line")
    return x


def _raw(vm, soru="", *_):
    x = _input(vm, soru)
    return x.encode("utf-8") if vm.iki else x


def _sirala(vm, x, key=None, reverse=False, **k):
    a = list(vm.hepsi(x))
    return sorted(a, key=(lambda y: vm.cagir(key, [y], {})) if key is not None else None, reverse=bool(reverse))


def _uc(f):
    def g(vm, *a, key=None, default=None, **k):
        a = list(vm.hepsi(a[0])) if len(a) == 1 else list(a)
        if not a:
            return default if default is not None else vm.hata(ValueError, "empty")
        return f(a, key=(lambda y: vm.cagir(key, [y], {})) if key is not None else None)
    return g


def _map(vm, f, *x):
    c = (vm.cagir(f, list(p), {}) for p in zip(*(vm.hepsi(y) for y in x)))
    return list(c) if vm.iki else iter(list(c))


def _filter(vm, f, x):
    c = [y for y in vm.hepsi(x) if vm.dogru(y if f is None else vm.cagir(f, [y], {}))]
    return (b"".join(c) if isinstance(x, bytes) else c) if vm.iki else iter(c)


def _ord(vm, x):
    if vm.iki and isinstance(x, bytes) and len(x) == 1:
        return x[0]
    return ord(x)


def _chr(vm, x):
    return bytes([x]) if vm.iki else chr(x)


def _isinstance(vm, x, t):
    from .pykod import Nesne, Sinif
    t = t if isinstance(t, tuple) else (t,)
    return any(isinstance(x, Nesne) and isinstance(y, Sinif) and x.s.alt(y) or isinstance(y, type) and isinstance(x, y) and not isinstance(x, Nesne) for y in t)


def _super(vm, s=None, o=None):
    from .pykod import Ust
    if s is None:
        import inspect
        f = inspect.currentframe().f_back
        while f:                                        # çağıran VM karesi: __class__ hücresi ve ilk argüman
            if f.f_code.co_name == "_yurut" and "H" in f.f_locals:
                H, L, q = f.f_locals["H"], f.f_locals["L"], f.f_locals["q"]
                if "__class__" in H:
                    ad = q.degisken[0]
                    return Ust(H["__class__"].x, L[ad] if ad in L else H[ad].x)
            f = f.f_back
    return Ust(s, o)


def _eval(vm, x, g=None, L=None):
    from .pykod import derle
    from .python_ import Kod
    if isinstance(x, (str, bytes)):
        try:
            return ast.literal_eval(x if isinstance(x, str) else x.decode())
        except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError, UnicodeError):
            pass
        y = x if isinstance(x, str) else x.decode("utf-8", "replace")
        vm.s.olay.append(("çalışırken açılan kod", y[:3000]))
        k = derle("__sonuc__ = (" + y.strip() + "\n)")
        if k is None:
            vm.hata(SyntaxError, "invalid syntax")
        d = dict(L or {})
        vm.yurut(k, {**(g if g is not None else vm.g), **d}, d)
        return d.get("__sonuc__")
    if isinstance(x, Kod):
        return vm.yurut(x, g if g is not None else vm.g, L if L is not None else vm.g)
    return x


def _compile(vm, x, *_a, **k):
    from .pykod import Modul, derle
    if isinstance(x, (str, bytes)):
        vm.s.olay.append(("çalışırken açılan kod", (x if isinstance(x, str) else x.decode("utf-8", "replace"))[:3000]))
        q = derle(x)
        if q is None:
            vm.hata(SyntaxError, "invalid syntax")
        return Modul("code", {"_kod": q})
    return x


def _exit(vm, x=None):
    if isinstance(x, str):
        vm.yaz(x + "\n")
    raise Bitti("çıkış")


class Dosya:
    """Taklit dosya: okunan boş, yazılan kayda geçer"""
    acik = ("read", "write", "close", "readline", "readlines", "writelines", "flush", "__enter__", "__exit__", "seek")

    def __init__(self, vm, ad, kip, v=b"", ekran=False):
        self.vm, self.ad, self.kip, self.v, self.k, self.ekran = vm, ad, kip, v, 0, ekran

    def _t(self, x):
        return x if "b" in self.kip or self.vm.iki else x.decode("utf-8", "replace")

    def read(self, n=-1):
        n = len(self.v) if n is None or n < 0 else n
        x = self.v[self.k:self.k + n]
        self.k += n
        return self._t(x)

    def readline(self, *_):
        k = self.v.find(b"\n", self.k)
        k = len(self.v) if k < 0 else k + 1
        x = self.v[self.k:k]
        self.k = k
        return self._t(x)

    def readlines(self):
        return [self._t(x) for x in self.v[self.k:].splitlines(True)]

    def __iter__(self):
        return iter(self.readlines())

    def write(self, x):
        y = x.encode("utf-8", "surrogatepass") if isinstance(x, str) else bytes(x)
        if self.ekran:
            self.vm.yaz(y)
        else:
            self.vm.s.yazi.append(y)
        return len(x)

    def writelines(self, x):
        for y in x:
            self.write(y)

    def seek(self, k, *_):
        self.k = k

    def close(self):
        pass

    flush = close

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class Girdi(Dosya):
    acik = ("read", "readline", "readlines", "buffer", "isatty", "fileno")

    def read(self, n=-1):
        v = self.vm
        v.s.okunan += 1
        x = v.girdi[v.gk:] if n is None or n < 0 else v.girdi[v.gk:v.gk + n]
        v.gk += len(x)
        return self._t(x)

    def readline(self, *_):
        x = self.vm.satir()
        return self._t((x + "\n").encode() if x is not None else b"")

    def readlines(self):
        return [self._t(x + b"\n") for x in self.read_b().split(b"\n")]

    def read_b(self):
        v = self.vm
        x, v.gk = v.girdi[v.gk:], len(v.girdi)
        return x

    @property
    def buffer(self):
        return Girdi(self.vm, "stdin", "b")

    def isatty(self):
        return True

    def fileno(self):
        return 0


class Cikti(Dosya):
    acik = ("write", "flush", "buffer", "writelines", "isatty", "encoding", "fileno")
    encoding = "utf-8"

    @property
    def buffer(self):
        return self

    def isatty(self):
        return True

    def fileno(self):
        return 1


def _open(vm, ad, kip="r", *a, **k):
    ad = vm.str_(ad)
    kip = vm.str_(kip)
    vm.s.olay.append(("dosya açma", f"{ad}  ({kip})"))
    d = getattr(vm, "dosyalar", {}).get(ad.replace("\\", "/").rsplit("/", 1)[-1])
    if d is None and "r" in kip and "flag" not in ad.lower():
        vm.hata(FileNotFoundError, f"[Errno 2] No such file or directory: '{ad}'")
    return Dosya(vm, ad, kip, d or b"")


def _pow(vm, a, b, m=None):
    return vm.islem("**", a, b, vm.s.yer) if m is None else pow(a, b, m)


def _dir(vm, *a):
    return []


def _enum(vm, x, start=0):
    return enumerate(vm.hepsi(x), start)


def _getattr(vm, o, ad, *v):
    from .pykod import VmHata
    try:
        return vm.nitelik(o, ad)
    except VmHata:
        if v:
            return v[0]
        raise


def _hasattr(vm, o, ad):
    from .pykod import VmHata
    try:
        vm.nitelik(o, ad)
        return True
    except VmHata:
        return False


def _len(vm, x):
    y = vm.ozel(x, "__len__")
    from .pykod import BOS, Bos
    return y if y is not BOS else 0 if isinstance(x, Bos) else len(x)


def _abs(vm, x):
    return abs(x)


YERLESIK = {
    "print": _print, "input": _input, "raw_input": _raw, "len": _len, "ord": _ord, "chr": _chr, "unichr": lambda vm, x: chr(x), "sorted": _sirala, "min": _uc(min), "max": _uc(max), "map": _map, "filter": _filter, "isinstance": _isinstance, "issubclass": lambda vm, a, b: False,
    "sum": lambda vm, x, s=0: _topla(vm, x, s), "any": lambda vm, x: any(vm.dogru(y) for y in vm.hepsi(x)), "all": lambda vm, x: all(vm.dogru(y) for y in vm.hepsi(x)), "zip": lambda vm, *a, **k: list(zip(*map(vm.hepsi, a))) if vm.iki else zip(*map(vm.hepsi, a)), "enumerate": _enum,
    "reversed": lambda vm, x: iter(list(vm.hepsi(x))[::-1]), "abs": _abs, "hex": lambda vm, x: hex(x).encode() if vm.iki else hex(x), "bin": lambda vm, x: bin(x).encode() if vm.iki else bin(x), "oct": lambda vm, x: oct(x), "round": lambda vm, *a: round(*a), "divmod": lambda vm, a, b: divmod(a, b), "pow": _pow, "repr": lambda vm, x: vm.repr_(x), "ascii": lambda vm, x: ascii(vm.str_(x)),
    "open": _open, "file": _open, "exit": _exit, "quit": _exit, "eval": _eval, "exec": lambda vm, o, g=None, L=None, **k: vm.exec_(o, g, L), "compile": _compile, "iter": lambda vm, x, *a: _iter(vm, x, *a), "next": lambda vm, x, *v: _next(vm, x, *v), "id": lambda vm, x: 140000000000000, "hash": lambda vm, x: hash(x) if isinstance(x, (int, float)) else 0, "callable": lambda vm, x: callable(x) or hasattr(x, "k"),
    "globals": lambda vm: vm.g, "locals": lambda vm: vm.g, "vars": lambda vm, *a: vm.g if not a else getattr(a[0], "d", {}), "dir": _dir, "getattr": _getattr, "hasattr": _hasattr, "setattr": lambda vm, o, a, x: vm.nitelik_yaz(o, a, x), "super": _super, "__import__": lambda vm, ad, *a, **k: vm.ice_al(vm.str_(ad)), "format": lambda vm, x, b="": vm.bicim(x, b), "help": lambda vm, *a: None,
    "staticmethod": lambda vm, f: ["statik", f], "classmethod": lambda vm, f: ["sinif", f], "property": lambda vm, f, *a: ["ozellik", f], "xrange": lambda vm, *a: range(*a), "unicode": lambda vm, x="", *a: vm.str_(x), "long": lambda vm, *a: int(*a), "reduce": lambda vm, f, x, *a: _reduce(vm, f, x, *a), "breakpoint": lambda vm, *a: None, "basestring": lambda vm: None, "intern": lambda vm, x: x,
}


def _topla(vm, x, s):
    for y in vm.hepsi(x):
        s = vm.islem("+", s, y, vm.s.yer)
    return s


def _iter(vm, x, *a):
    if not a:
        return vm.yinele(x)
    c = []
    while len(c) < 100_000:                             # iter(işlev, son)
        y = vm.cagir(x, [], {})
        if vm.karsilastir("==", y, a[0], vm.s.yer):
            break
        c.append(y)
    return iter(c)


def _next(vm, x, *v):
    from .pykod import BOS
    y = vm.sonraki(x)
    if y is BOS:
        return v[0] if v else vm.hata(StopIteration)
    return y


def _reduce(vm, f, x, *a):
    c = list(vm.hepsi(x))
    s = a[0] if a else c.pop(0)
    for y in c:
        s = vm.cagir(f, [s, y], {})
    return s


# ==================== kütüphaneler ====================

class Hash:
    acik = ("update", "digest", "hexdigest", "name", "digest_size", "block_size", "copy")

    def __init__(self, vm, h):
        self.vm, self.h = vm, h
        self.name, self.digest_size, self.block_size = h.name, h.digest_size, h.block_size

    def update(self, x):
        self.h.update(_bb(self.vm, x))

    def digest(self):
        return self.h.digest()

    def hexdigest(self):
        y = self.h.hexdigest()
        self.vm.s.uretilen.setdefault(y.encode(), self.vm.s.yer)
        return y.encode() if self.vm.iki else y

    def copy(self):
        return Hash(self.vm, self.h.copy())


def _bb(vm, x):
    if isinstance(x, str):
        if vm.iki:
            return x.encode()
        vm.hata(TypeError, "Strings must be encoded before hashing")
    return bytes(x)


_yuklu = {}


def _sar(vm, m, adlar, on=""):
    """Zararsız modülün seçilen işlevlerini VM'e aç"""
    c = {}
    for ad in adlar.split():
        if hasattr(m, ad):
            f = getattr(m, ad)
            c[ad] = (lambda *a, _f=f, _ad=ad, **k: vm.guvenli(_f, _ad, a, k)) if callable(f) and not isinstance(f, type) else f
    return c


def modul(vm, ad):
    from .pykod import Bos, Modul
    M = lambda d: Modul(ad, d)
    if ad in ("base64",):
        return M(_sar(vm, base64, "b64decode b64encode b32decode b32encode b16decode b16encode b85decode b85encode a85decode a85encode urlsafe_b64decode urlsafe_b64encode standard_b64decode standard_b64encode decodebytes encodebytes") | {"decodestring": lambda x: base64.b64decode(x), "encodestring": lambda x: base64.encodebytes(x)})
    if ad == "binascii":
        return M(_sar(vm, binascii, "hexlify unhexlify a2b_hex b2a_hex a2b_base64 b2a_base64 crc32 crc_hqx"))
    if ad == "zlib":
        def ac(x, *a, **k):
            d = zlib.decompressobj(*(a[:1] or [k.get("wbits", 15)]))
            y = d.decompress(x, 20_000_000)
            vm.uret(y, vm.s.yer)
            return y
        return M({"decompress": ac, "compress": lambda x, *a: zlib.compress(x), "crc32": lambda x, *a: zlib.crc32(x, *a), "adler32": lambda x, *a: zlib.adler32(x, *a), "error": ValueError, "MAX_WBITS": 15})
    if ad in ("lzma", "bz2", "gzip"):
        import bz2
        import lzma

        def ac(x, *a, **k):
            y = {"lzma": lambda: lzma.LZMADecompressor().decompress(x, 20_000_000), "bz2": lambda: bz2.BZ2Decompressor().decompress(x, 20_000_000), "gzip": lambda: zlib.decompressobj(31).decompress(x, 20_000_000)}[ad]()
            vm.uret(y, vm.s.yer)
            return y
        return M({"decompress": ac})
    if ad in ("hashlib", "md5", "sha"):
        d = {x: (lambda *a, _x=x, **k: Hash(vm, getattr(hashlib, _x)(*[_bb(vm, y) for y in a[:1]]))) for x in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s")}
        d["new"] = lambda x="md5", *a, **k: Hash(vm, hashlib.new(vm.str_(x), *[_bb(vm, y) for y in a]))
        return M(d)
    if ad == "hmac":
        return M({"new": lambda k, m=None, digestmod="md5": Hash(vm, hmac.new(k, m, digestmod if isinstance(digestmod, str) else digestmod().name)), "compare_digest": lambda a, b: vm.karsilastir("==", a, b, vm.s.yer)})
    if ad == "string":
        return M({x: getattr(string, x) for x in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits", "punctuation", "printable", "whitespace")} | {"letters": string.ascii_letters, "lowercase": string.ascii_lowercase, "uppercase": string.ascii_uppercase, "maketrans": lambda a, b: bytes.maketrans(_x(a), _x(b)) if vm.iki else str.maketrans(a, b), "join": lambda x, s=" ": s.join(x)})
    if ad in ("math", "cmath"):
        return M(_sar(vm, math, "sqrt floor ceil gcd lcm log log2 log10 sin cos tan pi e atan atan2 asin acos exp fabs isqrt pow hypot degrees radians fmod trunc comb perm prod isclose inf nan") | {"factorial": lambda x: math.factorial(x) if x < 3000 else vm.hata(OverflowError, "büyük")})
    if ad == "random":
        r = vm.rnd
        return M({x: (lambda *a, _x=x, **k: getattr(r, _x)(*a, **k)) for x in ("randint", "choice", "shuffle", "random", "randrange", "sample", "getrandbits", "uniform", "choices", "randbytes", "seed")} | {"Random": lambda *a: _Rnd(*a), "SystemRandom": lambda *a: _Rnd(0)})
    if ad == "secrets":
        r = vm.rnd
        return M({"token_hex": lambda n=16: "00" * n, "token_bytes": lambda n=16: b"\0" * n, "choice": r.choice, "randbelow": r.randrange, "compare_digest": lambda a, b: vm.karsilastir("==", a, b, vm.s.yer)})
    if ad == "time":
        return M({"time": lambda: 1700000000.0, "sleep": lambda x=0: vm.s.olay.append(("bekleme", f"{x} saniye")) if len(vm.s.olay) < 50 else None, "strftime": lambda b, *a: "2024", "localtime": lambda *a: (2024, 1, 1, 0, 0, 0, 0, 1, 0), "perf_counter": lambda: 0.0, "ctime": lambda *a: "", "monotonic": lambda: 0.0, "clock": lambda: 0.0})
    if ad == "sys":
        d = {"argv": ["challenge.py" if not vm.iki else b"challenge.py"] + [x if not vm.iki else x.encode() for x in vm.arg_], "exit": lambda x=None: _exit(vm, x), "stdin": Girdi(vm, "stdin", "r"), "stdout": Cikti(vm, "stdout", "w", ekran=True), "stderr": Cikti(vm, "stderr", "w", ekran=True), "version_info": (*vm.surum, 0), "version": ".".join(map(str, vm.surum)) + ".0", "platform": "linux", "maxsize": (1 << 63) - 1, "maxint": (1 << 63) - 1, "path": [], "modules": {}, "executable": "/usr/bin/python3", "setrecursionlimit": lambda x: None, "gettrace": lambda: None, "getsizeof": lambda x: 64, "byteorder": "little", "setdefaultencoding": lambda x: None, "flags": Modul("flags", {"debug": 0})}
        return M(d)
    if ad == "os":
        def sis(x):
            vm.s.olay.append(("komut çalıştırma", vm.str_(x)))
            return 0

        def ortam(x, v=None):
            vm.s.olay.append(("ortam değişkeni okuma", vm.str_(x)))
            return v
        yol = Modul("path", {"join": lambda *a: "/".join(map(vm.str_, a)), "exists": lambda x: (vm.s.olay.append(("dosya var mı", vm.str_(x))), False)[1], "isfile": lambda x: False, "isdir": lambda x: False, "basename": lambda x: vm.str_(x).replace("\\", "/").rsplit("/", 1)[-1], "dirname": lambda x: "", "abspath": lambda x: x, "expanduser": lambda x: vm.str_(x).replace("~", "/home/kali"), "realpath": lambda x: x, "getsize": lambda x: 0, "splitext": lambda x: (x, "")})
        return M({"name": "posix", "system": sis, "popen": sis, "getenv": ortam, "environ": {}, "path": yol, "getcwd": lambda: "/home/kali", "listdir": lambda *a: [], "getpid": lambda: 1000, "getlogin": lambda: "kali", "urandom": lambda n: b"\0" * min(n, 1 << 20), "_exit": lambda *a: _exit(vm), "remove": lambda x: vm.s.olay.append(("dosya silme", vm.str_(x))), "sep": "/", "linesep": "\n", "mkdir": lambda *a: None, "makedirs": lambda *a, **k: None, "unlink": lambda x: None, "walk": lambda *a: []})
    if ad == "struct":
        return M(_sar(vm, struct, "pack unpack unpack_from calcsize"))
    if ad == "codecs":
        return M({"decode": lambda x, c="utf-8", *a: _kod(vm, codecs.decode, x, c), "encode": lambda x, c="utf-8", *a: _kod(vm, codecs.encode, x, c)})
    if ad == "itertools":
        return M({"cycle": lambda x: itertools.cycle(list(vm.hepsi(x))), "count": lambda *a: itertools.count(*a), "chain": lambda *a: iter([y for x in a for y in vm.hepsi(x)]), "zip_longest": lambda *a, **k: itertools.zip_longest(*map(vm.hepsi, a), **k), "izip": lambda *a: zip(*map(vm.hepsi, a)), "product": lambda *a, **k: itertools.product(*map(list, map(vm.hepsi, a)), **k), "permutations": lambda x, *a: itertools.permutations(list(vm.hepsi(x)), *a), "combinations": lambda x, n: itertools.combinations(list(vm.hepsi(x)), n), "islice": lambda x, *a: itertools.islice(vm.hepsi(x), *a), "repeat": lambda *a: itertools.repeat(*a) if len(a) > 1 else itertools.repeat(a[0], 100000), "accumulate": lambda x, *a: iter(_biriktir(vm, x, *a)), "starmap": lambda f, x: iter([vm.cagir(f, list(y), {}) for y in vm.hepsi(x)])})
    if ad == "functools":
        return M({"reduce": lambda f, x, *a: _reduce(vm, f, x, *a), "partial": lambda f, *a, **k: (lambda *b, **c: vm.cagir(f, [*a, *b], {**k, **c})), "wraps": lambda f: (lambda g: g), "lru_cache": lambda *a, **k: a[0] if a and not isinstance(a[0], (int, type(None))) else (lambda g: g), "cache": lambda f: f})
    if ad == "operator":
        return M(_sar(vm, operator, "xor add sub mul mod and_ or_ lshift rshift floordiv truediv eq ne lt gt le ge not_ neg invert concat") | {"itemgetter": lambda *a: (lambda x: vm.ogesi(x, a[0]) if len(a) == 1 else tuple(vm.ogesi(x, y) for y in a)), "attrgetter": lambda a: (lambda x: vm.nitelik(x, a))})
    if ad == "re":
        def g(f):
            def h(p, *a, **k):
                if len(str(p)) > 300 or any(isinstance(x, (str, bytes)) and len(x) > 20000 for x in a):
                    raise Bitti("uzun düzenli ifade")
                return f(p, *a, **k)
            return h
        return M({x: g(getattr(re, x)) for x in ("findall", "split", "escape")} | {x: (lambda *a, _x=x, **k: _Esles(vm, getattr(re, _x)(*a, **k))) for x in ("match", "search", "fullmatch")} | {"sub": lambda p, r, s, *a: re.sub(p, r if isinstance(r, (str, bytes)) else (lambda m: vm.cagir(r, [_Esles(vm, m)], {})), s, *a), "I": re.I, "IGNORECASE": re.I, "S": re.S, "M": re.M, "DOTALL": re.S})
    if ad == "marshal":
        from . import python_

        def yukle(x):
            a = (bytes(x), vm.surum)
            if a not in _yuklu:
                if len(_yuklu) >= 32:
                    _yuklu.pop(next(iter(_yuklu)))
                _yuklu[a] = yukle_(x)
            return _yuklu[a]

        def yukle_(x):
            k = python_.her_surum(bytes(x), vm.surum)
            if k is None:
                try:
                    return python_.Marshal(bytes(x), vm.surum).oku()
                except (ValueError, IndexError):
                    vm.hata(ValueError, "bad marshal data")
            return k
        return M({"loads": yukle})
    if ad == "types":
        from .pykod import Fonk
        return M({"FunctionType": lambda k, g, *a: Fonk(k, g), "CodeType": Bos(vm, "types.CodeType"), "ModuleType": lambda ad, *a: Modul(ad, {}), "SimpleNamespace": lambda **k: Modul("ns", k)})
    if ad == "getpass":
        return M({"getpass": lambda soru="Password: ", *a, **k: _input(vm, soru), "getuser": lambda: "kali"})
    if ad == "collections":
        import collections
        return M({"OrderedDict": dict, "Counter": lambda x=(): dict(collections.Counter(vm.hepsi(x))), "deque": lambda x=(), *a: list(vm.hepsi(x)), "defaultdict": lambda f=None, *a: _DD(vm, f), "namedtuple": lambda ad, al: (lambda *a: tuple(a))})
    if ad == "textwrap":
        import textwrap
        return M(_sar(vm, textwrap, "dedent wrap fill indent"))
    if ad == "ast":
        return M({"literal_eval": lambda x: ast.literal_eval(x)})
    if ad == "json":
        import json
        return M({"loads": lambda x, **k: json.loads(x), "dumps": lambda x, **k: json.dumps(x, default=vm.str_)})
    if ad == "inspect" or ad == "gc" or ad == "dis" or ad == "traceback" or ad == "warnings" or ad == "platform":
        return M({"currentframe": lambda: None, "system": lambda: "Linux", "node": lambda: "kali", "filterwarnings": lambda *a, **k: None, "print_exc": lambda *a: None})
    if ad == "builtins" or ad == "__builtin__":
        return M({x: vm.yerlesik(x) for x in YERLESIK} | {"str": str, "int": int, "bytes": bytes, "list": list})
    if ad in ("typing", "__future__", "abc", "enum", "dataclasses"):
        return M({x: (lambda *a, **k: a[0] if a else None) for x in ("print_function", "unicode_literals", "division", "annotations", "abstractmethod", "dataclass")} | {"ABC": object, "Enum": object, "List": list, "Dict": dict, "Optional": list, "Any": object, "Tuple": tuple, "Callable": object, "Union": object, "Iterable": object})
    if ad == "threading":
        class Is:
            acik = ("start", "join", "daemon", "setDaemon", "is_alive")
            daemon = False

            def __init__(self, target=None, args=(), kwargs=None, **k):
                self.f, self.a = target, args

            def start(self):
                vm.cagir(self.f, list(self.a), {})

            def join(self, *a):
                pass

            def setDaemon(self, x):
                pass

            def is_alive(self):
                return False
        return M({"Thread": lambda *a, **k: Is(**k) if k else Is(*a[1:]), "Lock": lambda: Bos(vm, "Lock")})
    if ad in ("Crypto", "Cryptodome"):
        from .sifre import crypto
        return crypto(vm, ad)
    if ad == "cryptography":
        from .sifre import cryptography
        return cryptography(vm, ad)
    vm.s.olay.append(("kullandığı kütüphane", ad))
    return None


class _Rnd:
    acik = ("randint", "choice", "shuffle", "random", "randrange", "sample", "getrandbits", "uniform", "choices", "seed")

    def __init__(self, *a):
        r = random.Random(*a)
        for x in self.acik:
            setattr(self, x, getattr(r, x))


class _Esles:
    acik = ("group", "groups", "start", "end", "span", "groupdict")

    def __new__(cls, vm, m):
        if m is None:
            return None
        o = object.__new__(cls)
        for x in cls.acik:
            setattr(o, x, getattr(m, x))
        return o


class _DD(dict):
    def __init__(self, vm, f):
        super().__init__()
        self.vm, self.f = vm, f

    def __missing__(self, a):
        self[a] = x = self.vm.cagir(self.f, [], {})
        return x


def _x(x):
    return x.encode("latin-1") if isinstance(x, str) else x


def _kod(vm, f, x, c):
    c = vm.str_(c)
    if c.lower().replace("-", "_") in ("rot13", "rot_13") and isinstance(x, bytes):
        return f(x.decode("latin-1"), "rot13").encode("latin-1")
    if c.lower() in ("zip", "zlib", "bz2") and len(x) > 5_000_000:
        raise Bitti("çok büyük veri")
    y = f(x, c)
    vm.uret(y, vm.s.yer)
    return y


def _biriktir(vm, x, f=None):
    c = []
    for y in vm.hepsi(x):
        c.append(y if not c else vm.cagir(f, [c[-1], y], {}) if f else vm.islem("+", c[-1], y, vm.s.yer))
    return c


assert functools and time
