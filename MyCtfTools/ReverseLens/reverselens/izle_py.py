"""Python sanal makinesinde işlem çizgesi: girdiden türeyen harf ve sayıları izle"""
import base64
import binascii
import contextlib

from . import pykod, pymodul

from . import cizge
from .cizge import AKTIF, Dg, Kayit, Yb, Yz, refler, tablo

VM = pykod.PyVm
_e = {x: getattr(VM, x) for x in ("guvenli_tur", "guvenli", "cagir", "ogesi", "oge_yaz", "nitelik", "islem", "bicim")}
_p = [[]]                                           # [(iz baytları, düğümler)]
_tab = {}


class Yba(bytearray):
    """İzlenen bytearray"""
    @staticmethod
    def yap(v, r):
        x = Yba(v)
        x.r = r
        return x

    def __getitem__(self, i):
        y = bytearray.__getitem__(self, i)
        if isinstance(i, slice):
            return Yba.yap(y, self.r[i])
        return y if self.r[i] is None else self.r[i]

    def __iter__(self):
        for i in range(len(self)):
            yield self[i]

    def __setitem__(self, i, x):
        bytearray.__setitem__(self, i, bytes(x) if isinstance(x, (Yb, Yba)) else x)
        if isinstance(i, slice):
            self.r[i] = refler(x) if isinstance(x, (bytes, bytearray)) else [None] * len(range(*i.indices(len(self.r))))
        else:
            self.r[i] = x if isinstance(x, Dg) else None

    def append(self, x):
        bytearray.append(self, x)
        self.r.append(x if isinstance(x, Dg) else None)

    def extend(self, x):
        for y in x:
            self.append(y)

    def __iadd__(self, x):
        self.extend(x)
        return self

    def __add__(self, b):
        return self._yb() + b

    def reverse(self):
        bytearray.reverse(self)
        self.r.reverse()

    def _yb(self):
        return Yb.yap(bytes(bytearray(memoryview(self))), list(self.r))

    def __eq__(self, o):
        return self._yb() == (o._yb() if isinstance(o, Yba) else o)

    def __ne__(self, o):
        return not self == o

    __hash__ = None

    def hex(self, *a):
        return self._yb().hex(*a)

    def decode(self, *a, **k):
        return self._yb().decode(*a, **k)


def ham(x):
    return bytes(memoryview(x)) if isinstance(x, (bytes, bytearray)) else x


def isaret(y):
    """Okunan yazı aranan girdiyi içeriyorsa düğümlerini tak"""
    if AKTIF[0] is None or type(y) not in (str, bytes) or not 1 <= len(y) < 100_000:
        return y
    for p, r in _p[0]:
        z = p.decode("latin-1") if type(y) is str else p
        i = y.find(z)
        if i >= 0:
            c = [None] * len(y)
            while i >= 0:
                c[i:i + len(z)] = r
                i = y.find(z, i + len(z))
            return (Yz if type(y) is str else Yb).yap(y, c)
    return y


def izli(x):
    return isinstance(x, (Yz, Yb, Yba)) and any(y is not None for y in x.r)


_B64 = {i: ord(c) for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}


def _b64(b, u=False):
    v = list(b)
    y = base64.b64encode(ham(b))
    y = y.translate(bytes.maketrans(b"+/", b"-_")) if u else y
    t = {**_B64, 62: 45, 63: 95} if u else _B64
    r = []
    for i in range(0, len(v), 3):
        a, c, d = (v[i:i + 3] + [0, 0])[:3]
        q = [a >> 2, (a & 3) << 4 | c >> 4, (c & 15) << 2 | d >> 6, d & 63]
        r += [tablo(t, x, t[int(x)]) if isinstance(x, Dg) else None for x in q]
    r = [x if k != 61 else None for x, k in zip(r, y)]
    return Yb.yap(y, r)


def sonuc(y, p):
    """İşlev sonucunu girdiyle ilişkilendir"""
    if AKTIF[0] is None or isinstance(y, (Dg, Yz, Yb, Yba)):
        return y
    y = isaret(y)
    if isinstance(y, (Yz, Yb)):
        return y
    if type(y) in (int, tuple):
        y = cizge.sayi_mi(y, [x._yb() if isinstance(x, Yba) else x for x in p])
        if type(y) is int and len(p) >= 1 and isinstance(p[0], Dg) and y == int(p[0]):
            return p[0]
    elif type(y) is bytes and y:
        for x in p:
            if isinstance(x, (Yb, Yba)) and izli(x):
                h = ham(x)
                if y == base64.b64encode(h):
                    return _b64(x)
                if y == base64.urlsafe_b64encode(h):
                    return _b64(x, True)
                if y == binascii.hexlify(h):
                    return x.hex().encode()
            elif isinstance(x, Dg) and x >= 0:
                for son in ("big", "little"):
                    if y == int(x).to_bytes(len(y), son):
                        n = len(y)
                        r = [(x >> 8 * i) & 255 for i in range(n)]
                        return Yb.yap(y, r[::-1] if son == "big" else r)
        if len(p) > 1 and isinstance(p[0], (str, bytes)) and any(isinstance(x, Dg) for x in p):     # struct.pack
            import struct
            f = p[0].decode() if isinstance(p[0], bytes) else str(p[0])
            try:
                n = struct.calcsize((f[0] if f[:1] in "<>!=@" else "") + f[-1])
            except (struct.error, IndexError):
                return y
            if n * (len(p) - 1) == len(y):
                r = []
                for x in p[1:]:
                    q = [(x >> 8 * i) & 255 for i in range(n)] if isinstance(x, Dg) else [None] * n
                    r += q[::-1] if f[:1] in (">", "!") else q
                return Yb.yap(y, r)
    return y


def guvenli_tur(vm, f, p, k):
    if AKTIF[0] is not None and p:
        x = p[0]
        if f is int and isinstance(x, Dg):
            return x
        if f is str and isinstance(x, Yz):
            return x
        if f is str and isinstance(x, Dg):
            return cizge.rakamlar(str(int(x)), x, "d")
        if f is int and isinstance(x, Yz):
            y = _e["guvenli_tur"](vm, f, p, k)
            return cizge.yazidan(x, int(p[1]) if len(p) > 1 else k.get("base", 10), y) if type(y) is int else y
        if f in (bytes, bytearray):
            if isinstance(x, (Yz, Yb, Yba)):
                x = x.encode() if isinstance(x, Yz) else x
                return Yb.yap(ham(x), refler(x)) if f is bytes else Yba.yap(ham(x), refler(x))
            if not isinstance(x, (int, str, bytes, bytearray, pykod.Nesne)):
                l = list(vm.hepsi(x))
                y = cizge.bayttan(l)
                return y if f is bytes else Yba.yap(ham(y), y.r)
            if f is bytearray and type(x) in (int, bytes):
                y = bytearray(x)
                return Yba.yap(y, [None] * len(y))
    return sonuc(_e["guvenli_tur"](vm, f, p, k), p)


def guvenli(vm, f, ad, a, k, o=None):
    if AKTIF[0] is not None:
        if ad == "join" and a and isinstance(o, (str, bytes)):
            l = list(vm.hepsi(a[0]))
            if any(isinstance(x, (Yz, Yb, Yba)) for x in l):
                return cizge.birles(o, l)
            return _e["guvenli"](vm, f, ad, (l,), k, o)
        if ad == "format" and isinstance(o, str) and any(isinstance(x, (Dg, Yz)) for x in a) and not k:
            y = _bicimler(o, a)
            if y is not None:
                return y
        if ad == "from_bytes" and a:
            x = a[0] if isinstance(a[0], (Yb, Yba)) else cizge.bayttan(vm.hepsi(a[0])) if isinstance(a[0], (list, tuple)) else a[0]
            son = str(a[1] if len(a) > 1 else k.get("byteorder", "big"))
            if isinstance(x, (Yb, Yba)) and not k.get("signed"):
                return cizge.sayi(x, son)
        if ad == "to_bytes" and isinstance(o, Dg):
            y = f(*a, **k)
            son = str(a[1] if len(a) > 1 else k.get("byteorder", "big"))
            r = [(o >> 8 * i) & 255 for i in range(len(y))]
            return Yb.yap(y, r[::-1] if son == "big" else r)
        if ad in ("index", "find") and a and len(a) == 1 and isinstance(o, (str, list, tuple, bytes)) and not izli(o):
            x = a[0]
            if izli(x) and len(x) == 1 or isinstance(x, Dg):
                y = f(*a, **k)
                t = {}
                for i, c in enumerate(o):
                    t.setdefault(ord(c) if isinstance(c, str) and len(c) == 1 else c[0] if isinstance(c, bytes) and c else c, i)
                if ad == "find":
                    t = {**{c: -1 for c in range(256)}, **t}
                return tablo(t, x if isinstance(x, Dg) else x.r[0], y) if type(y) is int else y
        if ad == "get" and isinstance(o, dict) and a and izli(a[0]):
            y = f(*a, **k)
            return _tablodan(o, a[0], y, a[1] if len(a) > 1 else None)
    return sonuc(_e["guvenli"](vm, f, ad, a, k, o), (*a, o) if o is not None else a)


def _tek(x, b):
    """format(x, b)"""
    y = format(x if not isinstance(x, (Dg, Yz)) else int(x) if isinstance(x, Dg) else str(x), b)
    if isinstance(x, Dg):
        return cizge.rakamlar(y, x, b[-1] if b and b[-1].isalpha() else "d")
    return x if isinstance(x, Yz) and y == str(x) else y


def _bicimler(o, a):
    """"{0:08b} {}".format(...)"""
    import string
    p, n = [], 0
    try:
        for m, alan, b, c in string.Formatter().parse(o):
            if m:
                p.append(m)
            if alan is not None:
                if c or "{" in b or not (alan == "" or alan.isdigit()):
                    return None
                p.append(_tek(a[int(alan) if alan else n], b))
                n += 1
    except (ValueError, IndexError, TypeError):
        return None
    return cizge.birles("", p) if p else ""


def bicim(vm, x, b):
    if AKTIF[0] is not None and isinstance(x, (Dg, Yz)) and len(b or "") < 8:
        return _tek(x, b or "")
    return _e["bicim"](vm, x, b)


def _yuzde(o, a):
    """"%02x" % x"""
    import re
    a = a if isinstance(a, tuple) else (a,)
    p, n, son = [], 0, 0
    for m in re.finditer(r"%(?:%|[-0# +]*\d*([a-zA-Z]))", o):
        p.append(o[son:m.start()])
        son = m.end()
        if m.group(1) is None:
            p.append("%")
            continue
        x = a[n]
        n += 1
        y = m.group(0) % (int(x) if isinstance(x, Dg) else str(x) if isinstance(x, Yz) else x)
        c = m.group(1)
        p.append(Yz.yap(y, [x]) if isinstance(x, Dg) and c == "c" else cizge.rakamlar(y, x, "d" if c in "dius" else c) if isinstance(x, Dg) and c in "diusxXo" else x if isinstance(x, Yz) and y == str(x) else y)
    p.append(o[son:])
    return cizge.birles("", p)


def cagir(vm, f, p, k):
    y = _e["cagir"](vm, f, p, k)
    return y if AKTIF[0] is None else sonuc(y, p)


def _anahtar(c):
    return ord(c) if isinstance(c, str) and len(c) == 1 else c[0] if isinstance(c, bytes) and len(c) == 1 else int(c) if isinstance(c, int) else None


def _tablodan(o, b, y, yok=None):
    """o[b]: b izlenen → sonuç da izlenir"""
    d = b if isinstance(b, Dg) else b.r[0] if isinstance(b, (Yz, Yb)) and len(b) == 1 else None
    yazi = type(y) is str and len(y) == 1 or type(y) is bytes and len(y) == 1
    if not isinstance(d, Dg) or not (type(y) is int or yazi) or len(o) > 70_000:
        return y
    a = (id(o), len(o)) if isinstance(o, (str, bytes, tuple)) else None
    t = _tab.get(a) if a else None
    if t is None:
        t = {}
        for q, v in (o.items() if isinstance(o, dict) else enumerate(bytes(memoryview(o)) if isinstance(o, (bytes, bytearray)) else o)):
            q, v = _anahtar(q), _anahtar(v)
            if q is not None and v is not None:
                t[q] = v
        if yok is not None and _anahtar(yok) is not None:
            t = {**{c: _anahtar(yok) for c in range(256)}, **t}
        if not isinstance(o, dict):
            t.update({i - len(o): v for i, v in list(t.items()) if len(o) <= 256})
        if a:
            _tab[a] = t
            _tab[("tut", a)] = o                    # kimlik yeniden kullanılmasın
    if t.get(int(d)) != _anahtar(y):
        return y
    z = tablo(t, d, _anahtar(y))
    return z if type(y) is int else (Yz if type(y) is str else Yb).yap(y, [z])


def ogesi(vm, o, b):
    y = _e["ogesi"](vm, o, b)
    if AKTIF[0] is None:
        return y
    if isinstance(b, (Dg, Yz, Yb)) and isinstance(o, (list, tuple, dict, str, bytes, bytearray)) and not isinstance(o, (Yz, Yb)):
        return _tablodan(o, b, y)
    return isaret(y)


def nitelik(vm, o, ad):
    y = _e["nitelik"](vm, o, ad)
    return y if AKTIF[0] is None else isaret(y)


def islem(vm, o, x, b, yer):
    if AKTIF[0] is not None and isinstance(x, (Yb, Yba)) and o == "*":
        return x * int(b)
    if AKTIF[0] is not None and o == "%" and type(x) is str and isinstance(b, (Dg, Yz, tuple)) and len(x) < 200:
        try:
            return _yuzde(x, b)
        except (TypeError, ValueError, IndexError):
            pass
    return _e["islem"](vm, o, x, b, yer)


for _ad in ("guvenli_tur", "guvenli", "cagir", "ogesi", "nitelik", "islem", "bicim"):
    setattr(VM, _ad, globals()[_ad])
_ord, _chr = pymodul.YERLESIK["ord"], pymodul.YERLESIK["chr"]


def ord_(vm, x):
    if AKTIF[0] is not None and isinstance(x, (Yz, Yb)) and len(x) == 1 and x.r[0] is not None:
        return x.r[0]
    return _ord(vm, x)


def chr_(vm, x):
    y = _chr(vm, x)
    return Yz.yap(y, [x]) if AKTIF[0] is not None and isinstance(x, Dg) and type(y) is str else y


def _taban(ad, tur):
    e = pymodul.YERLESIK[ad]

    def f(vm, x):
        y = e(vm, x)
        return cizge.rakamlar(y, x, tur) if AKTIF[0] is not None and isinstance(x, Dg) and type(y) is str else y
    return f


pymodul.YERLESIK["ord"], pymodul.YERLESIK["chr"] = ord_, chr_
pymodul.YERLESIK.update(bin=_taban("bin", "b"), hex=_taban("hex", "x"), oct=_taban("oct", "o"))


@contextlib.contextmanager
def izle(p, k=b""):
    """p: aranan girdi, k: bilinmeyen anahtar → Kayit"""
    y = Kayit()
    AKTIF[0] = y
    _tab.clear()
    r = [y.kaynak(i, c) for i, c in enumerate(p)]
    z = [y.kaynak(1000 + i, c) for i, c in enumerate(k)]
    _p[0] = [(bytes(p), r)] if len(p) >= 4 else []
    try:
        yield y, Yb.yap(bytes(p), r), Yb.yap(bytes(k), z) if k else b""
    finally:
        AKTIF[0] = None
        _p[0] = []
        _tab.clear()
