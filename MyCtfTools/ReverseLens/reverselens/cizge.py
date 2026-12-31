"""İşlem çizgesi: şifreleyen kod yürürken girdinin geçtiği her işlem kaydedilir, sonra elimizdeki
sonuçtan geriye doğru bilinen bitler, aralıklar ve kalanlar yayılarak girdi bulunur.
Feistel, TEA, döndür-XOR-topla, tablo (S-kutusu), taban değiştirme gibi blok işlemler böyle çözülür."""
import time

YAZI = frozenset(range(32, 127))


class Kayit:
    """Yürütme sırasında işlem listesi"""
    def __init__(self, en=600_000):
        self.op, self.a, self.b, self.d, self.kay, self.en, self.kiyas = [], [], [], [], {}, en, []

    def ek(self, op, a, b, d):
        if len(self.op) >= self.en:
            return d
        x = Dg(d)
        x.n = len(self.op)
        self.op.append(op)
        self.a.append(a)
        self.b.append(b)
        self.d.append(d)
        return x

    def kaynak(self, yer, d):
        x = self.kay.get(yer)
        if x is None:
            x = self.kay[yer] = self.ek("src", yer, None, d)
        return x


AKTIF = [None]
ZORLA = [False]                                     # denetleyici aranırken: eşitlik karşılaştırmaları tutmuş gibi davran


_OLUR = {}


def _olur_mu(k, n, v):
    """Girdinin en çok iki harfine bağlı küçük bir hesap v olabilir mi? "x*x+1 dörde bölünür mü" gibi hiç tutmayan sahte koşulları ayıkla"""
    kon, bak, ks = [], [n], set()
    while bak:
        i = bak.pop()
        if i in ks:
            continue
        ks.add(i)
        if len(ks) > 400:
            return True
        if k.op[i] != "src":
            bak += [x[0] for x in (k.a[i], k.b[i]) if isinstance(x, tuple)]
    kon = sorted(ks)
    src = [i for i in kon if k.op[i] == "src"]
    if not src or len(kon) < 3:
        return True
    cok = len(src) > 2 or len(kon) > 40
    yer = {i: j for j, i in enumerate(kon)}
    im = (v,) + tuple((k.op[i],) + tuple((yer[x[0]],) if isinstance(x, tuple) else id(x) if isinstance(x, dict) else x for x in (k.a[i], k.b[i])) if k.op[i] != "src" else "s" for i in kon)
    if im in _OLUR:
        return _OLUR[im]
    if len(_OLUR) > 4000:
        return True

    def hesap(*g):
        d = dict(zip(src, g))
        for i in kon:
            if i in d:
                continue
            x, y = k.a[i], k.b[i]
            x = d[x[0]] if isinstance(x, tuple) else x
            if k.op[i] == "tab":
                d[i] = y.get(x)
                if d[i] is None:
                    raise ValueError
            else:
                d[i] = F[k.op[i]](x, d[y[0]] if isinstance(y, tuple) else y)
        return d[n]
    if cok:                                         # çok harfe bağlı: her zaman aynı kalan bitler v ile çelişiyorsa hiç tutmaz
        B = {}

        def bil(x):
            return B[x[0]] if isinstance(x, tuple) else (-1, x)
        for i in kon:
            op = k.op[i]
            if op == "src":
                B[i] = (~0xFF, 0)
                continue
            if op == "tab":
                B[i] = (0, 0)
                continue
            (m1, v1), (m2, v2) = bil(k.a[i]), bil(k.b[i])
            if op == "&":
                m = m1 & m2 | m1 & ~v1 | m2 & ~v2
                d = v1 & v2
            elif op == "|":
                m = m1 & m2 | m1 & v1 | m2 & v2
                d = v1 | v2
            elif op == "^":
                m, d = m1 & m2, v1 ^ v2
            elif op == "<<" and m2 == -1 and 0 <= v2 < 256:
                m, d = m1 << v2 | (1 << v2) - 1, v1 << v2
            elif op == ">>" and m2 == -1 and 0 <= v2 < 4096:
                m, d = m1 >> v2, v1 >> v2
            elif op in "+-":
                if m1 == m2 == -1:
                    m = -1
                else:
                    m = m1 & m2
                    m = (1 << ((m + 1) & -(m + 1)).bit_length() - 1) - 1       # alttan kesintisiz bilinen bitler
                d = v1 + v2 if op == "+" else v1 - v2
            else:
                m = d = 0
            B[i] = (m, d & m)
        m, d = B[n]
        _OLUR[im] = o = not (d ^ v) & m
        return o
    o = False
    for g in ([(x,) for x in range(256)] if len(src) == 1 else [(x, y) for x in range(33, 127) for y in range(33, 127)]):
        try:
            if hesap(*g) == v:
                o = True
                break
        except (ValueError, ZeroDivisionError, KeyError, TypeError):
            continue
    _OLUR[im] = o
    return o


def zorla_mi(k, a, b):
    """Bu karşılaştırma şifrenin denetimi mi, yoksa satır sonu / boşluk gibi biçim denetimi mi?"""
    for x, y in ((a, b), (b, a)):
        if isinstance(x, tuple) and not isinstance(y, tuple) and isinstance(y, int) and k.op[x[0]] != "src" and not _olur_mu(k, x[0], y):
            return False
    for x, y in ((a, b), (b, a)):
        if isinstance(x, tuple) and not isinstance(y, tuple):
            n = x[0]
            for _ in range(6):                      # işaret düzeltmesi gibi küçük işlemlerin altındaki harf
                if k.op[n] == "src":
                    return 33 <= y < 127
                if k.op[n] not in "+-&" or isinstance(k.b[n], tuple) or not isinstance(k.a[n], tuple) or k.d[n] != k.d[k.a[n][0]] and k.op[n] == "&":
                    break
                n = k.a[n][0]
            return True
    return isinstance(a, tuple)


def _r(x):
    """İşlenen: ('düğüm no') veya sabit"""
    return (x.n,) if isinstance(x, Dg) else int(x)


def _iki(ad, f):
    def d(self, b):
        if not isinstance(b, int):
            return NotImplemented
        y = f(int(self), int(b))
        k = AKTIF[0]
        return k.ek(ad, _r(self), _r(b), y) if k is not None and type(y) is int else y

    def t(self, a):
        if not isinstance(a, int):
            return NotImplemented
        y = f(int(a), int(self))
        k = AKTIF[0]
        return k.ek(ad, _r(a), _r(self), y) if k is not None and type(y) is int else y
    return d, t


def _kiy(ad, f):
    def d(self, b):
        y = f(int(self), b)
        k = AKTIF[0]
        if k is not None and ZORLA[0] and isinstance(b, int) and len(k.kiyas) < 100_000 and zorla_mi(k, _r(self), _r(b)):
            k.kiyas.append((_r(self), _r(b)))
            return ad == "=="
        return y
    return d


class Dg(int):
    """İzlenen sayı"""
    __add__, __radd__ = _iki("+", lambda a, b: a + b)
    __sub__, __rsub__ = _iki("-", lambda a, b: a - b)
    __mul__, __rmul__ = _iki("*", lambda a, b: a * b)
    __floordiv__, __rfloordiv__ = _iki("//", lambda a, b: a // b)
    __mod__, __rmod__ = _iki("%", lambda a, b: a % b)
    __lshift__, __rlshift__ = _iki("<<", lambda a, b: a << b)
    __rshift__, __rrshift__ = _iki(">>", lambda a, b: a >> b)
    __and__, __rand__ = _iki("&", lambda a, b: a & b)
    __or__, __ror__ = _iki("|", lambda a, b: a | b)
    __xor__, __rxor__ = _iki("^", lambda a, b: a ^ b)
    __eq__ = _kiy("==", lambda a, b: a == b)
    __ne__ = _kiy("!=", lambda a, b: a != b)
    __hash__ = int.__hash__

    def __neg__(self):
        return 0 - self

    def __invert__(self):
        return self ^ -1

    def __abs__(self):
        return self if int(self) >= 0 else 0 - self

    def __pos__(self):
        return self

    def __index__(self):
        return int(self)

    def __divmod__(self, b):
        return self // b, self % b

    def __rdivmod__(self, a):
        return a // self, a % self

    def __pow__(self, e, m=None):
        if isinstance(e, Dg) or not isinstance(e, int) or not 0 <= e <= 8:
            return pow(int(self), int(e) if isinstance(e, int) else e, None if m is None else int(m))
        y = 1
        for _ in range(e):
            y = self * y if not isinstance(y, Dg) else y * self
            y = y % m if m is not None else y
        return y


def tablo(t, x, d):
    """t[x] → d: t bir {anahtar: değer} eşlemesi, d sayı"""
    k = AKTIF[0]
    if k is None or not isinstance(x, Dg):
        return d
    return k.ek("tab", _r(x), t, int(d))


class Yz(str):
    """İzlenen yazı: her harfin düğümü (r: liste, izlenmeyen harf None)"""
    @staticmethod
    def yap(s, r):
        x = Yz(s)
        x.r = r
        return x

    def __getitem__(self, i):
        y = str.__getitem__(self, i)
        r = self.r[i]
        return Yz.yap(y, r) if isinstance(i, slice) else Yz.yap(y, [r])

    def __iter__(self):
        for i, c in enumerate(str.__iter__(self)):
            yield Yz.yap(c, [self.r[i]])

    def __reversed__(self):
        return iter(self[::-1])

    def __add__(self, b):
        return Yz.yap(str(self) + str(b), self.r + refler(b)) if isinstance(b, str) else NotImplemented

    def __radd__(self, a):
        return Yz.yap(str(a) + str(self), refler(a) + self.r) if isinstance(a, str) else NotImplemented

    def __mul__(self, n):
        return Yz.yap(str(self) * int(n), self.r * int(n))

    __rmul__ = __mul__

    def __str__(self):
        return str.__str__(self)

    def _degil(self, o):
        """Karşılaştırma zorlanıyorsa: aynı boydaysa her harf için kısıt yaz"""
        k = AKTIF[0]
        if k is None or not ZORLA[0] or not isinstance(o, str) or len(o) != len(self) or len(o) < 2 and not any(33 <= ord(c) < 127 for c in str.__iter__(o)):
            return False
        for x, y, u, w in zip(self.r, refler(o), str.__iter__(self), str.__iter__(o)):
            if x is None and y is None and u != w:
                return False
        for x, y, u, w in zip(self.r, refler(o), str.__iter__(self), str.__iter__(o)):
            if x is not None or y is not None:
                k.kiyas.append((_r(ord(u) if x is None else x), _r(ord(w) if y is None else y)))
        return True

    def __eq__(self, o):
        return self._degil(o) or str.__eq__(self, o)

    def __ne__(self, o):
        return not self == o

    __hash__ = str.__hash__

    def encode(self, *a, **k):
        y = str.encode(self, *a, **k)
        return Yb.yap(y, list(self.r)) if len(y) == len(self) else y

    def strip(self, *a):
        y = str.strip(self, *a)
        i = str(self).find(y) if y else 0
        return self[i:i + len(y)]

    def rstrip(self, *a):
        return self[:len(str.rstrip(self, *a))]

    def lstrip(self, *a):
        return self[len(self) - len(str.lstrip(self, *a)):]

    def join(self, l):
        return birles(self, l)

    def ljust(self, n, c=" "):
        return self + c * max(0, n - len(self))

    def rjust(self, n, c=" "):
        return c * max(0, n - len(self)) + self

    def zfill(self, n):
        return "0" * max(0, n - len(self)) + self

    def _harf(self, f):
        """Harf harf eşlenen dönüşümler: upper, lower, swapcase, translate"""
        c, r = [], []
        for u, x in zip(str.__iter__(self), self.r):
            v = f(u)
            if len(v) != 1:
                return f(str(self))
            c.append(v)
            if x is not None:
                t = {i: ord(f(chr(i))) for i in range(256) if len(f(chr(i))) == 1}
                x = tablo(t, x, ord(v))
            r.append(x)
        return Yz.yap("".join(c), r)

    def upper(self):
        return self._harf(str.upper)

    def lower(self):
        return self._harf(str.lower)

    def swapcase(self):
        return self._harf(str.swapcase)

    def translate(self, t):
        return self._harf(lambda c: str.translate(c, t))


class Yb(bytes):
    """İzlenen bayt dizisi"""
    @staticmethod
    def yap(s, r):
        x = Yb(s)
        x.r = r
        return x

    def __getitem__(self, i):
        y = bytes.__getitem__(self, i)
        if isinstance(i, slice):
            return Yb.yap(y, self.r[i])
        return y if self.r[i] is None else self.r[i]

    def __iter__(self):
        for x, y in zip(self.r, bytes.__iter__(self)):
            yield y if x is None else x

    def __reversed__(self):
        return iter(self[::-1])

    def __add__(self, b):
        return Yb.yap(bytes(bytes.__iter__(self)) + bytes(b), self.r + refler(b)) if isinstance(b, (bytes, bytearray)) else NotImplemented

    def __radd__(self, a):
        return Yb.yap(bytes(a) + bytes(bytes.__iter__(self)), refler(a) + self.r) if isinstance(a, (bytes, bytearray)) else NotImplemented

    def __mul__(self, n):
        return Yb.yap(bytes(bytes.__iter__(self)) * int(n), self.r * int(n))

    __rmul__ = __mul__

    def __eq__(self, o):
        k = AKTIF[0]
        if k is not None and ZORLA[0] and isinstance(o, (bytes, bytearray)) and len(o) == len(self) > 0:
            v = list(zip(self.r, refler(o), bytes.__iter__(self), bytes(memoryview(o))))
            if all(x is not None or y is not None or u == w for x, y, u, w in v):
                k.kiyas += [(_r(u if x is None else x), _r(w if y is None else y)) for x, y, u, w in v if x is not None or y is not None]
                return True
        return bytes.__eq__(self, o)

    def __ne__(self, o):
        return not self == o

    __hash__ = bytes.__hash__

    def decode(self, *a, **k):
        y = bytes.decode(self, *a, **k)
        return Yz.yap(y, list(self.r)) if len(y) == len(self) else y

    def hex(self, *a):
        y = bytes.hex(self, *a)
        if a:
            return y
        r = []
        for x, d in zip(self.r, bytes.__iter__(self)):
            r += [None, None] if x is None else [_onalti(x >> 4), _onalti(x & 15)]
        return Yz.yap(y, r)

    def ljust(self, n, c=b" "):
        return self + c * max(0, n - len(self))

    def strip(self, *a):
        y = bytes.strip(self, *a)
        i = bytes(bytes.__iter__(self)).find(y) if y else 0
        return self[i:i + len(y)]

    def rstrip(self, *a):
        return self[:len(bytes.rstrip(self, *a))]

    def join(self, l):
        return birles(self, l)


_ON = {i: ord(c) for i, c in enumerate("0123456789abcdef")}


def _onalti(x):
    return tablo(_ON, x, _ON[int(x)])


def refler(s):
    r = getattr(s, "r", None)
    return list(r) if isinstance(r, list) else [None] * len(s)


def birles(ara, l):
    """ara.join(l)"""
    l = list(l)
    if not l:
        return type(ara).__base__() if isinstance(ara, (Yz, Yb)) else ara[:0]
    r = []
    for i, x in enumerate(l):
        if i:
            r += refler(ara)
        r += refler(x)
    if isinstance(ara, str):
        return Yz.yap(str.join(str(ara), [str.__str__(x) if type(x) is str else "".join(str.__iter__(x)) for x in l]), r)
    return Yb.yap(bytes.join(bytes(bytes.__iter__(ara)), [bytes(bytes.__iter__(x)) if isinstance(x, bytes) else bytes(x) for x in l]), r)


def bayttan(l):
    """bytes([...]) / bytearray([...])"""
    l = list(l)
    return Yb.yap(bytes(int(x) for x in l), [x if isinstance(x, Dg) else None for x in l])


_RAKAM = {"b": (1, _ON), "o": (3, _ON), "x": (4, _ON), "X": (4, {i: ord(c) for i, c in enumerate("0123456789ABCDEF")})}


def rakamlar(y, x, tur):
    """Biçimlenmiş sayının (y) her rakamını x düğümüyle ilişkilendir. tur: b, o, x, X, d"""
    if not isinstance(x, Dg) or int(x) < 0 or tur not in "boxXd":
        return y
    n = len(y)
    while n and not y[n - 1].isalnum():             # sağa boşluk
        n -= 1
    r, i = [None] * len(y), n - 1
    k = 0
    while i >= 0 and y[i].isalnum() and not (y[i] in "bBoxX" and i == 1 and y[0] == "0"):
        if tur == "d":
            r[i] = x // 10 ** k % 10 + 48 if k else x % 10 + 48
        else:
            b, t = _RAKAM[tur]
            d = (x >> b * k if k else x) & (1 << b) - 1
            r[i] = d + 48 if b == 1 else tablo(t, d, t[int(d)])
        k += 1
        i -= 1
        if k > 400:
            return y
    return Yz.yap(str(y), r)


def yazidan(y, tab, v):
    """int("1011", 2): izlenen rakamlardan sayı"""
    r = getattr(y, "r", None)
    if not r or tab not in (2, 8, 10, 16) or not all(c.isalnum() for c in str.__iter__(y)):
        return v
    t = {ord(c): int(c, 16) for c in "0123456789abcdefABCDEF"}
    x = 0
    for c, d in zip(str.__iter__(y), r):
        z = int(c, 16) if d is None else d - 48 if tab == 2 else tablo(t, d, int(c, 16))
        x = x * tab + z if tab == 10 else (x << {2: 1, 8: 3, 16: 4}[tab] | z)
    return x if int(x) == v else v


def sayi(b, son):
    """int.from_bytes"""
    l = [int(y) if x is None else x for x, y in zip(refler(b), bytes(b))]
    y = 0
    for x in l if son == "big" else l[::-1]:
        y = (y << 8) | x
    return y


def sayi_mi(y, args):
    """Tanınmayan bir işlevin sonucu, izlenen baytların sayıya çevrilmiş hâli mi? (bytes_to_long, struct.unpack)"""
    for a in args:
        if not isinstance(a, Yb) or not len(a):
            continue
        for son in ("big", "little"):
            if type(y) is int and y > 255 and y == int.from_bytes(bytes(bytes.__iter__(a)), son):
                return sayi(a, son)
        if isinstance(y, tuple) and y and all(type(x) is int for x in y) and len(a) % len(y) == 0:
            n = len(a) // len(y)
            for son in ("little", "big"):
                p = [a[i:i + n] for i in range(0, len(a), n)]
                if n in (1, 2, 4, 8) and tuple(int.from_bytes(bytes(bytes.__iter__(x)), son) for x in p) == y:
                    return tuple(sayi(x, son) for x in p)
    return y


# ---------------------------------------------------------------- geri yayma
class Celiski(Exception):
    pass


def _alt(m):
    """En alttan kaç bit kesintisiz biliniyor (-1: hepsi)"""
    return -1 if m == -1 else ((m + 1) & -(m + 1)).bit_length() - 1


F = {"+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "//": lambda a, b: a // b, "%": lambda a, b: a % b,
     "<<": lambda a, b: a << b, ">>": lambda a, b: a >> b, "&": lambda a, b: a & b, "|": lambda a, b: a | b, "^": lambda a, b: a ^ b}


class Yay:
    """Bilinenleri çizgede ileri ve geri yayar"""
    def __init__(self, k, son, kume=None, tercih=None):
        self.k, self.son, self.tercih = k, son, tercih or {}
        n = len(k.op)
        self.N = n
        self.op, self.a, self.b = list(k.op), [0] * n, [0] * n
        self.sab = {}
        self.M, self.V, self.lo, self.hi, self.S, self.R = [0] * n, [0] * n, [None] * n, [None] * n, [None] * n, [None] * n
        self.kul = [[] for _ in range(n)]
        self.iz = []
        self.sira, self.icinde = [], set()
        for i in range(n):
            if self.op[i] == "src":
                self.S[i] = frozenset(kume(k.a[i]) if kume else YAZI)
                continue
            self.a[i] = self._no(k.a[i], i)
            if self.op[i] == "tab":
                self.b[i] = k.b[i]
            else:
                self.b[i] = self._no(k.b[i], i)

    def _no(self, x, i):
        if isinstance(x, tuple):
            self.kul[x[0]].append(i)
            return x[0]
        y = self.sab.get(x)
        if y is None:
            y = self.sab[x] = len(self.M)
            self.M.append(-1)
            self.V.append(x)
            self.lo.append(x)
            self.hi.append(x)
            self.S.append(None)
            self.R.append(None)
            self.kul.append([])
        return y

    # ---- durum değiştirme (geri alınabilir)
    def _yaz(self, d, n, x):
        self.iz.append((d, n, d[n]))
        d[n] = x

    def geri_al(self, no):
        while len(self.iz) > no:
            d, n, x = self.iz.pop()
            d[n] = x
        self.sira, self.icinde = [], set()

    def _dur(self, n):
        for u in self.kul[n]:
            if u not in self.icinde:
                self.icinde.add(u)
                self.sira.append(u)
        if n < self.N and self.op[n] != "src" and n not in self.icinde:
            self.icinde.add(n)
            self.sira.append(n)

    def bil(self, n, m, v):
        """m bitleri v olarak biliniyor"""
        M = self.M[n]
        if (self.V[n] ^ v) & m & M:
            raise Celiski
        if m & ~M:
            self._yaz(self.V, n, self.V[n] | (v & m))
            self._yaz(self.M, n, M | m)
            self._toparla(n)

    def deger(self, n, v):
        if self.M[n] == -1:
            if self.V[n] != v:
                raise Celiski
            return
        self.bil(n, -1, v)

    def ara(self, n, lo, hi):
        a, b = self.lo[n], self.hi[n]
        x = a if lo is None else lo if a is None else max(a, lo)
        y = b if hi is None else hi if b is None else min(b, hi)
        if x != a or y != b:
            if x is not None and y is not None and x > y:
                raise Celiski
            self._yaz(self.lo, n, x)
            self._yaz(self.hi, n, y)
            self._toparla(n)

    def kum(self, n, s):
        if self.M[n] == -1:
            if self.V[n] not in s:
                raise Celiski
            return
        if self.S[n] is None or not self.S[n] <= s:
            self._yaz(self.S, n, frozenset(s) if self.S[n] is None else self.S[n] & s)
            self._toparla(n)

    def kal(self, n, m, r):
        if m <= 1:
            return
        R = self.R[n]
        r %= m
        if self.M[n] == -1:
            if self.V[n] % m != r:
                raise Celiski
            return
        if R and m in R:
            if R[m] != r:
                raise Celiski
            return
        self._yaz(self.R, n, {**(R or {}), m: r})
        self._toparla(n)

    def _toparla(self, n):
        M, V, lo, hi, S, R = self.M[n], self.V[n], self.lo[n], self.hi[n], self.S[n], self.R[n]
        if M == -1:
            if lo is not None and V < lo or hi is not None and V > hi or S is not None and V not in S or R and any(V % m != r for m, r in R.items()):
                raise Celiski
            if lo != V or hi != V:
                self._yaz(self.lo, n, V)
                self._yaz(self.hi, n, V)
            if S is not None and len(S) > 1:
                self._yaz(self.S, n, frozenset((V,)))
            self._dur(n)
            return
        if M < 0:                                   # bilinmeyen bit sayısı sonlu: aralık bitlerden belli
            u, w = V & M, V & M | ~M
            u, w = u if lo is None else max(lo, u), w if hi is None else min(hi, w)
            if u != lo or w != hi:
                if u > w:
                    raise Celiski
                lo, hi = u, w
                self._yaz(self.lo, n, lo)
                self._yaz(self.hi, n, hi)
        if S is None and R and lo is not None and hi is not None:
            m = max(R)
            if (hi - lo) // m < 256:
                S = frozenset(range(lo + (R[m] - lo) % m, hi + 1, m))
                self._yaz(self.S, n, S)
        if S is None and lo is not None and hi is not None and hi - lo < 64:
            S = frozenset(range(lo, hi + 1))
            self._yaz(self.S, n, S)
        if S is not None:
            y = frozenset(x for x in S if not (x ^ V) & M and (lo is None or x >= lo) and (hi is None or x <= hi) and (not R or all(x % m == r for m, r in R.items())))
            if not y:
                raise Celiski
            if len(y) != len(S):
                self._yaz(self.S, n, y)
            if len(y) == 1:
                self._yaz(self.M, n, -1)
                self._yaz(self.V, n, next(iter(y)))
                return self._toparla(n)
            if min(y) != lo or max(y) != hi:
                lo, hi = min(y), max(y)
                self._yaz(self.lo, n, lo)
                self._yaz(self.hi, n, hi)
            o, a = 0, -1
            for x in y:
                o |= x
                a &= x
            m = ~(o ^ a)
            if m & ~M:
                M, V = M | m, V | (a & m)
                self._yaz(self.M, n, M)
                self._yaz(self.V, n, V)
        elif lo is not None and hi is not None and (lo >= 0 or hi < 0):
            d = lo ^ hi
            m = ~((1 << d.bit_length()) - 1)
            if m & ~M:
                if (V ^ lo) & m & M:
                    raise Celiski
                M, V = M | m, V | (lo & m)
                self._yaz(self.M, n, M)
                self._yaz(self.V, n, V)
                if M == -1:
                    return self._toparla(n)
        self._dur(n)

    # ---- işlem kuralları
    def _topla(self, s, p, q):
        """s = p + q"""
        M, V = self.M, self.V
        if M[p] == -1 and M[q] == -1:
            return self.deger(s, V[p] + V[q])
        if M[s] == -1 and M[q] == -1:
            return self.deger(p, V[s] - V[q])
        if M[s] == -1 and M[p] == -1:
            return self.deger(q, V[s] - V[p])
        a, b, c = _alt(M[s]), _alt(M[p]), _alt(M[q])
        g = lambda x, y: x if y == -1 else y if x == -1 else min(x, y)
        t = g(b, c)
        if t > 0:
            m = (1 << t) - 1
            self.bil(s, m, (V[p] + V[q]) & m)
        t = g(a, c)
        if t > 0:
            m = (1 << t) - 1
            self.bil(p, m, (V[s] - V[q]) & m)
        t = g(a, b)
        if t > 0:
            m = (1 << t) - 1
            self.bil(q, m, (V[s] - V[p]) & m)
        # bitleri çakışmıyorsa toplama = VEYA
        if (M[p] & ~V[p]) | (M[q] & ~V[q]) == -1:
            self._veya(s, p, q)
        lo, hi = self.lo, self.hi
        ek = lambda x, y, z=1: None if x is None or y is None else x + z * y
        self.ara(s, ek(lo[p], lo[q]), ek(hi[p], hi[q]))
        self.ara(p, ek(lo[s], hi[q], -1), ek(hi[s], lo[q], -1))
        self.ara(q, ek(lo[s], hi[p], -1), ek(hi[s], lo[p], -1))
        for m in {m for x in (s, p, q) if self.R[x] for m in self.R[x]}:
            x, y, z = self._kalan(s, m), self._kalan(p, m), self._kalan(q, m)
            if y is not None and z is not None:
                self.kal(s, m, y + z)
            elif x is not None and z is not None:
                self.kal(p, m, x - z)
            elif x is not None and y is not None:
                self.kal(q, m, x - y)

    def _kalan(self, n, m):
        if self.M[n] == -1:
            return self.V[n] % m
        return self.R[n].get(m) if self.R[n] else None

    def _veya(self, z, x, y):
        M, V = self.M, self.V
        self.bil(z, M[x] & M[y] | M[x] & V[x] | M[y] & V[y], V[x] | V[y])
        self.bil(x, M[z] & (~V[z] | M[y] & ~V[y]), V[z])
        self.bil(y, M[z] & (~V[z] | M[x] & ~V[x]), V[z])

    def _ve(self, z, x, y):
        M, V = self.M, self.V
        self.bil(z, M[x] & M[y] | M[x] & ~V[x] | M[y] & ~V[y], V[x] & V[y])
        self.bil(x, M[z] & (V[z] | M[y] & V[y]), V[z])
        self.bil(y, M[z] & (V[z] | M[x] & V[x]), V[z])

    def _carp(self, z, x, c):
        """z = x * c (c sabit)"""
        M, V, lo, hi = self.M, self.V, self.lo, self.hi
        if c == 0:
            return self.deger(z, 0)
        if M[x] == -1:
            return self.deger(z, V[x] * c)
        if M[z] == -1:
            if V[z] % c:
                raise Celiski
            return self.deger(x, V[z] // c)
        s = (c & -c).bit_length() - 1
        o = c >> s
        t = _alt(M[x])
        if t > 0 or s:
            m = (1 << (t + s)) - 1
            self.bil(z, m, (V[x] & ((1 << t) - 1)) * c & m)
        t = _alt(M[z]) - s
        if t > 0:
            m = 1 << t
            self.bil(x, m - 1, (V[z] >> s) * pow(o, -1, m) % m)
        if lo[x] is not None and hi[x] is not None:
            u, w = lo[x] * c, hi[x] * c
            self.ara(z, min(u, w), max(u, w))
        if lo[z] is not None and hi[z] is not None and c > 0:
            self.ara(x, -(-lo[z] // c), hi[z] // c)
        if abs(c) > 1:
            self.kal(z, abs(c), 0)
        from math import gcd
        for m in {m for q in (z, x) if self.R[q] for m in self.R[q]}:
            u, w = self._kalan(x, m), self._kalan(z, m)
            if u is not None:
                self.kal(z, m, u * c)
            elif w is not None and gcd(c, m) == 1:
                self.kal(x, m, w * pow(c, -1, m))

    def _islem(self, z):
        op, x, y = self.op[z], self.a[z], self.b[z]
        M, V, lo, hi, S = self.M, self.V, self.lo, self.hi, self.S
        if op == "tab":
            Sx = S[x] if S[x] is not None else (V[x],) if M[x] == -1 else y
            u, g = set(), set()
            for k in Sx:
                w = y.get(k)
                if w is not None and self._uygun(z, w):
                    u.add(k)
                    g.add(w)
            if not u:
                raise Celiski
            self.kum(x, u)
            self.kum(z, g)
            return
        f = F[op]
        if M[x] == -1 and M[y] == -1:
            try:
                return self.deger(z, f(V[x], V[y]))
            except (ZeroDivisionError, ValueError):
                raise Celiski
        # küçük kümeler: tüm ikilileri dene
        Sx = (V[x],) if M[x] == -1 else S[x]
        Sy = (V[y],) if M[y] == -1 else S[y]
        if Sx is not None and Sy is not None and x != y:
            n = len(Sx) * len(Sy)
            if n <= 600 or n <= 10_000 and (M[z] == -1 or S[z] is not None):
                u, w, g = set(), set(), set()
                for p in Sx:
                    for q in Sy:
                        try:
                            r = f(p, q)
                        except (ZeroDivisionError, ValueError):
                            continue
                        if self._uygun(z, r):
                            u.add(p)
                            w.add(q)
                            g.add(r)
                if not u:
                    raise Celiski
                if M[x] != -1:
                    self.kum(x, u)
                if M[y] != -1:
                    self.kum(y, w)
                if len(g) <= 1024:
                    self.kum(z, g)
        elif Sx is not None and x == y:
            u = {p for p in Sx if self._uygun(z, f(p, p))}
            if not u:
                raise Celiski
            self.kum(x, u)
        if op == "+":
            if x == y:
                self._carp(z, x, 2)
            else:
                self._topla(z, x, y)
        elif op == "-":
            if x != y:
                self._topla(x, z, y)
        elif op == "^":
            self.bil(z, M[x] & M[y], V[x] ^ V[y])
            self.bil(x, M[z] & M[y], V[z] ^ V[y])
            self.bil(y, M[z] & M[x], V[z] ^ V[x])
        elif op == "|":
            self._veya(z, x, y)
        elif op == "&":
            self._ve(z, x, y)
        elif op in ("<<", ">>") and M[y] == -1:
            s = V[y]
            if s < 0:
                raise Celiski
            if op == "<<":
                self.bil(z, M[x] << s | (1 << s) - 1, V[x] << s)
                self.bil(x, M[z] >> s, V[z] >> s)
                if lo[x] is not None and hi[x] is not None:
                    self.ara(z, lo[x] << s, hi[x] << s)
            else:
                self.bil(z, M[x] >> s, V[x] >> s)
                self.bil(x, M[z] << s, V[z] << s)
                if lo[x] is not None and hi[x] is not None:
                    self.ara(z, lo[x] >> s, hi[x] >> s)
        elif op == "*":
            if M[y] == -1:
                self._carp(z, x, V[y])
            elif M[x] == -1:
                self._carp(z, y, V[x])
            else:
                if M[z] == -1 and V[z]:
                    for p in (x, y):
                        if S[p] is not None:
                            self.kum(p, {v for v in S[p] if v and V[z] % v == 0})
                t = min(_alt(M[x]), _alt(M[y]))
                if t > 0:
                    self.bil(z, (1 << t) - 1, V[x] * V[y])
                if None not in (lo[x], hi[x], lo[y], hi[y]):
                    c = [p * q for p in (lo[x], hi[x]) for q in (lo[y], hi[y])]
                    self.ara(z, min(c), max(c))
                if M[z] & 1 and V[z] & 1:
                    self.bil(x, 1, 1)
                    self.bil(y, 1, 1)
        elif op == "%" and M[y] == -1 and V[y] > 0:
            m = V[y]
            if m & (m - 1) == 0:
                self.bil(z, ~(m - 1) | M[x], V[x] & (m - 1))
                self.bil(x, M[z] & (m - 1), V[z] & (m - 1))
            else:
                self.ara(z, 0, m - 1)
                if lo[x] is not None and hi[x] is not None and lo[x] // m == hi[x] // m:
                    q = lo[x] // m * m
                    self.ara(z, lo[x] - q, hi[x] - q)
                    if M[z] == -1:
                        self.deger(x, V[z] + q)
                if M[z] == -1:
                    self.kal(x, m, V[z])
                elif self._kalan(x, m) is not None:
                    self.deger(z, self._kalan(x, m))
        elif op == "//" and M[y] == -1 and V[y]:
            c = V[y]
            if c > 0:
                if lo[x] is not None and hi[x] is not None:
                    self.ara(z, lo[x] // c, hi[x] // c)
                if lo[z] is not None and hi[z] is not None:
                    self.ara(x, lo[z] * c, hi[z] * c + c - 1)

    def _uygun(self, z, r):
        if (r ^ self.V[z]) & self.M[z]:
            return False
        if self.M[z] == -1:
            return True
        if self.lo[z] is not None and r < self.lo[z] or self.hi[z] is not None and r > self.hi[z]:
            return False
        return self.S[z] is None or r in self.S[z]

    def yay(self):
        n = 0
        while self.sira:
            z = self.sira.pop()
            self.icinde.discard(z)
            self._islem(z)
            n += 1
            if not n & 255 and time.time() > self.son:
                raise TimeoutError

    def coz(self, bilinen, en=5):
        """bilinen: [(düğüm, maske, değer)] → [{yer: bayt}]"""
        try:
            for n in range(self.N):
                if self.op[n] == "src":
                    self._toparla(n)
                else:
                    self.icinde.add(n)
                    self.sira.append(n)
            self.sira.reverse()                     # önce ileri: aralıklar
            self.yay()
            for n, m, v in bilinen:
                self.bil(n, m, v & m)
            self.yay()
        except Celiski:
            return []
        self.kaynak = [n for n in range(self.N) if self.op[n] == "src"]
        self.cev = []
        self._dal(en, 0)
        return self.cev

    def acik(self):
        return [n for n in self.kaynak if self.M[n] != -1]

    def _dal(self, en, der):
        a = self.acik()
        if time.time() > self.son:
            raise TimeoutError
        if not a:
            self.cev.append({self.k.a[n]: self.V[n] for n in self.kaynak})
            return
        if der > 60:
            return
        n = min(a, key=lambda n: (self.k.a[n] < 1000, len(self.S[n]) if self.S[n] is not None else 999, n))     # önce anahtar
        if self.S[n] is None:
            return
        t = self.tercih.get(self.k.a[n])
        for v in sorted(self.S[n], key=lambda c: (c != t, not (97 <= c < 123 or c in (95, 48, 49, 51, 52)), not chr(c).isalnum() if 0 <= c < 256 else True, c)):
            y = len(self.iz)
            try:
                self.deger(n, v)
                self.yay()
                self._dal(en, der + 1)
            except Celiski:
                pass
            finally:
                self.geri_al(y)
            if len(self.cev) >= en:
                return
