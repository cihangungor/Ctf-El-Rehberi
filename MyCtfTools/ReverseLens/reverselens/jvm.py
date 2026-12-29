"""Java sanal makinesi: bayt kodu bilgisayarda çalıştırmadan yürütür. Dosya, ağ ve komut işlemleri taklit edilir."""
import functools
import math
import operator
import struct
import time

from .java import komutlar
from .netvm import I8, Dizi, Kutu, NetHata, Nesne, w32, w64
from .sanal import Bitti, Vm, VmFonkBilgi, VmStatik

KIYAS = {"eq": operator.eq, "ne": operator.ne, "lt": operator.lt, "ge": operator.ge, "gt": operator.gt, "le": operator.le}
ISLEM = {"add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^"}
ILKEL = {"I": "int", "J": "long", "B": "byte", "C": "char", "S": "short", "Z": "bool", "F": "float", "D": "double", "V": "void"}


def sirala(x, q):
    return (x > q) - (x < q)


def tanim(d):
    """(Ljava/lang/String;I)V → ([türler], dönüş)"""
    c, i = [], 1
    while d[i] != ")":
        b = i
        while d[i] == "[":
            i += 1
        i = d.index(";", i) + 1 if d[i] == "L" else i + 1
        c.append(d[b:i])
    return c, d[i + 1:]


def kis(x, t):
    if not isinstance(x, int):
        return x
    if t == "B":
        return (x + 128 & 255) - 128
    if t == "C":
        return x & 0xFFFF
    if t == "S":
        return (x + 32768 & 0xFFFF) - 32768
    if t == "Z":
        return x & 1
    return x


def bayt_(x):
    return bytes(y & 255 for y in x) if x is not None else b""


def dz(v, t="B"):
    d = Dizi(v if t != "B" or not isinstance(v, (bytes, bytearray)) else [x - 256 if x > 127 else x for x in v])
    d.tip = t
    return d


class Rnd:
    """java.util.Random"""
    def __init__(self, t):
        self.t = (int(t) ^ 0x5DEECE66D) & (1 << 48) - 1

    def n(self, b):
        self.t = self.t * 0x5DEECE66D + 0xB & (1 << 48) - 1
        return w32(self.t >> 48 - b)

    def sinir(self, n):
        if n & -n == n:
            return w32(n * (self.n(31) & 0x7FFFFFFF) >> 31)
        while True:
            b = self.n(31)
            y = b % n
            if b - y + n - 1 < 1 << 31:
                return y


class Lam:
    def __init__(self, t, ad, d, on):
        self.h, self.ad, self.d, self.on = t, ad, d, on


class JavaVm(Vm):
    def __init__(self, L, ana=""):
        self.S = {s.ad: s for s in L}
        self.yon, self.Y, self.kod = {}, [], {}
        for s in L:
            for y in s.yontem:
                self.yon[s.ad, y[1], y[2]] = len(self.Y)
                self.Y.append((s, y))
        self.giris = self.yon.get((ana, "main", "([Ljava/lang/String;)V"))
        if self.giris is None:
            self.giris = next((n for (a, b, c), n in self.yon.items() if b == "main" and c.startswith("([Ljava/lang/String;)")), None)
        self.ana = (self.giris or 0) << 20

    def yukle(self, n):
        if n not in self.kod:
            s, y = self.Y[n]
            k = y[3].get("Code")
            if not k:
                self.kod[n] = None
            else:
                b = struct.unpack(">I", k[4:8])[0]
                L = komutlar(k[8:8 + b])
                o = 8 + b
                e = struct.unpack(">H", k[o:o + 2])[0]
                T = [struct.unpack(">HHHH", k[o + 2 + 8 * i:o + 10 + 8 * i]) for i in range(e)]
                self.kod[n] = (s, y, L, {x[0]: i for i, x in enumerate(L)}, [(a, b_, c, s.sinif(d) if d else "") for a, b_, c, d in T], tanim(y[2]))
        return self.kod[n]

    def yer_ad(self, a):
        if a >> 20 < len(self.Y):
            s, y = self.Y[a >> 20]
            return f"{s.ad.replace('/', '.')}.{y[1]} içinde ({a & 0xFFFFF}. bayt)"
        return "program içinde"

    def statik(self):
        c = []
        for n, (s, y) in enumerate(self.Y):
            try:
                k = self.yukle(n)
            except (struct.error, IndexError, ValueError):
                k = None
            if not k or y[1] == "<clinit>" or y[1] == "<init>" and len(k[2]) < 8:
                continue
            j = [n << 20 | b for b, ad, d, _ in k[2] if ad.startswith("if")]
            z = []
            for b, ad, d, _ in k[2]:
                if ad in ("ldc", "ldc_w") and s.cp[d][0] == 8:
                    z.append((0, 0, s.sabit(d)))
            c.append(VmFonkBilgi(f"{s.ad.replace('/', '.')}.{y[1]}", n << 20, len(k[2]), j, z))
        return VmStatik(c, self.ana)

    # ------------------------------------------------------------ yürütme
    def calis(self, girdi=b"", arg=None, sure=3.0, sinir=1_000_000, yama=None, basla=None, basla_arg=(), izle=False, kip=None):
        t0 = time.time()
        self.hazirla(girdi, arg, sure, sinir, yama)
        s = self.s
        self.st, self.kurulan, self.derin, self.olaylar, self.kutular, self.dzi = {}, set(), 0, [], {}, {}
        try:
            try:
                n = self.giris if basla is None else basla >> 20
                if n is not None:
                    k = self.Y[n]
                    p = [] if k[1][0] & 8 else [self.ornek(k[0].ad)]
                    ver = basla_arg[0] if basla is not None and basla_arg and isinstance(basla_arg[0], str) else None
                    for t in tanim(k[1][2])[0]:
                        if t == "[Ljava/lang/String;":
                            p.append(dz(self.arg_, "Ljava/lang/String;"))
                        elif ver is not None and t in ("Ljava/lang/String;", "Ljava/lang/CharSequence;", "[B", "[C"):
                            p.append(ver if t[0] == "L" else dz([x - 256 if x > 127 else x for x in ver.encode()] if t == "[B" else [ord(x) for x in ver], t[1:]))
                        elif t == "Ljava/lang/String;":
                            p.append("Qw7zKx1" if basla is not None and basla_arg[0] else "")
                        else:
                            p.append(0 if t in "IBCSZ" else I8(0) if t == "J" else 0.0 if t in "FD" else dz([0] * 16, t[1:]) if t in ("[B", "[I", "[C") else None)
                    self.kur(k[0].ad)
                    r = self.baslat(n, p) if basla is None else self.cagir(n, p)
                    for f in self.olaylar[:20]:
                        self.dinle(f)
                    if basla is not None:
                        self.don(r, basla)
            except NetHata as h:
                y = h.o.d.get("mesaj", "")
                s.cikti += f"{h.o.tip.replace('/', '.')}: {y}\n".encode("utf-8", "replace")
                s.neden = "hata"
        except Bitti as h:
            s.neden = str(h)
        except RecursionError:
            s.neden = "çok derin"
        except (TypeError, AttributeError, KeyError, IndexError, ValueError, struct.error, OverflowError, ZeroDivisionError) as h:
            s.neden = f"desteklenmeyen işlem ({type(h).__name__}: {str(h)[:80]})"
        s.neden = s.neden or "bitti"
        s.sure = time.time() - t0
        return s

    def baslat(self, n, p):
        """Programın başlangıcı (Android'de: ekranı aç, düğmelere bas)"""
        return self.cagir(n, p)

    def yazi_isteyen(self):
        """Kendi sınıflarında yazı alan, ekran olayı olmayan yöntemler (native olanlar önce)"""
        c = []
        for n, (s, y) in enumerate(self.Y):
            if y[1][0] != "<" and any(t in ("Ljava/lang/String;", "[B", "[C") for t in tanim(y[2])[0]) and (not hasattr(self, "oz") or self.oz(s.ad)):
                nat = bool(y[0] & 0x100)
                if nat or self.yukle(n):
                    c.append((not nat, n, f"{s.ad.replace('/', '.')}.{y[1]}"))
        return [x[1:] for x in sorted(c)]

    def don(self, r, yer):
        if isinstance(r, str):
            self.uret(r, yer)
        elif isinstance(r, list) and 4 <= len(r) < 5000 and all(isinstance(x, int) and -128 <= x < 256 for x in r):
            self.uret(bytes(x & 255 for x in r), yer)

    def ornek(self, ad, der=0):
        """Sınıftan nesne üret: parametresiz kurucu yoksa en kısa olanı boş değerlerle çağır"""
        o = Nesne(ad)
        n = self.yon.get((ad, "<init>", "()V"))
        if n is None:
            n = min(((len(c), n) for (a, b, c), n in self.yon.items() if a == ad and b == "<init>"), default=(0, None))[1]
        if n is not None:
            try:
                self.kur(ad)
                p = []
                for t in self.yukle(n)[5][0]:
                    s = t[1:-1] if t[0] == "L" else ""
                    p.append(self.ornek(s, der + 1) if s in self.S and der < 2 else "" if s == "java/lang/String" else 0 if t in "IBCSZ" else I8(0) if t == "J" else 0.0 if t in "FD" else None)
                self.cagir(n, [o] + p)
            except (NetHata, TypeError, AttributeError, KeyError, IndexError, ValueError):
                pass
        return o

    def dinle(self, f):
        if isinstance(f, Lam):
            self.lam(f, [None])
        elif isinstance(f, Nesne):
            for ad in ("actionPerformed", "mouseClicked", "onClick", "handle", "run"):
                n = next((n for (a, b, c), n in self.yon.items() if a == f.tip and b == ad), None)
                if n is not None:
                    self.cagir(n, [f] + [None] * len(self.yukle(n)[5][0]))
                    break

    def hata(self, t, m=""):
        raise NetHata(t if "/" in t else "java/lang/" + t, m)

    def kur(self, ad):
        if ad in self.kurulan or ad not in self.S:
            return
        self.kurulan.add(ad)
        s = self.S[ad]
        self.kur(s.ust)
        for f, a, t, e in s.alan:
            if f & 8:
                k = e.get("ConstantValue")
                self.st[ad, a] = s.sabit(struct.unpack(">H", k)[0]) if k else self.sifir(t)
        n = self.yon.get((ad, "<clinit>", "()V"))
        if n is not None:
            self.cagir(n, [])

    @staticmethod
    def sifir(t):
        return I8(0) if t == "J" else 0 if t in "IBCSZ" else 0.0 if t in "FD" else None

    def cagir(self, n, p):
        k = self.yukle(n)
        if k is None:
            return None
        self.derin += 1
        if self.derin > 150:
            self.derin -= 1
            self.hata("StackOverflowError")
        try:
            return self._yurut(n, k, p)
        finally:
            self.derin -= 1

    def _degis(self, yer, x, q, L, i, V, s):
        """Karşılaştırılan sayının geldiği alanı veya yerel değişkeni bul, yeni değeri oraya da yaz"""
        g = []
        for b, ad, d, _ in L[max(0, i - 10):i][::-1]:
            if ad in ("getfield", "putfield"):
                g.append(("alan", s.uye(d)[1]))
            elif ad in ("getstatic", "putstatic"):
                c, u, _ = s.uye(d)
                g += [("statik", z) for z in self.st if z[1] == u] or [("statik", (c, u))]
            elif ad.startswith("invoke") and ad != "invokedynamic":
                g.append(("metot", s.uye(d)[1]))
            elif ad[1:].startswith("load") and ad[0] in "ilfd":
                g.append(("yerel", d if d is not None else int(ad[-1])))
            elif ad.startswith(("if", "goto")) or "store" in ad:
                break

        def ek(tur, ad, eski, yeni):
            if tur == "yerel" and V.get(ad) == eski:
                V[ad] = yeni
                return True
        return self.degis(yer, x, q, g, [o for o in V.values() if isinstance(o, Nesne)], self.st, ek)

    def _yurut(self, n, k, p):
        s, y, L, yer, tablo, (prm, donus) = k
        V, j = {}, 0
        tur = ([] if y[0] & 8 else ["L"]) + prm
        for x, t in zip(p, tur):
            V[j] = kis(x, t)
            j += 2 if t in ("J", "D") else 1
        S, r, taban, yama = [], self.s, n << 20, self.yama
        pop, push = S.pop, S.append
        i = 0
        gen = lambda x: isinstance(x, (I8, float)) and not isinstance(x, F4)      # yığında iki yer kaplayan
        while True:
            if i >= len(L):
                return None
            b, ad, d, nx = L[i]
            r.adim += 1
            if r.adim >= self.sinir or r.adim & 0x3FF == 0 and time.time() > self.bitis:
                r.yer = taban | b
                raise Bitti("adım sınırı" if r.adim >= self.sinir else "süre")
            i += 1
            try:
                a = ad[1:]
                if a.startswith("load") and ad[0] in "ilfda":
                    push(V.get(d if d is not None else int(ad[-1])))
                elif a.startswith("store") and ad[0] in "ilfda":
                    V[d if d is not None else int(ad[-1])] = pop()
                elif ad.startswith("iconst"):
                    push(-1 if ad.endswith("m1") else int(ad[-1]))
                elif ad in ("bipush", "sipush"):
                    push(d)
                elif ad.startswith("lconst"):
                    push(I8(ad[-1]))
                elif ad.startswith("fconst"):
                    push(F4(ad[-1]))
                elif ad.startswith("dconst"):
                    push(float(ad[-1]))
                elif ad == "aconst_null":
                    push(None)
                elif ad in ("ldc", "ldc_w", "ldc2_w"):
                    x = s.cp[d]
                    push(I8(x[1]) if x[0] == 5 else F4(x[1]) if x[0] == 4 else s.sabit(d))
                elif ad == "iinc":
                    V[d[0]] = w32(V[d[0]] + d[1])
                elif ad[1:] in ISLEM and ad[0] in "ilfd":
                    q, x = pop(), pop()
                    push(self.hesap(ISLEM[a], x, q))
                elif a in ("div", "rem"):
                    q, x = pop(), pop()
                    if ad[0] in "fd":
                        z = (x / q if q else math.nan if not x else math.copysign(math.inf, x)) if a == "div" else math.fmod(x, q) if q else math.nan
                        push(F4(z) if ad[0] == "f" else z)
                    else:
                        if q == 0:
                            self.hata("ArithmeticException", "/ by zero")
                        z = abs(x) // abs(q) * (1 if (x < 0) == (q < 0) else -1)
                        z = z if a == "div" else x - q * z
                        push(w64(z) if ad[0] == "l" else w32(z))
                elif a in ("shl", "shr", "ushr"):
                    q, x = pop(), pop()
                    m = 64 if ad[0] == "l" else 32
                    q &= m - 1
                    z = x << q if a == "shl" else (x & (1 << m) - 1 if a == "ushr" else x) >> q
                    push(w64(z) if m == 64 else w32(z))
                elif a == "neg":
                    x = pop()
                    push(w64(-x) if ad[0] == "l" else w32(-x) if ad[0] == "i" else type(x)(-x))
                elif len(ad) == 3 and ad[1] == "2":
                    push(cevir(pop(), ad[2]))
                elif ad in ("lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg"):
                    q, x = pop(), pop()
                    if taban | b in self.deger:
                        x, q = self._degis(taban | b, x, q, L, i - 1, V, s)
                    self.kiyas(int(x) if ad == "lcmp" else x, int(q) if ad == "lcmp" else q, taban | b)
                    push(sirala(x, q) if ad == "lcmp" or x == x and q == q else -1 if ad[-1] == "l" else 1)
                elif ad.startswith("if"):
                    if ad in ("ifnull", "ifnonnull"):
                        z = (pop() is None) == (ad == "ifnull")
                    elif ad.startswith("if_a"):
                        q, x = pop(), pop()
                        z = (x is q or isinstance(x, str) and x == q and x in SABIT_YAZI) == ad.endswith("eq")
                    else:
                        if ad.startswith("if_i"):
                            q, x = pop(), pop()
                            if taban | b in self.deger:
                                x, q = self._degis(taban | b, x, q, L, i - 1, V, s)
                            self.kiyas(x, q, taban | b)
                        else:
                            q, x = 0, pop()
                            if taban | b in self.deger:
                                x, q = self._degis(taban | b, x, q, L, i - 1, V, s)
                            if not i > 1 or L[i - 2][1] != "lcmp":
                                self.kiyas(x, 0, taban | b)
                        z = KIYAS[ad[-2:]](x, q)
                    if taban | b in yama:
                        z = not z
                    if z:
                        i = yer[d]
                    r.blok.add(taban | (d if z else nx))
                elif ad in ("goto", "goto_w"):
                    i = yer[d]
                elif ad in ("tableswitch", "lookupswitch"):
                    x = pop()
                    for q in list(d[1])[:300]:
                        if ad == "lookupswitch":
                            self.kiyas(x, q, taban | b)
                    i = yer[d[1].get(x, d[0])]
                    r.blok.add(taban | L[i][0])
                elif ad.endswith("return"):
                    return kis(pop(), donus) if ad != "return" else None
                elif ad == "pop":
                    pop()
                elif ad == "pop2":
                    if not gen(pop()):
                        pop()
                elif ad == "dup":
                    push(S[-1])
                elif ad == "dup_x1":
                    S.insert(-2, S[-1])
                elif ad == "dup_x2":
                    S.insert(-2 if gen(S[-2]) else -3, S[-1])
                elif ad == "dup2":
                    S.extend(S[-1:] if gen(S[-1]) else S[-2:])
                elif ad == "dup2_x1":
                    if gen(S[-1]):
                        S.insert(-2, S[-1])
                    else:
                        S[-3:-3] = S[-2:]
                elif ad == "dup2_x2":
                    m = 1 if gen(S[-1]) else 2
                    u = 1 if gen(S[-m - 1]) else 2
                    S[-m - u:-m - u] = S[-m:]
                elif ad == "swap":
                    S[-1], S[-2] = S[-2], S[-1]
                elif a == "aload":
                    x, o = pop(), pop()
                    push(self.oge(o, x))
                elif a == "astore":
                    x, q, o = pop(), pop(), pop()
                    self.oge(o, q)
                    x = kis(x, "B" if ad[0] == "b" else "C" if ad[0] == "c" else "S" if ad[0] == "s" else "")
                    o[q] = x
                    if isinstance(x, int) and -128 <= x < 256:
                        self.dizi_yaz(taban | b, q, x & 255)
                elif ad == "arraylength":
                    x = pop()
                    push(len(x) if x is not None else self.hata("NullPointerException"))
                elif ad == "newarray":
                    x = pop()
                    if not 0 <= x < 5_000_000:
                        raise Bitti("çok büyük dizi")
                    t = {4: "Z", 5: "C", 6: "F", 7: "D", 8: "B", 9: "S", 10: "I", 11: "J"}[d]
                    push(dz([self.sifir(t)] * x, t))
                elif ad == "anewarray":
                    x = pop()
                    if not 0 <= x < 5_000_000:
                        raise Bitti("çok büyük dizi")
                    push(dz([None] * x, "L" + s.sinif(d) + ";"))
                elif ad == "multianewarray":
                    q = [pop() for _ in range(d[1])][::-1]
                    if functools.reduce(lambda u_, v_: u_ * max(v_, 1), q, 1) > 5_000_000:
                        raise Bitti("çok büyük dizi")

                    def yap(q, t):
                        return dz([yap(q[1:], t[1:]) if len(q) > 1 else self.sifir(t[1:]) for _ in range(q[0])], t[1:])
                    push(yap(q, s.sinif(d[0])))
                elif ad in ("getstatic", "putstatic"):
                    c, u, t = s.uye(d)
                    while c in self.S and (self.kur(c) or True) and (c, u) not in self.st and self.S[c].ust in self.S:
                        c = self.S[c].ust
                    if ad == "putstatic":
                        self.st[c, u] = kis(pop(), t)
                    elif (c, u) in self.st:
                        push(self.st[c, u])
                    else:
                        push(self.sabit_alan(c, u, t))
                elif ad == "getfield":
                    o = pop()
                    _, u, t = s.uye(d)
                    if o is None:
                        self.hata("NullPointerException")
                    push(o.d[u] if u in o.d else self.sifir(t))
                elif ad == "putfield":
                    x, o = pop(), pop()
                    _, u, t = s.uye(d)
                    if o is None:
                        self.hata("NullPointerException")
                    o.d[u] = kis(x, t)
                elif ad == "new":
                    c = s.sinif(d)
                    self.kur(c)
                    push(Nesne(c))
                elif ad == "invokedynamic":
                    x = s.cp[d]
                    u, t = s.nt(x[2])
                    q, dn = tanim(t)
                    ar = [pop() for _ in q][::-1]
                    push(self.dinamik(s, x[1], u, ar, q, dn))
                elif ad.startswith("invoke"):
                    c, u, t = s.uye(d)
                    q, dn = tanim(t)
                    ar = [pop() for _ in q][::-1]
                    o = None if ad == "invokestatic" else pop()
                    r.yer = taban | b
                    r.adim += 2
                    if ad == "invokespecial" and u == "<init>" and c not in self.S:
                        from .jbcl import kurucu
                        z = kurucu(self, c, o, ar, q)
                        if z is not None:                   # yazı gibi yerli nesneler: yığındaki kopyaları değiştir
                            for w_, e_ in enumerate(S):
                                if e_ is o:
                                    S[w_] = z
                            for w_, e_ in V.items():
                                if e_ is o:
                                    V[w_] = z
                        continue
                    if o is None and ad != "invokestatic":
                        self.hata("NullPointerException", f'Cannot invoke "{c.split("/")[-1]}.{u}()" because value is null')
                    z = self.cagri(c, u, t, o, ar, q, dn, ad)
                    if dn != "V":
                        push(kis(z, dn))
                elif ad == "athrow":
                    o = pop()
                    h = NetHata(getattr(o, "tip", "java/lang/NullPointerException"))
                    if isinstance(o, Nesne):
                        h.o = o
                    raise h
                elif ad == "checkcast":
                    pass
                elif ad == "instanceof":
                    push(int(self.tur_mu(pop(), s.sinif(d))))
                elif ad in ("nop", "monitorenter", "monitorexit"):
                    if ad != "nop":
                        pop()
                else:
                    raise Bitti(f"desteklenmeyen Java komutu: {ad}")
            except NetHata as h:
                for x, e, g, t in tablo:
                    if x <= b < e and (not t or self.alt(h.o.tip, t)):
                        S.clear()
                        push(h.o)
                        i = yer[g]
                        break
                else:
                    raise

    def dizi_yaz(self, y, x, d):
        z = self.dzi.get(y)
        if z and z[0] + 1 == x and len(z[1]) < 5000:
            z[0] = x
            z[1].append(d)
            if len(z[1]) >= 5 and d == 125:
                self.uret(bytes(z[1]), y)
        else:
            self.dzi[y] = [x, bytearray((d,))]

    def hesap(self, o, x, y):
        if isinstance(x, float):
            z = {"+": x + y, "-": x - y, "*": x * y}[o]
            return F4(z) if isinstance(x, F4) else z
        r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "&": lambda: x & y, "|": lambda: x | y, "^": lambda: x ^ y}[o]()
        return w64(r) if isinstance(x, I8) else w32(r)

    def oge(self, o, x):
        if o is None:
            self.hata("NullPointerException")
        if not 0 <= x < len(o):
            self.hata("ArrayIndexOutOfBoundsException", f"Index {x} out of bounds for length {len(o)}")
        return o[x]

    UST = {"java/lang/NumberFormatException": "java/lang/IllegalArgumentException", "java/lang/ArrayIndexOutOfBoundsException": "java/lang/IndexOutOfBoundsException", "java/lang/StringIndexOutOfBoundsException": "java/lang/IndexOutOfBoundsException", "java/util/InputMismatchException": "java/util/NoSuchElementException"}

    def alt(self, t, u):
        while t:
            if t == u:
                return True
            if t in self.S:
                if u in self.S[t].arayuz:
                    return True
                t = self.S[t].ust
            else:
                t = self.UST.get(t) or ("java/lang/RuntimeException" if t.endswith("Exception") and t not in ("java/lang/RuntimeException", "java/lang/Exception") and "IO" not in t and "Security" not in t and "crypto" not in t and "security" not in t else "java/lang/Exception" if t.endswith("Exception") and t != "java/lang/Exception" else "java/lang/Throwable" if t not in ("java/lang/Throwable", "java/lang/Object") else "")
        return False

    def tur_mu(self, x, t):
        if x is None:
            return False
        if isinstance(x, str):
            return t in ("java/lang/String", "java/lang/Object", "java/lang/CharSequence")
        if isinstance(x, Kutu):
            return t in ("java/lang/Object", "java/lang/Number") or {"int": "Integer", "char": "Character", "bool": "Boolean", "long": "Long", "byte": "Byte", "double": "Double", "short": "Short", "float": "Float"}.get(x.t) == t.split("/")[-1]
        if isinstance(x, Nesne):
            return self.alt(x.tip, t) or isinstance(x.x, list) and t in ("java/util/List", "java/util/Collection") or isinstance(x.x, dict) and t == "java/util/Map"
        return True

    # ------------------------------------------------------------ çağrılar
    def bul(self, c, u, t):
        gor = [c]
        while gor:
            c = gor.pop(0)
            n = self.yon.get((c, u, t))
            if n is not None and self.yukle(n):
                return n
            if c in self.S:
                gor += [self.S[c].ust, *self.S[c].arayuz]
        return None

    def cagri(self, c, u, t, o, ar, q, dn, ad):
        if isinstance(o, Lam):
            if u in (o.ad,) or u not in ("andThen", "negate", "compose", "getClass", "equals", "hashCode", "reversed"):
                r = self.lam(o, ar)
                return ac(r) if dn in ILKEL else r
        if ad == "invokestatic":
            self.kur(c)
        n = self.bul(o.tip if isinstance(o, Nesne) and ad != "invokespecial" and ad != "invokestatic" and o.tip in self.S else c, u, t)
        if n is not None:
            return self.cagir(n, ([] if ad == "invokestatic" else [o]) + ar)
        from .jbcl import cagir
        while c in self.S and self.S[c].ust:                # kitaplık sınıfından türetilmiş
            c = self.S[c].ust
        return cagir(self, c, u, o, ar, q, dn)

    def lam(self, f, a):
        """Lambda ve yöntem başvurusu"""
        if isinstance(f, Nesne):
            n = next((n for (c, b, t), n in self.yon.items() if c == f.tip and not self.Y[n][1][0] & 0x1008 and len(tanim(t)[0]) == len(a) and b not in ("<init>", "equals")), None)
            return self.cagir(n, [f, *a]) if n is not None else None
        if not isinstance(f, Lam):
            return None
        tur, (c, u, t) = f.h
        ar = list(f.on) + list(a)
        q, dn = tanim(t)
        if tur == 6:                                        # REF_invokeStatic
            ar = [ac(x) if y in ILKEL else x for x, y in zip(ar, q)]
            r = self.cagri(c, u, t, None, ar, q, dn, "invokestatic")
        elif tur == 8:
            o = Nesne(c)
            n = self.yon.get((c, "<init>", t))
            if n is not None:
                self.cagir(n, [o, *ar])
                return o
            from .jbcl import kurucu
            return kurucu(self, c, o, ar, q) or o
        else:
            o, ar = ar[0], [ac(x) if y in ILKEL else x for x, y in zip(ar[1:], q)]
            r = self.cagri(c, u, t, o, ar, q, dn, "invokevirtual")
        return Kutu(ILKEL[dn], r) if dn in ILKEL and dn != "V" and isinstance(r, (int, float)) else r

    def dinamik(self, s, b, u, ar, q, dn):
        r, ek = s.boot[b]
        h = s.cp[r]
        c, m, _ = s.uye(h[2])
        if c == "java/lang/invoke/StringConcatFactory":
            from .jbcl import yz
            y = [yz(self, x, t) for x, t in zip(ar, q)]
            if m == "makeConcat":
                z = "".join(y)
            else:
                sab = [s.sabit(x) for x in ek[1:]]
                z, i, j = "", 0, 0
                for k in s.sabit(ek[0]):
                    if k == "\1":
                        z += y[i]
                        i += 1
                    elif k == "\2":
                        z += str(sab[j])
                        j += 1
                    else:
                        z += k
            self.uret(z, self.s.yer)
            return z
        if c == "java/lang/invoke/LambdaMetafactory":
            x = s.cp[ek[1]]
            return Lam((x[1], s.uye(x[2])), u, dn, ar)
        raise Bitti(f"desteklenmeyen dinamik çağrı: {c}.{m}")

    def sabit_alan(self, c, u, t):
        if c == "java/lang/System":
            return Nesne("java/io/PrintStream" if u != "in" else "java/lang/System.in")
        k = {"MAX_VALUE": {"java/lang/Integer": 0x7FFFFFFF, "java/lang/Long": I8((1 << 63) - 1), "java/lang/Byte": 127, "java/lang/Short": 32767, "java/lang/Character": 65535}, "MIN_VALUE": {"java/lang/Integer": -(1 << 31), "java/lang/Long": I8(-(1 << 63)), "java/lang/Byte": -128}, "TRUE": {"java/lang/Boolean": Kutu("bool", 1)}, "FALSE": {"java/lang/Boolean": Kutu("bool", 0)}, "PI": {"java/lang/Math": math.pi}, "E": {"java/lang/Math": math.e}}.get(u, {}).get(c)
        if k is not None:
            return k
        if c == "java/nio/charset/StandardCharsets":
            return Nesne("kodlama", {"UTF_8": "utf-8", "US_ASCII": "ascii", "ISO_8859_1": "latin-1", "UTF_16LE": "utf-16-le", "UTF_16": "utf-16", "UTF_16BE": "utf-16-be"}.get(u, "utf-8"))
        if c == "java/nio/ByteOrder":
            return "LITTLE_ENDIAN" if u == "LITTLE_ENDIAN" else "BIG_ENDIAN"
        return self.sifir(t) if t in ILKEL else Nesne(t.strip("L;"))


SABIT_YAZI = {""}


class F4(float):
    pass


def ac(x):
    return x.x if isinstance(x, Kutu) else x


def cevir(x, t):
    if t in "fd":
        return F4(struct.unpack("f", struct.pack("f", x))[0]) if t == "f" and abs(x) < 3e38 else float(x)
    if isinstance(x, float):
        m = (1 << 63) - 1 if t == "l" else (1 << 31) - 1
        x = 0 if x != x else m if x >= m else -m - 1 if x <= -m - 1 else int(x)
    return w64(x) if t == "l" else w32(int(x)) if t == "i" else kis(int(x), t.upper())



