"""Python bayt kodunu (2.7, 3.6 - 3.14) bilgisayarda çalıştırmadan, kendi sanal makinesinde güvenli biçimde yürütür.
Dosya, ağ ve komut işlemleri taklit edilir; yalnızca zararsız, saf hesap yapan işlevlere izin verilir."""
import base64
import binascii
import codecs
import itertools
import operator
import pkgutil
import random
import re
import time
import zlib

from . import cozum
from .sanal import Bitti, Vm, VmFonkBilgi, VmStatik

BOS = object()                                      # NULL
_OP = {}
IKILI = ["+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^"]
ESKI = {"ADD": "+", "AND": "&", "FLOOR_DIVIDE": "//", "LSHIFT": "<<", "MATRIX_MULTIPLY": "@", "MULTIPLY": "*", "MODULO": "%", "OR": "|", "POWER": "**", "RSHIFT": ">>", "SUBTRACT": "-", "TRUE_DIVIDE": "/", "XOR": "^", "DIVIDE": "÷"}


def tablo(s):
    if not _OP:
        for x in pkgutil.get_data(__package__, "pyop.txt").decode().split("\n"):
            if x:
                v, d = x.split(" ", 1)
                _OP[tuple(map(int, v.split(".")))] = {int(b): a for a, b in (y.split("=") for y in d.split(","))}
    return _OP.get(s) or _OP[min(_OP, key=lambda y: abs(y[0] * 100 + y[1] - s[0] * 100 - s[1]))]


def coz(k):
    """Komutlar: [(yer, ad, arg, sonraki yer)]  (CACHE atlanır)"""
    t, c, v, i, ek = tablo(k.surum), [], k.kod, 0, 0
    if k.surum[0] == 2:
        while i < len(v):
            o = v[i]
            if o >= 90:
                a = (v[i + 1] | v[i + 2] << 8 if i + 2 < len(v) else 0) | ek << 16
                n = i + 3
            else:
                a, n = 0, i + 1
            ad = t.get(o, f"?{o}")
            if ad == "EXTENDED_ARG":
                ek = a
            else:
                c.append((i, ad, a, n))
                ek = 0
            i = n
        return c
    bas = None
    while i + 1 < len(v):
        ad = t.get(v[i], f"?{v[i]}")
        a = v[i + 1] | ek << 8
        if ad == "EXTENDED_ARG":
            ek, bas = a, i if bas is None else bas
            i += 2
            continue
        n = i + 2
        if k.surum >= (3, 11):
            while n + 1 < len(v) and v[n] == 0:
                n += 2
        c.append((i if bas is None else bas, ad, a, n))
        ek, bas, i = 0, None, n
    return c


def sicra(k, ad, a, n):
    """Atlama hedefi (yoksa None)"""
    s = k.surum
    if "JUMP" not in ad and ad not in ("FOR_ITER", "SETUP_FINALLY", "SETUP_EXCEPT", "SETUP_WITH", "SETUP_LOOP", "CONTINUE_LOOP", "SEND", "ENTER_EXECUTOR"):
        return None
    c = 2 if s >= (3, 10) else 1
    if s >= (3, 12) or s == (3, 11):
        if "BACKWARD" in ad:
            return n - a * 2
        if s == (3, 11) and ad in ("JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP"):
            return n + a * 2
        return n + a * 2
    if ad in ("JUMP_FORWARD", "FOR_ITER", "SETUP_FINALLY", "SETUP_EXCEPT", "SETUP_WITH", "SETUP_LOOP", "SEND"):
        return n + a * c
    return a * c


def _sec(x, i):
    return x[i] if 0 <= i < len(x) else None


def komutlar(k):
    """(ad, değer): dizi toplama için"""
    for _, ad, a, _ in coz(k):
        if ad == "LOAD_CONST":
            yield ad, _sec(k.sabit, a)
        else:
            yield ad, a


def _ad(x):
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)


def liste(k):
    """Okunur komut listesi"""
    c = []
    for i, ad, a, n in coz(k)[:6000]:
        h = sicra(k, ad, a, n)
        if h is not None:
            y = f"→ {h}"
        elif ad in ("LOAD_CONST", "RETURN_CONST"):
            x = _sec(k.sabit, a)
            y = repr(x)[:120] if not hasattr(x, "hepsi") else f"<kod {_ad(x.ad)}>"
        elif ad in ("LOAD_GLOBAL",) and k.surum >= (3, 11):
            y = _ad(_sec(k.adlar, a >> 1))
        elif ad == "LOAD_ATTR" and k.surum >= (3, 12):
            y = _ad(_sec(k.adlar, a >> 1))
        elif ad.endswith(("_NAME", "_GLOBAL", "_ATTR", "_METHOD", "IMPORT_FROM")) and ad != "CALL_METHOD":
            y = _ad(_sec(k.adlar, a))
        elif "_FAST_" in ad and k.surum >= (3, 13):
            y = f"{_ad(_sec(k.degisken, a >> 4))}, {_ad(_sec(k.degisken, a & 15))}"
        elif "_FAST" in ad:
            y = _ad(_sec(k.degisken, a))
        elif ad in ("BINARY_OP",):
            y = (IKILI + [x + "=" for x in IKILI] + ["[]"])[a] if a < 27 else str(a)
        elif ad == "COMPARE_OP":
            y = _ks(k.surum, a)
        else:
            y = str(a) if a else ""
        c.append(f"  {i:5}  {ad:26} {y}")
    return c


def _ks(s, a):
    if s >= (3, 13):
        a >>= 5
    elif s >= (3, 12):
        a >>= 4
    d = ["<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exc", "BAD"]
    return d[a] if a < len(d) else "=="


# ==================== nesneler ====================

class Fonk:
    __slots__ = ("k", "ad", "g", "on", "kwon", "kapat")

    def __init__(self, k, g):
        self.k, self.ad, self.g, self.on, self.kwon, self.kapat = k, _ad(k.ad), g, (), {}, ()


class Metot:
    __slots__ = ("f", "o")

    def __init__(self, f, o):
        self.f, self.o = f, o


class Sinif:
    def __init__(self, ad, taban, d):
        self.ad, self.taban, self.d = ad, [t for t in taban if isinstance(t, Sinif)], d
        self.bos = any(isinstance(t, Bos) or isinstance(t, Sinif) and t.bos for t in taban)       # bilinmeyen kütüphanenin sınıfından türemiş
        self.yerli = next((t for t in taban if isinstance(t, type)), None) or next((t.yerli for t in self.taban if t.yerli), None)

    def bul(self, a):
        if a in self.d:
            return self.d[a]
        for t in self.taban:
            x = t.bul(a)
            if x is not BOS:
                return x
        return BOS

    def alt(self, o):
        return self is o or any(t.alt(o) for t in self.taban) or self.yerli is o


class Nesne:
    def __init__(self, s):
        self.s, self.d = s, {}


class VmHata(Exception):
    def __init__(self, o):
        super().__init__()
        self.o = o


class Ust:
    def __init__(self, s, o):
        self.s, self.o = s, o


class Modul:
    def __init__(self, ad, d):
        self.ad, self.d = ad, d


class Bos:
    """Taklit edilmeyen kütüphane nesnesi: her şeyi yutar, yazılarını kaydeder (tkinter, pygame, requests...)"""
    def __init__(self, vm, ad):
        self.vm, self.ad = vm, ad


class Hucre:
    __slots__ = ("x",)

    def __init__(self, x=BOS):
        self.x = x


GUVENLI = (str, bytes, bytearray, int, float, complex, bool, list, tuple, dict, set, frozenset, range, slice, type(None), type(iter([])), type({}.keys()), type({}.values()), type({}.items()), enumerate, zip, map, reversed)
TURLER = {"str": str, "bytes": bytes, "bytearray": bytearray, "int": int, "float": float, "bool": bool, "list": list, "tuple": tuple, "dict": dict, "set": set, "frozenset": frozenset, "range": range, "complex": complex, "object": object, "type": type, "slice": slice, "memoryview": bytes}
HATALAR = {x.__name__: x for x in (Exception, BaseException, ValueError, TypeError, IndexError, KeyError, ZeroDivisionError, AssertionError, RuntimeError, AttributeError, NameError, OverflowError, UnicodeDecodeError, UnicodeEncodeError, UnicodeError, StopIteration, ArithmeticError, LookupError, NotImplementedError, EOFError, OSError, ImportError, KeyboardInterrupt, SystemExit, FileNotFoundError, ModuleNotFoundError, IndentationError, SyntaxError, PermissionError, RecursionError, UnboundLocalError, Warning, DeprecationWarning, UserWarning, FutureWarning, RuntimeWarning, SyntaxWarning, ImportWarning, UnicodeWarning, PendingDeprecationWarning, GeneratorExit, FloatingPointError, BufferError, ReferenceError, SystemError, MemoryError, TimeoutError, ConnectionError, BrokenPipeError)}
HATALAR["StandardError"] = Exception
HATALAR["WindowsError"] = OSError
HATALAR["IOError"] = HATALAR["EnvironmentError"] = OSError


class PyVm(Vm):
    def __init__(self, k):
        self.k, self.surum, self.iki = k, k.surum, k.surum[0] == 2
        self.kodlar, self.komut = [], {}
        self.ana = 0
        for q in k.hepsi():
            self.kod_no(q)

    def kod_no(self, q):
        if id(q) not in self.komut:
            L = coz(q)
            self.komut[id(q)] = (len(self.kodlar) << 20, L, {x[0]: n for n, x in enumerate(L)}, q)
            self.kodlar.append(q)
        return self.komut[id(q)][0]

    def yer_ad(self, a):
        q = self.kodlar[a >> 20] if a >> 20 < len(self.kodlar) else self.k
        return f"{_ad(q.ad)} içinde ({a & 0xFFFFF}. bayt)"

    def statik(self):
        c = []
        for n, q in enumerate(self.kodlar):
            L = self.komut[id(q)][1]
            j = [n << 20 | x[0] for x in L if "JUMP_IF" in x[1] and "NONE" not in x[1]]
            c.append(VmFonkBilgi(_ad(q.ad), n << 20, len(L), j, [(0, 0, x) for x in q.sabit if isinstance(x, str)]))
        return VmStatik(c, 0)

    # ------------------------------------------------------------ yürütme
    def calis(self, girdi=b"", arg=None, sure=3.0, sinir=1_000_000, yama=None, basla=None, basla_arg=(), izle=False, kip=None):
        t0 = time.time()
        self.hazirla(girdi, arg, sure, sinir, yama)
        s = self.s
        self.derin, self.rnd, self.pencere = 0, random.Random(0), []
        self.g = {"__name__": "__main__", "__file__": "challenge.py", "__builtins__": None, "__doc__": None}
        self.modul = {}
        try:
            try:
                if basla is None:
                    self.yurut(self.k, self.g, self.g)
                    for f in self.pencere[:20]:
                        self.cagir(f, [], {})
                else:
                    self.fonk_dene(self.kodlar[basla >> 20], basla_arg)
            except VmHata as h:
                y = self.str_(h.o)
                s.cikti += f"{self.tur_ad(h.o)}: {y}\n".encode("utf-8", "replace")
                s.neden = "hata"
        except Bitti as h:
            s.neden = str(h)
        except RecursionError:
            s.neden = "çok derin"
        s.neden = s.neden or "bitti"
        s.sure = time.time() - t0
        return s

    def fonk_dene(self, q, on):
        """Bir fonksiyonu doğrudan yürüt: önce modülü (tanımlar için), sonra fonksiyonu"""
        girdi, self.girdi = self.girdi, b""
        try:
            self.yurut(self.k, self.g, self.g)
        except (VmHata, Bitti):
            pass
        self.s.cikti.clear()
        self.s.kiyas.clear()
        self.s.uretilen.clear()
        self.girdi, self.gk, self.bos_okuma, self.derin = girdi, 0, 0, 0
        self.bitis = max(self.bitis, time.time() + 0.5)
        self.s.adim = 0
        if q is self.k:
            return
        f = next((x for x in self.g.values() if isinstance(x, Fonk) and x.k is q), None)
        o = []
        if f is None:
            for x in list(self.g.values()):
                if isinstance(x, Sinif):
                    f = next((y for y in x.d.values() if isinstance(y, Fonk) and y.k is q), None)
                    if f:
                        o = [Nesne(x)]
                        try:
                            i = x.bul("__init__")
                            if isinstance(i, Fonk):
                                self.cagir(i, o + ["Qw7zKx1"] * (i.k.arg - 1 - len(i.on)), {})
                        except VmHata:
                            pass
                        break
        f = f or Fonk(q, self.g)
        if q.arg - len(o) - len(f.on) > 0 and not on[0]:
            a = [0] * (q.arg - len(o) - len(f.on))
        else:
            a = ["Qw7zKx1"] * max(0, q.arg - len(o) - len(f.on))
        r = self.cagir(f, o + a, {})
        for x in (r if isinstance(r, (list, tuple)) else [r]):
            self.uret(x, self.komut[id(q)][0])
        if isinstance(r, (list, tuple)) and 4 <= len(r) < 5000:
            if all(isinstance(x, str) and len(x) == 1 for x in r):
                self.uret("".join(r), self.komut[id(q)][0])
            elif all(isinstance(x, int) and 0 <= x < 256 for x in r):
                self.uret(bytes(r), self.komut[id(q)][0])

    def hata(self, t, *a):
        raise VmHata(t(*a))

    def tur_ad(self, o):
        return o.s.ad if isinstance(o, Nesne) else type(o).__name__

    def yurut(self, q, g, yerel, hucre=None, kw=None):
        """Bir kod nesnesini yürütür"""
        self.derin += 1
        if self.derin > 120:
            self.derin -= 1
            self.hata(RecursionError, "maximum recursion depth exceeded")
        try:
            return self._yurut(q, g, yerel, hucre or {})
        finally:
            self.derin -= 1

    def _yurut(self, q, g, L, H):
        taban = self.kod_no(q)
        _, kod, yer, _ = self.komut[id(q)]
        sv, s = self.surum if q.surum is None else q.surum, self.s
        iki, S, bloklar, yields = sv[0] == 2, [], [], None
        adlar, sabit, deg = [_ad(x) for x in q.adlar], q.sabit, [_ad(x) for x in q.degisken]
        if sv >= (3, 11):
            deref = deg
        else:
            deref = [_ad(x) for x in (*q.hucre, *q.serbest)]
        tablo_ = _istisna(q.tablo) if sv >= (3, 11) and q.tablo else ()
        n, kwad, son_hata, yama = 0, (), None, self.yama
        pop, push = S.pop, S.append
        yeni313 = sv >= (3, 13)

        def tam(x):
            return hasattr(x, "x")

        def hal(ad):
            h = H.get(ad)
            if h is None:
                h = H[ad] = Hucre(L.pop(ad, BOS) if ad in L else BOS)
            return h

        def al(ad):
            if ad in L:
                return L[ad]
            return self.kuresel(ad, g)
        while True:
            if n >= len(kod):
                return None
            i, ad, a, sonra = kod[n]
            s.adim += 1
            if s.adim >= self.sinir or s.adim & 0x3FF == 0 and time.time() > self.bitis:
                s.yer = taban | i
                raise Bitti("adım sınırı" if s.adim >= self.sinir else "süre")
            n += 1
            try:
                if ad.startswith("LOAD_FAST"):
                    if ad in ("LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW"):
                        push(L[deg[a >> 4]])
                        push(L[deg[a & 15]])
                    elif ad == "LOAD_FAST_AND_CLEAR":
                        push(L.pop(deg[a], BOS))
                    else:
                        x = deg[a]
                        if x in L:
                            push(L[x])
                        elif x in H:
                            push(H[x])
                        else:
                            self.hata(UnboundLocalError, x)
                elif ad == "LOAD_CONST" or ad == "LOAD_CONST_IMMORTAL":
                    push(sabit[a])
                elif ad == "LOAD_SMALL_INT":
                    push(a)
                elif ad == "STORE_FAST":
                    x = pop()
                    if x is BOS:
                        L.pop(deg[a], None)
                    else:
                        L[deg[a]] = x
                elif ad == "STORE_FAST_STORE_FAST":
                    L[deg[a >> 4]] = pop()
                    L[deg[a & 15]] = pop()
                elif ad == "STORE_FAST_LOAD_FAST":
                    L[deg[a >> 4]] = pop()
                    push(L[deg[a & 15]])
                elif ad == "LOAD_GLOBAL":
                    if sv >= (3, 11):
                        self.yerel_son = L
                        x = self.kuresel(adlar[a >> 1], g)
                        if a & 1 and not yeni313:
                            push(BOS)
                        push(x)
                        if a & 1 and yeni313:
                            push(BOS)
                    else:
                        self.yerel_son = L
                        push(self.kuresel(adlar[a], g))
                elif ad == "LOAD_NAME":
                    push(al(adlar[a]))
                elif ad in ("STORE_NAME", "STORE_GLOBAL"):
                    (L if ad == "STORE_NAME" else g)[adlar[a]] = pop()
                elif ad in ("LOAD_ATTR", "LOAD_METHOD"):
                    o = pop()
                    if sv >= (3, 12):
                        x, met = adlar[a >> 1], a & 1
                    else:
                        x, met = adlar[a], ad == "LOAD_METHOD" and sv >= (3, 7)
                    y = self.nitelik(o, x)
                    if met and not yeni313:
                        push(BOS)
                    push(y)
                    if met and yeni313:
                        push(BOS)
                elif ad == "STORE_ATTR":
                    o = pop()
                    self.nitelik_yaz(o, adlar[a], pop())
                elif ad in ("BINARY_SUBSCR",) or ad == "BINARY_OP" and a == 26:
                    b = pop()
                    push(self.ogesi(pop(), b))
                elif ad == "BINARY_OP":
                    b, x = pop(), pop()
                    push(self.islem(IKILI[a % 13], x, b, taban | i))
                elif ad == "COMPARE_OP":
                    b, x = pop(), pop()
                    if taban | i in self.deger and isinstance(x, (int, float)) and isinstance(b, (int, float)):
                        x, b = self._degis(taban | i, x, b, kod, n - 1, L, H, g, adlar, deg, sv)
                    push(self.karsilastir(_ks(sv, a), x, b, taban | i))
                elif ad == "IS_OP":
                    b, x = pop(), pop()
                    push((x is b) ^ bool(a))
                elif ad == "CONTAINS_OP":
                    b, x = pop(), pop()
                    push(self.karsilastir("not in" if a else "in", x, b, taban | i))
                elif "JUMP" in ad and "IF" in ad:
                    h = sicra(q, ad, a, sonra)
                    if "NONE" in ad:
                        x = pop()
                        d = (x is None) != ("NOT_NONE" in ad)
                    else:
                        exc = "NOT_EXC" in ad
                        if exc:
                            b, x = pop(), pop()
                            d = not self.hata_mi(x, b)
                        else:
                            x = pop()
                            d = self.dogru(x) == ("TRUE" in ad)
                            if taban | i in yama:
                                d = not d
                            if "OR_POP" in ad and d:
                                push(x)
                    s.blok.add(taban | (h if d else sonra))
                    if d:
                        n = yer[h]
                elif "JUMP" in ad or ad == "CONTINUE_LOOP":
                    n = yer[sicra(q, ad, a, sonra)]
                elif ad == "FOR_ITER":
                    x = self.sonraki(S[-1])
                    if x is BOS:
                        h = sicra(q, ad, a, sonra)
                        n = yer[h]
                        if sv >= (3, 12):               # END_FOR ve (3.13+) POP_TOP yineleyiciyi siler
                            if kod[n][1] == "END_FOR":
                                n += 1
                                if yeni313 and n < len(kod) and kod[n][1] in ("POP_TOP", "POP_ITER"):
                                    n += 1
                            elif kod[n][1] == "POP_ITER":
                                n += 1
                        pop()
                    else:
                        push(x)
                elif ad == "GET_ITER":
                    push(self.yinele(pop()))
                elif ad in ("CALL", "CALL_KW"):
                    if ad == "CALL_KW":
                        kwad = pop()
                    p = S[len(S) - a:] if a else []
                    del S[len(S) - a:]
                    x, f = pop(), pop()                 # 3.11-3.12: [NULL, f] veya [f, self]; 3.13+: [f, NULL]
                    if yeni313:
                        if x is not BOS:
                            p = [x] + p
                    elif f is BOS:
                        f = x
                    else:
                        p = [x] + p
                    k_ = {}
                    if kwad:
                        k_ = dict(zip(map(_ad, kwad), p[len(p) - len(kwad):]))
                        p = p[:len(p) - len(kwad)]
                        kwad = ()
                    s.yer = taban | i
                    push(self.cagir(f, p, k_))
                elif ad == "KW_NAMES":
                    kwad = sabit[a]
                elif ad in ("CALL_FUNCTION", "CALL_METHOD") and not iki:
                    p = S[len(S) - a:] if a else []
                    del S[len(S) - a:]
                    f = pop()
                    if ad == "CALL_METHOD":
                        pop()
                    s.yer = taban | i
                    push(self.cagir(f, p, {}))
                elif ad == "CALL_FUNCTION_KW" and not iki:
                    kw = pop()
                    p = S[len(S) - a:] if a else []
                    del S[len(S) - a:]
                    s.yer = taban | i
                    push(self.cagir(pop(), p[:a - len(kw)], dict(zip(map(_ad, kw), p[a - len(kw):]))))
                elif ad == "CALL_FUNCTION_EX":
                    if sv >= (3, 14):
                        k_ = pop()
                        k_ = {} if k_ is BOS else k_
                    else:
                        k_ = pop() if a & 1 else {}
                    p = list(self.hepsi(pop()))
                    f = pop()
                    if sv >= (3, 11):
                        if yeni313:
                            f = pop() if f is BOS else f
                        elif S and S[-1] is BOS:
                            pop()
                    push(self.cagir(f, p, dict(k_)))
                elif ad.startswith("CALL_FUNCTION"):    # 2.7
                    ek = pop() if ad.endswith("KW") else {}
                    va = list(self.hepsi(pop())) if "VAR" in ad else []
                    k_ = {}
                    for _ in range(a >> 8):
                        x = pop()
                        k_[_ad(pop())] = x
                    p = [pop() for _ in range(a & 255)][::-1]
                    k_.update(ek)
                    s.yer = taban | i
                    push(self.cagir(pop(), p + va, k_))
                elif ad in ("RETURN_VALUE", "RETURN_CONST"):
                    x = pop() if ad == "RETURN_VALUE" else sabit[a]
                    if yields is not None:
                        return iter(yields)
                    return x
                elif ad in ("POP_TOP", "POP_ITER", "END_FOR"):
                    pop()
                elif ad in ("NOP", "RESUME", "CACHE", "PRECALL", "MAKE_CELL", "COPY_FREE_VARS", "SETUP_ANNOTATIONS", "GEN_START", "NOT_TAKEN", "TO_BOOL", "SETUP_LOOP", "EXTENDED_ARG", "LOAD_BUILD_CLASS_", "RESUME_CHECK", "SET_LINENO", "STOP_CODE", "CHECK_PERIODIC"):
                    if ad == "TO_BOOL":
                        push(self.dogru(pop()))
                    elif ad == "MAKE_CELL":
                        hal(deref[a])
                    elif ad == "SETUP_LOOP":
                        bloklar.append(("dongu", sicra(q, ad, a, sonra), len(S)))
                elif ad == "RETURN_GENERATOR":
                    push(None)
                elif ad == "YIELD_VALUE":
                    x = pop()
                    yields = yields or []
                    yields.append(x)
                    if len(yields) > 50_000:
                        return iter(yields)
                    push(None)
                elif ad in ("GET_YIELD_FROM_ITER",):
                    push(self.yinele(pop()))
                elif ad == "YIELD_FROM" or ad == "SEND":
                    x = pop()
                    yields = (yields or []) + list(itertools.islice(self.hepsi(S[-1]), 50_000))
                    if ad == "SEND":
                        push(None)
                        n = yer[sicra(q, ad, a, sonra)]
                    else:
                        S[-1] = None
                elif ad == "END_SEND":
                    x = pop()
                    pop()
                    push(x)
                elif ad == "PUSH_NULL":
                    push(BOS)
                elif ad == "COPY":
                    push(S[-a])
                elif ad == "SWAP":
                    S[-1], S[-a] = S[-a], S[-1]
                elif ad == "DUP_TOP":
                    push(S[-1])
                elif ad == "DUP_TOP_TWO":
                    S.extend(S[-2:])
                elif ad == "DUP_TOPX":
                    S.extend(S[-a:])
                elif ad.startswith("ROT_"):
                    k_ = {"ROT_TWO": 2, "ROT_THREE": 3, "ROT_FOUR": 4}.get(ad, a)
                    x = pop()
                    S.insert(len(S) - k_ + 1, x)
                elif ad.startswith(("BINARY_", "INPLACE_")) and ad.split("_", 1)[1] in ESKI:
                    b, x = pop(), pop()
                    push(self.islem(ESKI[ad.split("_", 1)[1]], x, b, taban | i))
                elif ad == "BINARY_SLICE":
                    b, x = pop(), pop()
                    push(self.ogesi(pop(), slice(x, b)))
                elif ad == "STORE_SLICE":
                    b, x = pop(), pop()
                    o = pop()
                    o[slice(x, b)] = pop()
                elif ad.startswith("SLICE_"):
                    k_ = int(ad[-1])
                    b = pop() if k_ & 2 else None
                    x = pop() if k_ & 1 else None
                    push(self.ogesi(pop(), slice(x, b)))
                elif ad == "STORE_SUBSCR":
                    b, o = pop(), pop()
                    x = pop()
                    self.oge_yaz(o, b, x)
                elif ad == "DELETE_SUBSCR":
                    b, o = pop(), pop()
                    del o[b]
                elif ad == "BUILD_LIST" or ad == "BUILD_TUPLE" or ad == "BUILD_SET":
                    p = S[len(S) - a:] if a else []
                    del S[len(S) - a:]
                    push(p if ad == "BUILD_LIST" else tuple(p) if ad == "BUILD_TUPLE" else set(p))
                elif ad == "BUILD_MAP":
                    if iki:
                        push({})
                    else:
                        p = S[len(S) - 2 * a:] if a else []
                        del S[len(S) - 2 * a:]
                        push(dict(zip(p[::2], p[1::2])))
                elif ad == "STORE_MAP":
                    x, b = pop(), pop()
                    S[-1][x] = b
                elif ad == "BUILD_CONST_KEY_MAP":
                    x = pop()
                    p = S[len(S) - a:]
                    del S[len(S) - a:]
                    push(dict(zip(x, p)))
                elif ad == "BUILD_STRING":
                    p = S[len(S) - a:]
                    del S[len(S) - a:]
                    x = "".join(p)
                    self.uret(x, taban | i)
                    push(x)
                elif ad == "BUILD_SLICE":
                    p = S[-a:]
                    del S[-a:]
                    push(slice(*p))
                elif ad in ("LIST_APPEND", "SET_ADD"):
                    x = pop()
                    (S[-a].append if ad == "LIST_APPEND" else S[-a].add)(x)
                elif ad == "MAP_ADD":
                    if sv >= (3, 8):
                        x, b = pop(), pop()
                    else:
                        b, x = pop(), pop()
                    S[-a][b] = x
                elif ad in ("LIST_EXTEND", "SET_UPDATE", "DICT_UPDATE", "DICT_MERGE"):
                    x = pop()
                    if ad == "LIST_EXTEND":
                        S[-a].extend(self.hepsi(x))
                    else:
                        S[-a].update(x)
                elif ad == "LIST_TO_TUPLE":
                    push(tuple(pop()))
                elif ad.startswith("BUILD_") and "UNPACK" in ad:
                    p = S[-a:]
                    del S[-a:]
                    if "MAP" in ad:
                        x = {}
                        for y in p:
                            x.update(y)
                    else:
                        x = [y for z in p for y in self.hepsi(z)]
                        x = x if "LIST" in ad else set(x) if "SET" in ad else tuple(x)
                    push(x)
                elif ad == "UNPACK_SEQUENCE":
                    x = list(self.hepsi(pop()))
                    if len(x) != a:
                        self.hata(ValueError, f"not enough values to unpack (expected {a}, got {len(x)})")
                    S.extend(x[::-1])
                elif ad == "UNPACK_EX":
                    x = list(self.hepsi(pop()))
                    b, e = a & 255, a >> 8
                    S.extend((x[:b] + [x[b:len(x) - e]] + (x[len(x) - e:] if e else []))[::-1])
                elif ad.startswith("UNARY_"):
                    x = pop()
                    if isinstance(x, Bos):
                        push(x)
                    else:
                        push({"NOT": lambda: not self.dogru(x), "NEGATIVE": lambda: -x, "POSITIVE": lambda: +x, "INVERT": lambda: ~x, "CONVERT": lambda: self.repr_(x)}[ad[6:]]())
                elif ad == "MAKE_FUNCTION":
                    if sv >= (3, 11) or iki:
                        x = pop()
                    else:
                        pop()
                        x = pop()
                    f = Fonk(x, g)
                    self.kod_no(x)
                    if iki:
                        f.on = tuple(S[len(S) - a:]) if a else ()
                        del S[len(S) - a:]
                    elif not yeni313:
                        if a & 8:
                            f.kapat = pop()
                        if a & 4:
                            pop()
                        if a & 2:
                            f.kwon = pop()
                        if a & 1:
                            f.on = pop()
                    push(f)
                elif ad == "MAKE_CLOSURE":
                    f = Fonk(pop(), g)
                    self.kod_no(f.k)
                    f.kapat = pop()
                    f.on = tuple(S[len(S) - a:]) if a else ()
                    del S[len(S) - a:]
                    push(f)
                elif ad == "SET_FUNCTION_ATTRIBUTE":
                    f = pop()
                    x = pop()
                    if a == 8:
                        f.kapat = x
                    elif a == 1:
                        f.on = x
                    elif a == 2:
                        f.kwon = x
                    push(f)
                elif ad in ("LOAD_CLOSURE",):
                    push(hal(deref[a]))
                elif ad in ("LOAD_DEREF", "LOAD_CLASSDEREF", "LOAD_FROM_DICT_OR_DEREF"):
                    if ad == "LOAD_FROM_DICT_OR_DEREF":
                        pop()
                    x = hal(deref[a]).x
                    if x is BOS:
                        self.hata(NameError, deref[a])
                    push(x)
                elif ad == "STORE_DEREF":
                    hal(deref[a]).x = pop()
                elif ad in ("DELETE_DEREF",):
                    hal(deref[a]).x = BOS
                elif ad in ("DELETE_FAST", "DELETE_NAME", "DELETE_GLOBAL", "DELETE_ATTR"):
                    if ad == "DELETE_ATTR":
                        pop()
                    elif ad == "DELETE_FAST":
                        L.pop(deg[a], None)
                    else:
                        (g if ad == "DELETE_GLOBAL" else L).pop(adlar[a], None)
                elif ad in ("LOAD_BUILD_CLASS",):
                    push(self.sinif_kur)
                elif ad == "BUILD_CLASS":
                    d, t, x = pop(), pop(), pop()
                    push(Sinif(_ad(x), list(t), d))
                elif ad == "LOAD_LOCALS":
                    push(L)
                elif ad == "LOAD_FROM_DICT_OR_GLOBALS":
                    d = pop()
                    push(d[adlar[a]] if adlar[a] in d else self.kuresel(adlar[a], g))
                elif ad == "LOAD_COMMON_CONSTANT":
                    push([AssertionError, NotImplementedError, tuple, all, any][a] if a < 3 else self.yerlesik(["all", "any"][a - 3]))
                elif ad == "LOAD_ASSERTION_ERROR":
                    push(AssertionError)
                elif ad == "IMPORT_NAME":
                    liste_ = pop()
                    pop()
                    o = self.ice_al(adlar[a])
                    for x in adlar[a].split(".")[1:] if liste_ else ():     # from a.b import c → a.b
                        if isinstance(o, Modul) and x in o.d or isinstance(o, Bos):
                            o = self.nitelik(o, x)
                    push(o)
                elif ad == "IMPORT_FROM":
                    push(self.nitelik(S[-1], adlar[a]))
                elif ad == "IMPORT_STAR" or ad == "CALL_INTRINSIC_1" and a == 2:
                    o = pop()
                    if isinstance(o, Modul):
                        L.update({x: y for x, y in o.d.items() if not x.startswith("_")})
                    if ad != "IMPORT_STAR":
                        push(None)
                elif ad == "CALL_INTRINSIC_1":
                    x = pop()
                    push(tuple(x) if a == 6 else x)
                elif ad == "CALL_INTRINSIC_2":
                    pop()
                elif ad == "FORMAT_VALUE":
                    b = pop() if a & 4 else ""
                    x = pop()
                    x = {0: lambda: x, 1: lambda: self.str_(x), 2: lambda: self.repr_(x), 3: lambda: ascii(self.str_(x))}[a & 3]()
                    push(self.bicim(x, b))
                elif ad == "CONVERT_VALUE":
                    x = pop()
                    push(self.repr_(x) if a in (2, 3) else self.str_(x))
                elif ad == "FORMAT_SIMPLE":
                    push(self.bicim(pop(), ""))
                elif ad == "FORMAT_WITH_SPEC":
                    b = pop()
                    push(self.bicim(pop(), b))
                elif ad in ("PRINT_ITEM", "PRINT_NEWLINE", "PRINT_ITEM_TO", "PRINT_NEWLINE_TO"):
                    if ad.endswith("_TO"):
                        pop()
                    if "ITEM" in ad:
                        self.yaz((" " if getattr(self, "bosluk", False) else "") + self.str_(pop()))
                        self.bosluk = True
                    else:
                        self.yaz("\n")
                        self.bosluk = False
                elif ad == "EXEC_STMT":
                    y, x = pop(), pop()
                    o = pop()
                    self.exec_(o, x if isinstance(x, dict) else g, y if isinstance(y, dict) else L)
                elif ad == "PRINT_EXPR":
                    pop()
                elif ad in ("SETUP_FINALLY", "SETUP_EXCEPT", "SETUP_WITH"):
                    h = sicra(q, ad, a, sonra)
                    if ad == "SETUP_WITH":
                        o = pop()
                        push(self.nitelik(o, "__exit__"))
                        x = self.cagir(self.nitelik(o, "__enter__"), [], {})
                        bloklar.append(("finally", h, len(S)))
                        push(x)
                    else:
                        bloklar.append(("except" if ad == "SETUP_EXCEPT" else "finally", h, len(S)))
                elif ad in ("BEFORE_WITH",):
                    o = pop()
                    push(self.nitelik(o, "__exit__"))
                    push(self.cagir(self.nitelik(o, "__enter__"), [], {}))
                elif ad == "LOAD_SPECIAL":
                    o = pop()
                    push(self.nitelik(o, "__enter__" if a in (0,) else "__exit__" if a == 1 else "__aenter__"))
                    push(BOS)
                elif ad in ("POP_BLOCK",):
                    if bloklar:
                        bloklar.pop()
                elif ad == "BREAK_LOOP":
                    while bloklar:
                        t, h, d = bloklar.pop()
                        if t == "dongu":
                            del S[d:]
                            n = yer[h]
                            break
                elif ad in ("WITH_CLEANUP", "WITH_CLEANUP_START", "WITH_CLEANUP_FINISH", "WITH_EXCEPT_START", "BEGIN_FINALLY", "CALL_FINALLY", "POP_FINALLY"):
                    if ad == "BEGIN_FINALLY":
                        push(None)
                    elif ad == "WITH_EXCEPT_START":
                        push(None)
                    elif ad == "WITH_CLEANUP_START":
                        if S and S[-1] is None:
                            x = pop()
                            pop()
                            push(x)
                        push(None)
                        push(None)
                    elif ad == "WITH_CLEANUP_FINISH":
                        pop()
                        pop()
                elif ad == "END_FINALLY":
                    x = pop()
                    if x is not None and x is not BOS and son_hata is not None:
                        raise son_hata
                elif ad == "POP_EXCEPT":
                    if sv >= (3, 11):
                        pop()
                    elif bloklar and bloklar[-1][0] == "isle":
                        _, _, d = bloklar.pop()
                        del S[d:]
                elif ad == "PUSH_EXC_INFO":
                    x = pop()
                    push(None)
                    push(x)
                elif ad == "CHECK_EXC_MATCH":
                    b = pop()
                    push(self.hata_mi(S[-1], b))
                elif ad == "RERAISE":
                    if sv >= (3, 11):
                        raise VmHata(pop())
                    raise son_hata or VmHata(RuntimeError())
                elif ad == "RAISE_VARARGS":
                    if a == 0:
                        raise son_hata or VmHata(RuntimeError("No active exception"))
                    p = [pop() for _ in range(a)][::-1]
                    x = p[0]
                    if isinstance(x, (Sinif, type)):
                        x = self.cagir(x, [p[1]] if iki and a > 1 and p[1] is not None else [], {})
                    raise VmHata(x)
                elif ad == "GET_LEN":
                    push(len(S[-1]))
                else:
                    raise Bitti(f"desteklenmeyen Python komutu: {ad}")
            except Bitti:
                raise
            except VmHata as h:
                hedef, hata = self._yakala(h, sv, i, tablo_, bloklar, S, yer)
                if hedef is None:
                    s.yer = s.yer or taban | i
                    raise
                n, son_hata = hedef, hata
            except RecursionError:
                raise
            except Exception as h:                      # güvenli işlemlerin kendi hataları (ValueError, IndexError...)
                if isinstance(h, (MemoryError,)):
                    raise Bitti("bellek") from None
                h = VmHata(h if type(h).__name__ in HATALAR else RuntimeError(str(h)))
                hedef, hata = self._yakala(h, sv, i, tablo_, bloklar, S, yer)
                if hedef is None:
                    s.yer = s.yer or taban | i
                    raise h from None
                n, son_hata = hedef, hata

    def _yakala(self, h, sv, i, tablo_, bloklar, S, yer):
        if sv >= (3, 11):
            for b, e, hedef, d, lasti in tablo_:
                if b <= i < e:
                    del S[d:]
                    if lasti:
                        S.append(i)
                    S.append(h.o)
                    return yer.get(hedef), h
            return None, None
        while bloklar:
            t, hedef, d = bloklar.pop()
            if t in ("except", "finally"):
                del S[d:]
                tip = h.o.s if isinstance(h.o, Nesne) else type(h.o)
                if sv[0] == 3:
                    bloklar.append(("isle", 0, len(S)))
                    S += [None, None, None]
                S += [None, h.o, tip]
                return yer.get(hedef), h
        return None, None

    # ------------------------------------------------------------ işlemler
    def hata_mi(self, x, t):
        if isinstance(t, tuple):
            return any(self.hata_mi(x, y) for y in t)
        if isinstance(x, Nesne):
            return isinstance(t, Sinif) and x.s.alt(t) or t in (Exception, BaseException) or isinstance(t, type) and x.s.yerli is not None and issubclass(x.s.yerli, t)
        if isinstance(x, Sinif):
            return isinstance(t, Sinif) and x.alt(t) or t in (Exception, BaseException)
        if isinstance(x, type):
            return isinstance(t, type) and issubclass(x, t)
        return isinstance(t, type) and isinstance(x, t)

    def dogru(self, x):
        if isinstance(x, Nesne):
            for a in ("__bool__", "__len__"):
                f = x.s.bul(a)
                if f is not BOS:
                    return bool(self.cagir(f, [x], {}))
            return True
        if isinstance(x, Bos):
            return True
        return bool(x)

    def ozel(self, x, ad, *a):
        """Sınıfın kendi özel yöntemi (__add__, __eq__...)"""
        if isinstance(x, Nesne):
            f = x.s.bul(ad)
            if f is not BOS:
                return self.cagir(f, [x, *a], {})
        return BOS

    def islem(self, o, x, b, yer):
        if isinstance(x, (Nesne, Bos)) or isinstance(b, (Nesne, Bos)):
            ad = {"+": "add", "-": "sub", "*": "mul", "^": "xor", "%": "mod", "&": "and", "|": "or", "//": "floordiv", "/": "truediv", "<<": "lshift", ">>": "rshift", "**": "pow"}.get(o, "")
            y = self.ozel(x, f"__{ad}__", b)
            if y is BOS:
                y = self.ozel(b, f"__r{ad}__", x)
            if y is BOS:
                if isinstance(x, Bos) or isinstance(b, Bos):
                    return x if isinstance(x, Bos) else b
                self.hata(TypeError, "unsupported operand")
            return y
        if o == "*":
            for p, r in ((x, b), (b, x)):
                if isinstance(p, (str, bytes, list, tuple, bytearray)) and isinstance(r, int) and len(p) * max(r, 0) > 5_000_000:
                    raise Bitti("çok büyük veri")
            if isinstance(x, int) and isinstance(b, int) and x.bit_length() + b.bit_length() > 400_000:
                raise Bitti("çok büyük sayı")
        elif o == "**":
            if isinstance(x, int) and isinstance(b, int) and b > 0 and x.bit_length() * b > 400_000:
                raise Bitti("çok büyük sayı")
        elif o == "<<" and isinstance(b, int) and b > 400_000:
            raise Bitti("çok büyük sayı")
        elif o == "%" and isinstance(x, (str, bytes)):
            b = tuple(self.sade(y) for y in b) if isinstance(b, tuple) else self.sade(b)
            if re.search(rb"[%][-+ #0]*\d{6}" if isinstance(x, bytes) else r"[%][-+ #0]*\d{6}", x):
                raise Bitti("çok büyük veri")
        if o == "÷":
            y = x // b if isinstance(x, int) and isinstance(b, int) else x / b
        elif self.iki and o == "+" and {type(x), type(b)} == {str, bytes}:
            y = _b2(x) + _b2(b)
        else:
            y = ISLEM[o](x, b)
        self.uret(y, yer)
        return y

    def sade(self, x):
        """%s ve format için: kendi nesnelerimizi yazıya çevir"""
        if isinstance(x, (Nesne, Sinif, Fonk, Bos, Modul, Metot)) or self.iki and isinstance(x, bytes):
            return x if self.iki and isinstance(x, bytes) else self.str_(x)
        return x

    def karsilastir(self, o, x, b, yer):
        if o == "exc":
            return self.hata_mi(x, b)
        if o in ("is", "is not"):
            return (x is b) == (o == "is")
        if o in ("==", "!="):
            y = self.ozel(x, "__eq__", b)
            if y is not BOS:
                return self.dogru(y) == (o == "==")
            if isinstance(x, (Nesne, Bos)) or isinstance(b, (Nesne, Bos)):
                return (x is b) == (o == "==")
            self.kiyas(x, b, yer)
            if self.iki and {type(x), type(b)} == {str, bytes}:
                return (_b2(x) == _b2(b)) == (o == "==")
            return (x == b) == (o == "==")
        if o in ("in", "not in"):
            y = self.ozel(b, "__contains__", x)
            if y is not BOS:
                return self.dogru(y) == (o == "in")
            if isinstance(b, Bos) or isinstance(x, Bos):
                return o != "in"
            if isinstance(b, (list, tuple, set, frozenset, dict)) and len(b) <= 200:
                for z in b:
                    if type(z) is type(x):
                        self.kiyas(x, z, yer)
            elif isinstance(b, (str, bytes)) and isinstance(x, (str, bytes)) and len(x) > 1:
                self.kiyas(b, x, yer, "strstr")
            return (x in b) == (o == "in")
        if isinstance(x, Bos) or isinstance(b, Bos):
            return False
        ad = {"<": "__lt__", "<=": "__le__", ">": "__gt__", ">=": "__ge__"}[o]
        y = self.ozel(x, ad, b)
        if y is not BOS:
            return y
        if isinstance(x, (int, float)) and isinstance(b, (int, float)):
            self.kiyas(x, b, yer)
        return KIYAS[o](x, b)

    def ogesi(self, o, b):
        if isinstance(o, Bos):
            return o
        y = self.ozel(o, "__getitem__", b)
        if y is not BOS:
            return y
        if isinstance(o, type) or isinstance(o, (Sinif, Modul, Fonk)):
            return o                                    # list[int] gibi tür yazımı
        if isinstance(o, Nesne):
            self.hata(TypeError, "not subscriptable")
        y = o[b]
        if self.iki and isinstance(o, bytes) and isinstance(y, int):
            return bytes([y])
        return y

    def oge_yaz(self, o, b, x):
        if isinstance(o, Nesne):
            self.ozel(o, "__setitem__", b, x)
        elif isinstance(o, (list, dict, bytearray)):
            o[b] = _b2(x)[0] if isinstance(o, bytearray) and isinstance(x, (str, bytes)) and len(x) == 1 else x
        elif not isinstance(o, Bos):
            self.hata(TypeError, "object does not support item assignment")

    def yinele(self, x):
        if isinstance(x, Nesne):
            f = x.s.bul("__iter__")
            if f is not BOS:
                return self.yinele(self.cagir(f, [x], {}))
            return x
        if isinstance(x, Bos):
            return iter(())
        if self.iki and isinstance(x, bytes):
            return iter([bytes([y]) for y in x])
        return iter(x)

    def sonraki(self, x):
        if isinstance(x, Nesne):
            try:
                return self.cagir(x.s.bul("__next__"), [x], {})
            except VmHata as h:
                if isinstance(h.o, StopIteration):
                    return BOS
                raise
        return next(x, BOS)

    def hepsi(self, x):
        """Her tür yinelenebilir → Python yineleyicisi (sınırlı)"""
        if isinstance(x, Nesne):
            y = self.yinele(x)
            if not isinstance(y, Nesne):
                yield from self.hepsi(y)
                return
            for _ in range(1_000_000):
                z = self.sonraki(y)
                if z is BOS:
                    return
                yield z
            return
        n = 0
        for y in self.yinele(x):
            n += 1
            if n & 0xFFF == 0 and time.time() > self.bitis:
                raise Bitti("süre")
            yield y

    # ------------------------------------------------------------ adlar ve nitelikler
    def _degis(self, yer, x, q, kod, n, L, H, g, adlar, deg, sv):
        """Karşılaştırılan sayının geldiği değişkeni bul, yeni değeri oraya da yaz"""
        l_ = []
        for i, ad, a, _ in kod[max(0, n - 12):n][::-1]:
            if ad == "LOAD_ATTR":
                l_.append(("alan", adlar[a >> 1 if sv >= (3, 12) else a]))
            elif ad == "LOAD_GLOBAL":
                l_.append(("genel", adlar[a >> 1 if sv >= (3, 11) else a]))
            elif ad == "LOAD_NAME":
                l_ += [("yerel", adlar[a]), ("genel", adlar[a])]
            elif ad in ("LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW"):
                l_ += [("yerel", deg[a & 15]), ("yerel", deg[a >> 4])]
            elif ad.startswith(("LOAD_FAST", "LOAD_DEREF")) and a < len(deg):
                l_.append(("yerel", deg[a]))
            elif "JUMP" in ad or ad.startswith("STORE"):
                break

        def ek(tur, ad, eski, yeni):
            s = L if tur == "yerel" else g
            if ad in s and isinstance(s[ad], (int, float)) and s[ad] == eski:
                s[ad] = yeni
                return True
            h = H.get(ad)
            if tur == "yerel" and h is not None and isinstance(h.x, (int, float)) and h.x == eski:
                h.x = yeni
                return True
        nesne = [o for o in (*L.values(), *list(g.values())[:500]) if isinstance(o, Nesne)]
        return self.degis(yer, x, q, l_, nesne, {}, ek, bos=False)

    def kuresel(self, ad, g):
        if ad in g:
            return g[ad]
        x = self.yerlesik(ad)
        if x is BOS and ad in ("base64", "binascii", "hashlib", "codecs", "struct", "zlib", "string", "itertools", "random", "math", "json"):
            return self.ice_al(ad)                      # kodda 'import' satırı bozulmuş (import base65)
        if x is BOS:                                    # adı bozulmuş değişken: ciphertext_yedek → ciphertext
            y = next((z for z in sorted(getattr(self, "yerel_son", None) or {}, key=len, reverse=True) if len(z) > 4 and ad.startswith(z + "_")), None)
            if y is not None:
                return self.yerel_son[y]
            self.hata(NameError, f"name '{ad}' is not defined")
        return x

    def nitelik(self, o, ad):
        if isinstance(o, Nesne):
            if ad in o.d:
                return o.d[ad]
            f = o.s.bul(ad)
            if f is not BOS:
                return self._bagla(f, o)
            if ad == "__class__":
                return o.s
            if ad == "__dict__":
                return o.d
            f = o.s.bul("__getattr__")
            if f is not BOS:
                return self.cagir(f, [o, ad], {})
            if ad == "args":
                return ()
            if ad == "__enter__":
                return lambda: o
            if o.s.bos and not ad.startswith("__"):
                return Bos(self, f"{o.s.ad}.{ad}")
            self.hata(AttributeError, ad)
        if isinstance(o, Sinif):
            f = o.bul(ad)
            if f is not BOS:
                return f.f if isinstance(f, tuple) else f[1] if isinstance(f, list) and f[:1] == ["statik"] else Metot(f[1], o) if isinstance(f, list) and f[:1] == ["sinif"] else f
            if ad == "__name__":
                return o.ad
            if ad == "__init__":
                return lambda *a, **k: None
            if o.yerli:
                return getattr(o.yerli, ad) if not ad.startswith("_") else None
            if o.bos and not ad.startswith("__"):
                return Bos(self, f"{o.ad}.{ad}")
            self.hata(AttributeError, ad)
        if isinstance(o, Ust):
            for t in o.s.taban:
                f = t.bul(ad)
                if f is not BOS:
                    return self._bagla(f, o.o)
            return lambda *a, **k: None
        if isinstance(o, Modul):
            if ad in o.d:
                return o.d[ad]
            if ad == "__name__":
                return o.ad
            return Bos(self, f"{o.ad}.{ad}")
        if isinstance(o, Bos):
            return self.bos_nitelik(o, ad)
        if isinstance(o, Fonk):
            if ad == "__name__":
                return o.ad
            if ad == "__code__" or ad == "func_code":
                return Modul("code", {"co_code": o.k.kod, "co_consts": o.k.sabit, "co_names": o.k.adlar, "co_varnames": o.k.degisken, "co_name": o.ad, "co_argcount": o.k.arg})
            if ad == "__doc__":
                return o.k.sabit[0] if o.k.sabit and isinstance(o.k.sabit[0], str) else None
            return None
        if ad == "__class__":
            return type(o)
        if isinstance(o, BaseException):
            return getattr(o, ad) if ad in ("args", "code", "value", "message", "errno", "strerror") and hasattr(o, ad) else self.str_(o) if ad == "message" else lambda *a: None
        if isinstance(o, type):
            if ad == "__name__":
                return o.__name__
            if o in GUVENLI and not ad.startswith("_") and hasattr(o, ad):
                f = getattr(o, ad)
                return lambda *a, **k: self.guvenli(f, ad, a, k)
            self.hata(AttributeError, ad)
        if isinstance(o, (Hazir,)):
            return getattr(o, ad) if ad in o.acik else self.hata(AttributeError, ad)
        if isinstance(o, GUVENLI) and (not ad.startswith("_") or ad in ("__len__", "__getitem__", "__xor__", "__add__", "__contains__", "__eq__", "__mul__", "__sub__", "__iter__", "__str__", "__doc__")):
            if self.iki and isinstance(o, bytes) and not hasattr(o, ad) or self.iki and isinstance(o, bytes) and ad in ("encode", "decode", "format", "join", "isalnum"):
                return lambda *a, **k: self.iki_yontem(o, ad, a, k)
            if self.iki and isinstance(o, dict) and ad in ("iteritems", "itervalues", "iterkeys", "has_key"):
                return {"iteritems": o.items, "itervalues": o.values, "iterkeys": o.keys, "has_key": lambda x: x in o}[ad]
            if ad in ("real", "imag", "numerator", "denominator", "start", "stop", "step"):
                return getattr(o, ad)
            if not hasattr(o, ad):
                self.hata(AttributeError, f"'{type(o).__name__}' object has no attribute '{ad}'")
            f = getattr(o, ad)
            return lambda *a, **k: self.guvenli(f, ad, a, k, o)
        if hasattr(o, "acik") and ad in o.acik:
            return getattr(o, ad)
        self.hata(AttributeError, ad)

    def _bagla(self, f, o):
        if isinstance(f, Fonk):
            return Metot(f, o)
        if isinstance(f, list) and len(f) == 2 and f[0] in ("statik", "sinif", "ozellik"):
            return f[1] if f[0] == "statik" else Metot(f[1], o.s if isinstance(o, Nesne) else o) if f[0] == "sinif" else self.cagir(f[1], [o], {})
        return f

    def iki_yontem(self, o, ad, a, k):
        """Python 2 str yöntemleri"""
        y = o.decode("latin-1")
        if ad == "join":
            return b"".join(x for z in self.hepsi(a[0]) for x in (o, _b2(z)))[len(o):]
        if ad == "decode":
            if a and _ad(a[0]).lower() in ("hex", "base64", "rot13", "rot_13", "zlib", "hex_codec", "base64_codec"):
                c = _ad(a[0]).lower()
                return binascii.unhexlify(o) if "hex" in c else base64.b64decode(o) if "base64" in c else zlib.decompress(o) if c == "zlib" else codecs.decode(y, "rot13").encode()
            return o.decode(*map(_ad, a)) if a else y
        if ad == "encode":
            c = _ad(a[0]).lower() if a else "utf-8"
            return binascii.hexlify(o) if "hex" in c else base64.encodebytes(o) if "base64" in c else codecs.encode(y, "rot13").encode() if "rot" in c else o
        if ad == "format":
            return y.format(*map(self.sade, a), **k).encode("latin-1", "replace")
        r = getattr(y, ad)(*a, **k)
        return r.encode("latin-1") if isinstance(r, str) else r

    def nitelik_yaz(self, o, ad, x):
        if isinstance(o, Nesne):
            f = o.s.bul(ad)
            if isinstance(f, list) and len(f) == 3 and f[0] == "ozellik":
                self.cagir(f[2], [o, x], {})
                return
            o.d[ad] = x
        elif isinstance(o, (Sinif, Modul)):
            o.d[ad] = x

    def guvenli(self, f, ad, a, k, o=None):
        """Güvenli türlerin yöntemleri: büyük veri ve biçim yazısı denetlenir"""
        if ad in ("ljust", "rjust", "center", "zfill", "to_bytes", "expandtabs") and any(isinstance(x, int) and x > 1_000_000 for x in a):
            raise Bitti("çok büyük veri")
        if ad in ("format", "format_map"):
            if isinstance(o, str) and re.search(r"\{[^{}:!]*[.\[]|\d{6}", o):
                raise Bitti("izin verilmeyen biçim")
            a = tuple(self.sade(x) for x in a)
        if ad in ("startswith", "endswith", "find", "index", "count") and a and isinstance(a[0], (str, bytes)) and isinstance(o, (str, bytes)) and len(a[0]) > 0:
            self.kiyas(o[:len(a[0])] if ad == "startswith" else o[-len(a[0]):] if ad == "endswith" else o, a[0], self.s.yer, "strncmp" if ad == "startswith" else "strstr")
        a = tuple(self.hepsi(x) if isinstance(x, (Nesne,)) else x for x in a)
        if self.iki and isinstance(o, bytes):
            a = tuple(_b2(x) if isinstance(x, str) else tuple(map(_b2, x)) if isinstance(x, tuple) and all(isinstance(y, (str, bytes)) for y in x) else x for x in a)
        if k and "key" in k and k["key"] is not None:
            fk = k["key"]
            k = {**k, "key": lambda x: self.cagir(fk, [x], {})}
        y = f(*a, **k)
        self.uret(y, self.s.yer)
        return y

    # ------------------------------------------------------------ çağrı
    def cagir(self, f, p, k):
        if isinstance(f, Metot):
            p, f = [f.o, *p], f.f
        if isinstance(f, Fonk):
            return self.fonk_cagir(f, p, k)
        if isinstance(f, Sinif):
            if f.yerli in (int, str, bytes, list, dict, tuple, float, set) and not f.d.get("__init__"):
                return self.guvenli_tur(f.yerli, p, k)
            o = Nesne(f)
            o.d["args"] = tuple(p)
            i = f.bul("__init__")
            if i is not BOS:
                self.cagir(i, [o, *p], k)
            return o
        if isinstance(f, Nesne):
            y = f.s.bul("__call__")
            if y is BOS:
                self.hata(TypeError, "not callable")
            return self.cagir(y, [f, *p], k)
        if isinstance(f, Bos):
            return self.bos_cagir(f, p, k)
        if isinstance(f, list) and len(f) == 2 and f[0] in ("statik", "sinif"):
            return self.cagir(f[1], p, k)
        if isinstance(f, type):
            return self.guvenli_tur(f, p, k)
        if f is None or isinstance(f, (str, bytes, int, list, dict, tuple, Modul)):
            self.hata(TypeError, f"'{type(f).__name__}' object is not callable")
        return f(*p, **k)

    def guvenli_tur(self, f, p, k):
        if f is type:
            return p[0].s if isinstance(p[0], Nesne) else type(p[0]) if len(p) == 1 else Sinif(p[0], list(p[1]), p[2])
        if f is object:
            return Nesne(Sinif("object", [], {}))
        if f is str:
            if self.iki:
                return _b2(self.str_(p[0])) if p and not isinstance(p[0], str) else p[0] if p else b""
            return str(*p, **k) if len(p) > 1 or k else self.str_(p[0]) if p else ""
        if f in (bytes, bytearray) and p and isinstance(p[0], int) and p[0] > 5_000_000:
            raise Bitti("çok büyük veri")
        if f in (list, tuple, set, frozenset, dict, bytes, bytearray) and p and (isinstance(p[0], (Nesne, Bos)) or self.iki and isinstance(p[0], bytes) and f not in (bytes, bytearray)):
            p = [list(self.hepsi(p[0])), *p[1:]]
        if f in (int, float) and p and isinstance(p[0], (Nesne, Bos)):
            y = self.ozel(p[0], "__int__")
            return y if y is not BOS else 0
        if f is bool:
            return self.dogru(p[0]) if p else False
        if isinstance(f, type) and issubclass(f, BaseException):
            return f(*p)
        if f in TURLER.values():
            if f is range and self.iki:
                return list(range(*p)) if len(range(*p)) < 3_000_000 else range(*p)
            y = f(*p, **k)
            self.uret(y, self.s.yer)
            return y
        self.hata(TypeError, "izin verilmeyen tür")

    def fonk_cagir(self, f, p, k):
        q, L = f.k, {}
        ad = [_ad(x) for x in q.degisken]
        n = q.arg
        p = list(p)
        for i in range(n):
            if i < len(p):
                L[ad[i]] = p[i]
        t = n + q.kw
        d = dict(k)
        for x in list(d):
            if x in ad[:t]:
                L[x] = d.pop(x)
        for i, x in enumerate(f.on or ()):
            j = n - len(f.on) + i
            if ad[j] not in L:
                L[ad[j]] = x
        for x, y in (f.kwon or {}).items():
            L.setdefault(_ad(x), y)
        if q.bayrak & 4:
            L[ad[t]] = tuple(p[n:])
            t += 1
        elif len(p) > n:
            self.hata(TypeError, f"{f.ad}() takes {n} positional arguments but {len(p)} were given")
        if q.bayrak & 8:
            L[ad[t]] = d
        for i in range(n):
            if ad[i] not in L:
                self.hata(TypeError, f"{f.ad}() missing argument: '{ad[i]}'")
        H = {}
        if q.surum >= (3, 11):
            serbest = [x for x, t_ in zip(ad, q.tur or b"") if t_ & 0x80]
            huc = [x for x, t_ in zip(ad, q.tur or b"") if t_ & 0x40]
        else:
            serbest, huc = [_ad(x) for x in q.serbest], [_ad(x) for x in q.hucre]
        for x in huc:
            H[x] = Hucre(L.pop(x, BOS))
        for x, h in zip(serbest, f.kapat or ()):
            H[x] = h
        if q.bayrak & 0x20 or q.bayrak & 0x80:
            y = self.yurut(q, f.g, L, H)
            return y if y is not None else iter(())
        return self.yurut(q, f.g, L, H)

    def sinif_kur(self, f, ad, *taban, **k):
        d = {}
        H = {}
        if f.k.surum >= (3, 11):
            serbest = [x for x, t in zip(map(_ad, f.k.degisken), f.k.tur or b"") if t & 0x80]
        else:
            serbest = [_ad(x) for x in f.k.serbest]
        for x, h in zip(serbest, f.kapat or ()):
            H[x] = h
        self.yurut(f.k, f.g, d, H)
        s = Sinif(ad, list(taban), d)
        if "__class__" in H:
            H["__class__"].x = s
        for x in list(d.values()):                      # super() için
            if isinstance(x, Fonk) and x.kapat:
                for h in x.kapat:
                    if isinstance(h, Hucre) and h.x is BOS:
                        h.x = s
        d.pop("__classcell__", None)
        return s

    # ------------------------------------------------------------ yazıya çevirme
    def str_(self, x):
        if isinstance(x, Nesne):
            for a in ("__str__", "__repr__"):
                f = x.s.bul(a)
                if f is not BOS:
                    return self.cagir(f, [x], {})
            if x.s.yerli and issubclass(x.s.yerli, BaseException):
                return " ".join(map(self.str_, x.d.get("args", ())))
            return f"<{x.s.ad} object>"
        if isinstance(x, (Fonk, Sinif, Modul, Metot, Bos)):
            return f"<{getattr(x, 'ad', 'method')}>"
        if self.iki and isinstance(x, bytes):
            return x.decode("latin-1")
        if isinstance(x, (list, tuple, dict, set)) and len(x) < 100_000:
            return self.repr_(x)
        return str(x) if len(repr(type(x))) < 200 else "?"

    def repr_(self, x):
        if isinstance(x, (Nesne, Fonk, Sinif, Modul, Metot, Bos)):
            y = self.ozel(x, "__repr__")
            return y if y is not BOS else self.str_(x) if not isinstance(x, Nesne) else f"<{x.s.ad} object>"
        if isinstance(x, list):
            return "[" + ", ".join(map(self.repr_, x)) + "]"
        if isinstance(x, tuple):
            return "(" + ", ".join(map(self.repr_, x)) + (",)" if len(x) == 1 else ")")
        if isinstance(x, dict):
            return "{" + ", ".join(f"{self.repr_(a)}: {self.repr_(b)}" for a, b in x.items()) + "}"
        if self.iki and isinstance(x, bytes):
            return repr(x)[1:]
        return repr(x)

    def bicim(self, x, b):
        if isinstance(x, (Nesne, Fonk, Sinif, Modul, Metot, Bos, list, dict, tuple, set)):
            x = self.str_(x)
        if re.search(r"\d{6}", b or ""):
            raise Bitti("çok büyük veri")
        y = format(x, b or "")
        self.uret(y, self.s.yer)
        return y

    # ------------------------------------------------------------ gizlenmiş kod
    def exec_(self, o, g=None, L=None):
        from .python_ import Kod
        g = g if g is not None else self.g
        if isinstance(o, Modul) and "_kod" in o.d:
            o = o.d["_kod"]
        if isinstance(o, (str, bytes)):
            self.s.uretilen.setdefault(o.encode("utf-8", "surrogatepass") if isinstance(o, str) else bytes(o), self.s.yer)
            self.s.olay.append(("çalışırken açılan kod", _ad(o)[:3000]))
            o = derle(o, self.surum)
            if o is None:
                raise Bitti("gizlenmiş kod okunamadı")
        if isinstance(o, Kod):
            self.kod_no(o)
            return self.yurut(o, g, L if L is not None else g)
        self.hata(TypeError, "exec")

    # ------------------------------------------------------------ taklit edilmeyen kütüphaneler
    def bos_nitelik(self, o, ad):
        if ad.startswith("__") and ad not in ("__enter__", "__exit__", "__name__"):
            self.hata(AttributeError, ad)
        return Bos(self, f"{o.ad}.{ad}")

    def bos_cagir(self, f, p, k):
        ad = f.ad
        for x in (*p, *k.values()):
            if isinstance(x, (str, bytes)) and len(x) > 2:
                self.s.uretilen.setdefault(x.encode("utf-8", "surrogatepass") if isinstance(x, str) else bytes(x), self.s.yer)
        for x in (*p, *k.values()):
            if isinstance(x, (Fonk, Metot)) and x not in self.pencere:
                self.pencere.append(x)
        son = ad.rsplit(".", 1)[-1]
        if re.match(r"(?i)(?:tkinter|Tkinter|messagebox|tkMessageBox|easygui|pymsgbox|ctk|customtkinter|PyQt|wx)", ad):
            if son in ("get", "askstring", "enterbox", "passwordbox", "prompt", "text", "GetValue", "askinteger"):
                if son != "text" or not p:
                    return self.satir() or ""
            y = [x for x in (*p, *(k[a] for a in ("text", "message", "title") if a in k)) if isinstance(x, str)]
            if y and (son.startswith(("show", "ask", "msgbox", "config", "set", "insert", "alert")) or "text" in k):
                self.yaz(" ".join(y) + "\n")
        elif re.match(r"(?:socket|requests|urllib|http|subprocess|os|winreg|_winreg|ctypes|shutil|paramiko|smtplib)", ad):
            y = ", ".join(self.repr_(x)[:300] for x in p if not isinstance(x, Bos))
            if y:
                self.s.olay.append(("kütüphane çağrısı", f"{ad}({y})"))
        return Bos(self, ad + "()")

    def ice_al(self, ad):
        from .pymodul import modul
        kok = ad.split(".")[0]
        if kok not in self.modul:
            self.modul[kok] = modul(self, kok) or Bos(self, kok)
        return self.modul[kok]

    def yerlesik(self, ad):
        from .pymodul import YERLESIK
        if ad in TURLER:
            return TURLER[ad]
        if ad in HATALAR:
            return HATALAR[ad]
        f = YERLESIK.get(ad)
        if f is None:
            return {"True": True, "False": False, "None": None, "Ellipsis": ...}.get(ad, BOS)
        return lambda *a, **k: f(self, *a, **k)


class Hazir:
    """Dışarı açılan küçük yardımcı nesne: yalnızca acik listesindeki yöntemler görünür"""
    acik = ()


ISLEM = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv, "//": operator.floordiv, "%": operator.mod, "**": operator.pow, "<<": operator.lshift, ">>": operator.rshift, "&": operator.and_, "|": operator.or_, "^": operator.xor, "@": operator.matmul}
KIYAS = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}


def _b2(x):
    return x.encode("utf-8", "surrogatepass") if isinstance(x, str) else bytes(x)


def _istisna(v):
    """3.11+ istisna tablosu"""
    c, i = [], 0

    def al():
        nonlocal i
        b = v[i]
        i += 1
        x = b & 63
        while b & 64:
            b = v[i]
            i += 1
            x = x << 6 | b & 63
        return x
    while i < len(v):
        try:
            b, n, h, d = al() * 2, al() * 2, al() * 2, al()
        except IndexError:
            break
        c.append((b, b + n, h, d >> 1, d & 1))
    return c


_derli = {}


def derle(v, surum=None):
    """Python kaynak kodu → Kod. compile() kodu çalıştırmaz, yalnızca bayt koda çevirir."""
    import marshal
    import sys
    import warnings

    from . import python_
    if isinstance(v, str):
        v = v.encode("utf-8", "surrogatepass")
    if len(v) > 3_000_000:
        return None
    if v in _derli:                                 # aynı kod defalarca yürütülürken yeniden derlenmesin
        return _derli[v]
    if len(_derli) >= 64:
        _derli.pop(next(iter(_derli)))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for w in (v, iki_uc(v)):
            try:
                k = compile(w, "challenge.py", "exec", dont_inherit=True, optimize=0)
                _derli[v] = python_.coz(marshal.dumps(k), sys.version_info[:2])
                return _derli[v]
            except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError, UnicodeError):
                continue
    return None


def iki_uc(v):
    """Python 2 kaynağını (print x, exec x, raw_input) Python 3 yazımına çevir"""
    s = v.decode("utf-8", "replace")
    s = re.sub(r"(?m)^([ \t]*(?:[^#\n'\"]*[:;][ \t]*)?)print[ \t]+(?!\()(?:>>[ \t]*sys\.std\w+[ \t]*,[ \t]*)?(.*?)(,?)[ \t]*(?=;|$)", lambda m: f"{m.group(1)}print({m.group(2)}{', end=chr(32)' if m.group(3) else ''})", s)
    s = re.sub(r"(?m)^([ \t]*)print[ \t]*$", r"\1print()", s)
    s = re.sub(r"(?m)^([ \t]*(?:[^#\n'\"]*[:;][ \t]*)?)exec[ \t]+(?!\()(.*?)[ \t]*$", r"\1exec(\2)", s)
    s = re.sub(r"except[ \t]+([\w., ()]+?),[ \t]*(\w+)[ \t]*:", r"except \1 as \2:", s)
    s = re.sub(r"\b(0[0-7]+)\b", lambda m: "0o" + m.group(1)[1:] if m.group(1).strip("0") else "0", s)
    s = re.sub(r"\b(\d+|0x[0-9a-fA-F]+)[lL]\b", r"\1", s)
    s = re.sub(r"\bur(['\"])", r"r\1", s).replace("<>", "!=").replace("\t", "        ")
    return s.encode("utf-8", "replace")


def yurut(m, i, k, *islem):
    """Kod nesnesini çözücüyle yürüt (motor çağırır)"""
    if k.surum < (2, 7) or k.surum[0] == 3 and k.surum < (3, 6):
        return None
    vm = PyVm(k)
    if islem:
        from stegolens.motor import Is
        i = Is(i.v, i.yer, i.zincir + tuple(islem), i.derinlik, i.ad, 0, i.yol)
    return vm_coz(m, i, vm)


def vm_coz(m, i, vm):
    st = vm.statik()
    c = cozum.Cozucu(m, i, Veri(i.v), st, vm)
    c.coz()
    m._yurutme(i, c, st, "")
    for tur, y in c.olay:
        if tur == "çalışırken açılan kod":
            m.metin(y, i, "programın çalışırken açtığı kod")
    return c


class Veri:
    """Çözücünün 'dosyada zaten var mı' denetimi için"""
    tur, bit = "VM", 32

    def __init__(self, v):
        self.v = v
