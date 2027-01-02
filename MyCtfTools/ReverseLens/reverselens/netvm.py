""".NET sanal makinesi: IL komutlarını bilgisayarda çalıştırmadan yürütür. Dosya, ağ, kayıt defteri işlemleri taklit edilir."""


import math
import operator
import struct
import time


from .dotnet import komutlar
from .sanal import Bitti, Vm, VmFonkBilgi, VmStatik


class I8(int):
    """64 bitlik tam sayı"""
    __slots__ = ()                                      # Python 3.12 öncesinde Dg ile birlikte miras alınabilsin


class Nesne:
    __slots__ = ("tip", "d", "x")

    def __init__(self, tip, x=None):
        self.tip, self.d, self.x = tip, {}, x


class Kutu:
    """box edilmiş değer: türü bilinir"""
    __slots__ = ("t", "x")

    def __init__(self, t, x):
        self.t, self.x = t, x


class Dizi(list):
    tip = "object"


class Temsil:
    """Delege"""
    __slots__ = ("o", "u", "d")

    def __init__(self, o, u):
        self.o, self.u, self.d = o, u, []


class Ref:
    __slots__ = ("al", "koy")

    def __init__(self, al, koy):
        self.al, self.koy = al, koy


class RvaRef(Ref):
    """Dosyadaki hazır verinin adresi (ReadOnlySpan<byte> x = new byte[] {...})"""
    __slots__ = ("alan",)


class NetHata(Exception):
    def __init__(self, tip, mesaj=""):
        super().__init__(mesaj)
        self.o = Nesne(tip)
        self.o.d["mesaj"] = mesaj


def w32(x):
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x >> 31 else x


def w64(x):
    x &= (1 << 64) - 1
    return I8(x - (1 << 64) if x >> 63 else x)


def u(x):
    return x & ((1 << 64) - 1 if isinstance(x, I8) else 0xFFFFFFFF)


SARMA = {"sbyte": (8, 1), "byte": (8, 0), "short": (16, 1), "ushort": (16, 0), "char": (16, 0), "bool": (8, 0), "int": (32, 1), "uint": (32, 1), "long": (64, 1), "ulong": (64, 1)}
AD = {"System.Char": "char", "System.Byte": "byte", "System.SByte": "sbyte", "System.Int16": "short", "System.UInt16": "ushort", "System.Int32": "int", "System.UInt32": "uint", "System.Int64": "long", "System.UInt64": "ulong", "System.Boolean": "bool", "System.Single": "float", "System.Double": "double", "System.String": "string", "System.Object": "object", "System.Decimal": "decimal"}


def daralt(x, t):
    if t not in SARMA or not isinstance(x, int):
        return x
    b, i = SARMA[t]
    x = int(x) & (1 << b) - 1
    if i and x >> b - 1:
        x -= 1 << b
    return I8(x) if b == 64 else x


class NetVm(Vm):
    def __init__(self, M, giris):
        self.M, self.giris = M, giris
        self.kod = {}
        self.ana = giris << 20 if giris else 0
        self.ust = {}
        for i, t in enumerate(M.T.get(2, []), 1):
            self.ust[M.tip[i]] = M.tip_ad([2, 1, 27][t[3] & 3] if t[3] & 3 < 3 else 0, t[3] >> 2) if t[3] else ""
        self.yon = {}
        for n, tip in M.yontem.items():
            if n <= len(M.T.get(6, [])):
                y = M.T[6][n - 1]
                self.yon.setdefault((M.tip[tip], M.s(y[3])), []).append(n)

    def yukle(self, n):
        if n not in self.kod:
            g = self.M.govde(n)
            if g is None:
                self.kod[n] = None
            else:
                L = komutlar(g[0])
                y = self.M.T[6][n - 1]
                self.kod[n] = (L, {x[0]: i for i, x in enumerate(L)}, g[1], g[2], self.M.imza(self.M.blob(y[4])), bool(y[2] & 0x10))
        return self.kod[n]

    def yer_ad(self, a):
        n = a >> 20
        try:
            return f"{self.M.yontem_ad(n)} içinde (IL_{a & 0xFFFFF:04x})"
        except (IndexError, KeyError):
            return "program içinde"

    def statik(self):
        c = []
        for n in range(1, len(self.M.T.get(6, [])) + 1):
            try:
                k = self.yukle(n)
            except (IndexError, struct.error, KeyError):
                k = None
            if not k:
                continue
            j = [n << 20 | b for b, ad, d, s in k[0] if ad.split(".")[0] in ("brtrue", "brfalse", "beq", "bne", "bge", "bgt", "ble", "blt")]
            y = [(0, 0, self.M.us(d & 0xFFFFFF)) for b, ad, d, s in k[0] if ad == "ldstr"]
            f = VmFonkBilgi(self.M.yontem_ad(n), n << 20, len(k[0]), j, y)
            f.kitap = f.ad.endswith(("::.cctor", "::.ctor", "::InitializeComponent", "::Dispose")) or "<Module>" in f.ad or ".Properties." in f.ad or ".My." in f.ad
            c.append(f)
        st = VmStatik(c, self.ana)
        for f in list(st.fonk.values()):
            if f.kitap:
                del st.fonk[f.adres]
        return st

    # ------------------------------------------------------------ yürütme
    def calis(self, girdi=b"", arg=None, sure=3.0, sinir=1_000_000, yama=None, basla=None, basla_arg=(), izle=False, kip=None):
        t0 = time.time()
        self.tparam = []                                # genel yöntemlerin tür parametreleri
        self.__dict__.pop("_derleme", None)
        self.hazirla(girdi, arg, sure, sinir, yama)
        s = self.s
        self.st, self.kurulan, self.derin, self.olaylar, self.metin_kutu, self.tohum = {}, set(), 0, [], {}, 0
        try:
            try:
                n = self.giris if basla is None else basla >> 20
                if n:
                    k = self.yukle(n)
                    p = []
                    if not k[5]:
                        p.append(self.ornek(self.M.tip[self.M.yontem[n]]))
                    for t in k[4][2]:
                        if t == "string[]":
                            a = Dizi(self.arg_)
                            a.tip = "string"
                            p.append(a)
                        elif basla is None:
                            p.append(None)
                        else:
                            p.append({"string": "Qw7zKx1" if basla_arg[0] else ""}.get(t, 0 if t in SARMA else Dizi([0] * 16) if t.endswith("[]") else 0.0 if t in ("double", "float") else None))
                    self.kur("<Module>")                # karıştırıcılar yazıları burada çözüyor
                    r = self.cagir(n, p)
                    if basla is not None:
                        self.don(r, basla)
                    elif not s.okunan and not s.cikti:
                        self.formlar()
            except NetHata as h:
                y = h.o.d.get("mesaj", "")
                s.cikti += f"{h.o.tip}: {y}\n".encode("utf-8", "replace")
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

    def don(self, r, yer):
        if isinstance(r, str):
            self.uret(r, yer)
        elif isinstance(r, list) and 4 <= len(r) < 5000:
            if all(isinstance(x, int) and 0 <= x < 256 for x in r):
                self.uret(bytes(r), yer)
            elif all(isinstance(x, str) for x in r):
                self.uret("".join(r), yer)

    @staticmethod
    def _kok(ad):
        """Registry.CurrentUser gibi hazır anahtarlar"""
        o = Nesne("Microsoft.Win32.RegistryKey")
        o.d["yol"] = {"CurrentUser": "HKCU", "LocalMachine": "HKLM", "ClassesRoot": "HKCR", "Users": "HKU"}.get(ad, ad)
        return o

    def ornek(self, tip, der=0):
        """Sınıftan nesne: argümansız kurucusu yoksa en kısa olanı boş değerlerle çağrılır"""
        o = Nesne(tip)
        n = min(((len(self.yukle(n)[4][2]), n) for n in self.yon.get((tip, ".ctor"), [])), default=None)
        if n:
            try:
                p = []
                for t in self.yukle(n[1])[4][2]:
                    p.append(self.ornek(t, der + 1) if (t, ".ctor") in self.yon and der < 2 else "" if t == "string" else 0 if t in SARMA else 0.0 if t in ("double", "float") else None)
                self.cagir(n[1], [o] + p)
            except (NetHata, TypeError, AttributeError, KeyError, IndexError, ValueError):
                pass
        return o

    def formlar(self):
        """Pencereli program: Main başlamadıysa form sınıflarını kur, düğme olaylarını çağır"""
        for t, a in list(self.ust.items()):
            if a.endswith("Forms.Form") or a.endswith("Windows.Window"):
                self.dugmeler(self.ornek(t))

    def dugmeler(self, form):
        for d in list(self.olaylar):
            try:
                self.delege(d, [form, None])
            except NetHata as h:
                self.s.cikti += f"{h.o.tip}\n".encode()

    def hata(self, t, m=""):
        raise NetHata(t, m)

    def cagir(self, n, p):
        k = self.yukle(n)
        if k is None:
            return None
        if len(p) == 1 and isinstance(p[0], Dizi) and p[0].tip == "byte" and k[4][1] == "byte[]" and k[5] and len(p[0]) >= 32:
            return self._bellekli(n, k, p)
        return self._cagir(n, k, p)

    def _bellekli(self, n, k, p):
        """byte[] → byte[] dönüştüren yöntem (LZMA açma gibi): uzun sürdüyse sonucu sakla, her denemede yeniden hesaplama"""
        d = self.__dict__.setdefault("_sonuc", {})
        b = (n, bytes(x & 255 for x in p[0] if isinstance(x, int)))
        if b in d:
            r = Dizi(d[b])
            r.tip = "byte"
            return r
        s = self.s
        a, iz = s.adim, (len(s.cikti), len(s.olay), len(s.kiyas), self.gk)
        r = self._cagir(n, k, p)
        if s.adim - a > 20_000 and iz == (len(s.cikti), len(s.olay), len(s.kiyas), self.gk) and isinstance(r, Dizi) and len(d) < 50 and not self.yama:
            d[b] = bytes(x & 255 for x in r)
        return r

    def _cagir(self, n, k, p):
        self.derin += 1
        if self.derin > 150:
            self.derin -= 1
            self.hata("System.StackOverflowException")
        try:
            return self._yurut(n, k, p)
        finally:
            self.derin -= 1

    def kur(self, tip):
        if tip not in self.kurulan:
            self.kurulan.add(tip)
            for n in self.yon.get((tip, ".cctor"), []):
                self.cagir(n, [])

    def sifir(self, t):
        if t in SARMA:
            return I8(0) if SARMA[t][0] == 64 else 0
        if t in ("float", "double"):
            return 0.0
        if t in ("nint", "nuint"):
            return 0
        if t in self.ust and self.ust[t] == "System.ValueType":
            return Nesne(t)
        if t in self.ust and self.ust[t] == "System.Enum":
            return 0
        return None

    def _degis(self, yer, x, q, L, i, V, A):
        """Karşılaştırılan sayının geldiği alanı veya yerel değişkeni bul, yeni değeri oraya da yaz"""
        if not isinstance(x, (int, float)) or not isinstance(q, (int, float)):
            return x, q
        g = []
        for b, ad, d, _ in L[max(0, i - 10):i][::-1]:
            if ad == "ldfld":
                g.append(("alan", self.M.uye(d)[3]))
            elif ad == "ldsfld":
                g.append(("statik", tuple(self.M.uye(d)[2:4])))
            elif ad in ("call", "callvirt"):
                g.append(("metot", str(self.M.uye(d)[3]).removeprefix("get_")))
            elif ad.startswith(("ldloc", "ldarg")) and not ad.startswith(("ldloca", "ldarga")):
                g.append((ad[:5], d if d is not None else int(ad[-1])))
            elif ad[:2] in ("br", "be", "bn", "bl", "bg") or ad.startswith("st"):
                break

        def ek(tur, ad, eski, yeni):
            l_ = V if tur == "ldloc" else A
            if ad < len(l_) and isinstance(l_[ad], (int, float)) and l_[ad] == eski:
                l_[ad] = yeni
                return True
        return self.degis(yer, x, q, g, [o for o in (*A, *V) if isinstance(o, Nesne)], self.st, ek)

    tparam, genel = [], []

    def jtip(self, d):
        """Tür jetonu → ad; genel (generic) yöntemde T yerine gerçek türü koyar"""
        t = self.M.jeton_tip(d)
        if t[:1] == "!" and self.tparam:
            x = t.lstrip("!").rstrip("[]")
            if x.isdigit() and int(x) < len(self.tparam[-1]):
                return self.tparam[-1][int(x)] + t[len(t.rstrip("[]")):]
        return t

    def _yurut(self, n, k, A):
        L, yer, yerel, ist, (_, donus, prm), statik = k
        A = list(A)
        kay = 0 if statik else 1
        for j, t in enumerate(prm):
            if j + kay < len(A):
                A[j + kay] = daralt(A[j + kay], t)
        V = [self.sifir(t) for t in yerel]
        S, s, M, taban, yama = [], self.s, self.M, n << 20, self.yama
        pop, push = S.pop, S.append
        i, donecek = 0, None
        son = []                                        # finally zinciri

        def git(h):
            return yer[h]
        while i < len(L):
            b, ad, d, nx = L[i]
            s.adim += 1
            if s.adim >= self.sinir or s.adim & 0x3FF == 0 and time.time() > self.bitis:
                s.yer = taban | b
                raise Bitti("adım sınırı" if s.adim >= self.sinir else "süre")
            i += 1
            try:
                if ad.startswith("ldloc"):
                    j = d if d is not None else int(ad[-1])
                    push(V[j] if not ad.startswith("ldloca") else Ref(lambda j=j: V[j], lambda x, j=j: V.__setitem__(j, x)))
                elif ad.startswith("stloc"):
                    j = d if d is not None else int(ad[-1])
                    V[j] = daralt(pop(), yerel[j] if j < len(yerel) else "")
                elif ad.startswith("ldarg"):
                    j = d if d is not None else int(ad[-1])
                    push(A[j] if not ad.startswith("ldarga") else Ref(lambda j=j: A[j], lambda x, j=j: A.__setitem__(j, x)))
                elif ad.startswith("starg"):
                    A[d] = pop()
                elif ad.startswith("ldc.i4"):
                    push(d if d is not None else -1 if ad.endswith("m1") else int(ad[-1]))
                elif ad == "ldc.i8":
                    push(I8(d))
                elif ad in ("ldc.r4", "ldc.r8"):
                    push(float(d))
                elif ad == "ldstr":
                    push(M.us(d & 0xFFFFFF))
                elif ad == "ldnull":
                    push(None)
                elif ad == "dup":
                    push(S[-1])
                elif ad == "pop":
                    pop()
                elif ad in ("nop", "volatile", "tail", "readonly", "constrained", "break", "unaligned", "ckfinite"):
                    pass
                elif ad in ("br", "br.s"):
                    i = git(d)
                elif ad in ("leave", "leave.s"):
                    S.clear()
                    c = [e for e in ist if e[0] == 2 and e[1] <= b < e[1] + e[2] and not e[1] <= d < e[1] + e[2]]
                    if c:
                        son = [e[3] for e in c[1:]] + [d]
                        i = git(c[0][3])
                    else:
                        i = git(d)
                elif ad == "endfinally":
                    if donecek is not None:
                        raise donecek
                    if son:
                        i = git(son.pop(0))
                elif ad[0] == "b" and ad.split(".")[0] in ("brtrue", "brfalse", "beq", "bne", "bge", "bgt", "ble", "blt"):
                    q = ad.split(".")[0]
                    if q in ("brtrue", "brfalse"):
                        x = pop()
                        y = bool(x) if isinstance(x, (int, float)) else x is not None
                        y = y == (q == "brtrue")
                    else:
                        y2, x = pop(), pop()
                        if taban | b in self.deger:
                            x, y2 = self._degis(taban | b, x, y2, L, i - 1, V, A)
                        y = self.kars(q[1:], x, y2, ".un" in ad, taban | b)
                    if taban | b in yama:
                        y = not y
                    if y:
                        i = git(d)
                    s.blok.add(taban | (d if y else nx))
                elif ad in ("ceq", "cgt", "cgt.un", "clt", "clt.un"):
                    y2, x = pop(), pop()
                    if taban | b in self.deger:
                        x, y2 = self._degis(taban | b, x, y2, L, i - 1, V, A)
                    push(int(self.kars(ad[1:3], x, y2, ad.endswith("un"), taban | b)))
                elif ad == "switch":
                    x = pop()
                    if 0 <= x < len(d):
                        i = git(d[x])
                    s.blok.add(taban | L[i][0])
                elif ad in IKILI:
                    y2, x = pop(), pop()
                    push(self.hesap(IKILI[ad], x, y2, ad.endswith("un")))
                elif ad == "neg":
                    x = pop()
                    push(-x if isinstance(x, float) else w64(-x) if isinstance(x, I8) else w32(-x))
                elif ad == "not":
                    x = pop()
                    push(w64(~x) if isinstance(x, I8) else w32(~x))
                elif ad.startswith("conv"):
                    push(self.cevir(ad, pop()))
                elif ad in ("call", "callvirt"):
                    s.yer = taban | b
                    self.cagri(d, S, ad == "callvirt")
                elif ad == "ret":
                    x = pop() if S and donus != "void" else None
                    return daralt(x, donus)
                elif ad == "newobj":
                    t, no, tip, uad, im = M.uye(d)
                    _, _, p = M.imza(im)
                    a = [pop() for _ in p][::-1]
                    s.yer = taban | b
                    if t == 6:
                        self.kur(tip)
                        o = Nesne(tip)
                        self.cagir(no, [o, *a])
                        push(o)
                    else:
                        push(self.yeni(tip, a, p))
                elif ad == "ldfld":
                    o = pop()
                    o = o.al() if isinstance(o, Ref) else o
                    u_ = M.uye(d)
                    if o is None:
                        self.hata("System.NullReferenceException")
                    if isinstance(o, tuple):
                        push(o[int(u_[3][4:]) - 1] if u_[3].startswith("Item") else None)
                    else:
                        f = u_[3]
                        push(o.d[f] if f in o.d else self.sifir(M.sig_tip(u_[4], 1)[0]))
                elif ad == "ldflda":
                    o = pop()
                    o = o.al() if isinstance(o, Ref) else o
                    u_ = M.uye(d)
                    f = u_[3]
                    if f not in o.d:
                        o.d[f] = self.sifir(M.sig_tip(u_[4], 1)[0])
                    push(Ref(lambda o=o, f=f: o.d[f], lambda x, o=o, f=f: o.d.__setitem__(f, x)))
                elif ad == "stfld":
                    x, o = pop(), pop()
                    o = o.al() if isinstance(o, Ref) else o
                    u_ = M.uye(d)
                    if o is None:
                        self.hata("System.NullReferenceException")
                    o.d[u_[3]] = daralt(x, M.sig_tip(u_[4], 1)[0])
                elif ad in ("ldsfld", "ldsflda", "stsfld"):
                    u_ = M.uye(d)
                    f = (u_[2], u_[3])
                    self.kur(u_[2])
                    if ad == "stsfld":
                        self.st[f] = daralt(pop(), M.sig_tip(u_[4], 1)[0])
                    else:
                        if f not in self.st:
                            self.st[f] = self._kok(u_[3]) if u_[2] == "Microsoft.Win32.Registry" else {"System.String": ""}.get(u_[2]) if u_[3] == "Empty" else 1 if f == ("System.BitConverter", "IsLittleEndian") else self.sifir(M.sig_tip(u_[4], 1)[0])
                        if ad == "ldsflda" and d >> 24 == 4 and d & 0xFFFFFF in M.fv:
                            r = RvaRef(lambda: 0, lambda x: None)
                            r.alan = d & 0xFFFFFF
                            push(r)
                            continue
                        push(self.st[f] if ad == "ldsfld" else Ref(lambda f=f: self.st[f], lambda x, f=f: self.st.__setitem__(f, x)))
                elif ad == "newarr":
                    x = pop()
                    if x < 0 or x > (20_000_000 if self.jtip(d) in ("System.Byte", "System.SByte", "System.Boolean") else 5_000_000):
                        raise Bitti("çok büyük dizi")
                    t = AD.get(self.jtip(d), self.jtip(d))
                    z = self.sifir(t)
                    y = Dizi([z] * x if not isinstance(z, Nesne) else [Nesne(t) for _ in range(x)])
                    y.tip = t
                    push(y)
                elif ad == "ldlen":
                    x = pop()
                    push(len(x) if x is not None else self.hata("System.NullReferenceException"))
                elif ad.startswith("ldelem") and ad != "ldelema":
                    x, o = pop(), pop()
                    push(self.oge(o, x))
                elif ad == "ldelema":
                    x, o = pop(), pop()
                    self.oge(o, x)
                    push(Ref(lambda o=o, x=x: o[x], lambda y, o=o, x=x: o.__setitem__(x, y)))
                elif ad.startswith("stelem"):
                    y, x, o = pop(), pop(), pop()
                    self.oge(o, x)
                    y = daralt(y, o.tip)
                    o[x] = y
                    if isinstance(y, int) and self.kip_yaz and 0 <= y < 256:
                        self.dizi_yaz(taban | b, x, y)
                elif ad == "box":
                    t = self.jtip(d)
                    push(Kutu(AD.get(t, t), pop()))
                elif ad in ("unbox.any", "unbox"):
                    x = pop()
                    x = x.x if isinstance(x, Kutu) else x
                    push(x if ad == "unbox.any" else Ref(lambda x=x: x, lambda y: None))
                elif ad == "castclass":
                    pass
                elif ad == "isinst":
                    x = pop()
                    push(x if self.tur_mu(x, self.jtip(d)) else None)
                elif ad == "throw":
                    o = pop()
                    h = NetHata(getattr(o, "tip", "System.NullReferenceException"))
                    if isinstance(o, Nesne):
                        h.o = o
                    raise h
                elif ad == "rethrow":
                    raise donecek or NetHata("System.Exception")
                elif ad == "ldtoken":
                    push(("tur", self.jtip(d)) if d >> 24 == 0x1B and M.jeton_tip(d)[:1] == "!" else ("jeton", d))
                elif ad in ("ldftn", "ldvirtftn"):
                    if ad == "ldvirtftn":
                        pop()
                    push(("yontem", d))
                elif ad == "initobj":
                    r = pop()
                    r.koy(self.sifir(AD.get(self.jtip(d), self.jtip(d))))
                elif ad.startswith("ldind") or ad == "ldobj":
                    r = pop()
                    push(r.al())
                elif ad.startswith("stind") or ad == "stobj":
                    x, r = pop(), pop()
                    r.koy(x)
                elif ad == "sizeof":
                    push(SARMA.get(AD.get(self.jtip(d), ""), (32,))[0] // 8)
                else:
                    raise Bitti(f"desteklenmeyen .NET komutu: {ad}")
            except NetHata as h:
                e = self._yakala(h, b, ist)
                if e is None:
                    raise
                S.clear()
                if e[0] == 0:
                    push(h.o)
                    donecek = None
                else:
                    donecek, son = h, []
                i = git(e[3])
        return None

    kip_yaz = True

    def dizi_yaz(self, y, x, d):
        z = self.dz.get(y) if hasattr(self, "dz") else None
        if not hasattr(self, "dz"):
            self.dz = {}
        if z and z[0] + 1 == x and len(z[1]) < 5000:
            z[0] = x
            z[1].append(d)
            if len(z[1]) >= 5 and d == 125:
                self.uret(bytes(z[1]), y)
        else:
            self.dz[y] = [x, bytearray((d,))]

    def _yakala(self, h, b, ist):
        for e in ist:
            if e[1] <= b < e[1] + e[2]:
                if e[0] == 0:
                    t = self.M.jeton_tip(e[5])
                    if t in ("System.Exception", "System.Object") or t == h.o.tip or self.alt(h.o.tip, t):
                        return e
                elif e[0] in (2, 4):
                    return e
        return None

    def alt(self, t, u_):
        while t in self.ust:
            t = self.ust[t]
            if t == u_:
                return True
        return t in ("System.FormatException", "System.OverflowException", "System.IndexOutOfRangeException") and u_ == "System.SystemException"

    def oge(self, o, x):
        if o is None:
            self.hata("System.NullReferenceException")
        if not 0 <= x < len(o):
            self.hata("System.IndexOutOfRangeException", "Index was outside the bounds of the array.")
        return o[x]

    def tur_mu(self, x, t):
        if x is None:
            return False
        a = AD.get(t, t)
        if isinstance(x, Kutu):
            return x.t == a
        if isinstance(x, str):
            return a in ("string", "object")
        if isinstance(x, Nesne):
            return x.tip == t or self.alt(x.tip, t) or a == "object"
        return isinstance(x, Dizi)

    def kars(self, q, x, y, isaretsiz, yer):
        q = {"ceq": "eq", "eq": "eq", "ne": "ne", "ge": "ge", "gt": "gt", "le": "le", "lt": "lt"}[q]
        if isinstance(x, (int, float)) and isinstance(y, (int, float)):
            if isinstance(x, int) and isinstance(y, int):
                self.kiyas(int(x), int(y), yer)
                if isaretsiz and q != "ne":
                    x, y = u(x), u(y)
            else:
                self.kiyas(x, y, yer)
            return KIYAS[q](x, y)
        if isinstance(x, tuple) or isinstance(y, tuple):
            return (x == y) == (q == "eq")
        x, y = (0 if x is None else x), (0 if y is None else y)
        if isinstance(x, int) and x == 0 or isinstance(y, int) and y == 0:      # nesne ile null
            bos = lambda z: isinstance(z, int) and z == 0
            a = bos(x) and bos(y)
            return a if q in ("eq", "ge", "le") else not a
        a = x is y
        return a if q in ("eq",) else not a

    def hesap(self, o, x, y, isaretsiz):
        if isinstance(x, float) or isinstance(y, float):
            try:
                return {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "/": lambda: x / y, "%": lambda: math.fmod(x, y)}[o]()
            except (ZeroDivisionError, ValueError):
                return float("nan")
        g = isinstance(x, I8) or isinstance(y, I8) and o not in ("<<", ">>")
        b = 64 if g else 32
        if o in "/%":
            if y == 0:
                self.hata("System.DivideByZeroException", "Attempted to divide by zero.")
            if isaretsiz:
                m = (1 << b) - 1
                x, y = x & m, y & m
                r = x // y if o == "/" else x % y
            else:
                q = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)
                r = q if o == "/" else x - q * y
        elif o == "+":
            r = x + y
        elif o == "-":
            r = x - y
        elif o == "*":
            r = x * y
        elif o == "&":
            r = x & y
        elif o == "|":
            r = x | y
        elif o == "^":
            r = x ^ y
        elif o == "<<":
            r = x << (y & b - 1)
        else:
            r = (x & (1 << b) - 1 if isaretsiz else x) >> (y & b - 1)
        return w64(r) if g else w32(r)

    def cevir(self, ad, x):
        t = ad.replace("conv.", "").replace("ovf.", "").replace(".un", "")
        if t in ("r4", "r8", "r"):
            y = float(u(x) if ad.endswith("un") and isinstance(x, int) else x)
            return struct.unpack("<f", struct.pack("<f", y))[0] if t == "r4" and abs(y) < 3e38 else y
        if isinstance(x, float):
            x = 0 if x != x or abs(x) > 1e30 else int(x)
        if x is None or not isinstance(x, int):
            return x
        if ad.endswith("un") or t[0] == "u" and t in ("u8",) and not isinstance(x, I8):
            x = x & 0xFFFFFFFF if not isinstance(x, I8) else x
        if t in ("i", "u"):
            return w64(x) if isinstance(x, I8) else x
        b = 8 * int(t[1])
        return daralt(x, {("i", 8): "sbyte", ("u", 8): "byte", ("i", 16): "short", ("u", 16): "ushort", ("i", 32): "int", ("u", 32): "uint", ("i", 64): "long", ("u", 64): "ulong"}[t[0], b])

    # ------------------------------------------------------------ çağrılar
    def bul_sanal(self, o, ad, im, no):
        """Sanal yöntem: nesnenin asıl türünden başlayarak ara"""
        t = o.tip if isinstance(o, Nesne) else None
        while t in self.ust:
            for n in self.yon.get((t, ad), []):
                if self.M.blob(self.M.T[6][n - 1][4])[1:2] == im[1:2] and self.yukle(n):
                    return n
            for (t_, a_), l_ in self.yon.items():       # açıkça yazılmış arayüz yöntemi
                if t_ == t and a_.endswith("." + ad) and self.M.blob(self.M.T[6][l_[0] - 1][4])[1:2] == im[1:2]:
                    return l_[0]
            t = self.ust[t]
        return no

    def cagri(self, j, S, sanal):
        M = self.M
        t, no, tip, ad, im = M.uye(j)
        bu, donus, p = M.imza(im)
        a = S[len(S) - len(p):] if p else []
        del S[len(S) - len(p):]
        o = S.pop() if bu else None
        if isinstance(o, Ref):
            if ad == ".ctor" and t != 6:                # yerel değişkendeki yapı: Span, DateTime, $"..." işleyicisi
                o.koy(self.yeni(tip, a, p))
                return
            o = o.al()
        self.s.adim += 2
        if t == 6:
            if sanal:
                if o is None:
                    self.hata("System.NullReferenceException", "Object reference not set to an instance of an object.")
                no = self.bul_sanal(o, ad, im, no)
            else:
                self.kur(tip)
            if j >> 24 == 0x2B:                         # Get<string>(...)
                x = M.blob(M.T[43][(j & 0xFFFFFF) - 1][1])
                g, i = [], 2
                while i < len(x) and len(g) < x[1]:
                    y, i = M.sig_tip(x, i)
                    g.append(self.jtip_ad(y))
                self.tparam.append(g)
                try:
                    r = self.cagir(no, ([o] if bu else []) + a) if self.yukle(no) else self.disari(no, a)
                finally:
                    self.tparam.pop()
            else:
                r = self.cagir(no, ([o] if bu else []) + a) if self.yukle(no) else self.disari(no, a)
            if donus[:1] == "!":
                donus = ""
        else:
            if bu and isinstance(o, Nesne) and sanal and o.tip in self.ust:
                n = self.bul_sanal(o, ad, im, 0)
                if n:
                    r = self.cagir(n, [o, *a])
                    if donus != "void":
                        S.append(daralt(r, donus))
                    return
            if j >> 24 == 0x2B:
                x = M.blob(M.T[43][(j & 0xFFFFFF) - 1][1])
                self.genel, i = [], 2
                while i < len(x) and len(self.genel) < x[1]:
                    y, i = M.sig_tip(x, i)
                    self.genel.append(self.jtip_ad(y))
            else:
                self.genel = []
            r = self.hazir(tip, ad, o, a, p, donus)
        if donus != "void":
            S.append(daralt(r, donus))

    def jtip_ad(self, y):
        return self.tparam[-1][int(y[1:])] if y[:1] == "!" and y[1:].isdigit() and self.tparam and int(y[1:]) < len(self.tparam[-1]) else y

    def ham_il(self, kod, prm, donus, a):
        """Program çalışırken üretilen IL (Reflection.Emit, MethodBuilder.CreateMethodBody)"""
        L = komutlar(kod)
        return self._yurut(0xFFF, (L, {x[0]: i for i, x in enumerate(L)}, ["object"] * 16, [], (False, donus, prm), True), a)

    def disari(self, no, a):
        """DllImport"""
        ad = self.M.s(self.M.T[6][no - 1][3])
        self.s.olay.append(("Windows işlevi", f"{ad}({', '.join(repr(x)[:80] for x in a)})"))
        return 0

    def delege(self, f, a):
        if isinstance(f, Temsil):
            r = None
            for g in [f] + f.d:
                t, no, tip, ad, im = self.M.uye(g.u)
                bu, _, _ = self.M.imza(im)
                r = self.cagir(no, ([g.o] if bu else []) + a[:len(self.M.imza(im)[2])]) if t == 6 else self.hazir(tip, ad, g.o if bu else None, a, self.M.imza(im)[2], "")
            return r
        return None

    def yeni(self, tip, a, p):
        from .netbcl import yeni
        return yeni(self, tip, a, p)

    def hazir(self, tip, ad, o, a, p, donus):
        from .netbcl import cagir
        return cagir(self, tip, ad, o, a, p, donus)


KIYAS = {"eq": operator.eq, "ne": operator.ne, "lt": operator.lt, "ge": operator.ge, "gt": operator.gt, "le": operator.le}
IKILI = {"add": "+", "sub": "-", "mul": "*", "div": "/", "div.un": "/", "rem": "%", "rem.un": "%", "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "shr.un": ">>", "add.ovf": "+", "add.ovf.un": "+", "sub.ovf": "-", "sub.ovf.un": "-", "mul.ovf": "*", "mul.ovf.un": "*"}

