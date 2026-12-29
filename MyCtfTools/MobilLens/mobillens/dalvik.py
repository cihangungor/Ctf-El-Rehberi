"""DEX okuma ve Dalvik sanal makinesi: Android kodu bilgisayarda veya telefonda çalıştırılmadan yürütülür."""
import math
import struct
import time

from reverselens import jvm
from reverselens.java import BOY, KITAP_D, _mutf
from reverselens.jvm import F4, ISLEM, KIYAS, JavaVm, Lam, dz, tanim
from reverselens.netvm import I8, Dizi, Kutu, NetHata, Nesne
from reverselens.sanal import Bitti, VmFonkBilgi, VmStatik

TIPLI = ("", "-wide", "-object", "-boolean", "-byte", "-char", "-short")
IKILI = ("add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr")
KES = ("add", "sub", "mul", "div", "rem")
AD = {0: "nop", 0x0A: "move-result", 0x0B: "move-result", 0x0C: "move-result", 0x0D: "move-exception", 0x0E: "return-void", 0x0F: "return", 0x10: "return", 0x11: "return", 0x12: "const", 0x13: "const", 0x14: "const", 0x15: "const", 0x16: "const-wide", 0x17: "const-wide", 0x18: "const-wide", 0x19: "const-wide", 0x1A: "const-string", 0x1B: "const-string", 0x1C: "const-class", 0x1D: "monitor", 0x1E: "monitor", 0x1F: "check-cast", 0x20: "instance-of", 0x21: "array-length", 0x22: "new-instance", 0x23: "new-array", 0x24: "filled-new-array", 0x25: "filled-new-array", 0x26: "fill-array-data", 0x27: "throw", 0x28: "goto", 0x29: "goto", 0x2A: "goto", 0x2B: "switch", 0x2C: "switch", 0x2D: "cmpl-float", 0x2E: "cmpg-float", 0x2F: "cmpl-double", 0x30: "cmpg-double", 0x31: "cmp-long", 0xFC: "invoke-custom", 0xFD: "invoke-custom", 0xFE: "const-method-handle", 0xFF: "const-method-type"}
AD.update({i: "move" for i in range(1, 10)})
AD.update({0x32 + i: "if-" + x for i, x in enumerate(("eq", "ne", "lt", "ge", "gt", "le"))})
AD.update({0x38 + i: "if-" + x + "z" for i, x in enumerate(("eq", "ne", "lt", "ge", "gt", "le"))})
for _b, _a in ((0x44, "aget"), (0x4B, "aput"), (0x52, "iget"), (0x59, "iput"), (0x60, "sget"), (0x67, "sput")):
    AD.update({_b + i: _a + x for i, x in enumerate(TIPLI)})
AD.update({0x6E + i: "invoke-" + x for i, x in enumerate(("virtual", "super", "direct", "static", "interface"))})
AD.update({0x74 + i: "invoke-" + x for i, x in enumerate(("virtual", "super", "direct", "static", "interface"))})
AD.update({0x7B: "neg-int", 0x7C: "not-int", 0x7D: "neg-long", 0x7E: "not-long", 0x7F: "neg-float", 0x80: "neg-double"})
AD.update({0x81 + i: x for i, x in enumerate(("int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double", "float-to-int", "float-to-long", "float-to-double", "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short"))})
for _b in (0x90, 0xB0):
    AD.update({_b + i: x + "-int" for i, x in enumerate(IKILI)})
    AD.update({_b + 11 + i: x + "-long" for i, x in enumerate(IKILI)})
    AD.update({_b + 22 + i: x + "-float" for i, x in enumerate(KES)})
    AD.update({_b + 27 + i: x + "-double" for i, x in enumerate(KES)})
AD.update({0xD0 + i: x + "-int/lit" for i, x in enumerate(("add", "rsub", "mul", "div", "rem", "and", "or", "xor"))})
AD.update({0xD8 + i: x + "-int/lit" for i, x in enumerate(("add", "rsub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"))})
TUR = {"-wide": "", "-object": "L", "-boolean": "Z", "-byte": "B", "-char": "C", "-short": "S", "": ""}
isa = lambda x, b: x - (1 << b) if x >> b - 1 else x


class DSinif:
    """Bir DEX sınıfı (JavaVm'in beklediği alanlarla)"""
    def __init__(self, D, ad, ust, arayuz, bayrak):
        self.D, self.ad, self.ust, self.arayuz, self.bayrak = D, ad, ust, arayuz, bayrak
        self.alan, self.yontem, self.cp, self.v = [], [], [], b""


class DexDosya:
    def __init__(self, v):
        self.v = v
        (self.sn, so, tn, to, pn, po, fn, fo, mn, mo, cn, co) = struct.unpack("<12I", v[56:104])
        self.so = struct.unpack(f"<{self.sn}I", v[so:so + 4 * self.sn])
        self.tip = struct.unpack(f"<{tn}I", v[to:to + 4 * tn])
        self.p = [struct.unpack("<III", v[po + 12 * i:po + 12 * i + 12]) for i in range(pn)]
        self.m = [struct.unpack("<HHI", v[mo + 8 * i:mo + 8 * i + 8]) for i in range(mn)]
        self.f = [struct.unpack("<HHI", v[fo + 8 * i:fo + 8 * i + 8]) for i in range(fn)]
        self._s, self._p, self.cagri_yeri, self.tutamac = {}, {}, [], []
        mo_ = struct.unpack("<I", v[52:56])[0]
        if 0 < mo_ < len(v) - 4:
            for i in range(min(struct.unpack("<I", v[mo_:mo_ + 4])[0], 100)):
                t, _, n, o = struct.unpack("<HHII", v[mo_ + 4 + 12 * i:mo_ + 16 + 12 * i])
                if t == 7:
                    self.cagri_yeri = struct.unpack(f"<{n}I", v[o:o + 4 * n])
                elif t == 8:
                    self.tutamac = [struct.unpack("<HHHH", v[o + 8 * j:o + 8 * j + 8]) for j in range(n)]
        self.sinif = [self._sinif(struct.unpack("<8I", v[co + 32 * i:co + 32 * i + 32])) for i in range(cn)]

    def u(self, k):
        s = r = 0
        while True:
            b = self.v[k]
            k += 1
            r |= (b & 127) << s
            s += 7
            if b < 128:
                return r, k

    def sl(self, k):
        s = r = 0
        while True:
            b = self.v[k]
            k += 1
            r |= (b & 127) << s
            s += 7
            if b < 128:
                return r - (1 << s) if b & 64 else r, k

    def s(self, i):
        y = self._s.get(i)
        if y is None:
            _, k = self.u(self.so[i])
            y = self._s[i] = _mutf(self.v[k:self.v.find(b"\0", k)])
        return y

    def t(self, i):
        return self.s(self.tip[i])

    def ta(self, i):
        """tür → sınıf adı (dizi ise olduğu gibi)"""
        x = self.t(i)
        return x[1:-1] if x[:1] == "L" else x

    def tipler(self, o):
        if not o:
            return []
        n = struct.unpack("<I", self.v[o:o + 4])[0]
        return [self.t(x) for x in struct.unpack(f"<{n}H", self.v[o + 4:o + 4 + 2 * n])]

    def proto(self, i):
        y = self._p.get(i)
        if y is None:
            _, d, o = self.p[i]
            y = self._p[i] = "(" + "".join(self.tipler(o)) + ")" + self.t(d)
        return y

    def yon(self, i):
        c, p, a = self.m[i]
        return self.ta(c), self.s(a), self.proto(p)

    def alan(self, i):
        c, t, a = self.f[i]
        return self.ta(c), self.s(a), self.t(t)

    def deger(self, k):
        """encoded_value"""
        b = self.v[k]
        k += 1
        t, a = b & 31, b >> 5
        if t == 0x1C:
            return self.dizi(k)
        if t == 0x1D:
            _, k = self.u(k)
            n, k = self.u(k)
            for _ in range(n):
                _, k = self.u(k)
                _, k = self.deger(k)
            return None, k
        if t == 0x1E:
            return None, k
        if t == 0x1F:
            return int(a), k
        h = self.v[k:k + a + 1]
        x = int.from_bytes(h, "little")
        k += a + 1
        if t in (0, 2, 4):
            return isa(x, 8 * len(h)), k
        if t == 6:
            return I8(isa(x, 8 * len(h))), k
        if t == 0x10:
            return F4(struct.unpack("<f", h.rjust(4, b"\0"))[0]), k
        if t == 0x11:
            return struct.unpack("<d", h.rjust(8, b"\0"))[0], k
        if t == 0x17:
            return self.s(x), k
        if t == 0x18:
            return ("sinif", self.ta(x)), k
        if t in (0x15, 0x16):
            return ("tutamac" if t == 0x16 else "proto", x), k
        return x, k

    def dizi(self, k):
        n, k = self.u(k)
        c = []
        for _ in range(n):
            x, k = self.deger(k)
            c.append(x)
        return c, k

    def _sinif(self, c):
        S = DSinif(self, self.ta(c[0]), self.ta(c[2]) if c[2] != 0xFFFFFFFF else "", [x.strip("L;") for x in self.tipler(c[3])], c[1])
        S.not_yeri, ilk = c[5], []
        if c[7]:
            try:
                ilk, _ = self.dizi(c[7])
            except (IndexError, struct.error, ValueError):
                pass
        if c[6]:
            k = c[6]
            q = []
            for _ in range(4):
                x, k = self.u(k)
                q.append(x)
            for g, n in enumerate(q[:2]):
                j = 0
                for r in range(n):
                    x, k = self.u(k)
                    f, k = self.u(k)
                    j += x
                    _, a, t = self.alan(j)
                    S.alan.append((f | (8 if g == 0 else 0), a, t, {"deger": ilk[r]} if g == 0 and r < len(ilk) else {}))
            for n in q[2:]:
                j = 0
                for _ in range(n):
                    x, k = self.u(k)
                    f, k = self.u(k)
                    o, k = self.u(k)
                    j += x
                    _, a, t = self.yon(j)
                    S.yontem.append((f, a, t, {"kod": o}))
        return S

    # ---------------------------------------------------------------- notlar (@GET, @SerializedName...)
    def _not_kume(self, o):
        """annotation_set_item → {tür: {ad: değer}}"""
        y = {}
        for x in struct.unpack(f"<{struct.unpack('<I', self.v[o:o + 4])[0]}I", self.v[o + 4:o + 4 + 4 * struct.unpack("<I", self.v[o:o + 4])[0]]) if o else ():
            t, k = self.u(x + 1)
            n, k = self.u(k)
            d = {}
            for _ in range(n):
                a, k = self.u(k)
                d[self.s(a)], k = self.deger(k)
            y[self.ta(t)] = d
        return y

    def notlar(self, S):
        """→ {"alan": {ad: notlar}, "yontem": {(ad, imza): notlar}, "prm": {(ad, imza): [notlar]}}"""
        y = getattr(S, "not_", None)
        if y is not None:
            return y
        y = S.not_ = {"alan": {}, "yontem": {}, "prm": {}}
        o = getattr(S, "not_yeri", 0)
        try:
            if o:
                _, a, m, p = struct.unpack("<4I", self.v[o:o + 16])
                c = [struct.unpack("<II", self.v[o + 16 + 8 * i:o + 24 + 8 * i]) for i in range(a + m + p)]
                for i, x in c[:a]:
                    y["alan"][self.alan(i)[1]] = self._not_kume(x)
                for i, x in c[a:a + m]:
                    y["yontem"][self.yon(i)[1:]] = self._not_kume(x)
                for i, x in c[a + m:]:
                    n = struct.unpack("<I", self.v[x:x + 4])[0]
                    y["prm"][self.yon(i)[1:]] = [self._not_kume(z) for z in struct.unpack(f"<{n}I", self.v[x + 4:x + 4 + 4 * n])]
        except (struct.error, IndexError):
            pass
        return y

    # ---------------------------------------------------------------- komutlar
    def komutlar(self, o):
        """→ (yazmaç sayısı, giriş sayısı, [(pc, ad, işlenenler, sonraki)], hata tablosu)"""
        v = self.v
        rn, inn, _, tr, _, n = struct.unpack("<HHHHII", v[o:o + 16])
        b = o + 16
        H = struct.unpack(f"<{n}H", v[b:b + 2 * n])
        L, i = [], 0
        while i < n:
            w = H[i]
            op, A = w & 255, w >> 8
            if op == 0 and A in (1, 2, 3):          # veri tabloları
                i += H[i + 1] * 2 + 4 if A == 1 else H[i + 1] * 4 + 2 if A == 2 else (H[i + 1] * (H[i + 2] | H[i + 3] << 16) + 1) // 2 + 4
                continue
            boy = BOY[op]
            if i + boy > n:
                break
            ad = AD.get(op)
            h1, h2 = H[i + 1] if boy > 1 else 0, H[i + 2] if boy > 2 else 0
            a4, b4 = A & 15, A >> 4
            d = ()
            if ad is None:
                ad = f"op-{op:02x}"
            elif op in (1, 4, 7):
                d = (a4, b4)
            elif op in (2, 5, 8):
                d = (A, h1)
            elif op in (3, 6, 9):
                d = (h1, h2)
            elif op in (0x0A, 0x0B, 0x0C, 0x0D, 0x0F, 0x10, 0x11, 0x1D, 0x1E, 0x27):
                d = (A,)
            elif op == 0x12:
                d = (a4, isa(b4, 4))
            elif op == 0x13:
                d = (A, isa(h1, 16))
            elif op == 0x14:
                d = (A, isa(h1 | h2 << 16, 32))
            elif op == 0x15:
                d = (A, isa(h1 << 16, 32))
            elif op == 0x16:
                d = (A, I8(isa(h1, 16)))
            elif op == 0x17:
                d = (A, I8(isa(h1 | h2 << 16, 32)))
            elif op == 0x18:
                d = (A, I8(isa(h1 | h2 << 16 | H[i + 3] << 32 | H[i + 4] << 48, 64)))
            elif op == 0x19:
                d = (A, I8(isa(h1 << 48, 64)))
            elif op in (0x1A, 0x1B):
                d = (A, self.s(h1 | (h2 << 16 if op == 0x1B else 0)))
            elif op in (0x1C, 0x1F, 0x22):
                d = (A, self.t(h1))
            elif op in (0x20, 0x23):
                d = (a4, b4, self.t(h1))
            elif op == 0x21 or 0x7B <= op <= 0x8F:
                d = (a4, b4)
            elif 0x6E <= op <= 0x72 or op in (0x24, 0xFC):
                r = [h2 & 15, h2 >> 4 & 15, h2 >> 8 & 15, h2 >> 12, a4][:b4]
                d = (r, self.t(h1) if op == 0x24 else h1 if op == 0xFC else self.yon(h1))
            elif 0x74 <= op <= 0x78 or op in (0x25, 0xFD):
                d = (list(range(h2, h2 + A)), self.t(h1) if op == 0x25 else h1 if op == 0xFD else self.yon(h1))
            elif op == 0x26:
                p = i + isa(h1 | h2 << 16, 32)
                g, z = H[p + 1], H[p + 2] | H[p + 3] << 16
                d = (A, g, v[b + 2 * p + 8:b + 2 * p + 8 + g * z])
            elif op == 0x28:
                d = (i + isa(A, 8),)
            elif op == 0x29:
                d = (i + isa(h1, 16),)
            elif op == 0x2A:
                d = (i + isa(h1 | h2 << 16, 32),)
            elif op in (0x2B, 0x2C):
                p = i + isa(h1 | h2 << 16, 32)
                z = H[p + 1]
                q = struct.unpack(f"<{z * (1 if op == 0x2B else 2) + (op == 0x2B)}i", v[b + 2 * p + 4:b + 2 * p + 4 + 4 * (z * (1 if op == 0x2B else 2) + (op == 0x2B))])
                d = (A, {q[0] + j: i + x for j, x in enumerate(q[1:])} if op == 0x2B else {q[j]: i + q[z + j] for j in range(z)})
            elif 0x32 <= op <= 0x37:
                d = (a4, b4, i + isa(h1, 16))
            elif 0x38 <= op <= 0x3D:
                d = (A, i + isa(h1, 16))
            elif 0x2D <= op <= 0x31 or 0x44 <= op <= 0x51 or 0x90 <= op <= 0xAF:
                d = (A, h1 & 255, h1 >> 8)
            elif 0x52 <= op <= 0x5F:
                d = (a4, b4, self.alan(h1))
            elif 0x60 <= op <= 0x6D:
                d = (A, self.alan(h1))
            elif 0xB0 <= op <= 0xCF:
                d = (a4, a4, b4)
            elif 0xD0 <= op <= 0xD7:
                d = (a4, b4, isa(h1, 16))
            elif 0xD8 <= op <= 0xE2:
                d = (A, h1 & 255, isa(h1 >> 8, 8))
            L.append((i, ad, d, i + boy))
            i += boy
        T = []
        if tr:
            p = b + 2 * n + (2 if n & 1 else 0)
            e = p + 8 * tr
            for j in range(tr):
                bas, say, h = struct.unpack("<IHH", v[p + 8 * j:p + 8 * j + 8])
                x, k = self.sl(e + h)
                for _ in range(abs(x)):
                    t, k = self.u(k)
                    a, k = self.u(k)
                    T.append((bas, bas + say, a, self.ta(t)))
                if x <= 0:
                    a, k = self.u(k)
                    T.append((bas, bas + say, a, ""))
        return rn, inn, L, T


def uyum(x, t):
    """Yazmaçtaki ham değeri türüne çevir: 0 → null, bitler → kesirli sayı"""
    c = t[:1]
    if c in "L[":
        return None if x is None or type(x) in (int, I8) and x == 0 else x
    if c == "F":
        return x if isinstance(x, float) else F4(struct.unpack("<f", struct.pack("<I", int(x or 0) & 0xFFFFFFFF))[0])
    if c == "D":
        return x if isinstance(x, float) else struct.unpack("<d", struct.pack("<Q", int(x or 0) & (1 << 64) - 1))[0]
    if isinstance(x, float):
        return isa(struct.unpack("<I", struct.pack("<f", x))[0], 32) if c != "J" else I8(isa(struct.unpack("<Q", struct.pack("<d", x))[0], 64))
    if x is None:
        return 0
    if c == "J" and not isinstance(x, I8):
        return jvm.w64(x)
    return jvm.kis(x, c) if c in "BCSZ" else x


class DalvikVm(JavaVm):
    """JavaVm'in kitaplığını kullanan, yazmaçlı Dalvik komutlarını yürüten makine"""
    def __init__(self, dexler, ana=""):
        super().__init__([s for D in dexler for s in D.sinif], ana)

    def yukle(self, n):
        if n not in self.kod:
            s, y = self.Y[n]
            o = y[3].get("kod")
            if not o:
                self.kod[n] = None
            else:
                rn, inn, L, T = s.D.komutlar(o)
                self.kod[n] = (s, y, L, {x[0]: i for i, x in enumerate(L)}, T, tanim(y[2]), rn, inn)
        return self.kod[n]

    @staticmethod
    def kendi(ad):
        """Uygulamanın kendi sınıfı mı, hazır kütüphane mi?"""
        return not KITAP_D.search("L" + ad + ";")

    def oz(self, ad):
        """Uygulamanın kendi paketi mi? (a.b.c gibi karıştırılmış kitaplıklar değil)"""
        p = getattr(self, "oz_paket", ())
        return self.kendi(ad) and (not p or ad.startswith(p) or any(len(x) > 3 for x in ad.split("/")[:-1]))

    def statik(self):
        c = []
        for n, (s, y) in enumerate(self.Y):
            if not self.kendi(s.ad) or y[1] == "<clinit>":
                continue
            try:
                k = self.yukle(n)
            except (struct.error, IndexError, ValueError):
                k = None
            if not k or y[1] == "<init>" and len(k[2]) < 8:
                continue
            j = [n << 20 | p for p, ad, _, _ in k[2] if ad.startswith("if")]
            z = [(0, 0, d[1]) for _, ad, d, _ in k[2] if ad == "const-string"]
            c.append(VmFonkBilgi(f"{s.ad.replace('/', '.')}.{y[1]}", n << 20, len(k[2]), j, z))
        y = VmStatik(c, self.ana)
        oz = {f.adres for f in c if self.oz(self.Y[f.adres >> 20][0].ad)}
        y.kullanici = lambda: sorted(y.fonk.values(), key=lambda f: (f.adres != y.main, f.adres not in oz, f.adres))      # önce uygulamanın kendi paketi
        return y

    def kur(self, ad):
        if ad in self.kurulan or ad not in self.S:
            return
        self.kurulan.add(ad)
        s = self.S[ad]
        self.kur(s.ust)
        for f, a, t, e in s.alan:
            if f & 8:
                x = e.get("deger")
                if isinstance(x, tuple):
                    x = Nesne("java/lang/Class") if x[0] == "sinif" else None
                self.st[ad, a] = uyum(x, t) if x is not None else self.sifir(t)
        n = self.yon.get((ad, "<clinit>", "()V"))
        if n is not None:
            self.cagir(n, [])

    # ------------------------------------------------------------ yürütme
    def _degis(self, yer, x, q, L, i, R):
        """Karşılaştırılan sayının geldiği alanı bul, yeni değeri oraya da yaz (yazmaçları çağıran günceller)"""
        g = []
        for b, ad, d, _ in L[max(0, i - 12):i][::-1]:
            if ad.startswith(("iget", "iput")):         # n++ sonrası: önce alana yazılır, sonra karşılaştırılır
                g.append(("alan", d[2][1]))
            elif ad.startswith(("sget", "sput")):
                g += [("statik", z) for z in self.st if z[1] == d[1][1]] or [("statik", tuple(d[1][:2]))]
            elif ad.startswith("if-") or ad == "goto":
                break
        return self.degis(yer, x, q, g, [o for o in R if isinstance(o, Nesne)], self.st)

    def _yurut(self, n, k, p):
        s, y, L, yer, tablo, (prm, donus), rn, inn = k
        R = [0] * (rn + 1)
        j = rn - inn
        for x, t in zip(p, ([] if y[0] & 8 else ["L"]) + prm):
            R[j] = uyum(x, t)
            j += 2 if t in ("J", "D") else 1
        r, taban, yama = self.s, n << 20, self.yama
        son, hata, i = None, None, 0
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
                if ad in ("move", "const", "const-wide", "const-string"):
                    R[d[0]] = R[d[1]] if ad == "move" else d[1]
                elif ad == "move-result":
                    R[d[0]] = son
                elif ad.startswith("invoke"):
                    r.yer = taban | b
                    r.adim += 2
                    son = self._cagri(ad, d, R, s)
                elif ad.startswith("if-"):
                    if len(d) == 3:
                        x, q, h = R[d[0]], R[d[1]], d[2]
                    else:
                        x, q, h = R[d[0]], 0, d[1]
                    if x is None or q is None or not isinstance(x, (int, float)) or not isinstance(q, (int, float)):
                        x, q = (None if type(z) in (int, I8) and z == 0 else z for z in (x, q))
                        z = (x is q or isinstance(x, str) and x == q and x in jvm.SABIT_YAZI) == ad.startswith("if-eq")
                    else:
                        if taban | b in self.deger:
                            x, q = self._degis(taban | b, x, q, L, i - 1, R)
                            R[d[0]] = x
                            if len(d) == 3:
                                R[d[1]] = q
                        if len(d) == 3 or not i > 1 or not L[i - 2][1].startswith("cmp"):
                            self.kiyas(x, q, taban | b)
                        z = KIYAS[ad[3:5]](x, q)
                    if taban | b in yama:
                        z = not z
                    if z:
                        i = yer[h]
                    r.blok.add(taban | (h if z else nx))
                elif ad == "goto":
                    i = yer[d[0]]
                elif ad.startswith("return"):
                    return uyum(R[d[0]], donus) if d else None
                elif ad.startswith("aget"):
                    o, q = R[d[1]], R[d[2]]
                    R[d[0]] = self.oge(None if o == 0 and not isinstance(o, list) else o, q)
                elif ad.startswith("aput"):
                    o, q = R[d[1]], R[d[2]]
                    self.oge(None if o == 0 and not isinstance(o, list) else o, q)
                    x = uyum(R[d[0]], TUR[ad[4:]] or (o.tip if o.tip in ("F", "D", "J", "I") else "I"))
                    o[q] = x
                    if isinstance(x, int) and -128 <= x < 256:
                        self.dizi_yaz(taban | b, q, x & 255)
                elif ad.startswith("iget"):
                    o, (_, u, t) = R[d[1]], d[2]
                    if not isinstance(o, Nesne):
                        self.hata("NullPointerException", f"field '{u}' on a null object reference")
                    R[d[0]] = o.d[u] if u in o.d else self.sifir(t)
                elif ad.startswith("iput"):
                    o, (_, u, t) = R[d[1]], d[2]
                    if not isinstance(o, Nesne):
                        self.hata("NullPointerException", f"field '{u}' on a null object reference")
                    o.d[u] = uyum(R[d[0]], t)
                elif ad.startswith("sget") or ad.startswith("sput"):
                    c, u, t = d[1]
                    while c in self.S and (self.kur(c) or True) and (c, u) not in self.st and self.S[c].ust in self.S:
                        c = self.S[c].ust
                    if ad[1] == "p":
                        self.st[c, u] = uyum(R[d[0]], t)
                    elif (c, u) in self.st:
                        R[d[0]] = self.st[c, u]
                    else:
                        R[d[0]] = self.sabit_alan(c, u, t)
                elif ad in ("check-cast", "nop", "monitor"):
                    if ad == "check-cast" and isinstance(R[d[0]], Nesne) and "yanit" in R[d[0]].d:
                        self.yanit_doldur(R[d[0]], d[1].strip("L;"))
                elif ad == "new-instance":
                    c = d[1][1:-1]
                    self.kur(c)
                    R[d[0]] = Nesne(c)
                elif ad == "new-array":
                    x, t = R[d[1]], d[2][1:]
                    if not 0 <= x < 5_000_000:
                        raise Bitti("çok büyük dizi")
                    R[d[0]] = dz([self.sifir(t)] * int(x), t)
                elif ad == "fill-array-data":
                    o, g = R[d[0]], d[1]
                    x = [int.from_bytes(d[2][z:z + g], "little", signed=o.tip not in ("C", "Z")) for z in range(0, len(d[2]), g)]
                    o[:len(x)] = [uyum(I8(z) if o.tip in "JD" else z, o.tip) for z in x]
                elif ad == "filled-new-array":
                    t = d[1][1:]
                    son = dz([uyum(R[z], t) for z in d[0]], t)
                elif ad == "array-length":
                    o = R[d[1]]
                    R[d[0]] = len(o) if isinstance(o, list) else self.hata("NullPointerException")
                elif ad == "const-class":
                    o = R[d[0]] = Nesne("java/lang/Class")
                    o.d["sinif"] = d[1].strip("L;")
                elif ad == "instance-of":
                    x = R[d[1]]
                    R[d[0]] = int(self.tur_mu(None if type(x) is int else x, d[2][1:-1] if d[2][0] == "L" else d[2]))
                elif ad == "switch":
                    x = R[d[0]]
                    for q in list(d[1])[:300]:
                        self.kiyas(x, q, taban | b)
                    h = d[1].get(x, nx)
                    i = yer[h]
                    r.blok.add(taban | h)
                elif ad == "throw":
                    o = R[d[0]]
                    h = NetHata(getattr(o, "tip", "java/lang/NullPointerException"))
                    if isinstance(o, Nesne):
                        h.o = o
                    raise h
                elif ad == "move-exception":
                    R[d[0]] = hata
                elif ad.startswith("cmp"):
                    x, q = R[d[1]], R[d[2]]
                    if ad == "cmp-long":
                        if taban | b in self.deger:
                            x, q = R[d[1]], R[d[2]] = self._degis(taban | b, x, q, L, i - 1, R)
                        self.kiyas(int(x), int(q), taban | b)
                        R[d[0]] = jvm.sirala(x, q)
                    else:
                        t = "F" if ad.endswith("float") else "D"
                        x, q = uyum(x, t), uyum(q, t)
                        if taban | b in self.deger:
                            x, q = R[d[1]], R[d[2]] = self._degis(taban | b, x, q, L, i - 1, R)
                        self.kiyas(x, q, taban | b)
                        R[d[0]] = (x > q) - (x < q) if x == x and q == q else -1 if ad[3] == "l" else 1
                elif "-to-" in ad:
                    a, h = ad.split("-to-")
                    x = uyum(R[d[1]], {"float": "F", "double": "D", "long": "J"}.get(a, "I"))
                    R[d[0]] = jvm.cevir(x, h[0] if h != "char" else "c") if h in ("int", "long", "float", "double") else jvm.kis(x, {"byte": "B", "char": "C", "short": "S"}[h])
                elif ad.startswith("neg-") or ad.startswith("not-"):
                    x = uyum(R[d[1]], {"float": "F", "double": "D", "long": "J"}.get(ad[4:], "I"))
                    x = -x if ad[1] == "e" else x ^ -1
                    R[d[0]] = jvm.w64(x) if ad.endswith("long") else jvm.w32(x) if ad.endswith("int") else F4(x) if ad.endswith("float") else x
                elif ad.endswith("/lit"):
                    x, q = R[d[1]], d[2]
                    a = ad.split("-")[0]
                    R[d[0]] = self._islem("sub" if a == "rsub" else a, "int", q if a == "rsub" else x, x if a == "rsub" else q)
                elif d and len(d) == 3 and "-" in ad:
                    a, t = ad.split("-")
                    R[d[0]] = self._islem(a, t, R[d[1]], R[d[2]])
                elif ad == "invoke-polymorphic":
                    raise Bitti("desteklenmeyen Android komutu: invoke-polymorphic")
                elif ad.startswith("const-method"):
                    R[d[0]] = None if d else None
                else:
                    raise Bitti(f"desteklenmeyen Android komutu: {ad}")
            except (NetHata, TypeError, AttributeError, KeyError, IndexError, ValueError) as h:
                if not isinstance(h, NetHata):          # taklit eksik kaldı: uygulamanın kendi try/catch'i yakalasın, yoksa yürütme bitsin
                    if not any(x <= b < e for x, e, *_ in tablo):
                        raise
                    y, h = h, NetHata("java/lang/RuntimeException")
                    h.o.d["mesaj"] = f"{type(y).__name__}: {y}"
                for x, e, g, t in tablo:
                    if x <= b < e and (not t or self.alt(h.o.tip, t)):
                        hata = h.o
                        i = yer[g]
                        break
                else:
                    raise

    def _islem(self, a, t, x, q):
        if t in ("float", "double"):
            x, q = uyum(x, t[0].upper()), uyum(q, t[0].upper())
            if a == "div":
                z = x / q if q else math.nan if not x or x != x else math.copysign(math.inf, x)
            elif a == "rem":
                z = math.fmod(x, q) if q and abs(x) != math.inf else math.nan
            else:
                z = x + q if a == "add" else x - q if a == "sub" else x * q
            return F4(struct.unpack("<f", struct.pack("<f", z))[0]) if t == "float" and abs(z) < 3e38 else F4(z) if t == "float" else z
        u = t == "long"
        if a in ISLEM:
            r = {"add": lambda: x + q, "sub": lambda: x - q, "mul": lambda: x * q, "and": lambda: x & q, "or": lambda: x | q, "xor": lambda: x ^ q}[a]()
        elif a in ("div", "rem"):
            if q == 0:
                self.hata("ArithmeticException", "divide by zero")
            r = abs(x) // abs(q) * (1 if (x < 0) == (q < 0) else -1)
            r = r if a == "div" else x - q * r
        else:
            m = 64 if u else 32
            q &= m - 1
            r = x << q if a == "shl" else (x & (1 << m) - 1 if a == "ushr" else x) >> q
        return jvm.w64(r) if u else jvm.w32(r)

    def _cagri(self, ad, d, R, s):
        if ad == "invoke-custom":
            return self._dinamik(s.D, d, R)
        yz, (c, u, t) = d
        q, dn = tanim(t)
        o, k = None, 0
        if ad != "invoke-static":
            o, k = R[yz[0]], 1
            o = None if type(o) in (int, I8) and o == 0 else o
        ar = []
        for x in q:
            ar.append(uyum(R[yz[k]], x))
            k += 2 if x in ("J", "D") else 1
        if u == "<init>" and (c not in self.S or self.disarida(c)) and ad == "invoke-direct":
            from reverselens.jbcl import kurucu
            z = self.yerli_kur(c, o, ar, q)
            if z is None:
                z = kurucu(self, c, o, ar, q)
            if z is not None:                       # yazı gibi yerli nesneler: yazmaçlardaki kopyaları değiştir
                for i, x in enumerate(R):
                    if x is o:
                        R[i] = z
            return None
        if o is None and ad != "invoke-static":
            self.hata("NullPointerException", f"Attempt to invoke '{c.split('/')[-1]}.{u}()' on a null object reference")
        z = self.cagri(c, u, t, o, ar, q, dn, {"invoke-static": "invokestatic", "invoke-super": "invokespecial", "invoke-direct": "invokespecial"}.get(ad, "invokevirtual"))
        return jvm.kis(z, dn)

    def yerli_kur(self, c, o, ar, q):
        return None

    def disarida(self, c):
        """APK içinde olsa da yürütülmeyen, taklit edilen kitaplık sınıfı mı?"""
        return False

    def yanit_doldur(self, o, c):
        pass

    def _tutamac(self, D, i):
        tur, _, k, _ = D.tutamac[i]
        return {4: 6, 5: 5, 6: 8, 7: 7, 8: 9}.get(tur, 5), D.yon(k)

    def _dinamik(self, D, d, R):
        yz, no = d
        x, _ = D.dizi(D.cagri_yeri[no])
        c, m, _ = self._tutamac(D, x[0][1])[1]
        q, dn = tanim(D.proto(x[2][1]))
        ar, k = [], 0
        for t in q:
            ar.append(uyum(R[yz[k]], t))
            k += 2 if t in ("J", "D") else 1
        if c == "java/lang/invoke/LambdaMetafactory":
            return Lam(self._tutamac(D, x[4][1]), x[1], dn, ar)
        if c == "java/lang/invoke/StringConcatFactory":
            from reverselens.jbcl import yz as yaz_
            y = [yaz_(self, a, t) for a, t in zip(ar, q)]
            sab, z, i, j = [str(a) for a in x[4:]], "", 0, 0
            for h in x[3] if m != "makeConcat" else "\1" * len(y):
                if h == "\1":
                    z += y[i]
                    i += 1
                elif h == "\2":
                    z += sab[j]
                    j += 1
                else:
                    z += h
            self.uret(z, self.s.yer)
            return z
        raise Bitti(f"desteklenmeyen dinamik çağrı: {c}.{m}")


def liste(s, y):
    """Yöntemin okunabilir komut listesi"""
    o = y[3].get("kod")
    if not o:
        return []
    try:
        L = s.D.komutlar(o)[2]
    except (struct.error, IndexError, ValueError):
        return ["    (okunamadı)"]
    c = []
    for p, ad, d, _ in L:
        if ad.startswith("invoke") and isinstance(d[1], tuple):
            z = ", ".join(f"v{x}" for x in d[0]) + "  " + ".".join(d[1][:2]) + d[1][2]
        elif ad == "const-string":
            z = f"v{d[0]}, {d[1]!r}"
        elif ad.startswith(("iget", "iput", "sget", "sput")):
            z = ", ".join(f"v{x}" for x in d[:-1]) + f"  {d[-1][0]}.{d[-1][1]}"
        elif ad.startswith("if") or ad == "goto":
            z = ", ".join([f"v{x}" for x in d[:-1]] + [f":{d[-1]}"])
        elif ad == "fill-array-data":
            z = f"v{d[0]}  {[int.from_bytes(d[2][i:i + d[1]], 'little', signed=True) for i in range(0, min(len(d[2]), 400), d[1])]}"
        elif ad in ("const", "const-wide") or ad.endswith("/lit"):
            z = ", ".join([f"v{x}" for x in d[:-1]] + [str(int(d[-1]))])
        else:
            z = ", ".join(f"v{x}" if type(x) is int else str(x) for x in d)
        c.append(f"    {p:4}: {ad} {z}")
    return c


__all__ = ["DalvikVm", "DexDosya", "Dizi", "Kutu", "liste", "uyum"]
