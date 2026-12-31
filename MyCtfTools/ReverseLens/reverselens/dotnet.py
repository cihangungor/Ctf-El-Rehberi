""".NET (C#, VB.NET) programları: metadata okuma, IL komut listesi ve kendi sanal makinesinde güvenli yürütme."""
import os
import struct

IL0 = """nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg.s:B ldarga.s:B starg.s:B ldloc.s:B ldloca.s:B stloc.s:B ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4.s:b ldc.i4:i ldc.i8:q ldc.r4:f ldc.r8:d ? dup pop jmp:T call:T calli:T ret br.s:r brfalse.s:r brtrue.s:r beq.s:r bge.s:r bgt.s:r ble.s:r blt.s:r bne.un.s:r bge.un.s:r bgt.un.s:r ble.un.s:r blt.un.s:r br:R brfalse:R brtrue:R beq:R bge:R bgt:R ble:R blt:R bne.un:R bge.un:R bgt.un:R ble.un:R blt.un:R switch:S ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8 callvirt:T cpobj:T ldobj:T ldstr:T newobj:T castclass:T isinst:T conv.r.un ? ? unbox:T throw ldfld:T ldflda:T stfld:T ldsfld:T ldsflda:T stsfld:T stobj:T conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un box:T newarr:T ldlen ldelema:T ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:T stelem:T unbox.any:T""".split()
IL = {i: x for i, x in enumerate(IL0)}
IL.update({0xB3 + i: x for i, x in enumerate("conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8".split())})
IL.update({0xC2: "refanyval:T", 0xC3: "ckfinite", 0xC6: "mkrefany:T", 0xD0: "ldtoken:T", 0xD1: "conv.u2", 0xD2: "conv.u1", 0xD3: "conv.i", 0xD4: "conv.ovf.i", 0xD5: "conv.ovf.u", 0xD6: "add.ovf", 0xD7: "add.ovf.un", 0xD8: "mul.ovf", 0xD9: "mul.ovf.un", 0xDA: "sub.ovf", 0xDB: "sub.ovf.un", 0xDC: "endfinally", 0xDD: "leave:R", 0xDE: "leave.s:r", 0xDF: "stind.i", 0xE0: "conv.u"})
IL.update({0xFE00 + i: x for i, x in enumerate("arglist ceq cgt cgt.un clt clt.un ldftn:T ldvirtftn:T ? ldarg:H ldarga:H starg:H ldloc:H ldloca:H stloc:H localloc ? endfilter unaligned:B volatile tail initobj:T constrained:T cpblk initblk no:B rethrow ? sizeof:T refanytype readonly".split())})

SEMA = {0: "2SGGG", 1: "rSS", 2: "4SStFM", 3: "F", 4: "2SB", 5: "M", 6: "422SBP", 7: "P", 8: "22S", 9: "Dt", 10: "pSB", 11: "2cB", 12: "acB", 13: "fB", 14: "2dB", 15: "24D", 16: "4F", 17: "B", 18: "DE", 19: "E", 20: "2St", 21: "DR", 22: "R", 23: "2SB", 24: "2Ms", 25: "Dmm", 26: "S", 27: "B", 28: "2oSU", 29: "4F", 30: "44", 31: "4", 32: "422224BSS", 33: "4", 34: "444", 35: "22224BSSB", 36: "4A", 37: "444A", 38: "4SB", 39: "44SSi", 40: "44Si", 41: "DD", 42: "22gS", 43: "mB", 44: "Vt"}
SEMA[12] = "aeB"
TEK = {"F": 4, "M": 6, "P": 8, "D": 2, "E": 20, "R": 23, "U": 26, "A": 35, "V": 42}
KOD = {"t": (2, [2, 1, 27]), "r": (2, [0, 26, 35, 1]), "p": (3, [2, 1, 26, 6, 27]), "c": (2, [4, 8, 23]), "a": (5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]), "e": (3, [None, None, 6, 10, None]), "f": (1, [4, 8]), "d": (2, [2, 6, 32]), "s": (1, [20, 23]), "m": (1, [6, 10]), "o": (1, [4, 6]), "i": (2, [38, 35, 39]), "g": (1, [2, 6])}
ELEM = {1: "void", 2: "bool", 3: "char", 4: "sbyte", 5: "byte", 6: "short", 7: "ushort", 8: "int", 9: "uint", 10: "long", 11: "ulong", 12: "float", 13: "double", 14: "string", 0x18: "nint", 0x19: "nuint", 0x1C: "object", 0x16: "typedref"}


class Meta:
    """Metadata: tablolar, yazılar, yöntem gövdeleri"""
    def __init__(self, k):
        self.k = k
        a, _ = k.dizin[14]
        h = k.rva(a, 72)
        m, n = struct.unpack("<II", h[8:16])
        self.giris = struct.unpack("<I", h[20:24])[0]
        self.kaynak = struct.unpack("<II", h[24:32])
        v = k.rva(m, n)
        if v[:4] != b"BSJB":
            raise ValueError("metadata yok")
        u = struct.unpack("<I", v[12:16])[0]
        self.surum = v[16:16 + u].rstrip(b"\0").decode("latin-1")
        o = 16 + u
        s = struct.unpack("<H", v[o + 2:o + 4])[0]
        o += 4
        self.akis = {}
        for _ in range(s):
            x, y = struct.unpack("<II", v[o:o + 8])
            e = v.index(b"\0", o + 8)
            ad = v[o + 8:e].decode("latin-1")
            o += 8 + (e - o - 8 + 4 & ~3)
            self.akis.setdefault(ad, v[x:x + y])
        self.S, self.US, self.B = self.akis.get("#Strings", b""), self.akis.get("#US", b""), self.akis.get("#Blob", b"")
        self._tablolar(self.akis.get("#~") or self.akis.get("#-") or b"")
        self.yontem, self.alan, self.tip = {}, {}, {}
        T = self.T
        for i, t in enumerate(T.get(2, []), 1):
            son = T[2][i] if i < len(T[2]) else None
            ad = (self.s(t[2]) + "." if t[2] else "") + self.s(t[1])
            self.tip[i] = ad
            for j in range(t[4], son[4] if son else len(T.get(4, [])) + 1):
                self.alan[j] = i
            for j in range(t[5], son[5] if son else len(T.get(6, [])) + 1):
                self.yontem[j] = i
        for x in T.get(41, []):
            if x[0] in self.tip and x[1] in self.tip:
                self.tip[x[0]] = self.tip[x[1]] + "/" + self.tip[x[0]].split(".")[-1]
        self.fv = {x[1]: x[0] for x in T.get(29, [])}

    def _tablolar(self, v):
        if len(v) < 24:
            raise ValueError("tablo yok")
        bh, gec = v[6], struct.unpack("<Q", v[8:16])[0]
        o, say = 24, {}
        for i in range(64):
            if gec >> i & 1:
                say[i] = struct.unpack("<I", v[o:o + 4])[0]
                o += 4
        if bh & 0x40:
            o += 4
        self.T = {}
        ss, sg, sb = 4 if bh & 1 else 2, 4 if bh & 2 else 2, 4 if bh & 4 else 2

        def boy(c):
            if c in "24":
                return int(c)
            if c == "S":
                return ss
            if c == "G":
                return sg
            if c == "B":
                return sb
            if c in TEK:
                return 4 if say.get(TEK[c], 0) > 0xFFFF else 2
            b, t = KOD[c]
            return 4 if any(say.get(x, 0) >= 1 << 16 - b for x in t if x is not None) else 2
        for i in sorted(say):
            if i not in SEMA:
                raise ValueError("bilinmeyen tablo")
            bic = "<" + "".join("H" if boy(c) == 2 else "I" for c in SEMA[i])
            n = struct.calcsize(bic)
            if say[i] * n > len(v):
                raise ValueError("bozuk tablo")
            self.T[i] = [struct.unpack_from(bic, v, o + j * n) for j in range(say[i]) if o + (j + 1) * n <= len(v)]
            o += n * say[i]

    def s(self, i):
        e = self.S.find(b"\0", i)
        return self.S[i:e].decode("utf-8", "replace") if 0 <= i < len(self.S) else ""

    def blob(self, i, v=None):
        v = self.B if v is None else v
        if i >= len(v):
            return b""
        n, k = _uz(v, i)
        return v[k:k + n]

    def us(self, i):
        b = self.blob(i, self.US)
        return b[:len(b) // 2 * 2].decode("utf-16-le", "surrogatepass")

    def yazilar(self):
        c, i = [], 1
        while i < len(self.US):
            n, k = _uz(self.US, i)
            if n > 1:
                c.append(self.US[k:k + n - 1].decode("utf-16-le", "replace"))
            i = k + n
        return c

    def tip_ad(self, t, i):
        """TypeDefOrRef (tablo, satır) → ad"""
        if t == 2:
            return self.tip.get(i, "?")
        if t == 1 and 0 < i <= len(self.T.get(1, [])):
            x = self.T[1][i - 1]
            on = ""
            if x[0] & 3 == 3:
                on = self.tip_ad(1, x[0] >> 2) + "/"
            return on + (self.s(x[2]) + "." if x[2] else "") + self.s(x[1])
        if t == 27 and 0 < i <= len(self.T.get(27, [])):
            return self.sig_tip(self.blob(self.T[27][i - 1][0]), 0)[0]
        return "?"

    def jeton_tip(self, j):
        return self.tip_ad(j >> 24, j & 0xFFFFFF)

    def sig_tip(self, b, i):
        """İmzadaki tür → (ad, sonraki yer)"""
        if i >= len(b):
            return "?", i
        c = b[i]
        i += 1
        if c in ELEM:
            return ELEM[c], i
        if c in (0x11, 0x12):
            x, i = _uz(b, i)
            return self.tip_ad([2, 1, 27][x & 3] if x & 3 < 3 else 0, x >> 2), i
        if c == 0x1D:
            t, i = self.sig_tip(b, i)
            return t + "[]", i
        if c in (0x0F, 0x10, 0x45):
            t, i = self.sig_tip(b, i)
            return t + ("*" if c == 0x0F else "&" if c == 0x10 else ""), i
        if c in (0x1F, 0x20):
            _, i = _uz(b, i)
            return self.sig_tip(b, i)
        if c in (0x13, 0x1E):
            x, i = _uz(b, i)
            return f"!{x}", i
        if c == 0x15:
            t, i = self.sig_tip(b, i)
            n, i = _uz(b, i)
            p = []
            for _ in range(n):
                y, i = self.sig_tip(b, i)
                p.append(y)
            return f"{t}<{','.join(p)}>", i
        if c == 0x14:
            t, i = self.sig_tip(b, i)
            _, i = _uz(b, i)
            for _ in range(2):
                n, i = _uz(b, i)
                for _ in range(n):
                    _, i = _uz(b, i)
            return t + "[,]", i
        if c == 0x1B:
            return "fnptr", i
        return "?", i

    def imza(self, b):
        """Yöntem imzası → (this var mı, dönüş, [argümanlar])"""
        if not b:
            return False, "void", []
        i = 1
        if b[0] & 0x10:
            _, i = _uz(b, i)
        n, i = _uz(b, i)
        d, i = self.sig_tip(b, i)
        p = []
        for _ in range(n):
            if i < len(b) and b[i] == 0x41:
                i += 1
            t, i = self.sig_tip(b, i)
            p.append(t)
        return bool(b[0] & 0x20), d, p

    def govde(self, n):
        """Yöntemin kodu → (kod, yerel tür adları, istisna blokları)"""
        rva = self.T[6][n - 1][0]
        if not rva:
            return None
        h = self.k.rva(rva, 12)
        if not h:
            return None
        if h[0] & 3 == 2:
            return self.k.rva(rva + 1, h[0] >> 2), [], []
        f, _, n_, loc = struct.unpack("<HHII", h)
        b = f >> 12
        kod = self.k.rva(rva + 4 * b, n_)
        yerel = []
        if loc and 0 < loc & 0xFFFFFF <= len(self.T.get(17, [])):
            s = self.blob(self.T[17][(loc & 0xFFFFFF) - 1][0])
            if s[:1] == b"\x07":
                n, i = _uz(s, 1)
                for _ in range(n):
                    t, i = self.sig_tip(s, i)
                    yerel.append(t)
        ist = []
        if f & 8:
            o = rva + 4 * b + n_ + 3 & ~3
            q = self.k.rva(o, 4)
            if q[0] & 0x40:
                n = int.from_bytes(q[1:4], "little")
                q = self.k.rva(o + 4, n - 4)
                ist = [struct.unpack_from("<IIIIII", q, i) for i in range(0, len(q) - 23, 24)]
            else:
                q = self.k.rva(o + 4, q[1] - 4)
                ist = [struct.unpack_from("<HHBHBI", q, i) for i in range(0, len(q) - 11, 12)]
        return kod, yerel, ist

    def yontem_ad(self, n):
        return f"{self.tip.get(self.yontem.get(n), '?')}::{self.s(self.T[6][n - 1][3])}"

    def uye(self, j):
        """Çağrılan jeton → (tablo, no, tip adı, ad, imza baytları)"""
        t, i = j >> 24, j & 0xFFFFFF
        if t == 0x2B:
            x = self.T[43][i - 1][0]
            return self.uye((10 if x & 1 else 6) << 24 | x >> 1)
        if t == 6:
            x = self.T[6][i - 1]
            return 6, i, self.tip.get(self.yontem.get(i), "?"), self.s(x[3]), self.blob(x[4])
        if t == 4:
            x = self.T[4][i - 1]
            return 4, i, self.tip.get(self.alan.get(i), "?"), self.s(x[1]), self.blob(x[2])
        if t == 10:
            x = self.T[10][i - 1]
            p, q = x[0] & 7, x[0] >> 3
            tip = self.tip_ad([2, 1, 26, 6, 27][p], q) if p != 3 else "?"
            ad, im = self.s(x[1]), self.blob(x[2])
            if p in (0, 4):                             # kendi genel (generic) sınıfımız
                kok = tip.split("<")[0]
                for n, t_ in self.tip.items():
                    if t_ == kok:
                        ay = [(m, y) for m, y in enumerate(self.T[6], 1) if self.yontem.get(m) == n and self.s(y[3]) == ad and self.blob(y[4])[:2] == im[:2]]
                        for m, y in sorted(ay, key=lambda x: self.blob(x[1][4]) != im):
                            return 6, m, t_, ad, self.blob(y[4])
                        for m, y in enumerate(self.T.get(4, []), 1):
                            if self.alan.get(m) == n and self.s(y[1]) == ad:
                                return 4, m, t_, ad, self.blob(y[2])
            return 10, i, tip, ad, im
        return t, i, "?", "?", b""


def _uz(b, i):
    if i >= len(b):
        return 0, i + 1
    c = b[i]
    if c < 0x80:
        return c, i + 1
    if c < 0xC0:
        return (c & 0x3F) << 8 | (b[i + 1] if i + 1 < len(b) else 0), i + 2
    return int.from_bytes(bytes([c & 0x1F]) + b[i + 1:i + 4], "big"), i + 4


def komutlar(kod):
    """IL → [(yer, ad, değer, sonraki)]"""
    c, i = [], 0
    while i < len(kod):
        o, b = kod[i], i
        i += 1
        if o == 0xFE and i < len(kod):
            o = 0xFE00 | kod[i]
            i += 1
        x = IL.get(o, "?")
        ad, _, t = x.partition(":")
        if ad == "?":
            c.append((b, "?", o, i))
            break
        d = None
        if t:
            n = {"B": 1, "b": 1, "r": 1, "H": 2, "i": 4, "T": 4, "R": 4, "f": 4, "S": 4, "q": 8, "d": 8}[t]
            q = kod[i:i + n]
            if len(q) < n:
                break
            i += n
            if t == "S":
                n = struct.unpack("<I", q)[0]
                if n > 100_000 or i + 4 * n > len(kod):
                    break
                z = i + 4 * n
                d = [z + y for y in struct.unpack(f"<{n}i", kod[i:z])]
                i = z
            else:
                d = struct.unpack("<" + {"B": "B", "b": "b", "r": "b", "H": "H", "i": "i", "T": "I", "R": "i", "f": "f", "q": "q", "d": "d"}[t], q)[0]
                if t in "rR":
                    d += i
        c.append((b, ad, d, i))
    return c


def liste(M, n):
    g = M.govde(n)
    if not g:
        return []
    c = []
    for b, ad, d, _ in komutlar(g[0])[:5000]:
        y = ""
        if d is not None:
            if ad == "ldstr":
                y = repr(M.us(d & 0xFFFFFF))[:200]
            elif ad in ("call", "callvirt", "newobj", "ldfld", "stfld", "ldsfld", "stsfld", "ldflda", "ldsflda", "ldftn", "ldvirtftn") or ad == "ldtoken" and d >> 24 in (4, 6, 10):
                try:
                    u = M.uye(d)
                    y = f"{u[2]}::{u[3]}"
                except (IndexError, KeyError):
                    y = hex(d)
            elif ad in ("newarr", "box", "castclass", "isinst", "unbox.any", "ldelem", "stelem", "initobj", "constrained", "ldtoken"):
                y = M.jeton_tip(d)
            elif ad.startswith(("br", "b", "leave")) and ad != "box":
                y = f"→ {d:x}" if isinstance(d, int) else ""
            else:
                y = str(d)
        c.append(f"    {b:4x}  {ad:12} {y}")
    return c


def kaynaklar(M, k):
    """Programa gömülü .NET kaynakları"""
    a, n = M.kaynak
    v = k.rva(a, n) if a else b""
    for x in M.T.get(40, []):
        if x[3] == 0 and x[0] + 4 <= len(v):
            b = struct.unpack("<I", v[x[0]:x[0] + 4])[0]
            yield M.s(x[2]), v[x[0] + 4:x[0] + 4 + b]


def resources(v):
    """.resources dosyasının içindekiler"""
    if v[:4] != b"\xce\xca\xef\xbe":
        return
    try:
        o = 8 + 4 + struct.unpack("<I", v[8:12])[0]
        s, n, t = struct.unpack("<III", v[o:o + 12])
        o += 12
        for _ in range(t):
            b, o = _uz7(v, o)
            o += b
        o = o + 7 & ~7
        o += 4 * n
        yer = struct.unpack(f"<{n}i", v[o:o + 4 * n])
        o += 4 * n
        veri = struct.unpack("<I", v[o:o + 4])[0]
        o += 4
        ad = []
        for y in yer:
            b, q = _uz7(v, o + y)
            ad.append((v[q:q + b].decode("utf-16-le", "replace"), struct.unpack("<I", v[q + b:q + b + 4])[0]))
        for a, y in ad:
            t, q = _uz7(v, veri + y)
            if t == 1:
                b, q = _uz7(v, q)
                yield a, v[q:q + b]
            elif t in (0x20, 0x21):
                b = struct.unpack("<I", v[q:q + 4])[0]
                yield a, v[q + 4:q + 4 + b]
            else:
                son = min([veri + z for _, z in ad if z > y] + [len(v)])
                yield a, v[q:son]
    except (struct.error, IndexError):
        return


def _uz7(v, o):
    x = s = 0
    while True:
        b = v[o]
        o += 1
        x |= (b & 127) << s
        s += 7
        if b < 128:
            return x, o


def incele(m, i, k):
    try:
        M = Meta(k)
    except (ValueError, struct.error, IndexError, KeyError) as h:
        m.not_al(f"{i.kisa()}: .NET bilgisi okunamadı ({h}), karıştırıcı ile korunmuş olabilir. dnSpy veya ilspycmd ile aç.")
        return
    from stegolens.araclar import calistir, var
    m.r.ekle("PROGRAM", f"  .NET sürümü: {M.surum}, {len(M.T.get(2, []))} sınıf, {len(M.T.get(6, []))} yöntem")
    kor = next((a for d, a in ((b"ConfusedBy", "ConfuserEx"), (b"SmartAssembly", "SmartAssembly"), (b"Reactor", ".NET Reactor"), (b"Dotfuscator", "Dotfuscator"), (b"Obfuscar", "Obfuscar"), (b"YanoAttribute", "Yano")) if d in M.S), "")
    if kor:
        m.r.ekle("PROGRAM", f"  koruma: {kor} ile karıştırılmış. Açmak için: de4dot challenge.exe")
    if b"GetHINSTANCE" in M.S:
        from . import confuser
        try:
            d = confuser.ac(i.v, M)
        except (ValueError, struct.error, IndexError, KeyError, TypeError):
            d = None
        if d:
            m.r.ekle("PROGRAM", "  Kodu dosyada şifreliydi (anti tamper), çözüldü. Açılmış hali cikan_dosyalar/ klasöründe, dnSpy ile okunabilir")
            m.dosya(d, i, "ConfuserEx korumasını çöz (anti tamper)", ad=os.path.splitext(i.guvenli())[0] + "_acik.exe", goster=60)
            return
    # yazılar
    ys = [y for y in M.yazilar() if len(y) >= 2]
    m.metin("\n".join(ys), i, ".NET yazıları (#US)")
    for y in ys:
        if len(y) >= 4:
            m.metin(y, i, ".NET yazısı", sozcuk=len(y) < 80)
    for ad in dict.fromkeys([M.s(x[1]) for x in M.T.get(4, [])] + [M.s(x[3]) for x in M.T.get(6, [])] + list(M.tip.values())):
        if m.b.desen.search(ad.encode()):
            m.metin(ad, i, ".NET sınıf, yöntem veya alan adı")
    # başlangıç verileri (sayı dizileri)
    al = sorted(M.fv.values())
    for a in al:
        son = next((x for x in al if x > a), a + 65536)
        b = k.rva(a, min(son - a, 65536)).rstrip(b"\0")
        b = b + b"\0" * (-len(b) % 4)
        m.diziler(b, i, ".NET sayı dizisinde", "sayı dizisini al")
        if len(al) < 200:
            m.metin(b, i, ".NET sayı dizisi", sozcuk=False)
    for ad, d in kaynaklar(M, k):
        ic = list(resources(d))
        m.r.ekle("PROGRAM", f"  .NET kaynağı: {ad}, {len(d)} bayt")
        for a, x in ic:
            if len(x) >= 4:
                m.dosya(x, i, f".NET kaynağı {ad} içindeki {a}", ad=a)
        if not ic:
            m.dosya(d, i, f".NET kaynağı {ad}", ad=ad)
    # listeler
    c = []
    for n in range(1, len(M.T.get(6, [])) + 1):
        try:
            c += [f"\n{M.yontem_ad(n)}({', '.join(M.imza(M.blob(M.T[6][n - 1][4]))[2])})"] + liste(M, n)
        except (IndexError, KeyError, struct.error):
            continue
    y = m.t.cikti(f"{i.guvenli()}_il.txt", "\n".join(c))
    if y:
        m.r.ekle("KAYNAK KOD", f"{i.kisa()}: .NET komut listesi (IL): {y}")
    if var("ilspycmd"):
        o = calistir(["ilspycmd", m.gecici.yaz(i.v, ".exe")], 120)[0]
        y = m.t.cikti(f"{i.guvenli()}.cs", o)
        if y:
            m.r.ekle("KAYNAK KOD", f"{i.kisa()}: C# kaynak kodu (ilspycmd): {y}")
            m.metin(o, i, "C# koduna çevir (ilspycmd)", sozcuk=False)
    else:
        m.r.ekle("ELLE DEVAM ET", f"C# kodunu okumak için: Windows'ta dnSpy ile {i.yol or i.yer} dosyasını aç")
    n = M.giris & 0xFFFFFF if M.giris >> 24 == 6 else 0
    from .netvm import NetVm
    from .pykod import vm_coz
    try:
        vm = NetVm(M, n)
        vm.kaynaklar = dict(kaynaklar(M, k))
    except (ValueError, KeyError, IndexError) as h:
        m.not_al(f"{i.kisa()}: .NET yürütülemedi ({h})")
        return
    for f in vm.statik().kullanici()[:60]:
        t = [x[2] for x in f.yazi if len(x[2]) > 2]
        m.r.ekle("ÖNEMLİ FONKSİYONLAR", f"{f.ad}  ({f.adet} komut)" + ("  yazıları: " + " | ".join(repr(x[:50]) for x in t[:5]) if t else ""))
    if M.T.get(29):                                     # çalışınca açılan (şifreli tutulmuş) dizi ve yazılar
        try:
            vm.calis(b"Qw7zKx1\nJd4pVn2\n", [], sure=15, sinir=30_000_000)
        except Exception:
            pass
        dolu = {(M.tip.get(M.alan.get(j)), M.s(M.T[4][j - 1][1])) for j in M.fv}
        for f, x in list(vm.st.items())[:200]:
            if isinstance(x, list) and getattr(x, "tip", "") in ("byte", "sbyte", "char", "int", "uint", "ushort", "short") and 8 <= len(x) <= 20_000 and f not in dolu:
                if m.diziler(bytes(z & 255 for z in x if isinstance(z, int)), i, f"çalışırken dolan {f[1][:30] if f[1].isascii() else 'gizli'} dizisinde", "programı sanal ortamda yürüt", "diziyi al"):
                    break
        if any(b.guven == "kesin" for b in m.t.flagler.values()):
            return
    vm_coz(m, i, vm)



__all__ = ["Meta", "incele"]
