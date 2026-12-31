"""ELF, PE ve Mach-O dosyalarını okur: bölümler, semboller, dışarıdan çağrılan fonksiyonlar, yer düzeltmeleri."""
import re
import struct

ELF_MIMARI = {3: ("x86", 32), 62: ("x64", 64), 40: ("arm", 32), 183: ("arm64", 64), 8: ("mips", 32), 20: ("ppc", 32), 21: ("ppc64", 64), 243: ("riscv", 64), 83: ("avr", 8), 42: ("sh", 32), 2: ("sparc", 32), 22: ("s390x", 64)}
PE_MIMARI = {0x14C: ("x86", 32), 0x8664: ("x64", 64), 0x1C0: ("arm", 32), 0x1C4: ("arm", 32), 0xAA64: ("arm64", 64)}


class Bolum:
    """Bellekteki bir parça"""
    __slots__ = ("ad", "adres", "boy", "veri", "yaz", "calis")

    def __init__(self, ad, adres, boy, veri, yaz=False, calis=False):
        self.ad, self.adres, self.boy, self.veri, self.yaz, self.calis = ad, adres, boy, veri, yaz, calis


class Sembol:
    __slots__ = ("ad", "adres", "boy", "tur", "dis")

    def __init__(self, ad, adres, boy=0, tur="", dis=False):
        self.ad, self.adres, self.boy, self.tur, self.dis = ad, adres, boy, tur, dis


class Ikili:
    """Ortak görünüm"""
    tur = ""

    def __init__(self, v):
        self.v = v
        self.mimari, self.bit, self.buyuk = "?", 0, False
        self.giris = self.taban = 0
        self.yukle, self.bolum, self.sembol = [], [], []    # belleğe konanlar, adlı bölümler, semboller
        self.ithal = {}                             # adres → dışarıdan alınan fonksiyonun adı (GOT / IAT kutusu)
        self.duzelt = []                            # (adres, tür, değer veya ad)
        self.bilgi = {}
        self.kitaplik = []

    def oku(self, a, n):
        for b in self.yukle:
            if b.adres <= a < b.adres + b.boy:
                k = a - b.adres
                d = b.veri[k:k + n]
                return d + b"\0" * (min(n, b.boy - k) - len(d))
        return b""

    def bolumde(self, a):
        return next((b for b in self.yukle if b.adres <= a < b.adres + b.boy), None)

    def kod(self):
        return [b for b in (self.bolum or self.yukle) if b.calis and b.veri]

    def yazi(self, a, n=400):
        """Adresteki C yazısı (ASCII, UTF-8 veya UTF-16)"""
        d = self.oku(a, n)
        k = d.find(b"\0")
        s = d[:k] if k >= 0 else b""
        if len(s) == 1 and self.tur == "PE" and len(d) > 4 and d[1] == 0 and d[2]:
            w = d[:len(d) // 2 * 2].decode("utf-16-le", "replace").split("\0")[0]
            return w if len(w) > 1 and w.isprintable() else ""
        try:
            y = s.decode("utf-8")
        except UnicodeDecodeError:
            y = s.decode("latin-1")
            if any(ord(h) >= 128 for h in y):
                return ""
        return y if y and all(h.isprintable() or h in "\r\n\t\x1b" for h in y) else ""


def _c(v, k, n=300):
    e = v.find(b"\0", k, k + n)
    return v[k:e if e >= 0 else k + n].decode("utf-8", "replace")


class Elf(Ikili):
    tur = "ELF"

    def __init__(self, v):
        super().__init__(v)
        if v[:4] != b"\x7fELF" or len(v) < 52:
            raise ValueError("ELF değil")
        self.buyuk = v[5] == 2
        self.u = u = ">" if self.buyuk else "<"
        b64 = v[4] == 2
        self.et, mk = struct.unpack(u + "HH", v[16:20])
        self.mimari, self.bit = ELF_MIMARI.get(mk, (f"mimari {mk}", 64 if b64 else 32))
        self.bit = 64 if b64 else 32
        if b64:
            self.giris, ph, sh, _, _, pes, pn, ses, sn, stx = struct.unpack(u + "QQQIHHHHHH", v[24:64])
        else:
            self.giris, ph, sh, _, _, pes, pn, ses, sn, stx = struct.unpack(u + "IIIIHHHHHH", v[24:52])
        self.taban = 0
        self.pie = self.et == 3
        dyn, self.yorumlayici = None, ""
        self.bilgi["nx"], self.bilgi["relro"] = False, "yok"
        for i in range(min(pn, 200)):
            q = v[ph + i * pes:ph + (i + 1) * pes]
            if len(q) < (56 if b64 else 32):
                break
            if b64:
                t, f, o, va, _, fs, ms, _ = struct.unpack(u + "IIQQQQQQ", q[:56])
            else:
                t, o, va, _, fs, ms, f, _ = struct.unpack(u + "IIIIIIII", q[:32])
            if t == 1 and ms < 1 << 31:
                self.yukle.append(Bolum("LOAD", va, ms, v[o:o + fs], bool(f & 2), bool(f & 1)))
            elif t == 2:
                dyn = (va, v[o:o + fs])
            elif t == 3:
                self.yorumlayici = _c(v, o)
            elif t == 0x6474E551:
                self.bilgi["nx"] = not f & 1
            elif t == 0x6474E552:
                self.bilgi["relro"] = "kısmi"
        self._bolumler(sh, ses, sn, stx, b64)
        if dyn:
            self._dinamik(dyn[1], b64)
        self.son = max([sh + ses * sn] + [x[4] + x[5] for x in getattr(self, "ham", {}).values() if x[1] != 8] + [sum(struct.unpack(u + "QQ", v[ph + j * pes + 8:ph + j * pes + 16] + v[ph + j * pes + 32:ph + j * pes + 40])) if b64 else sum(struct.unpack(u + "II", v[ph + j * pes + 4:ph + j * pes + 8] + v[ph + j * pes + 16:ph + j * pes + 20])) for j in range(min(pn, 200)) if ph + (j + 1) * pes <= len(v)])
        self.statik = not dyn or not self.yorumlayici and self.et == 2
        if not dyn and getattr(self, "ham", None):
            self._statik_duzelt(b64)

    def _bolumler(self, sh, ses, sn, stx, b64):
        v, u, s = self.v, self.u, []
        for i in range(min(sn, 4000)):
            q = v[sh + i * ses:sh + (i + 1) * ses]
            if len(q) < (64 if b64 else 40):
                break
            s.append(struct.unpack(u + ("IIQQQQIIQQ" if b64 else "IIIIIIIIII"), q[:64 if b64 else 40]))
        ad = v[s[stx][4]:s[stx][4] + s[stx][5]] if stx < len(s) else b""
        self.ham = {}
        for x in s:
            a = _c(ad, x[0])
            self.ham[a] = x
            if x[2] & 2 and x[3]:
                self.bolum.append(Bolum(a, x[3], x[5], b"" if x[1] == 8 else v[x[4]:x[4] + x[5]], bool(x[2] & 1), bool(x[2] & 4)))
            if x[1] in (2, 11) and x[6] < len(s):
                y = s[x[6]]
                self._semboller(v[x[4]:x[4] + x[5]], v[y[4]:y[4] + y[5]], b64, x[1] == 11)

    def _semboller(self, d, ad, b64, dis):
        n = 24 if b64 else 16
        for i in range(0, min(len(d), n * 200_000) - n + 1, n):
            if b64:
                a, inf, _, sx, de, bo = struct.unpack(self.u + "IBBHQQ", d[i:i + n])
            else:
                a, de, bo, inf, _, sx = struct.unpack(self.u + "IIIBBH", d[i:i + n])
            t = {1: "veri", 2: "fonk", 4: "dosya", 10: "fonk"}.get(inf & 15, "")
            s = _c(ad, a)
            if s and t != "dosya":
                self.sembol.append(Sembol(s, de, bo, t, sx == 0))
            elif s:
                self.bilgi.setdefault("kaynak", []).append(s)

    def _statik_duzelt(self, b64):
        """Statik derlenmiş programda IFUNC düzeltmeleri (.rela.plt)"""
        for ad, x in self.ham.items():
            if ad in (".rela.plt", ".rela.dyn", ".rela.iplt", ".rel.plt", ".rel.dyn", ".rel.iplt") and x[1] in (4, 9):
                rela, d = x[1] == 4, self.v[x[4]:x[4] + x[5]]
                n = (24 if rela else 16) if b64 else (12 if rela else 8)
                for i in range(0, len(d) - n + 1, n):
                    q = struct.unpack(self.u + ("QQq"[:3 if rela else 2] if b64 else "IIi"[:3 if rela else 2]), d[i:i + n])
                    self.duzelt.append((q[0], q[1] & (0xFFFFFFFF if b64 else 0xFF), "", 0, q[2] if rela else None, 0))

    def _dinamik(self, d, b64):
        u, n = self.u, 16 if b64 else 8
        t = {}
        for i in range(0, len(d) - n + 1, n):
            a, b = struct.unpack(u + ("QQ" if b64 else "II"), d[i:i + n])
            if a == 0:
                break
            t.setdefault(a, []).append(b)
        al = lambda k: t.get(k, [0])[0]
        yz = al(5)
        ad = lambda k: _c(self.oku(yz + k, 400), 0) if yz else ""
        self.kitaplik = [ad(x) for x in t.get(1, [])]
        if al(24) or al(30) & 8 or al(0x6FFFFFFB) & 1:
            self.bilgi["relro"] = "tam" if self.bilgi["relro"] != "yok" else "yok"
        self.kur, self.bitir = [al(12)] if al(12) else [], []
        for k, b in ((25, al(27)), (32, al(33))):
            q = self.oku(al(k), b) if al(k) and b else b""
            self.kur += [struct.unpack(u + ("Q" if b64 else "I"), q[i:i + n // 2])[0] for i in range(0, len(q) - n // 2 + 1, n // 2)]
        sy, sb = al(6), 24 if b64 else 16

        def sembol(i):
            q = self.oku(sy + i * sb, sb)
            if len(q) < sb:
                return "", 0, 0, 0
            if b64:
                a, _, _, sx, de, bo = struct.unpack(u + "IBBHQQ", q)
            else:
                a, de, bo, _, _, sx = struct.unpack(u + "IIIBBH", q)
            return ad(a), de, sx, bo
        for yer, boy, ek in ((al(7), al(8), True), (al(17), al(18), False), (al(23), al(2), al(20) == 7)):
            q = self.oku(yer, boy) if yer and boy else b""
            m = (24 if ek else 16) if b64 else (12 if ek else 8)
            for i in range(0, len(q) - m + 1, m):
                if b64:
                    a, inf = struct.unpack(u + "QQ", q[i:i + 16])
                    e = struct.unpack(u + "q", q[i + 16:i + 24])[0] if ek else None
                    s, tr = inf >> 32, inf & 0xFFFFFFFF
                else:
                    a, inf = struct.unpack(u + "II", q[i:i + 8])
                    e = struct.unpack(u + "i", q[i + 8:i + 12])[0] if ek else None
                    s, tr = inf >> 8, inf & 0xFF
                sad, sde, sx, sbo = sembol(s) if s else ("", 0, 0, 0)
                self.duzelt.append((a, tr, sad, sde if sx else 0, e, sbo))
                if sad and not sx and self.mimari in ("x86", "x64", "arm", "arm64") and tr in ((6, 7) if self.bit == 64 and self.mimari == "x64" else (6, 7) if self.mimari == "x86" else (21, 22) if self.mimari == "arm" else (1025, 1026)):
                    self.ithal[a] = sad


class Pe(Ikili):
    tur = "PE"

    def __init__(self, v):
        super().__init__(v)
        if v[:2] != b"MZ":
            raise ValueError("PE değil")
        p = struct.unpack("<I", v[60:64])[0]
        if v[p:p + 4] != b"PE\0\0":
            raise ValueError("PE değil")
        mk, ns, self.tarih, _, _, ob, self.oz = struct.unpack("<HHIIIHH", v[p + 4:p + 24])
        self.mimari, self.bit = PE_MIMARI.get(mk, (f"mimari 0x{mk:x}", 32))
        o = p + 24
        b64 = v[o:o + 2] == b"\x0b\x02"
        self.bit = 64 if b64 else 32
        self.giris_rva = struct.unpack("<I", v[o + 16:o + 20])[0]
        self.taban = struct.unpack("<Q", v[o + 24:o + 32])[0] if b64 else struct.unpack("<I", v[o + 28:o + 32])[0]
        self.giris = self.taban + self.giris_rva
        self.imaj_boy = struct.unpack("<I", v[o + 56:o + 60])[0]
        self.altsistem, dll = struct.unpack("<HH", v[o + 68:o + 72])
        self.dll = bool(self.oz & 0x2000)
        self.bilgi.update(aslr=bool(dll & 0x40), dep=bool(dll & 0x100), cfg=bool(dll & 0x4000))
        d = o + (112 if b64 else 96)
        nd = min(16, struct.unpack("<I", v[d - 4:d])[0])
        self.dizin = [struct.unpack("<II", v[d + 8 * i:d + 8 * i + 8]) for i in range(nd)] + [(0, 0)] * (16 - nd)
        s = o + ob
        self.yukle.append(Bolum("baslik", self.taban, 4096, v[:min(4096, s + 40 * ns)]))
        ez = 0
        for i in range(min(ns, 200)):
            q = v[s + 40 * i:s + 40 * i + 40]
            if len(q) < 40:
                break
            ad = q[:8].rstrip(b"\0").decode("latin-1")
            vs, va, rs, ro = struct.unpack("<IIII", q[8:24])
            f = struct.unpack("<I", q[36:40])[0]
            b = Bolum(ad, self.taban + va, max(vs, rs) or rs, v[ro:ro + (min(rs, vs) if vs else rs)], bool(f & 0x80000000), bool(f & 0x20000000))
            self.yukle.append(b)
            self.bolum.append(b)
            ez = max(ez, ro + rs)
        self.son = ez                               # sonrasında eklenmiş veri olabilir (PyInstaller, AutoIt, kurulum)
        self.net = bool(self.dizin[14][0])
        for f in (self._ithal, self._ihrac, self._duzelt, self._tls, self._coff):
            try:
                f(*((p, b64) if f == self._coff else (b64,)))
            except (struct.error, IndexError, ValueError, OverflowError):
                pass

    def rva(self, a, n):
        return self.oku(self.taban + a, n)

    def _ad(self, a):
        return _c(self.rva(a, 400), 0)

    def _ithal(self, b64):
        n, fm, ust = (8, "<Q", 1 << 63) if b64 else (4, "<I", 1 << 31)
        for dz, gec in ((1, False), (13, True)):
            k = self.dizin[dz][0]
            while k:
                q = self.rva(k, 32 if gec else 20)
                if gec:
                    if len(q) < 32:
                        break
                    ad, iat, isim = struct.unpack("<I", q[4:8])[0], struct.unpack("<I", q[12:16])[0], struct.unpack("<I", q[16:20])[0]
                else:
                    if len(q) < 20:
                        break
                    isim, _, _, ad, iat = struct.unpack("<IIIII", q)
                if not ad:
                    break
                dll = self._ad(ad)
                self.kitaplik.append(dll)
                for i in range(20000):
                    x = struct.unpack(fm, self.rva((isim or iat) + i * n, n))[0]
                    if not x:
                        break
                    self.ithal[self.taban + iat + i * n] = f"#{x & 0xFFFF}@{dll}" if x & ust else self._ad((x & 0x7FFFFFFF) + 2)
                k += 32 if gec else 20

    def _ihrac(self, b64):
        k = self.dizin[0][0]
        if not k:
            return
        nf, nn, f, a, o = struct.unpack("<IIIII", self.rva(k, 40)[20:40])
        for i in range(min(nn, 20000)):
            s = struct.unpack("<H", self.rva(o + 2 * i, 2))[0]
            self.sembol.append(Sembol(self._ad(struct.unpack("<I", self.rva(a + 4 * i, 4))[0]), self.taban + struct.unpack("<I", self.rva(f + 4 * s, 4))[0], 0, "fonk"))
            self.bilgi.setdefault("ihrac", []).append(self.sembol[-1].ad)

    def _duzelt(self, b64):
        k, n = self.dizin[5]
        while n >= 8:
            a, b = struct.unpack("<II", self.rva(k, 8))
            if b < 8:
                break
            q = self.rva(k + 8, b - 8)
            for i in range(0, len(q) - 1, 2):
                x = struct.unpack("<H", q[i:i + 2])[0]
                if x >> 12 in (3, 10):
                    self.duzelt.append((self.taban + a + (x & 0xFFF), x >> 12))
            k, n = k + b, n - b

    def _tls(self, b64):
        k = self.dizin[9][0]
        self.tls = []
        if k:
            q = self.rva(k, 40)
            c = struct.unpack("<Q", q[24:32])[0] if b64 else struct.unpack("<I", q[12:16])[0]
            for i in range(50):
                x = int.from_bytes(self.oku(c + i * (8 if b64 else 4), 8 if b64 else 4), "little")
                if not x:
                    break
                self.tls.append(x)

    def _coff(self, p, b64):
        """MinGW'nin bıraktığı semboller"""
        st, n = struct.unpack("<II", self.v[p + 12:p + 20])
        if not st or not 0 < n < 500_000:
            return
        y = st + 18 * n
        i = 0
        while i < n:
            q = self.v[st + 18 * i:st + 18 * i + 18]
            if len(q) < 18:
                break
            a = q[:8].rstrip(b"\0").decode("latin-1") if q[:4] != b"\0\0\0\0" else _c(self.v, y + struct.unpack("<I", q[4:8])[0])
            de, sx, tp, sinif, ek = struct.unpack("<IhHBB", q[8:18])
            if sx > 0 and sx <= len(self.bolum) and sinif in (2, 3) and a and not a.startswith("."):
                if self.bit == 32 and a.startswith("_"):
                    a = a[1:]
                self.sembol.append(Sembol(a, self.bolum[sx - 1].adres + de, 0, "fonk" if tp == 0x20 else "", False))
            elif sinif == 103:
                self.bilgi.setdefault("kaynak", []).append(self.v[st + 18 * (i + 1):st + 18 * (i + 1 + ek)].rstrip(b"\0").decode("latin-1"))
            i += 1 + ek


class MachO(Ikili):
    tur = "Mach-O"

    def __init__(self, v):
        super().__init__(v)
        if v[:4] == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(v[4:8], "big") < 20:     # birden çok mimari: ilki
            o, n = struct.unpack(">II", v[16:24])
            self.v = v = v[o:o + n]
        b64 = v[:4] == b"\xcf\xfa\xed\xfe"
        if v[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
            raise ValueError("Mach-O değil")
        cpu, _, _, n = struct.unpack("<IIII", v[4:20])
        self.mimari, self.bit = {7: ("x86", 32), 0x1000007: ("x64", 64), 12: ("arm", 32), 0x100000C: ("arm64", 64)}.get(cpu, ("?", 64))
        k = 32 if b64 else 28
        for _ in range(min(n, 500)):
            t, b = struct.unpack("<II", v[k:k + 8])
            q = v[k:k + b]
            if t == 0x19:
                va, vs, fo, fs = struct.unpack("<QQQQ", q[24:56])
                p, ns = struct.unpack("<I", q[60:64])[0], struct.unpack("<I", q[64:68])[0]
                if vs < 1 << 31 and va:
                    self.yukle.append(Bolum(_c(q, 8, 16), va, vs, v[fo:fo + fs], bool(p & 2), bool(p & 4)))
                for i in range(ns):
                    s = q[72 + 80 * i:152 + 80 * i]
                    a, c, o = struct.unpack("<QQI", s[32:52])
                    self.bolum.append(Bolum(s[:16].rstrip(b"\0").decode("latin-1"), a, c, v[o:o + c], bool(p & 2), bool(p & 4)))
            elif t == 2:
                so, sn, yo, yb = struct.unpack("<IIII", q[8:24])
                m = 16 if b64 else 12
                for i in range(min(sn, 100_000)):
                    s = v[so + m * i:so + m * i + m]
                    a, tp, _, _, de = struct.unpack("<IBBHQ" if b64 else "<IBBHI", s)
                    ad = _c(v, yo + a)
                    if ad and not tp & 0xE0:
                        self.sembol.append(Sembol(ad.removeprefix("_"), de, 0, "fonk" if de else "", not de))
            elif t == 0x80000028:
                self.giris = struct.unpack("<Q", q[8:16])[0] + next((b.adres for b in self.yukle if b.ad == "__TEXT"), 0)
            elif t in (12, 0x80000018):
                self.kitaplik.append(_c(q, struct.unpack("<I", q[8:12])[0]))
            k += b


def ac(v):
    """Program dosyası → Ikili veya None"""
    for s in (Elf, Pe, MachO):
        try:
            return s(v)
        except (ValueError, struct.error, IndexError):
            continue
    return None


# ==================== tanıma ====================

def entropi(b):
    import math
    from collections import Counter
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


PAKET = [(rb"UPX!|\$Id: UPX |packed with the UPX|upx\.sf\.net", "UPX"), (rb"\.MPRESS1", "MPRESS"), (rb"\.aspack", "ASPack"), (rb"\.petite", "Petite"), (rb"\.vmp0", "VMProtect"), (rb"\.themida|Themida", "Themida"), (rb"\.enigma1", "Enigma"), (rb"PEC2", "PECompact"), (rb"\.nsp0", "NsPack"), (rb"FSG!", "FSG")]
DIL = [(rb"Go build ID: \"|Go buildinf:|runtime\.goexit", "Go"), (rb"rust_panic|rust_begin_unwind|/rustc/[0-9a-f]{40}", "Rust"), (rb"NimMain|@nimZero|nimGC_|fatal\.nim", "Nim"), (rb"_Dmain|druntime", "D"), (rb"MEI\x0c\x0b\x0a\x0b\x0e", "Python (PyInstaller)"), (rb"PYTHONSCRIPT|py2exe", "Python (py2exe)"), (rb"nuitka|NUITKA", "Python (Nuitka)"),
       (rb"AU3!EA06|AutoIt v3|>>>AUTOIT", "AutoIt"), (rb"AutoHotkey", "AutoHotkey"), (rb"Borland\\Delphi|TObject|FastMM", "Delphi"), (rb"VB5!|MSVBVM60", "Visual Basic 6"), (rb"Electron Framework|app\.asar|electron\.asar", "Electron (JavaScript)"), (rb"pkg/prelude|PAYLOAD_POSITION", "Node.js (pkg)"),
       (rb"__gxx_personality|libstdc\+\+|_ZNSt|_ZSt", "C++"), (rb"\.\?AV", "C++"), (rb"Haskell|ghc-prim|stg_", "Haskell"), (rb"zig-|std\.builtin\.zig|\.zig\0", "Zig"), (rb"Perl2Exe|PAR::Packer|PAR\.pm", "Perl (PAR)"), (rb"UNITYFS|UnityPlayer|GameAssembly", "Unity oyunu")]


def upx_iz(v):
    """UPX! imzası değiştirilmişse yerine yazılan 4 bayt (dosyanın hem başında hem sonunda durur)"""
    for m in re.finditer(rb"(?=(....)[\x0a-\x0e][\x01-\x40][\x02-\x0e][\x01-\x0a])", v[-80:], re.S):
        x = m.group(1)
        if len(set(x)) > 1 and x != b"UPX!" and x in v[:1024] and v.count(x) >= 3:
            return x
    return b""


def upx_pe(v):
    """Windows'ta UPX! imzası tek yerdedir: ardından sürüm (10-15), biçim (9: 32 bit, 36: 64 bit), yöntem, düzey gelir. İmza değiştirilmişse yerini bulur"""
    if v[:2] != b"MZ" or b"UPX!" in v[:4096]:
        return None
    m = re.search(rb"(?s)(?=.{4}[\x0a-\x0f][\x09\x24][\x02-\x0e][\x01-\x0a].{8}[^\0].{2}\0)", v[0x180:4096])
    return m.start() + 0x180 if m else None


def tani(k):
    """(dil, derleyici, paketleyici, [açıklama satırları])"""
    v = k.v
    paket = next((ad for d, ad in PAKET if re.search(d, v[:8192] + v[-8192:] if ad in ("UPX", "FSG", "PECompact") else v)), "")
    if paket == "UPX" and k.tur == "PE" and not any(b.ad.startswith("UPX") for b in k.bolum) and v.count(b"UPX!") < 1:
        paket = ""
    if not paket and k.tur == "PE" and any(b.ad.startswith("UPX") for b in k.bolum):
        paket = "UPX"
    if not paket and k.tur == "ELF" and not k.bolum and upx_iz(v):
        paket = "UPX"
    if not paket and k.tur == "PE" and k.bolum and not len(k.bolum[0].veri) and upx_pe(v):
        paket = "UPX"
    dil = ".NET (C#, VB.NET)" if k.tur == "PE" and k.net else next((ad for d, ad in DIL if re.search(d, v)), "")
    from . import tekdosya
    if k.tur in ("PE", "ELF") and not getattr(k, "net", None) and tekdosya.bas(v) is not None:
        return ".NET (C#, VB.NET), tek dosya" if tekdosya.bas(v) else ".NET başlatıcısı (asıl program .dll dosyasında)", "", paket
    der = ""
    m = re.search(rb"(GCC: \([^)\0]{1,80}\) [\d.]+[^\0]{0,40}|clang version [\d.]+[^\0]{0,40}|Apple clang version [^\0]{0,60})", v)
    if m:
        der = m.group(1).decode("latin-1").strip()
    if k.tur == "PE" and not k.net:
        p = struct.unpack("<I", v[60:64])[0]
        if b"mingw" in v.lower() or b"libgcc" in v:
            der = "MinGW" + (f" ({der})" if der else "")
        elif b"Rich" in v[128:p]:
            der = "Microsoft Visual C++"
    if not dil:
        dil = "C" if k.tur in ("ELF", "PE") else ""
    return dil, der, paket


def go_sembol(k):
    """Sembolleri silinmiş Go programı: fonksiyon adları .gopclntab tablosunda durur → [Sembol]"""
    c = []
    for b in k.bolum:
        if b.calis or not b.veri or len(b.veri) > 80_000_000:
            continue
        v = bytes(b.veri)
        for mag, yeni in ((b"\xf1\xff\xff\xff\0\0\1", 1), (b"\xf0\xff\xff\xff\0\0\1", 1), (b"\xfa\xff\xff\xff\0\0\1", 0)):
            o = v.find(mag)
            while o >= 0:
                n = v[o + 7] if o + 7 < len(v) else 0
                if n not in (4, 8):
                    o = v.find(mag, o + 1)
                    continue
                q = [int.from_bytes(v[o + 8 + i * n:o + 8 + i * n + n], "little") for i in range(8)]
                nf = q[0]
                taban, ad, tab = (q[2], q[3], q[7]) if yeni else (0, q[2], q[6])
                if not 0 < nf < 500_000 or o + tab + 8 > len(v):
                    o = v.find(mag, o + 1)
                    continue
                if yeni and not taban:
                    taban = next((x.adres for x in k.bolum if x.ad in (".text", "__text")), 0)
                g = 4 if yeni else n
                e = [int.from_bytes(v[o + tab + i * g:o + tab + i * g + g], "little") for i in range(2 * nf + 1)]
                for i in range(nf):
                    f = o + tab + e[2 * i + 1]
                    ny = int.from_bytes(v[f + g:f + g + 4], "little")
                    s = o + ad + ny
                    y = v[s:s + 300].split(b"\0")[0]
                    if y:
                        c.append(Sembol(y.decode("utf-8", "replace"), taban + e[2 * i], e[2 * i + 2] - e[2 * i], "fonk"))
                return c
    return c
