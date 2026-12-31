"""Makine kodunu okur (capstone): fonksiyonlar, yazılar, karşılaştırılan sayılar, koda gömülü yazılar ve diziler."""
import re
import struct

try:
    import capstone as cs
except ImportError:
    cs = None

CRT = re.compile(r"^_*(?:start|init|fini|do_global_[cd]tors(?:_aux)?|(?:de)?register_tm_clones|frame_dummy|libc_csu_(?:init|fini)|x86\.get_pc_thunk\.\w+|dl_relocate_static_pie|gmon_start__|main|mainCRTStartup|WinMainCRTStartup|tmainCRTStartup|pei386_\w+|chkstk\w*|mingw\w*|gcc_\w+|tls_\w+|dyn_tls\w*|matherr|setusermatherr|FindPESection\w*|IsNonwritable\w*|ValidateImageBase\w*|GetPEImageBase|report_\w+|security_\w+|pre_c_init|pre_cpp_init|atexit|onexit|acrt_iob_func|do_pseudo_reloc|mark_section_writable|restore_modified_sections|decode_pointer|encode_pointer|lock_file|unlock_file|fpreset|invalid_parameter\w*|set_invalid\w*|configure_\w+|initialize_\w+|wgetmainargs|getmainargs|Unwind_\w+|cxa_\w+|gxx_\w+|ZN?K?S[tabiod].*|ZN\d+__gnu_cxx.*|ZdlPv.*|Zn[wa]m?.*|GLOBAL__sub_I_.*|Z41__static_initialization\w+)$")


class Fonk:
    __slots__ = ("ad", "adres", "son", "cagri", "yazi", "sabit", "jcc", "adet", "xor", "kitap", "cagiran", "dolayli")

    def __init__(self, ad, adres):
        self.ad, self.adres, self.son = ad, adres, adres
        self.cagri, self.yazi, self.sabit, self.jcc, self.adet, self.xor, self.kitap, self.cagiran, self.dolayli = [], [], [], [], 0, 0, False, set(), 0


class Statik:
    def __init__(self, k, sinir=1_500_000):
        self.k, self.fonk, self.komut, self.gomulu = k, {}, {}, []
        self.tamam = False
        self.adlar = {}
        for s in k.sembol:
            if s.tur == "fonk" and s.adres and not s.dis:
                self.adlar.setdefault(s.adres, s.ad)
            elif k.tur == "PE" and s.adres and not s.dis and s.ad and not s.ad.startswith(("__imp_", "_head_", "_nm_")) and any(b.adres <= s.adres < b.adres + b.boy for b in k.kod()):
                self.adlar.setdefault(s.adres, s.ad)
        if cs is None or k.mimari not in ("x86", "x64"):
            return
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if k.bit == 64 else cs.CS_MODE_32)
        self.md.skipdata = True
        self.md.detail = False
        self.plt = {}
        self._oku(sinir)

    # ------------------------------------------------------------
    def _oku(self, sinir):
        k = self.k
        kod = [b for b in k.kod() if not b.ad.startswith((".plt", ".init", ".fini"))] or k.kod()
        for b in k.kod():
            if b.ad.startswith(".plt") or b.ad in (".text", "LOAD") or k.tur == "PE":
                self._plt(b)
        self.kod_ara = [(b.adres, b.adres + len(b.veri)) for b in kod]
        L = []
        for b in kod:
            if len(L) > sinir:
                break
            for a, n, m, o in self.md.disasm_lite(bytes(b.veri), b.adres):
                L.append((a, n, m, o))
                if len(L) > sinir:
                    break
        self.tamam = len(L) <= sinir
        self.L = L
        self.yer = {x[0]: i for i, x in enumerate(L)}
        bas = set(self.adlar) & self.yer.keys()
        if k.giris in self.yer:
            bas.add(k.giris)
            self.adlar.setdefault(k.giris, "giris")
        for a, n, m, o in L:                            # doğrudan çağrılanlar
            if m == "call" and o.startswith("0x"):
                h = int(o, 16)
                if h in self.yer and h not in self.plt:
                    bas.add(h)
        bas |= {a for a in self._tablo() if a in self.yer and a not in self.plt}
        if not self.adlar.keys() - {k.giris} or k.tur == "PE" and k.bit == 32:
            bas |= self._bosluk(bas)
        self.main = self._main_bul(bas)
        if self.main not in self.yer:                   # .so dosyalarında giriş noktası main değildir
            self.main = 0
        if self.main:
            bas.add(self.main)
            if self.adlar.get(self.main, "").startswith(("sub_", "")) and "main" not in self.adlar.values():
                self.adlar[self.main] = "main"
        s = sorted(bas)
        for i, a in enumerate(s):
            f = Fonk(self.adlar.get(a) or f"sub_{a:x}", a)
            self.fonk[a] = f
            e = s[i + 1] if i + 1 < len(s) else None
            self._fonk(f, self.yer[a], e)
        for f in self.fonk.values():
            for h in f.cagri:
                if isinstance(h, int) and h in self.fonk:
                    self.fonk[h].cagiran.add(f.adres)
            f.kitap = bool(CRT.match(f.ad)) and f.ad not in (("main", "_main") if self.k.tur != "ELF" else ("main", "start", "init", "fini", "lock_file", "unlock_file")) or f.ad.startswith(("std::", "runtime.", "__gnu"))
        self._kitaplik_isaretle()

    def _plt(self, b):
        """PLT: jmp [GOT] → dış fonksiyonun adı"""
        k, v = self.k, bytes(b.veri)
        for m in re.finditer(rb"\xff\x25(....)", v, re.S):
            a = b.adres + m.start()
            d = struct.unpack("<i", m.group(1))[0]
            h = a + 6 + d if k.bit == 64 else d & 0xFFFFFFFF
            ad = k.ithal.get(h)
            if ad:
                self.plt[a] = ad
                if v[m.start() - 1:m.start()] in (b"\xf2", b"\x3e"):
                    self.plt[a - 1] = ad
                if v[max(0, m.start() - 5):m.start() - 1] == b"\xf3\x0f\x1e\xfa":
                    self.plt[a - 5] = ad
                if v[max(0, m.start() - 4):m.start()] in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb"):
                    self.plt[a - 4] = ad
        if k.bit == 32 and b.ad.startswith(".plt"):     # jmp [ebx+x]
            got = next((x.adres for x in k.bolum if x.ad == ".got.plt"), next((x.adres for x in k.bolum if x.ad == ".got"), 0))
            for m in re.finditer(rb"\xff\xa3(....)", v, re.S):
                ad = k.ithal.get(got + struct.unpack("<i", m.group(1))[0])
                if ad:
                    self.plt[b.adres + m.start()] = ad
                    if v[max(0, m.start() - 4):m.start()] == b"\xf3\x0f\x1e\xfb":
                        self.plt[b.adres + m.start() - 4] = ad

    def _tablo(self):
        """Derleyicinin yazdığı fonksiyon tabloları: .eh_frame (Linux) ve .pdata (Windows x64)"""
        k, c = self.k, []
        b = next((x for x in k.bolum if x.ad == ".pdata"), None)
        if b is not None and k.bit == 64 and k.tur == "PE":
            v = bytes(b.veri)
            for i in range(0, len(v) // 12 * 12, 12):
                x, y, z = struct.unpack_from("<III", v, i)
                if x and y > x:
                    c.append(k.taban + x)
        b = next((x for x in k.bolum if x.ad == ".eh_frame_hdr"), None)
        if b is not None and k.tur == "ELF":
            v = bytes(b.veri)
            if len(v) >= 12 and v[2] == 3 and v[3] == 0x3B:
                n = struct.unpack_from("<I", v, 8)[0]
                for i in range(min(n, len(v) // 8 - 1)):
                    c.append(b.adres + struct.unpack_from("<i", v, 12 + 8 * i)[0] if 16 + 8 * i <= len(v) else 0)
        return c

    def _bosluk(self, bas):
        """Tablo yoksa: ret'ten sonraki hizalı, fonksiyon başına benzeyen yerler"""
        c, L = set(), self.L
        for i in range(1, len(L) - 1):
            a, n, m, o = L[i]
            if a & 15 or a in bas:
                continue
            j = i - 1
            while j > 0 and (L[j][2] in ("nop", "int3") or L[j][2] in ("lea", "xchg", "mov") and "[" in L[j][3] and L[j][3].startswith("esi, [esi") or L[j][3] in ("ax, ax", "esi, esi", "edi, edi")):
                j -= 1
            if L[j][2] in ("ret", "jmp") and m in ("push", "sub", "mov", "lea", "xor", "movabs", "endbr64", "endbr32", "test", "cmp"):
                c.add(a)
        return c

    def _main_bul(self, bas):
        for a, ad in self.adlar.items():
            if ad in ("main", "_main", "wmain", "WinMain", "wWinMain", "WinMain@16") and a in self.yer:
                return a
        if self.k.tur == "ELF" and self.k.giris in self.yer:        # _start: main __libc_start_main'e verilir
            i = self.yer[self.k.giris]
            for a, n, m, o in self.L[i:i + 25]:
                g = re.match(r"rdi, \[rip ([+-]) (0x[0-9a-f]+)\]", o) if m == "lea" else re.match(r"[re]di, (0x[0-9a-f]+)$", o) if m == "mov" else None
                if g:
                    return a + n + int(g.group(1) + g.group(2), 16) if m == "lea" else int(g.group(1), 16)
            p = [int(o, 16) for a, n, m, o in self.L[i:i + 25] if m == "push" and re.fullmatch(r"0x[0-9a-f]+", o)]
            if p and p[-1] in self.yer:
                return p[-1]
        return 0

    def _hedef(self, a, n, o):
        """Komuttaki bellek adresi (rip göreli veya mutlak)"""
        g = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", o)
        if g:
            return a + n + int(g.group(1) + g.group(2), 16)
        g = re.search(r"(?:^|[ \[])(0x[0-9a-f]{5,16})\b", o)
        return int(g.group(1), 16) if g else 0

    def _fonk(self, f, i, e):
        k, L = self.k, self.L
        yigin, reg = {}, {}
        itme = []
        while i < len(L):
            a, n, m, o = L[i]
            if e is not None and a >= e:
                break
            f.adet += 1
            f.son = a + n
            if m == "call":
                if o.startswith("0x"):
                    h = int(o, 16)
                    f.cagri.append(self.plt.get(h, h))
                else:
                    h = self._hedef(a, n, o)
                    ad = k.ithal.get(h)
                    if ad:
                        f.cagri.append(ad)
                    else:
                        f.dolayli += 1
                reg = {}
            elif m[0] == "j" and m != "jmp":
                f.jcc.append(a)
            elif m in ("cmp", "sub", "xor", "test"):
                p = o.split(", ")
                if m == "cmp" and re.fullmatch(r"-?0x[0-9a-f]+|-?\d+", p[-1]):
                    f.sabit.append((a, int(p[-1], 0), o))
                if m == "xor" and p[0] != p[-1]:
                    f.xor += 1
                    if re.fullmatch(r"-?0x[0-9a-f]+|\d+", p[-1]):
                        f.sabit.append((a, int(p[-1], 0), "xor " + o))
            elif m == "push" and re.fullmatch(r"0x[0-9a-f]+", o):
                itme.append(struct.pack("<I", int(o, 16) & 0xFFFFFFFF))
            if m != "call" and (m in ("lea", "mov", "push", "movabs", "movsd", "movdqa", "movaps", "movups", "movdqu", "movq")):
                h = self._hedef(a, n, o)
                b = k.bolumde(h) if h else None
                if b and not (b.calis and k.tur == "PE" and b.ad == ".text"):
                    y = k.yazi(h)
                    if len(y) >= 2:
                        f.yazi.append((a, h, y))
                    if m in ("movdqa", "movaps", "movups", "movdqu", "movq") and o.startswith("xmm"):
                        reg[o.split(",")[0]] = k.oku(h, 16 if m != "movq" else 8)
            if m in ("mov", "movabs"):
                g = re.fullmatch(r"(byte|word|dword|qword) ptr \[(\w+)(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (.+)", o)
                if g:
                    boy = {"byte": 1, "word": 2, "dword": 4, "qword": 8}[g.group(1)]
                    yr = int((g.group(3) or "+") + (g.group(4) or "0"), 0)
                    x = g.group(5)
                    if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", x):
                        yigin.setdefault(g.group(2), {})[yr] = (int(x, 0) & (1 << 8 * boy) - 1).to_bytes(boy, "little")
                    elif x in reg and isinstance(reg[x], int):
                        yigin.setdefault(g.group(2), {})[yr] = (reg[x] & (1 << 8 * boy) - 1).to_bytes(boy, "little")
                else:
                    g = re.fullmatch(r"(\w+), (-?(?:0x[0-9a-f]+|\d+))", o)
                    if g:
                        x = int(g.group(2), 0)
                        for s in _es(g.group(1)):
                            reg[s] = x
            elif m in ("movups", "movaps", "movdqa", "movdqu", "movq") and o.startswith(("xmmword", "qword")):
                g = re.fullmatch(r"(?:xmmword|qword) ptr \[(\w+)(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (xmm\d+)", o)
                if g and isinstance(reg.get(g.group(4)), bytes):
                    yigin.setdefault(g.group(1), {})[int((g.group(2) or "+") + (g.group(3) or "0"), 0)] = reg[g.group(4)]
            i += 1
        for r, d in yigin.items():
            for yr, v in _birlestir(d):
                if len(v) >= 4:
                    self.gomulu.append((f, v))
        if len(itme) >= 2:
            self.gomulu.append((f, b"".join(itme)))
            self.gomulu.append((f, b"".join(itme[::-1])))

    def _kitaplik_isaretle(self):
        """Yalnızca CRT fonksiyonlarının çağırdıkları da kitaplıktır"""
        if self.main in self.fonk:
            gor, y = set(), [self.main]
            while y:
                a = y.pop()
                if a in gor or a not in self.fonk:
                    continue
                gor.add(a)
                y += [h for h in self.fonk[a].cagri if isinstance(h, int)]
            self.ulasilan = gor
        else:
            self.ulasilan = set()

    def kullanici(self):
        """Yarışmacının yazdığı düşünülen fonksiyonlar: önce main ve ondan ulaşılanlar"""
        adli = [f for f in self.fonk.values() if not f.kitap and not f.ad.startswith("sub_") and f.ad != "giris"]
        kitap_adli = len(adli) > 400
        c = [f for f in self.fonk.values() if not f.kitap and f.ad != "giris" and (f.adres in self.ulasilan or not kitap_adli)]
        if getattr(self.k, 'statik', False) or len(self.fonk) > 400:           # kitaplık içinde: yalnızca main'in komşuları ve main'den ulaşılanlar
            y = sorted(self.fonk)
            i = y.index(self.main) if self.main in self.fonk else 0
            yakin = [self.fonk[a] for a in y[max(0, i - 25):i + 26]]
            c = [f for f in yakin if not f.kitap] + [f for f in c if f not in yakin and f.adres in self.ulasilan and not getattr(self.k, 'statik', False)][:200]
            return sorted(c, key=lambda f: (f.adres != self.main, abs(f.adres - self.main)))
        return sorted(c, key=lambda f: (f.adres != self.main, f.adres not in self.ulasilan, f.adres))

    def fonkta(self, a):
        import bisect
        if not hasattr(self, "_s"):
            self._s = sorted(self.fonk)
        i = bisect.bisect_right(self._s, a) - 1
        return self.fonk[self._s[i]] if i >= 0 else None


_ES = {}
for _a in "abcd":
    for _s in (f"r{_a}x", f"e{_a}x", f"{_a}x", f"{_a}l"):
        _ES[_s] = (f"r{_a}x", f"e{_a}x", f"{_a}x", f"{_a}l")
for _a in ("si", "di", "bp"):
    for _s in (f"r{_a}", f"e{_a}", _a, _a + "l"):
        _ES[_s] = (f"r{_a}", f"e{_a}", _a, _a + "l")
for _i in range(8, 16):
    for _s in (f"r{_i}", f"r{_i}d", f"r{_i}w", f"r{_i}b"):
        _ES[_s] = (f"r{_i}", f"r{_i}d", f"r{_i}w", f"r{_i}b")


def _es(r):
    return _ES.get(r, (r,))


def _birlestir(d):
    """{yer: baytlar} → bitişik parçalar"""
    c, bas, v = [], None, b""
    for y in sorted(d):
        if bas is not None and y <= bas + len(v):
            k = y - bas
            v = v[:k] + d[y] + v[k + len(d[y]):]
        else:
            if bas is not None:
                c.append((bas, v))
            bas, v = y, d[y]
    if bas is not None:
        c.append((bas, v))
    return c


def dizi_halleri(v):
    """Koda gömülü dizi: bayt, 16/32/64 bitlik sayı dizisi olarak"""
    yield "", v
    for n, ad in ((4, "32 bitlik sayılar"), (2, "16 bitlik sayılar"), (8, "64 bitlik sayılar")):
        if len(v) >= 4 * n:
            p = [v[i:i + n] for i in range(0, len(v) // n * n, n)]
            if sum(not any(x[1:]) for x in p) > len(p) * 0.9:
                yield ad, bytes(x[0] for x in p)
