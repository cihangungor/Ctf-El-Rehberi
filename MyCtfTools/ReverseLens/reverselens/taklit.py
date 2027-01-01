"""Programı bilgisayarda çalıştırmadan, sanal bir işlemcide (unicorn) taklit ederek yürütür. x86 ve x64, Linux ve Windows."""
import re
import struct
import time

from unicorn import UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_32, UC_MODE_64, UC_PROT_ALL, Uc, UcError
from unicorn import x86_const as X

from . import gocalis, kitaplik, msvccpp
from .sanal import Bitti, Sonuc

try:
    from unicorn.unicorn_const import UC_HOOK_TCG_OPCODE, UC_TCG_OP_FLAG_CMP, UC_TCG_OP_SUB
except ImportError:                                 # eski unicorn: karşılaştırma izleme yok
    UC_HOOK_TCG_OPCODE = None

YIGIN, YIGIN_BOY = 0x6E000000, 0x400000
OBEK, OBEK_BOY = 0x60000000, 0x4000000
SAHTE, SAHTE_BOY = 0x70000000, 0x100000             # dışarıdan alınan fonksiyonların yerine geçen adresler
ORTAM, ORTAM_BOY = 0x71000000, 0x100000             # TEB, PEB, argümanlar, dosya nesneleri
SON = SAHTE + SAHTE_BOY - 0x100                     # buraya dönünce program bitmiştir


def _yuvarla(a):
    return a + 0xFFF & ~0xFFF


class Taklit:
    def __init__(self, k):
        if k.mimari not in ("x86", "x64"):
            raise ValueError("bu işlemci türü taklit edilemiyor")
        self.k, self.x64, self.n = k, k.bit == 64, k.bit // 8
        self.win = k.tur == "PE"
        self.kayma = 0
        if k.tur == "ELF" and min((b.adres for b in k.yukle), default=0) < 0x1000:
            self.kayma = 0x400000
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_64 if self.x64 else UC_MODE_32)
        self.R = {a: getattr(X, f"UC_X86_REG_{b}") for a, b in zip(("a", "b", "c", "d", "si", "di", "sp", "bp", "ip"), ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RSP", "RBP", "RIP") if self.x64 else ("EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "ESP", "EBP", "EIP"))}
        self.ARG = ([X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9] if self.win else [X.UC_X86_REG_RDI, X.UC_X86_REG_RSI, X.UC_X86_REG_RDX, X.UC_X86_REG_RCX, X.UC_X86_REG_R8, X.UC_X86_REG_R9]) if self.x64 else []
        self.fonk, self.adlar = {}, {}              # sahte adres → (ad, işlev)
        self.sahte_son = SAHTE + 0x1000
        self.sahte_ic = set()
        self.sahte_kod = {}
        dolu = set()
        for b in k.yukle:
            a = b.adres + self.kayma & ~0xFFF
            e = _yuvarla(b.adres + self.kayma + max(b.boy, 1))
            if e - a > 1 << 28:
                raise ValueError("program çok büyük")
            for p in range(a, e, 0x1000):
                dolu.add(p)
        if any(OBEK <= p < ORTAM + ORTAM_BOY for p in dolu):
            raise ValueError("adresler çakışıyor")
        s = sorted(dolu)
        i = 0
        while i < len(s):
            j = i
            while j + 1 < len(s) and s[j + 1] == s[j] + 0x1000:
                j += 1
            uc.mem_map(s[i], s[j] - s[i] + 0x1000, UC_PROT_ALL)
            i = j + 1
        for b in k.yukle:
            if b.veri:
                uc.mem_write(b.adres + self.kayma, bytes(b.veri))
        for a, n in ((YIGIN, YIGIN_BOY), (OBEK, OBEK_BOY), (SAHTE, SAHTE_BOY), (ORTAM, ORTAM_BOY)):
            uc.mem_map(a, n, UC_PROT_ALL)
        self.tls = self._tls_oku(k)                     # iş parçacığı belleği (Nim, Rust, C++ thread_local): fs yazmacının hemen altında
        self.tls_boy = min(ORTAM - SAHTE - SAHTE_BOY, max(0x10000, len(self.tls) + 0x4FFF & ~0xFFF))
        uc.mem_map(ORTAM - self.tls_boy, self.tls_boy, UC_PROT_ALL)
        uc.mem_write(SAHTE, b"\xc3" * 0x100)
        uc.mem_write(SON, b"\xf4" * 16)
        self.veri_ad, self.this, self.secici_son = {}, False, ORTAM + 0x18000
        kitaplik.akis_kur(uc, self.x64)
        self._bagla()
        self._ortam()
        self.yazilan = [(b.adres + self.kayma, bytes(uc.mem_read(b.adres + self.kayma, b.boy))) for b in k.yukle if b.yaz]
        self.kod_ara = [(b.adres + self.kayma, b.adres + self.kayma + b.boy) for b in k.yukle if b.calis or b.ad == "LOAD" and b.calis]
        self.ortam_ilk = bytes(uc.mem_read(ORTAM, 0x20000))
        self.yama = {}
        self.obek_en = OBEK
        uc.hook_add(UC_HOOK_CODE, self._sahte, None, SAHTE, SAHTE + SAHTE_BOY)
        uc.hook_add(UC_HOOK_INTR, self._kesme)
        uc.hook_add(UC_HOOK_MEM_INVALID, self._hata)
        if self.x64:
            uc.hook_add(UC_HOOK_INSN, self._sistem, None, 1, 0, X.UC_X86_INS_SYSCALL)
        self.kip, self.kanca, self.cb, self.kesirli = None, [], [], {}
        self.bas_mesaj = b""
        self.go = gocalis.Go(self) if gocalis.go_mu(k) else None

    def _cmp_kancasi(self, a, e):
        """Karşılaştırma kancası. unicorn 2.0.x'in Python kısmı bir argümanı eksik geçirir: orada doğrudan C işlevi çağrılır"""
        import ctypes
        import unicorn.unicorn as uu
        t = getattr(uu, "UC_HOOK_TCG_OPCODE_CB", None)
        if t is None or len(getattr(t, "_argtypes_", ())) != 5:
            return self.uc.hook_add(UC_HOOK_TCG_OPCODE, self._cmp, None, a, e, UC_TCG_OP_SUB, UC_TCG_OP_FLAG_CMP)
        T = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        f = T(lambda _, ad, x, y, n, __: self._cmp(None, ad, x, y, n, None))
        self.cb.append(f)                               # çöp toplayıcı silmesin
        h = uu.uc_hook_h()
        d = uu._uc.uc_hook_add(self.uc._uch, ctypes.byref(h), UC_HOOK_TCG_OPCODE, ctypes.cast(f, ctypes.c_void_p), None, ctypes.c_uint64(a), ctypes.c_uint64(e), ctypes.c_int(UC_TCG_OP_SUB), ctypes.c_int(UC_TCG_OP_FLAG_CMP))
        if d:
            raise UcError(d)
        return h.value

    def _kip(self, kip):
        """İzleme kancaları: "hizli" yok, "blok" gidilen yerler, "izle" + karşılaştırmalar, "yaz" + belleğe yazılanlar"""
        if kip == self.kip:
            return
        uc = self.uc
        for h in self.kanca:
            uc.hook_del(h)
        self.kanca = []
        if kip != "hizli":
            for a, e in self.kod_ara if self.go else [(1, 0)]:
                self.kanca.append(uc.hook_add(UC_HOOK_BLOCK, self._blok, None, a, e))
        if kip in ("izle", "yaz") and UC_HOOK_TCG_OPCODE is not None:
            for a, e in self.kod_ara:
                self.kanca.append(self._cmp_kancasi(a, e))
        if kip == "yaz":
            self.kanca.append(uc.hook_add(UC_HOOK_MEM_WRITE, self._yaz))
        try:
            uc.ctl_flush_tb()
        except (AttributeError, UcError):
            pass
        self.kip = kip

    # ------------------------------------------------------------ kurulum
    def sahte(self, ad):
        """Bu ada karşılık gelen sahte fonksiyonun adresi"""
        if ad in self.adlar:
            return self.adlar[ad]
        a = self.sahte_son
        self.sahte_son += 16
        if self.sahte_son >= SON:
            return SAHTE + 0x800
        f, stdcall = kitaplik.bul(ad, self.win, self.x64)
        self.fonk[a] = (ad, f)
        self.adlar[ad] = a
        if isinstance(stdcall, bytes):                  # hazır makine kodu
            self.sahte_son = a + (len(stdcall) + 15 & ~15)
            self.uc.mem_write(a, stdcall)
            self.sahte_ic.update(range(a + 16, a + len(stdcall), 16))      # kodun içindeki 16'nın katı adresler giriş değildir
            return a
        self.uc.mem_write(a, b"\xc2" + struct.pack("<H", 4 * stdcall) if stdcall and not self.x64 else b"\xc3")
        return a

    def _bagla(self):
        k, uc, n, y = self.k, self.uc, self.n, self.kayma
        p = lambda x: (x & (1 << 8 * n) - 1).to_bytes(n, "little")
        if k.tur == "ELF":
            ifad = {}
            for q in k.sembol if k.statik else ():
                ifad.setdefault(q.adres, []).append(q.ad)
            for a, t, ad, de, ek, boy in k.duzelt:
                hedef = a + y
                try:
                    if t == 8:                          # RELATIVE
                        x = ek + y if ek is not None else int.from_bytes(uc.mem_read(hedef, n), "little") + y
                        uc.mem_write(hedef, p(x))
                    elif t == 5 and ad:                 # COPY: stdin, stdout, std::cout
                        self.veri_ad[ad] = hedef
                        uc.mem_write(hedef, kitaplik.akis_icerik(self.x64)[:boy or 8] if ad in kitaplik.AKIS else p(kitaplik.nesne(ad)))
                    elif t in (37, 42):                 # IRELATIVE: gerçek fonksiyonu seçen fonksiyon
                        x = ek if ek is not None else int.from_bytes(uc.mem_read(hedef, n), "little")
                        c = next((q for q in ifad.get(x, ()) if q in kitaplik.STATIK), None)
                        uc.mem_write(hedef, p(self.sahte(c) if c else self._secici(x + y)))
                    elif t in (1, 6, 7) and ad:
                        x = de + y + (ek or 0 if t == 1 else 0) if de else kitaplik.nesne_adres(ad) or self._isaretci(ad) or self.sahte(ad)
                        if t == 1 and ek is None and de:
                            x += int.from_bytes(uc.mem_read(hedef, n), "little")
                        uc.mem_write(hedef, p(x))
                except UcError:
                    pass
            if k.statik:
                for s in k.sembol:                      # statik derlenmiş: bilinen kütüphane fonksiyonlarını yakala
                    if s.tur == "fonk" and s.adres and (s.ad in kitaplik.STATIK or s.ad.lstrip("_") in kitaplik.STATIK and s.ad.startswith("_IO_")):
                        self._yerine(s.adres + y, s.ad.removeprefix("_IO_"))
        else:
            for a, ad in k.ithal.items():
                if ad.startswith("#"):
                    ad = kitaplik.sira_no(ad)
                uc.mem_write(a, p(kitaplik.nesne_adres(ad) or ad[:1] == "?" and msvccpp.nesne(self, ad) or self.sahte(ad)))
            for s in k.sembol:
                if s.tur == "fonk" and s.ad in ("__security_init_cookie", "___chkstk_ms", "__chkstk_ms"):
                    if "chkstk" not in s.ad:
                        self._yerine(s.adres, "_bos")
                elif s.tur == "fonk" and s.ad in kitaplik.STATIK_WIN and self.bellek(s.adres, 2) != b"\xff\x25":      # jmp [ithal tablosu] zaten sahteye gider
                    self._yerine(s.adres, s.ad)

    def _isaretci(self, ad):
        """stdout gibi değişkenlerin kendi adresi (içinde dosya nesnesinin adresi durur)"""
        if ad not in ("stdin", "stdout", "stderr", "environ", "__environ"):
            return 0
        a = ORTAM + 0x14000 + 16 * list(kitaplik.NESNE).index(ad)
        self.uc.mem_write(a, struct.pack("<Q", kitaplik.nesne(ad)))
        return a

    def _secici(self, x):
        """IFUNC: seçici fonksiyonu çağırıp döndürdüğü adrese atlayan küçük kod"""
        a = self.secici_son
        if self.x64:
            r = [b"\x57", b"\x56", b"\x52", b"\x51", b"\x41\x50", b"\x41\x51", b"\x41\x52"]
            g = [b"\x41\x5a", b"\x41\x59", b"\x41\x58", b"\x59", b"\x5a", b"\x5e", b"\x5f"]
            c = b"".join(r) + b"\x48\xb8" + struct.pack("<Q", x) + b"\xff\xd0" + b"".join(g) + b"\xff\xe0"
        else:
            c = b"\xb8" + struct.pack("<I", x) + b"\xff\xd0\xff\xe0"
        self.uc.mem_write(a, c)
        self.secici_son += 48
        return a

    def _yerine(self, a, ad):
        """Programın içindeki fonksiyonu sahte olana yönlendir (jmp)"""
        h = self.sahte(ad)
        self.uc.mem_write(a, b"\xe9" + struct.pack("<i", h - a - 5) if abs(h - a) < 1 << 31 else b"\x48\xb8" + struct.pack("<Q", h) + b"\xff\xe0")

    @staticmethod
    def _tls_oku(k):
        """ELF PT_TLS bölümünün ilk hâli, hizalanmış boyda"""
        v = bytes(k.v)
        if v[:4] != b"\x7fELF" or len(v) < 64:
            return b""
        try:
            if v[4] == 2:
                o, (n, e) = struct.unpack_from("<Q", v, 32)[0], struct.unpack_from("<HH", v, 54)[::-1]
                for i in range(min(n, 64)):
                    t, _, f, _, _, fb, mb, h = struct.unpack_from("<IIQQQQQQ", v, o + i * e)
                    if t == 7:
                        break
                else:
                    return b""
            else:
                o, (n, e) = struct.unpack_from("<I", v, 28)[0], struct.unpack_from("<HH", v, 42)[::-1]
                for i in range(min(n, 64)):
                    t, f, _, _, fb, mb, _, h = struct.unpack_from("<IIIIIIII", v, o + i * e)
                    if t == 7:
                        break
                else:
                    return b""
        except struct.error:
            return b""
        if not 0 < mb < 0xE0000 or fb > mb:
            return b""
        h = max(1, h)
        return v[f:f + fb].ljust(mb, b"\0").ljust(-(-mb // h) * h, b"\0")

    def _ortam(self):
        """TLS, TEB, PEB, dosya nesneleri"""
        uc, o = self.uc, ORTAM
        q = "<Q" if self.x64 else "<I"
        if self.win:
            teb, peb = o + 0x1000, o + 0x3000
            if self.x64:
                uc.mem_write(teb + 0x08, struct.pack("<QQ", YIGIN + YIGIN_BOY, YIGIN))
                uc.mem_write(teb + 0x30, struct.pack(q, teb))
                uc.mem_write(teb + 0x40, struct.pack("<QQ", 1000, 1004))
                uc.mem_write(teb + 0x58, struct.pack(q, o + 0x4000))
                uc.mem_write(teb + 0x60, struct.pack(q, peb))
                uc.mem_write(peb + 0x10, struct.pack(q, self.k.taban))
                uc.mem_write(peb + 0x18, struct.pack(q, o + 0x5000))
                uc.reg_write(X.UC_X86_REG_GS_BASE, teb)
            else:
                uc.mem_write(teb, struct.pack("<III", 0xFFFFFFFF, YIGIN + YIGIN_BOY, YIGIN))
                uc.mem_write(teb + 0x18, struct.pack(q, teb))
                uc.mem_write(teb + 0x20, struct.pack("<II", 1000, 1004))
                uc.mem_write(teb + 0x2C, struct.pack(q, o + 0x4000))
                uc.mem_write(teb + 0x30, struct.pack(q, peb))
                uc.mem_write(peb + 8, struct.pack(q, self.k.taban))
                uc.mem_write(peb + 0xC, struct.pack(q, o + 0x5000))
                self._gdt(fs=teb)
            for i in range(64):                         # TLS dizinleri
                uc.mem_write(o + 0x4000 + i * self.n, struct.pack(q, o + 0x6000))
            for a in (0x5010, 0x5020, 0x5030) if self.x64 else (0x500C, 0x5014, 0x501C):    # boş modül listeleri
                uc.mem_write(o + a, struct.pack(q, o + a) * 2)
        else:
            tls = o + 0x2000
            uc.mem_write(tls, struct.pack(q, tls))
            uc.mem_write(tls + (0x28 if self.x64 else 0x14), struct.pack(q, 0x00C0FFEE1122AA00 & (1 << 8 * self.n) - 1))
            if self.x64:
                uc.mem_write(tls + 0x10, struct.pack(q, tls))
                uc.reg_write(X.UC_X86_REG_FS_BASE, tls)
            else:
                uc.mem_write(tls + 8, struct.pack(q, tls))
                self._gdt(gs=tls)

    def _gdt(self, fs=0, gs=0):
        """32 bitte FS/GS taban adresi için tanımlayıcı tablosu"""
        uc, g = self.uc, ORTAM + 0xF000

        def t(taban, sinir, er, bay):
            return struct.pack("<Q", sinir & 0xFFFF | (taban & 0xFFFFFF) << 16 | er << 40 | (sinir >> 16 & 15) << 48 | bay << 52 | (taban >> 24 & 0xFF) << 56)
        for i, d in enumerate((b"\0" * 8, t(0, 0xFFFFF, 0x9B, 0xC), t(0, 0xFFFFF, 0x93, 0xC), t(fs, 0xFFFFF, 0x93, 0xC), t(gs, 0xFFFFF, 0x93, 0xC))):
            uc.mem_write(g + 8 * i, d)
        uc.reg_write(X.UC_X86_REG_GDTR, (0, g, 5 * 8 - 1, 0))
        for r, i in ((X.UC_X86_REG_CS, 1), (X.UC_X86_REG_DS, 2), (X.UC_X86_REG_ES, 2), (X.UC_X86_REG_SS, 2), (X.UC_X86_REG_FS, 3), (X.UC_X86_REG_GS, 4)):
            uc.reg_write(r, i << 3)

    # ------------------------------------------------------------ bellek ve yazmaç
    def r(self, ad):
        return self.uc.reg_read(self.R[ad])

    def w(self, ad, x):
        self.uc.reg_write(self.R[ad], x & (1 << 8 * self.n) - 1)

    def bellek(self, a, n):
        try:
            return bytes(self.uc.mem_read(a, n))
        except (UcError, OverflowError, ValueError):
            return b""

    def koy(self, a, b):
        try:
            self.uc.mem_write(a, bytes(b))
            return True
        except (UcError, OverflowError, ValueError):
            return False

    def say(self, a, n=None, isaret=False):
        return int.from_bytes(self.bellek(a, n or self.n), "little", signed=isaret)

    def koy_say(self, a, x, n=None):
        n = n or self.n
        self.koy(a, (int(x) & (1 << 8 * n) - 1).to_bytes(n, "little"))

    def cyazi(self, a, en=65536):
        """C yazısı"""
        c = b""
        while len(c) < en:
            d = self.bellek(a + len(c), min(256, 0x1000 - (a + len(c) & 0xFFF)))
            if not d:
                break
            k = d.find(b"\0")
            if k >= 0:
                return c + d[:k]
            c += d
        return c

    def gyazi(self, a, en=65536):
        """Geniş (UTF-16 / UTF-32) yazı → utf-8"""
        b = 2 if self.win else 4
        c = b""
        while len(c) < en * b:
            d = self.bellek(a + len(c), b)
            if not d or not any(d):
                break
            c += d
        return c.decode("utf-16-le" if b == 2 else "utf-32-le", "replace").encode("utf-8", "replace")

    def arg(self, i):
        if i < len(self.ARG):
            return self.uc.reg_read(self.ARG[i])
        sp = self.r("sp")
        if self.this:                                   # thiscall: this ECX'te
            if i == 0:
                return self.r("c")
            i -= 1
        if self.x64:
            return self.say(sp + 8 + (32 if self.win else 0) + 8 * (i - len(self.ARG)))
        return self.say(sp + 4 + 4 * i)

    def ayir(self, n):
        n = max(16, min(int(n), OBEK_BOY)) + 31 & ~15
        a = self.obek + 16
        if a + n > OBEK + OBEK_BOY:
            return 0
        self.uc.mem_write(a - 8, struct.pack("<Q", n))
        self.obek = a + n
        self.obek_en = max(self.obek_en, self.obek)
        return a

    def yazdir(self, b):
        if len(self.s.cikti) < 2_000_000:
            self.s.cikti += b
        else:
            raise Bitti("çok fazla çıktı")

    # ------------------------------------------------------------ kancalar
    def _dur(self, neden):
        self.s.neden = neden
        self.uc.emu_stop()

    def _sahte(self, uc, a, n, _):
        if a == SON:
            self._dur("bitti")
            return
        ad, f = self.fonk.get(a, ("?", None))
        if f is None and a not in self.fonk:
            if a & 15 == 0 and a not in self.sahte_ic or a < SAHTE + 0x1000:
                self._dur("bilinmeyen adres")
            return
        s = self.s
        self.cagri_say += 1
        if self.cagri_say > 200_000 or self.cagri_say % 256 == 0 and time.time() > self.bitis:
            self._dur("süre")
            return
        if len(s.cagri) < 5000:
            s.cagri.append((ad, self.say(self.r("sp"))))
        try:
            x = f(self) if f else kitaplik.bilinmeyen(self, ad)
        except Bitti as h:
            self._dur(str(h))
            return
        except (UcError, OverflowError, struct.error, IndexError, ValueError, ZeroDivisionError, TypeError, MemoryError, RecursionError):
            x = 0
        if x is not None:
            self.w("a", x)

    def cagir(self, f, *arg, don=None):
        """Sahte fonksiyondan programın bir fonksiyonuna atla; o bitince 'don' adresine döner"""
        sp = self.r("sp")
        don = don if don is not None else self.say(sp)
        if self.x64:
            sp = (sp + 8 & ~15) - 0x40
            for i, x in enumerate(arg[:len(self.ARG)]):
                self.uc.reg_write(self.ARG[i], x)
            sp -= 8
            self.koy_say(sp, don)
        else:
            sp = (sp + 4 & ~15) - 0x40
            for i, x in enumerate(arg):
                self.koy_say(sp + 4 * i, x)
            sp -= 4
            self.koy_say(sp, don)
        self.w("sp", sp)
        self.w("ip", f)

    def zincir(self, l_):
        """Fonksiyonları sırayla çağıran küçük kod üretir, oraya atlar"""
        if not l_:
            return 0
        a = self.zincir_son
        c = b""
        for f in l_[:200]:
            c += (b"\x48\x83\xec\x28\x48\xb8" + struct.pack("<Q", f) + b"\xff\xd0\x48\x83\xc4\x28") if self.x64 else b"\xb8" + struct.pack("<I", f) + b"\xff\xd0"
        c += (b"\x48" if self.x64 else b"") + b"\x31\xc0" + b"\xc3"
        self.koy(a, c)
        self.zincir_son += len(c) + 15 & ~15
        self.w("ip", a)
        return None

    def _blok(self, uc, a, n, _):
        s = self.s
        if self.go or a < OBEK or a >= ORTAM + ORTAM_BOY or OBEK <= a < SAHTE:
            s.blok.add(a - self.kayma)
        s.adim += 1
        if s.adim >= self.sinir:
            self._dur("adım sınırı")
        elif s.adim & 0x3FF == 0 and time.time() > self.bitis:
            self._dur("süre")

    def _cmp(self, uc, a, x, y, n, _):
        if len(self.s.cmp) < 200_000:
            self.s.cmp.append((a - self.kayma, x & (1 << n) - 1, y & (1 << n) - 1, n))

    def _yaz(self, uc, tur, a, n, x, _):
        """Aynı komutun art arda yazdığı baytlar: döngüyle üretilen yazılar"""
        x &= 255 if n == 1 else (1 << 8 * n) - 1
        if n in (4, 8) and x > 0x20202020 and self.yaz_say < 400_000:   # 4-8 karakterlik parçalar (push ile yığılan yazı)
            b = x.to_bytes(n, "little")
            if all(32 <= c < 127 for c in b.rstrip(b"\0")):
                self.obek4.setdefault(self.r("ip"), []).append(b)
                self.yaz_say += 1
        if x > 255 or self.yaz_say > 400_000:
            return
        self.yaz_say += 1
        p = self.r("ip")
        z = self.dizi.get(p)
        if z is not None:
            f = a - z[0]
            if f and (z[1] == f or not z[1] and abs(f) in (1, n, 4, 8)):
                z[0], z[1] = a, f
                z[2].append(x)
                return
            if len(z[2]) >= 3 and len(self.uretilen) < 5000:
                self.uretilen[bytes(z[2] if z[1] > 0 else z[2][::-1])] = p - self.kayma
        self.dizi[p] = [a, 0, bytearray((x,))]

    def _hata(self, uc, tur, a, n, x, _):
        if self.go and self.go.eksik(a, n):
            return True
        self.s.neden = f"geçersiz adres 0x{a:x}"
        self.s.yer = self.r("ip") - self.kayma
        return False

    def _kesme(self, uc, no, _):
        if no == 0x80 and not self.x64:
            r = self.r
            self.w("a", self._syscall({1: 60, 3: 0, 4: 1, 5: 2, 6: 3, 13: 201, 26: 101, 45: 12, 90: 9, 192: 9, 252: 60, 122: 63}.get(r("a"), -1), r("b"), r("c"), r("d")))
        elif no == 3 and self.tuzak:
            self.cagir(self.tuzak, 5, don=self.r("ip"))
        elif no in (3, 1):
            pass                                    # int3: hata ayıklayıcı yokmuş gibi geç
        else:
            self._dur(f"işlemci hatası {no}")

    def _sistem(self, uc, _):
        r = self.uc.reg_read
        try:
            self.w("a", self._syscall(self.r("a"), self.r("di"), self.r("si"), self.r("d"), r(X.UC_X86_REG_R10)))
        except Bitti as h:
            self._dur(str(h))

    def _syscall(self, no, a, b, c, d=0):
        s = self.s
        if self.go:
            x = self.go.cagri(no, a, b, c, d)
            if x is not None:
                return x
        if no == 1 or no == 20:
            if no == 1 and a in (1, 2):
                v = self.bellek(b, min(c, 1 << 20))
                self.yazdir_g(v)
                return len(v)
            return c
        if no == 0 and a & 0xFFFFFFFF > 2:
            return -9
        if no == 0:
            v = self.oku_girdi(min(c, 65536))
            self.koy(b, v)
            return len(v)
        if no in (60, 231):
            self._dur("bitti")
            return 0
        if no == 101:
            s.olay.append(("hata ayıklayıcı kontrolü", "ptrace"))
            if a == 0:                                  # PTRACE_TRACEME: gerçek çekirdekte yalnızca ilki başarılıdır
                self.kutu["traceme"] = self.kutu.get("traceme", 0) + 1
                return 0 if self.kutu["traceme"] == 1 else -1
            return 0
        if no == 12:                                # brk
            if a > self.obek:
                self.obek = min(a, OBEK + OBEK_BOY)
                self.obek_en = max(self.obek_en, self.obek)
            return self.obek
        if no == 9:
            if not 0 < b < OBEK_BOY // 2:
                return -12
            return self.ayir(b + 0x1000) + 0xFFF & ~0xFFF
        if no == 158:
            if a == 0x1002:
                self.uc.reg_write(X.UC_X86_REG_FS_BASE, b)
            return 0
        if no == 63:
            for i, x in enumerate((b"Linux", b"kali", b"6.1.0", b"#1", b"x86_64")):
                self.koy(a + 65 * i, x + b"\0")
            return 0
        if no == 201:
            return int(time.time())
        if no in (2, 257):
            s.olay.append(("dosya açma", self.cyazi(b if no == 257 else a, 300).decode("utf-8", "replace")))
            return -2
        if no == 59:
            s.olay.append(("komut çalıştırma", self.cyazi(a, 300).decode("utf-8", "replace")))
            return -1
        return 0

    def yazdir_g(self, v):
        try:
            self.yazdir(v)
        except Bitti as h:
            self._dur(str(h))

    # ------------------------------------------------------------ girdi
    def oku_girdi(self, n):
        """stdin'den en çok n bayt, satır sonuna kadar (read gibi)"""
        self.okuma += 1
        if self.okuma > 400:
            raise Bitti("girdi bekliyor")
        if self.gk >= len(self.girdi):
            self.bos_okuma += 1
            if self.bos_okuma > 6:
                raise Bitti("girdi bekliyor")
            k = self.girdi.rstrip(b"\n").rfind(b"\n") + 1       # aynı satırı yeniden ver
            self.girdi += self.girdi[k:]
        if not self.girdi:
            return b""
        e = self.girdi.find(b"\n", self.gk)
        e = e + 1 if e >= 0 else len(self.girdi)
        v = self.girdi[self.gk:min(e, self.gk + n)]
        self.gk += len(v)
        self.s.okunan += len(v)
        return v

    # ------------------------------------------------------------ yürütme
    def sifirla(self):
        uc = self.uc
        for a, v in self.yazilan:
            uc.mem_write(a, v)
        for a, v in self.yama.items():
            uc.mem_write(a, v)
        self.yama = {}
        uc.mem_write(YIGIN + YIGIN_BOY - 0x40000, b"\0" * 0x40000)
        if self.obek_en > OBEK:
            uc.mem_write(OBEK, b"\0" * (self.obek_en - OBEK))
        uc.mem_write(ORTAM, self.ortam_ilk)
        uc.mem_write(ORTAM - self.tls_boy, b"\0" * self.tls_boy)
        if self.tls and len(self.tls) <= self.tls_boy:
            uc.mem_write(ORTAM + 0x2000 - len(self.tls), self.tls)
        self.obek = self.obek_en = OBEK
        self.zincir_son = ORTAM + 0x80000
        self.tuzak, self.cagri_say, self.okuma, self.bos_okuma, self.gk = 0, 0, 0, 0, 0
        self.this = False
        try:
            uc.ctl_remove_cache(ORTAM + 0x80000, ORTAM + 0xC0000)
        except (AttributeError, UcError):
            pass
        self.kutu = {}                              # kitaplık fonksiyonlarının belleği (rand, strtok, dosyalar)

    def calis(self, girdi=b"", arg=None, sure=3.0, sinir=3_000_000, yama=None, basla=None, basla_arg=(), izle=False, kip=None):
        """Bir kez yürütür. girdi: klavyeden yazılan; arg: komut satırı; yama: {adres: baytlar}; basla: bu fonksiyondan başla"""
        self.sifirla()
        self.s = s = Sonuc()
        self._kip(kip or ("izle" if izle else "blok"))
        self.girdi, self.dizi, self.uretilen, self.yaz_say, self.obek4 = bytes(girdi), {}, {}, 0, {}
        self.sinir, self.bitis = sinir, time.time() + sure
        uc = self.uc
        deger = {a: v for a, v in (yama or {}).items() if isinstance(v, tuple)}
        yama = {a: v for a, v in (yama or {}).items() if not isinstance(v, tuple)}
        self._deger_kur(deger)
        for a, v in yama.items():
            a += self.kayma
            self.yama[a] = self.bellek(a, len(v))
            uc.mem_write(a, v)
        if yama:
            for a in yama:
                try:
                    uc.ctl_remove_cache(a + self.kayma & ~0xFFF, (a + self.kayma & ~0xFFF) + 0x2000)
                except (AttributeError, UcError):
                    pass
        self.args = [b"./challenge" if not self.win else b"C:\\challenge.exe"] + [x if isinstance(x, bytes) else x.encode() for x in (arg or [])]
        o = ORTAM + 0x40000
        self.arg_yer = []
        for x in self.args:
            uc.mem_write(o, x + b"\0")
            self.arg_yer.append(o)
            o += len(x) + 16 & ~15
        self.argv = o
        uc.mem_write(o, b"".join(struct.pack("<Q" if self.x64 else "<I", x) for x in self.arg_yer) + b"\0" * 64)
        self.envp = o + self.n * (len(self.arg_yer) + 1)
        if self.win:
            kitaplik.veri_nesneleri(self)
        for ad in ("a", "b", "c", "d", "si", "di", "bp"):
            self.w(ad, 0)
        if self.x64:
            for i in range(8, 16):
                uc.reg_write(getattr(X, f"UC_X86_REG_R{i}"), 0)
        sp = YIGIN + YIGIN_BOY - 0x2000
        uc.reg_write(X.UC_X86_REG_EFLAGS, 0x202)
        uc.reg_write(X.UC_X86_REG_MXCSR, 0x1F80)
        if basla is None:
            bas = self.k.giris + self.kayma
            if not self.win:                            # Linux: yığında argc, argv
                v = [len(self.args)] + self.arg_yer + [0, 0, 6, 4096, 0, 0]
                uc.mem_write(sp, b"".join(struct.pack("<Q" if self.x64 else "<I", x) for x in v))
            else:
                sp -= 8 if self.x64 else 0
                self.koy_say(sp, SON)
                if not self.x64:
                    self.w("b", ORTAM + 0x3000)
        else:
            bas = basla + self.kayma
            sp -= 0x100
            if self.x64:
                for r, x in zip(self.ARG, basla_arg):
                    uc.reg_write(r, x)
                sp -= 8
            else:
                for i, x in enumerate(basla_arg):
                    self.koy_say(sp + 4 * i, x)
                sp -= 4
            self.koy_say(sp, SON)
        self.w("sp", sp)
        if self.go:
            if not self.go.hazirla(tuple(self.args), self.k.giris + self.kayma, YIGIN + YIGIN_BOY - 0x2000, self.bitis):
                s.neden = s.neden or "Go çalışma ortamı başlatılamadı"
                return s
            self._kip(kip or ("izle" if izle else "blok"))
            bas = self.go.ana if basla is None else self.go.cagir(basla + self.kayma, basla_arg, SON)
            s.neden, s.cikti = "", s.cikti[:0]
            self.bitis = time.time() + sure
        t0 = time.time()
        try:
            while True:
                try:
                    if self.go:
                        self.go.yurut(bas, 0xFFFFFFF0, self.bitis)
                        break
                    uc.emu_start(bas, 0xFFFFFFF0, timeout=int(sure * (1.5e6 if self.kip != "hizli" else 1e6)))
                    break
                except UcError as h:                    # program ud2 (geçersiz komut) hatasını kendisi yakalayıp atlıyor
                    bas = self.r("ip")
                    if "ud2" not in self.kutu or bytes(self.bellek(bas, 2)) != b"\x0f\x0b" or time.time() - t0 > sure:
                        raise h
                    uc.mem_write(bas, b"\x90\x90")      # sonraki yürütmelerde durmasın
                    try:
                        uc.ctl_remove_cache(bas, bas + 2)
                    except (AttributeError, UcError):
                        pass
                    bas += 2
            if not s.neden:
                s.neden = "süre"
        except UcError as h:
            s.neden = s.neden or f"durdu ({h})"
            s.yer = s.yer or self.r("ip") - self.kayma
        for p, z in self.dizi.items():
            if len(z[2]) >= 3:
                self.uretilen[bytes(z[2] if z[1] >= 0 else z[2][::-1])] = p - self.kayma
        for p, z in self.obek4.items():
            if 2 <= len(z) <= 500:
                for y in (z, z[::-1]):
                    self.uretilen.setdefault(b"".join(y).replace(b"\0", b""), p - self.kayma)
                    self.uretilen.setdefault(b"".join(x[::-1] for x in y).replace(b"\0", b""), p - self.kayma)
        if self.go and basla is not None and s.neden == "bitti":
            y = self.go.donen()
            if y:
                self.uretilen.setdefault(y, basla)
        s.uretilen, s.sure = self.uretilen, time.time() - t0
        return s

    def _deger_kur(self, deger):
        """Cheat Engine gibi: {karşılaştırma adresi: (sabit, yeni değer)} — değişkeni bellekte de değiştir"""
        for h in getattr(self, "deger_kanca", ()):
            self.uc.hook_del(h)
        self.deger_kanca = []
        if self.kip != "hizli":
            self.deger_kanca = [self.uc.hook_add(UC_HOOK_CODE, self._kesir, None, a, a) for a in self.kesirli]
        if not deger:
            return
        from collections import deque
        from capstone import x86 as C
        cs, son = self._cs(), deque(maxlen=12)

        def oku(uc, tur, a, n, x, _):
            son.append((a, n))

        def kesir_yaz(k, d, c, v):
            b, t = (4, "<f") if k.mnemonic.endswith("ss") else (8, "<d")
            x = [struct.unpack(t, (q[1] & (1 << 8 * b) - 1).to_bytes(b, "little"))[0] for q in d]
            j = 0 if x[1] == c else 1 if x[0] == c else None
            if j is None:
                return
            eski, yeni = struct.pack(t, x[j]), struct.pack(t, v)
            if k.operands[j].type == C.X86_OP_MEM:
                self.koy(d[j][0], yeni)
                return
            self.uc.reg_write(k.operands[j].reg, d[j][1] >> 8 * b << 8 * b | int.from_bytes(yeni, "little"))
            es = [(eski, yeni)]                         # tam sayıdan veya diğer kesirli türden çevrilmiş olabilir
            for f in ("<i", "<f", "<d"):
                try:
                    if struct.unpack(f, struct.pack(f, int(x[j]) if f == "<i" else x[j]))[0] == x[j]:
                        es.append((struct.pack(f, int(x[j]) if f == "<i" else x[j]), struct.pack(f, int(v) if f == "<i" else v)))
                except (struct.error, OverflowError, ValueError):
                    pass
            for q, n in list(son)[::-1]:
                for e, y in es:
                    if n == len(e) and self.bellek(q, n) == e:
                        self.koy(q, y)
                        return

        def yap(uc, a, n, _):
            c, v = deger[a - self.kayma]
            k = next(cs.disasm(self.bellek(a, 15), a, 1), None)
            if k is None or len(k.operands) != 2:
                return
            op = k.operands
            al = lambda o: self._islenen(k, o)
            d = [al(o) for o in op]
            if None in d or c is None and "comis" in k.mnemonic:
                return
            if c is None:
                c, v = d[1][1], d[1][1] + v
            if "comis" in k.mnemonic:
                kesir_yaz(k, d, c, v)
                return
            m = (1 << 8 * op[0].size) - 1
            j = 0 if d[1][1] & m == c & m else 1 if d[0][1] & m == c & m else None
            if j is None or op[j].type == C.X86_OP_IMM:
                return
            b, eski = op[j].size, d[j][1]
            yeni = (v & m).to_bytes(b, "little")
            if op[j].type == C.X86_OP_MEM:
                self.koy(d[j][0], yeni)
                return
            self.uc.reg_write(op[j].reg, v & m)
            for q, _ in list(son)[::-1]:                # yazmaca bellekten gelmişse orayı da değiştir
                if int.from_bytes(self.bellek(q, b), "little") == eski & m:
                    self.koy(q, yeni)
                    break
        self.deger_kanca += [self.uc.hook_add(UC_HOOK_MEM_READ, oku)]
        self.deger_kanca += [self.uc.hook_add(UC_HOOK_CODE, yap, None, a + self.kayma, a + self.kayma) for a in deger]
        try:
            self.uc.ctl_flush_tb()
        except (AttributeError, UcError):
            pass

    def _cs(self):
        import capstone
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if self.x64 else capstone.CS_MODE_32)
        cs.detail = True
        return cs

    def kesir_bul(self, fonk):
        """Kesirli sayı karşılaştıran komutlar (comisd, ucomiss): bunlar izlenirken ayrıca kaydedilir"""
        cs = self._cs()
        for a, son in fonk:
            for k in cs.disasm(self.bellek(a + self.kayma, min(son - a + 16, 20_000)), a + self.kayma):
                if "comis" in k.mnemonic and len(self.kesirli) < 200:
                    self.kesirli[k.address] = k

    def _kesir(self, uc, a, n, _):
        k = self.kesirli[a]
        d = [self._islenen(k, o) for o in k.operands]
        b, t = (4, "<f") if k.mnemonic.endswith("ss") else (8, "<d")
        if None not in d and len(self.s.kesir) < 20_000:
            self.s.kesir.append((a - self.kayma, *(struct.unpack(t, (q[1] & (1 << 8 * b) - 1).to_bytes(b, "little"))[0] for q in d)))

    def _islenen(self, k, o):
        """İşlenenin (adresi, değeri)"""
        from capstone import x86 as C
        if o.type == C.X86_OP_IMM:
            return 0, o.imm
        if o.type == C.X86_OP_REG:
            return 0, self.uc.reg_read(o.reg)
        if o.type != C.X86_OP_MEM:
            return None
        q = o.mem
        a = q.disp + (k.address + k.size if q.base == C.X86_REG_RIP else self.uc.reg_read(q.base) if q.base else 0) + (self.uc.reg_read(q.index) * q.scale if q.index else 0)
        a &= (1 << 8 * self.n) - 1
        return a, self.say(a, o.size)

    def kalan_bellek(self):
        """Yürütmeden sonra programın yazabildiği bellek: [(ad, adres, içerik)]"""
        c = [("programın verisi", a, bytes(self.uc.mem_read(a, len(v)))) for a, v in self.yazilan]
        c.append(("yığın", YIGIN + YIGIN_BOY - 0x40000, bytes(self.uc.mem_read(YIGIN + YIGIN_BOY - 0x40000, 0x40000))))
        if self.obek_en > OBEK:
            c.append(("öbek", OBEK, bytes(self.uc.mem_read(OBEK, min(self.obek_en - OBEK, 8 << 20)))))
        return c


def _re(x):
    return re.compile(x)
