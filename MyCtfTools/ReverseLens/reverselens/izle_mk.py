"""Makine kodunda işlem çizgesi: x86/x64 komutları yürürken yazmaç ve bellekteki izlenen değerlerin
gölgesi tutulur. C, C++ ve Assembly kaynakları böyle izlenir."""
import functools
import re

import capstone
from capstone import x86 as C
from unicorn import UC_HOOK_CODE, UcError
from unicorn import x86_const as X

from . import taklit

from .cizge import AKTIF, ZORLA, Dg, _r, tablo, zorla_mi
from .izle_py import _p

G = {}                                              # yazmaç adı → (tam yazmaç no, kaydırma, boy)
for _i, (_q, _d, _w, _b, _h) in enumerate((("rax", "eax", "ax", "al", "ah"), ("rcx", "ecx", "cx", "cl", "ch"), ("rdx", "edx", "dx", "dl", "dh"), ("rbx", "ebx", "bx", "bl", "bh"), ("rsp", "esp", "sp", "spl", None), ("rbp", "ebp", "bp", "bpl", None), ("rsi", "esi", "si", "sil", None), ("rdi", "edi", "di", "dil", None))):
    for _a, _n in ((_q, 8), (_d, 4), (_w, 2), (_b, 1)):
        G[_a] = (_i, 0, _n)
    if _h:
        G[_h] = (_i, 8, 1)
for _i in range(8, 16):
    for _a, _n in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
        G[f"r{_i}{_a}"] = (_i, 0, _n)
UCR = [X.UC_X86_REG_RAX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_RBX, X.UC_X86_REG_RSP, X.UC_X86_REG_RBP, X.UC_X86_REG_RSI, X.UC_X86_REG_RDI] + [getattr(X, f"UC_X86_REG_R{i}") for i in range(8, 16)]
UCR32 = [X.UC_X86_REG_EAX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX, X.UC_X86_REG_EBX, X.UC_X86_REG_ESP, X.UC_X86_REG_EBP, X.UC_X86_REG_ESI, X.UC_X86_REG_EDI]
KOPYA = {"memcpy": 2, "memmove": 2, "__memcpy_chk": 2, "__memmove_chk": 2, "strcpy": 0, "stpcpy": 0, "__strcpy_chk": 0, "strncpy": 2, "__strncpy_chk": 2, "strcat": -1, "__strcat_chk": -1, "bcopy": 2}
MAKS = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: (1 << 64) - 1, 16: (1 << 128) - 1}
IKI = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b, "xor": lambda a, b: a ^ b, "or": lambda a, b: a | b, "and": lambda a, b: a & b}
SIFIR = {"add", "sub", "xor", "or", "and", "neg", "inc", "dec", "shl", "shr", "sar"}
SSE = {"movaps", "movups", "movdqa", "movdqu", "movapd", "movupd", "movq", "movd", "lddqu", "movntdq", "movntps", "vmovdqa", "vmovdqu", "vmovq", "vmovd", "vmovaps", "vmovups"}


def isr(x, n):
    """n baytlık değeri işaretli oku"""
    b = 8 * n
    return (x + (1 << b - 1) & (1 << b) - 1) - (1 << b - 1)


class Golge:
    def __init__(self, t):
        self.t, self.uc, self.x64 = t, t.uc, t.x64
        self.R = [None] * 16
        self.xm = {}
        self.B = {}                                 # adres → (düğüm, kaçıncı baytı)
        self.boy = {}                               # düğüm → yazıldığı boy
        self.bek, self.kars, self.son_yaz = None, None, None
        if getattr(t, "golge_md", None) is None:        # komut çözümü bütün yürütmelerde ortak
            t.golge_md, t.golge_kod = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if t.x64 else capstone.CS_MODE_32), {}
            t.golge_md.detail = True
            t.golge_md.reg_name = functools.lru_cache(None)(t.golge_md.reg_name)
        self.md, self.kod = t.golge_md, t.golge_kod
        self.on, self.say = {}, 0
        self.p, self.r = _p[0][0] if _p[0] else (b"", [])
        n = len(self.p)
        self.parca = {self.p[i:i + b]: i for b in (4, 8) for i in range(n - b + 1)} if n else {}
        for u in t.k.yukle:                         # programın verisinde duran yazı
            v = t.bellek(u.adres + t.kayma, len(u.veri))
            self.ara(v, u.adres + t.kayma)
        for a in t.arg_yer:
            self.ara(t.bellek(a, 512), a)

    def ara(self, v, a):
        """Bellek parçasında aranan girdi duruyorsa kaynak olarak işaretle"""
        if not self.p:
            return
        i = v.find(self.p)
        while i >= 0:
            for j, d in enumerate(self.r):
                self.B[a + i + j] = (d, 0)
                self.boy[d.n] = 1
            i = v.find(self.p, i + len(self.p))

    # ---- yazmaç
    def deger(self, no):
        return self.uc.reg_read(UCR[no] if self.x64 else UCR32[no])

    def yo(self, ad):
        """Yazmacı oku → Dg veya düz sayı"""
        g = G.get(ad)
        if g is None:
            return 0
        no, k, n = g
        x = self.R[no]
        if x is None:
            return self.deger(no) >> k & MAKS[n]
        if n == 8 or n == 4 and not self.x64:
            return x
        if k:
            x = x >> k
        return x if self.boy.get(getattr(x, "n", None), 8) <= n and not k else x & MAKS[n]

    def yy(self, ad, x):
        g = G.get(ad)
        if g is None:
            return
        no, k, n = g
        if n >= 4 or n == 8:
            self.R[no] = x if isinstance(x, Dg) else None
            if isinstance(x, Dg):
                self.boy.setdefault(x.n, n)
        else:
            e = self.R[no]
            if not isinstance(x, Dg) and e is None:
                return
            e = e if e is not None else self.deger(no)
            y = e & ((1 << 64) - 1 ^ MAKS[n] << k) | (x << k if k else x)
            self.R[no] = y if isinstance(y, Dg) else None
        self.bek = no

    # ---- bellek
    def adres(self, o):
        m = o.mem
        a, izli = m.disp, None
        for r, k in ((m.base, 1), (m.index, m.scale)):
            if r:
                ad = self.md.reg_name(r)
                if ad in ("rip", "eip"):
                    a += self.ip
                    continue
                g = G.get(ad)
                if g is None:
                    continue
                v = self.deger(g[0]) & MAKS[g[2]]
                a += v * k
                if self.R[g[0]] is not None:
                    izli = (self.yo(ad), k, v)
        if m.segment and self.md.reg_name(m.segment) in ("fs", "gs"):
            return None, None
        return a & (MAKS[8] if self.x64 else MAKS[4]), izli

    def bo(self, a, n, izli=None):
        """Bellekten n bayt"""
        B = self.B
        p = [B.get(a + i) for i in range(n)]
        if not any(p):
            v = int.from_bytes(self.t.bellek(a, n), "little")
            if izli is not None:                    # tablo[izlenen]
                x, k, d = izli
                tab = {}
                x0 = x & 255 if int(x) > 255 else x
                t0 = a - (int(x0)) * k
                h = self.t.bellek(t0, 255 * k + n)
                if len(h) != 255 * k + n:
                    return v
                for i in range(256):
                    tab[i] = int.from_bytes(h[i * k:i * k + n], "little")
                if int(x) > 255:
                    return v
                y = tablo(tab, x0, v)
                if isinstance(y, Dg):
                    self.boy[y.n] = n
                return y
            return v
        d, k = p[0] or (None, 0)
        if d is not None and all(q is not None and q[0].n == d.n and q[1] == i for i, q in enumerate(p)):
            b = self.boy.get(d.n, 8)
            return d if b <= n else d & MAKS.get(n, (1 << 8 * n) - 1)
        y = 0
        h = self.t.bellek(a, n)
        for i, q in enumerate(p):
            z = h[i] if q is None else q[0] if q[1] == 0 and self.boy.get(q[0].n) == 1 else (q[0] >> 8 * q[1]) & 255
            y = y | (z << 8 * i if i else z) if i else z
        if isinstance(y, Dg):
            self.boy.setdefault(y.n, n)
        return y

    def by(self, a, n, x):
        B = self.B
        if isinstance(x, Dg):
            for i in range(n):
                B[a + i] = (x, i)
            return
        v = int(x) & (1 << 8 * n) - 1
        i = -1
        if self.p:                                  # yazı parça parça sabit olarak yazılıyor
            h = v.to_bytes(n, "little")
            i = self.parca.get(h, -1) if n in (4, 8) else -1
            if i < 0:
                q = B.get(a - 1)
                j = next((j for j, d in enumerate(self.r) if q and q[0].n == d.n), -1)
                if 0 <= j and h.rstrip(b"\0") and self.p[j + 1:j + 1 + n] == h.rstrip(b"\0"):
                    i = j + 1
            if i < 0 and n >= 4:                    # sonu sıfırla dolu ya da örtüşen parça
                z = h.rstrip(b"\0")
                if len(z) >= 3 and self.p.endswith(z):
                    i = len(self.p) - len(z)
        for j in range(n):
            if i >= 0 and i + j < len(self.r) and h[j]:
                B[a + j] = (self.r[i + j], 0)
                self.boy[self.r[i + j].n] = 1
            else:
                B.pop(a + j, None)

    # ---- işlenenler
    def oku(self, o):
        if o.type == C.X86_OP_REG:
            ad = self.md.reg_name(o.reg)
            if ad.startswith("xmm"):
                return self.xmm(ad, o.size)
            return self.yo(ad)
        if o.type == C.X86_OP_IMM:
            return o.imm & MAKS.get(o.size, MAKS[8])
        a, izli = self.adres(o)
        return self.bo(a, o.size, izli) if a is not None else 0

    def yaz(self, o, x):
        self.son_yaz = x
        if o.type == C.X86_OP_REG:
            self.yy(self.md.reg_name(o.reg), x)
        elif o.type == C.X86_OP_MEM:
            a, _ = self.adres(o)
            if a is not None:
                self.by(a, o.size, x)

    def xmm(self, ad, n):
        b = self.xm.get(ad)
        return b

    # ---- komut
    def komut(self, uc, a, n, _):
        if self.bek is not None:                    # önceki komutun sonucu tutuyor mu?
            x = self.R[self.bek]
            if x is not None and int(x) & (MAKS[8] if self.x64 else MAKS[4]) != self.deger(self.bek):
                self.R[self.bek] = None
            self.bek = None
        i = self.on.get(a)
        if i is None:
            try:
                v = bytes(uc.mem_read(a, n))
            except UcError:
                v = b""
            i = self.kod.get((a, v))
            if i is None:
                i = next(self.md.disasm(v, a, 1), 0) if v else 0
            if i and not isinstance(i, tuple):
                i = (i, i.mnemonic.split()[-1], i.mnemonic.startswith("rep"), list(i.operands), [self.md.reg_name(r) for r in i.regs_access()[1]], bool(i.eflags & C.X86_EFLAGS_MODIFY_ZF) and i.id not in (C.X86_INS_CMP, C.X86_INS_TEST))
            self.on[a] = self.kod[a, v] = i
        if not i:
            return
        k, ad, rep, op, yz, zf = i
        self.ip, self.ad = a + n, ad
        self.say += 1
        try:
            f = getattr(self, "k_" + ad, None)
            if f:
                f(op, rep, k)
            elif ad in IKI:
                self.k_iki(ad, op)
            elif ad in SSE:
                self.k_sse(op)
            else:
                self.k_bilinmeyen(op, yz)
        except (UcError, KeyError, IndexError, ValueError, OverflowError):
            self.k_bilinmeyen(op, yz)
        if zf:                                      # cmp yerine or / xor / sub sonucuna bakan atlamalar
            x = self.son_yaz if ad in SIFIR else None
            self.kars = (x, 0) if isinstance(x, Dg) else None
        self.son_yaz = None

    def k_bilinmeyen(self, op, yz):
        for r in yz:
            if r in G:
                self.R[G[r][0]] = None
            elif r.startswith("xmm"):
                self.xm.pop(r, None)
        if op and op[0].type == C.X86_OP_MEM and op[0].access & 2:
            a, _ = self.adres(op[0])
            if a is not None:
                for i in range(op[0].size):
                    self.B.pop(a + i, None)

    def k_iki(self, ad, op):
        if len(op) != 2 or op[0].type == C.X86_OP_REG and self.md.reg_name(op[0].reg) not in G:
            return
        n = op[0].size
        if ad == "xor" and op[0].type == op[1].type == C.X86_OP_REG and op[0].reg == op[1].reg:
            return self.yaz(op[0], 0)
        x, y = self.oku(op[0]), self.oku(op[1])
        if not isinstance(x, Dg) and not isinstance(y, Dg):
            return self.yaz(op[0], self._duz(op[0]))
        z = IKI[ad](x, y)
        self.yaz(op[0], z & MAKS[n] if ad in ("add", "sub") else z)

    def _duz(self, o):
        """İzlenmeyen sonuç: gölgeyi temizlemek yeter"""
        return -1 if o.type == C.X86_OP_MEM else 0

    def k_mov(self, op, *_):
        if op[0].type == C.X86_OP_REG and self.md.reg_name(op[0].reg) not in G or op[1].type == C.X86_OP_REG and self.md.reg_name(op[1].reg) not in G:
            return
        x = self.oku(op[1])
        if not isinstance(x, Dg) and op[0].type == C.X86_OP_REG and self.p and op[1].type == C.X86_OP_IMM and op[0].size in (4, 8):
            v = (op[1].imm & MAKS[op[0].size]).to_bytes(op[0].size, "little")
            i = self.parca.get(v, -1)
            z = v.rstrip(b"\0")
            if i < 0 and len(z) >= 3 and self.p.endswith(z):
                i = len(self.p) - len(z)
            if i >= 0:                              # yazı sabiti yazmaca yükleniyor
                y = 0
                for j in range(len(z)):
                    y = y | self.r[i + j] << 8 * j
                x = y
        self.yaz(op[0], x)
    k_movabs = k_mov

    def k_movzx(self, op, *_):
        self.yaz(op[0], self.oku(op[1]))

    def k_movsx(self, op, *_):
        x = self.oku(op[1])
        self.yaz(op[0], isr(x, op[1].size) & MAKS[op[0].size] if isinstance(x, Dg) else 0)
    k_movsxd = k_movsx

    def k_lea(self, op, *_):
        m, n = op[1].mem, op[0].size
        y, iz = m.disp, False
        for r, k in ((m.base, 1), (m.index, m.scale)):
            if r:
                ad = self.md.reg_name(r)
                v = self.ip if ad in ("rip", "eip") else self.yo(ad)
                iz |= isinstance(v, Dg)
                y = v * k + y if k != 1 else v + y
        self.yaz(op[0], y & MAKS[n] if iz else 0)

    def _kay(self, op, f):
        x = self.oku(op[0])
        y = self.oku(op[1]) if len(op) > 1 else 1
        n = op[0].size
        c = int(y) & (63 if n == 8 else 31)
        if not isinstance(x, Dg):
            return self.yaz(op[0], self._duz(op[0]))
        self.yaz(op[0], f(x, c, n) if c else x)

    def k_shl(self, op, *_):
        self._kay(op, lambda x, c, n: x << c & MAKS[n])
    k_sal = k_shl

    def k_shr(self, op, *_):
        self._kay(op, lambda x, c, n: x >> c)

    def k_sar(self, op, *_):
        self._kay(op, lambda x, c, n: isr(x, n) >> c & MAKS[n])

    def k_rol(self, op, *_):
        self._kay(op, lambda x, c, n: (x << c % (8 * n) | x >> 8 * n - c % (8 * n)) & MAKS[n] if c % (8 * n) else x)

    def k_ror(self, op, *_):
        self._kay(op, lambda x, c, n: (x >> c % (8 * n) | x << 8 * n - c % (8 * n)) & MAKS[n] if c % (8 * n) else x)

    def k_not(self, op, *_):
        x = self.oku(op[0])
        self.yaz(op[0], x ^ MAKS[op[0].size] if isinstance(x, Dg) else self._duz(op[0]))

    def k_neg(self, op, *_):
        x = self.oku(op[0])
        self.yaz(op[0], 0 - x & MAKS[op[0].size] if isinstance(x, Dg) else self._duz(op[0]))

    def k_inc(self, op, *_):
        x = self.oku(op[0])
        self.yaz(op[0], x + 1 & MAKS[op[0].size] if isinstance(x, Dg) else self._duz(op[0]))

    def k_dec(self, op, *_):
        x = self.oku(op[0])
        self.yaz(op[0], x - 1 & MAKS[op[0].size] if isinstance(x, Dg) else self._duz(op[0]))

    def k_bswap(self, op, *_):
        x, n = self.oku(op[0]), op[0].size
        y = 0
        if isinstance(x, Dg):
            for i in range(n):
                y = y | (x >> 8 * i & 255) << 8 * (n - 1 - i)
        self.yaz(op[0], y)

    def k_xchg(self, op, *_):
        x, y = self.oku(op[0]), self.oku(op[1])
        a = self.adres(op[0])[0] if op[0].type == C.X86_OP_MEM else None
        self.yaz(op[1], x)
        if a is not None:
            self.by(a, op[0].size, y)
        else:
            self.yaz(op[0], y)
        self.bek = None

    def _cift(self, n):
        return {1: ("al", "ah"), 2: ("ax", "dx"), 4: ("eax", "edx"), 8: ("rax", "rdx")}[n]

    def k_imul(self, op, *_):
        n = op[0].size
        if len(op) == 1:
            return self.k_mul(op, isaretli=True)
        x, y = (self.oku(op[1]), self.oku(op[2])) if len(op) == 3 else (self.oku(op[0]), self.oku(op[1]))
        if len(op) == 3:
            y = isr(y, op[2].size) if op[2].type == C.X86_OP_IMM else y
        iz = isinstance(x, Dg) or isinstance(y, Dg)
        self.yaz(op[0], x * y & MAKS[n] if iz else 0)

    def k_mul(self, op, *_, isaretli=False):
        n = op[0].size
        a, d = self._cift(n)
        x, y = self.yo(a), self.oku(op[0])
        if not isinstance(x, Dg) and not isinstance(y, Dg):
            self.yy(a, 0)
            self.yy(d, 0)
            return
        z = isr(x, n) * isr(y, n) if isaretli else x * y
        self.yy(a, z & MAKS[n])
        self.yy(d, z >> 8 * n & MAKS[n])

    def k_div(self, op, *_, isaretli=False):
        n = op[0].size
        a, d = self._cift(n)
        y = self.oku(op[0])
        lo, hi = self.yo(a), self.yo(d)
        if not any(isinstance(z, Dg) for z in (lo, hi, y)) or not int(y):
            self.yy(a, 0)
            self.yy(d, 0)
            return
        if isaretli:
            x = isr(lo, n)
            y = isr(y, n)
            q = abs(x) // abs(y) * (1 if (int(x) < 0) == (int(y) < 0) else -1)
            r = x % y if int(x) >= 0 and int(y) > 0 else x - q * y
        else:
            x = hi << 8 * n | lo if int(hi) or isinstance(hi, Dg) else lo
            q, r = x // y, x % y
        self.yy(a, q & MAKS[n])
        self.yy(d, r & MAKS[n])

    def k_idiv(self, op, *_):
        self.k_div(op, isaretli=True)

    def k_cdq(self, *_):
        x = self.yo("eax")
        self.yy("edx", isr(x, 4) >> 31 & MAKS[4] if isinstance(x, Dg) else 0)
        self.bek = None

    def k_cqo(self, *_):
        x = self.yo("rax")
        self.yy("rdx", isr(x, 8) >> 63 & MAKS[8] if isinstance(x, Dg) else 0)
        self.bek = None

    def k_cdqe(self, *_):
        x = self.yo("eax")
        self.yy("rax", isr(x, 4) & MAKS[8] if isinstance(x, Dg) else 0)

    def k_cwde(self, *_):
        x = self.yo("ax")
        self.yy("eax", isr(x, 2) & MAKS[4] if isinstance(x, Dg) else 0)

    def k_cbw(self, *_):
        x = self.yo("al")
        self.yy("ax", isr(x, 1) & MAKS[2] if isinstance(x, Dg) else 0)

    def k_push(self, op, *_):
        n = 8 if self.x64 else 4
        self.by(self.deger(4) - n, n, self.oku(op[0]))

    def k_pop(self, op, *_):
        self.yaz(op[0], self.bo(self.deger(4), 8 if self.x64 else 4))

    def k_leave(self, *_):
        self.R[5] = None

    def k_call(self, *_):
        n = 8 if self.x64 else 4
        for i in range(n):
            self.B.pop(self.deger(4) - n + i, None)

    def _hic(self, *_):
        pass
    def _onalt(self, o):
        """16 baytın değerleri: düğüm veya sayı"""
        if o.type == C.X86_OP_MEM:
            a, _ = self.adres(o)
            h, p = self.t.bellek(a, 16), [self.B.get(a + i) for i in range(16)]
        else:
            ad = self.md.reg_name(o.reg)
            h = self.uc.reg_read(getattr(X, "UC_X86_REG_" + ad.upper())).to_bytes(16, "little")
            p = (list(self.xm.get(ad, ())) + [None] * 16)[:16]
        return [h[i] if q is None else q[0] if q[1] == 0 and self.boy.get(q[0].n) == 1 else q[0] >> 8 * q[1] & 255 for i, q in enumerate(p)]

    def k_pcmpeqb(self, op, *_, boy=1):
        """Eşitlik karşılaştırması zorlanıyorsa izlenen baytlar tutmuş sayılır"""
        a, b = self._onalt(op[0]), self._onalt(op[1])
        ad = self.md.reg_name(op[0].reg)
        self.xm.pop(ad, None)
        c = [(x, y) for x, y in zip(a, b) if isinstance(x, Dg) or isinstance(y, Dg)]
        if not c or not ZORLA[0] or all(int(y) == 0 and self.op_src(x) for x, y in c):
            return
        AKTIF[0].kiyas += [(_r(x), _r(y)) for x, y in c]
        z = b""
        for i in range(0, 16, boy):
            z += (b"\xff" if all(isinstance(x, Dg) or isinstance(y, Dg) or x == y for x, y in zip(a[i:i + boy], b[i:i + boy])) else b"\0") * boy
        self.uc.reg_write(getattr(X, "UC_X86_REG_" + ad.upper()), int.from_bytes(z, "little"))
        self._git(self.ip)

    def op_src(self, x):
        return isinstance(x, Dg) and AKTIF[0].op[x.n] == "src"

    def k_pcmpeqw(self, op, *_):
        self.k_pcmpeqb(op, boy=2)

    def k_pcmpeqd(self, op, *_):
        self.k_pcmpeqb(op, boy=4)

    def k_psrldq(self, op, *_):
        n = min(op[1].imm & 255, 16)
        self._xyaz(self.md.reg_name(op[0].reg), self._onalt(op[0])[n:] + [0] * n)

    def k_pslldq(self, op, *_):
        n = min(op[1].imm & 255, 16)
        self._xyaz(self.md.reg_name(op[0].reg), [0] * n + self._onalt(op[0])[:16 - n])

    def k_pshufd(self, op, *_):
        v, m = self._onalt(op[1]), op[2].imm
        self._xyaz(self.md.reg_name(op[0].reg), [v[4 * (m >> 2 * i & 3) + j] for i in range(4) for j in range(4)])

    def k_punpckhqdq(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), self._onalt(op[0])[8:] + self._onalt(op[1])[8:])

    def k_punpcklqdq(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), self._onalt(op[0])[:8] + self._onalt(op[1])[:8])

    def k_movhlps(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), self._onalt(op[1])[8:] + self._onalt(op[0])[8:])

    def k_pand(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), [x & y for x, y in zip(self._onalt(op[0]), self._onalt(op[1]))])
    k_andps = k_pand

    def k_pxor(self, op, *_):
        a, b = self._onalt(op[0]), self._onalt(op[1])
        ad = self.md.reg_name(op[0].reg)
        z = [0 if op[1].type == C.X86_OP_REG and op[1].reg == op[0].reg else x ^ y for x, y in zip(a, b)]
        self._xyaz(ad, z)
    k_xorps = k_pxor

    def k_por(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), [x | y for x, y in zip(self._onalt(op[0]), self._onalt(op[1]))])
    k_orps = k_por

    def k_paddb(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), [x + y & 255 for x, y in zip(self._onalt(op[0]), self._onalt(op[1]))])

    def k_psubb(self, op, *_):
        self._xyaz(self.md.reg_name(op[0].reg), [x - y & 255 for x, y in zip(self._onalt(op[0]), self._onalt(op[1]))])

    def _xyaz(self, ad, z):
        for x in z:
            if isinstance(x, Dg):
                self.boy[x.n] = 1
        if any(isinstance(x, Dg) for x in z):
            self.xm[ad] = [(x, 0) if isinstance(x, Dg) else None for x in z]
        else:
            self.xm.pop(ad, None)

    def k_ptest(self, op, *_):
        x = [y for y in self._onalt(op[0]) if isinstance(y, Dg)] if op[0].reg == op[1].reg else []
        self.kars = [(y, 0) for y in x] or None

    def k_cmp(self, op, *_):
        x, y = self.oku(op[0]), self.oku(op[1])
        self.kars = (x, y) if isinstance(x, Dg) or isinstance(y, Dg) else None

    def k_test(self, op, *_):
        x, y = self.oku(op[0]), self.oku(op[1])
        z = x if op[0].type == op[1].type == C.X86_OP_REG and op[0].reg == op[1].reg else x & y
        self.kars = (z, 0) if isinstance(z, Dg) else None

    def _esit(self, *_):
        """cmp + je/jne/sete/cmove: karşılaştırma tutmuş say, kısıtı yaz → True"""
        if self.kars is None or not ZORLA[0]:
            return False
        k = AKTIF[0]
        if isinstance(self.kars, list):
            k.kiyas += [(_r(x), _r(y)) for x, y in self.kars]
            return True
        a, b = map(_r, self.kars)
        if zorla_mi(k, a, b):
            k.kiyas.append((a, b))
            return True
        return False

    def _git(self, a):
        """Komutu atla, a adresinden sürdür"""
        self.uc.reg_write(X.UC_X86_REG_RIP if self.x64 else X.UC_X86_REG_EIP, a)

    def k_je(self, op, *_):
        if self._esit():
            self._git(op[0].imm)

    def k_jne(self, op, *_):
        if self._esit():
            self._git(self.ip)

    def _yazmac(self, o, x):
        no, k, n = G[self.md.reg_name(o.reg)]
        v = self.deger(no)
        v = x & MAKS[n] if n >= 4 else v & ~(MAKS[n] << k) | (x & MAKS[n]) << k
        self.uc.reg_write(UCR[no] if self.x64 else UCR32[no], v)

    def k_sete(self, op, *_):
        y = self._esit()
        self.k_bilinmeyen(op, [self.md.reg_name(op[0].reg)] if op[0].type == C.X86_OP_REG else [])
        if y:
            v = int(self.ad == "sete")
            if op[0].type == C.X86_OP_REG:
                self._yazmac(op[0], v)
            else:
                self.uc.mem_write(self.adres(op[0])[0], bytes([v]))
            self._git(self.ip)
    k_setne = k_sete

    def k_cmove(self, op, *_):
        e = bool(self.uc.reg_read(X.UC_X86_REG_EFLAGS) & 0x40)
        if self._esit():
            e = True
            if self.ad == "cmove":
                self._yazmac(op[0], int(self.oku(op[1])))
            self._git(self.ip)
        if e == (self.ad == "cmove"):
            self.yaz(op[0], self.oku(op[1]))
    k_cmovne = k_cmove
    k_ret = k_jmp = k_nop = k_endbr64 = k_endbr32 = _hic

    # ---- dizi komutları
    def _dizi(self, n, rep, oku, yaz):
        a = 1                                       # rep: kanca her yinelemede yeniden çağrılır
        si, di = self.deger(6), self.deger(7)
        if rep and not self.deger(1):
            return
        if yaz and oku:
            p = [self.B.get(si + i) for i in range(a * n)]
            for i, q in enumerate(p):
                if q is None:
                    self.B.pop(di + i, None)
                else:
                    self.B[di + i] = q
        elif yaz:
            x = self.yo({1: "al", 2: "ax", 4: "eax", 8: "rax"}[n])
            for i in range(a):
                self.by(di + i * n, n, x)
        else:
            self.yy({1: "al", 2: "ax", 4: "eax", 8: "rax"}[n], self.bo(si, n))

    def k_movsb(self, op, rep, k):
        self._dizi(1, rep, True, True)

    def k_movsw(self, op, rep, k):
        self._dizi(2, rep, True, True)

    def k_movsd(self, op, rep, k):
        if op and op[0].size == 4 and all(o.type == C.X86_OP_MEM for o in op):
            self._dizi(4, rep, True, True)

    def k_movsq(self, op, rep, k):
        self._dizi(8, rep, True, True)

    def k_stosb(self, op, rep, k):
        self._dizi(1, rep, False, True)

    def k_stosd(self, op, rep, k):
        self._dizi(4, rep, False, True)

    def k_stosq(self, op, rep, k):
        self._dizi(8, rep, False, True)

    def k_lodsb(self, op, rep, k):
        self._dizi(1, False, True, False)

    def k_lodsd(self, op, rep, k):
        self._dizi(4, False, True, False)

    # ---- SSE taşıma: 16 baytın gölgesi
    def k_sse(self, op):
        a, b = op[0], op[1]
        ad = lambda o: self.md.reg_name(o.reg)
        n = min(a.size, b.size)
        if b.type == C.X86_OP_MEM:
            y, _ = self.adres(b)
            p = [self.B.get(y + i) for i in range(b.size)] if y is not None else []
        elif ad(b).startswith("xmm"):
            p = list(self.xm.get(ad(b), ()))
        else:
            x = self.yo(ad(b))
            p = [(x, i) for i in range(b.size)] if isinstance(x, Dg) else []
        p = (p + [None] * 16)[:n]
        if a.type == C.X86_OP_MEM:
            y, _ = self.adres(a)
            for i in range(a.size):
                q = p[i] if i < len(p) else None
                if q is None:
                    self.B.pop(y + i, None)
                else:
                    self.B[y + i] = q
        elif ad(a).startswith("xmm"):
            if any(p):
                self.xm[ad(a)] = p
            else:
                self.xm.pop(ad(a), None)
        else:
            y = 0
            if any(p):
                h = self.uc.reg_read(getattr(X, "UC_X86_REG_" + ad(b).upper())).to_bytes(16, "little") if b.type == C.X86_OP_REG and ad(b).startswith("xmm") else b"\0" * 16
                for i, q in enumerate(p):
                    y = y | (h[i] if q is None else q[0] >> 8 * q[1] & 255) << 8 * i
            self.yy(ad(a), y)

    # ---- kitaplık çağrıları
    def once(self, t, ad):
        self.arg = [t.arg(i) for i in range(4)]
        self.s0 = self.R[7 if self.x64 and not t.win else 1] if self.x64 else (self.bo(self.deger(4) + 4, 4) if any((self.deger(4) + 4 + i) in self.B for i in range(4)) else None)
        for a in self.arg[:3]:
            if a > 0x10000 and a not in self.B:
                self.ara(t.bellek(a, 256), a)
        self.uz = len(t.cyazi(self.arg[1], 4096)) if ad in ("strcpy", "stpcpy", "strcat", "__strcpy_chk", "__strcat_chk") else 0
        self.hed = self.arg[0] + (len(t.cyazi(self.arg[0], 4096)) if "strcat" in ad else 0)
        self.src = [self.B.get(self.arg[1] + i) for i in range(min(self.uz or (self.arg[2] if ad in KOPYA else 0), 65536))]

    def sonra(self, t, ad):
        g = [0, 1, 2, 6, 7, 8, 9, 10, 11] if self.x64 else [0, 1, 2]
        for i in g:
            self.R[i] = None
        self.xm.clear()
        self.bek = None
        if ZORLA[0] and ad in ("strcmp", "strncmp", "memcmp", "bcmp", "strcoll", "lstrcmpA", "__memcmp_sse2") and len(self.arg) > 2:
            a, b = self.arg[0], self.arg[1]
            if ad in ("memcmp", "bcmp"):
                n = self.arg[2]
            else:
                x, y = len(t.cyazi(a, 4096)), len(t.cyazi(b, 4096))
                n = min(self.arg[2], x + 1, y + 1) if ad == "strncmp" else x if x == y else 0
                n = 0 if ad == "strncmp" and x != y and n > min(x, y) else n
            p = [(self.B.get(a + i), self.B.get(b + i)) for i in range(min(n, 4096))]
            if any(x or y for x, y in p):
                u, w = t.bellek(a, n), t.bellek(b, n)
                if all(x or y or u[i] == w[i] for i, (x, y) in enumerate(p)):
                    al = lambda x, h: h if x is None else x[0] if x[1] == 0 and self.boy.get(x[0].n) == 1 else x[0] >> 8 * x[1] & 255
                    AKTIF[0].kiyas += [(_r(al(x, u[i])), _r(al(y, w[i]))) for i, (x, y) in enumerate(p) if x or y]
                    t.w("a", 0)
        if ad in KOPYA:
            for i, q in enumerate(self.src):
                if q is None:
                    self.B.pop(self.hed + i, None)
                else:
                    self.B[self.hed + i] = q
            return
        if ad in ("toupper", "tolower") and isinstance(self.s0, Dg):
            f = (lambda c: c - 32 if 97 <= c < 123 else c) if ad == "toupper" else (lambda c: c + 32 if 65 <= c < 91 else c)
            y = tablo({i: f(i) for i in range(256)}, self.s0, self.deger(0) & 255) if int(self.s0) < 256 else None
            self.R[0] = y if isinstance(y, Dg) else None
        elif ad == "memset":
            for i in range(min(self.arg[2], 65536)):
                self.B.pop(self.arg[0] + i, None)
        elif ad in ("ungetc", "putc", "fputc", "putchar", "_ungetc_nolock"):
            self.R[0] = self.s0 if isinstance(self.s0, Dg) else None
            self.bek = 0
        elif ad in ("getc", "fgetc", "getchar", "_IO_getc", "_fgetchar", "_getc_nolock", "_fgetc_nolock", "getc_unlocked", "getchar_unlocked"):
            i = t.girdi.find(self.p) if self.p else -1
            j = t.gk - len(t.kutu.get("artik", b"")) - 1 - i
            if 0 <= i and 0 <= j < len(self.p) and self.deger(0) & 255 == self.p[j]:
                self.R[0] = self.r[j]
                self.boy.setdefault(self.r[j].n, 1)
        elif re.search(r"scanf|gets|read|getline|sprintf|strdup|fread|recv|^JNI_Get", ad):
            for a in [*self.arg, self.deger(0)] + ([t.arg(i) for i in range(4, 7)] if "scanf" in ad else []):
                if a > 0x10000:
                    self.ara(t.bellek(a, 512), a)
                    if ad == "getline":
                        self.ara(t.bellek(t.say(a), 512), t.say(a))


_calis, _sahte = taklit.Taklit.calis, taklit.Taklit._sahte


def _bosalt(uc):
    try:
        uc.ctl_flush_tb()                           # önbellekteki kod da kancadan geçsin
    except (AttributeError, UcError):
        pass


def calis(self, *a, **k):
    self.golge = None
    if AKTIF[0] is None:
        return _calis(self, *a, **k)
    k["kip"] = "hizli"
    self.golge_kanca = []

    def ilk(uc, a_, n, _):
        if self.golge is None:
            self.golge = Golge(self)
        self.golge.komut(uc, a_, n, _)
    self.golge_ilk = ilk
    if k.get("yama") or a[1:2] != ([],) and (a[1:2] or k.get("arg")):      # yazı baştan belleğinde: ilk komuttan izle
        for x, y in self.kod_ara:
            self.golge_kanca.append(self.uc.hook_add(UC_HOOK_CODE, ilk, begin=x, end=y))
        _bosalt(self.uc)
    try:
        return _calis(self, *a, **k)
    finally:
        for z in self.golge_kanca:
            self.uc.hook_del(z)
        self.golge = self.golge_ilk = None
        _bosalt(self.uc)


def sahte(self, uc, a, n, _):
    if getattr(self, "golge_ilk", None) is None:
        return _sahte(self, uc, a, n, _)
    ad = str(self.fonk.get(a, ("?", None))[0])
    g = self.golge
    if g is None:
        if self.gk == 0 and not re.search(r"scanf|get|read|recv|^JNI_Get", ad):      # girdi okunana kadar komut komut izlemeye gerek yok
            return _sahte(self, uc, a, n, _)
        g = self.golge = Golge(self)
    try:
        g.once(self, ad)
    except (UcError, ValueError, OverflowError):
        g.arg, g.src, g.hed, g.s0 = [], [], 0, None
    _sahte(self, uc, a, n, _)
    try:
        g.sonra(self, ad)
    except (UcError, ValueError, OverflowError, IndexError):
        pass
    if not self.golge_kanca and (g.B or any(x is not None for x in g.R)):
        for x, y in self.kod_ara:
            self.golge_kanca.append(self.uc.hook_add(UC_HOOK_CODE, self.golge_ilk, begin=x, end=y))
        _bosalt(self.uc)


taklit.Taklit.calis, taklit.Taklit._sahte = calis, sahte
