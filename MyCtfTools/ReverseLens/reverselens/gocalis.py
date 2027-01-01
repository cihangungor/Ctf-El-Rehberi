"""Go programlarını sanal işlemcide yürütmek için küçük bir Linux çekirdeği.

Go'nun kendi çalışma ortamı (bellek yönetimi, goroutine zamanlayıcısı) programın içindedir ve tek iş parçacığıyla da çalışır.
Burada yalnızca onun istediği sistem çağrıları taklit edilir. main.main'e gelindiğinde belleğin görüntüsü saklanır:
sonraki her deneme oradan başlar, hazırlık yeniden yapılmaz.
"""
import bisect
import re
import struct
import time

from unicorn import UC_HOOK_CODE, UC_PROT_ALL, UcError
from unicorn import x86_const as X

STD = {"runtime", "internal", "sync", "syscall", "os", "io", "fmt", "strconv", "unicode", "strings", "bytes", "errors", "reflect", "math", "sort", "slices", "time", "bufio", "crypto", "encoding", "hash", "path", "iter", "unique", "weak", "maps", "cmp", "context", "log",
       "net", "regexp", "text", "html", "image", "mime", "vendor", "container", "compress", "archive", "database", "debug", "embed", "expvar", "flag", "go", "plugin", "testing", "type", "gogo", "callRet", "gosave_systemstack_switch", "setg_gcc", "aeshashbody", "memeqbody", "cmpbody",
       "indexbytebody", "countbody", "indexbody", "debugCall32", "_rt0_amd64", "_rt0_amd64_linux", "golang", "_cgo", "cgo", "structs", "index", "sha256", "addVW", "mulAddVWW"}
ARG = (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDI, X.UC_X86_REG_RSI, X.UC_X86_REG_R8, X.UC_X86_REG_R9, X.UC_X86_REG_R10, X.UC_X86_REG_R11)
DILIM = 1 << 16


def go_mu(k):
    return k.tur == "ELF" and k.mimari == "x64" and k.statik and any(s.ad == "main.main" for s in k.sembol) and any(s.ad == "runtime.rt0_go" or s.ad.startswith("runtime.rt0_go") for s in k.sembol)


def kullanici(ad):
    """Programcının yazdığı fonksiyon mu (Go'nun kendi kitaplığı değil)?"""
    if ad.startswith(("main.", "main_")):
        return True
    b = re.split(r"[./:\[(]", ad, maxsplit=1)[0]
    return bool(b) and b not in STD and "." in ad and not ad.startswith(("golang.org/x/", "go.", "go:", "type:", "_"))


class Go:
    def __init__(self, t):
        self.t, self.k = t, t.k
        y = t.kayma
        self.fonk = {}
        for s in t.k.sembol:
            if s.tur == "fonk" and s.adres:
                self.fonk.setdefault(s.ad, (s.adres + y, s.boy))
        self.ana = self.fonk["main.main"][0]
        k = sorted((a, a + (n or 64)) for ad, (a, n) in self.fonk.items() if kullanici(ad))
        self.bas, self.son = [a for a, _ in k], [e for _, e in k]
        kod = []
        for a, e in k:                                  # karşılaştırmalar yalnızca programcının kodunda izlenir
            if kod and a - kod[-1][1] < 64:
                kod[-1][1] = e
            else:
                kod.append([a, e])
        t.kod_ara = [tuple(x) for x in kod[:400]]
        t.ana = self.ana - y
        self.alan, self.esli = [], {}                   # ayrılmış adres aralıkları, gerçekten açılmış dilimler
        self.goruntu = {}
        self.saat = 1_700_000_000_000_000_000
        self.sonraki = 0x7E0000000000
        self.fd = {}
        for ad in ("runtime.memequal", "internal/bytealg.Compare", "runtime.cmpstring", "bytes.Equal"):
            if ad in self.fonk:
                a = self.fonk[ad][0]
                t.uc.hook_add(UC_HOOK_CODE, self._esit, ad.split(".")[-1], a, a)
        self.isler, self.simdiki, self.gecis = [None], 0, None

    # ------------------------------------------------------------ kancalar
    def benim(self, a):
        i = bisect.bisect_right(self.bas, a) - 1
        return i >= 0 and a < self.son[i]

    def eksik(self, a, n):
        uc = self.t.uc
        for b, e in self.alan:
            if b <= a < e:
                d = a & ~(DILIM - 1)
                for q in {d, a + n - 1 & ~(DILIM - 1)}:
                    if q not in self.esli:
                        if len(self.esli) > 6000:
                            return False
                        uc.mem_map(q, DILIM, UC_PROT_ALL)
                        self.esli[q] = 1
                return True
        return False

    def _esit(self, uc, a, n, ad):
        t = self.t
        if len(t.s.kiyas) > 5000:
            return
        r = uc.reg_read
        x, y, n = r(X.UC_X86_REG_RAX), r(X.UC_X86_REG_RBX), r(X.UC_X86_REG_RCX)
        m = n
        if ad != "memequal":                            # (p1, n1, p2, n2) veya dilimler
            x, n, y, m = (x, y, n, r(X.UC_X86_REG_RDI)) if ad == "cmpstring" else (x, y, r(X.UC_X86_REG_RDI), r(X.UC_X86_REG_RSI))
        d = t.say(t.r("sp"))
        if not (self.benim(d) or self._ust(t.r("sp"))) or not 0 < n < 4096 or not 0 < m < 4096:
            return
        t.s.kiyas.append(("memcmp", t.bellek(x, n), t.bellek(y, m), d - t.kayma))

    def _ust(self, sp):
        """Kitaplık fonksiyonunu çağıran programcının kodu mu (strings.EqualFold, bytes.Equal)?"""
        v = self.t.bellek(sp, 0x180)
        return any(self.benim(x) for x in struct.unpack(f"<{len(v) // 8}Q", v[:len(v) // 8 * 8]))

    # ------------------------------------------------------------ sistem çağrıları
    def cagri(self, no, a, b, c, d):
        """None: taklit motorunun kendi karşılığı kullanılsın"""
        t = self.t
        if no == 9:                                     # mmap
            n = b + 0xFFF & ~0xFFF
            if not a or not d & 0x10 and any(x < a + n and a < y for x, y in self.alan):
                a = self.sonraki + DILIM - 1 & ~(DILIM - 1)
                self.sonraki = a + n
            self.alan.append((a & ~(DILIM - 1), a + n + DILIM - 1 & ~(DILIM - 1)))
            return a
        if no == 0 and a != 0:
            return -9
        if no == 1 and a not in (1, 2):
            return c
        if no == 228:
            t.koy(b, struct.pack("<QQ", *divmod(self.saat, 10 ** 9)))
            self.saat += 1000
            return 0
        if no == 96:
            t.koy(a, struct.pack("<QQ", self.saat // 10 ** 9, self.saat % 10 ** 9 // 1000))
            return 0
        if no == 204:
            t.koy(c, b"\1" + b"\0" * 7)
            return 8
        if no == 56:                                    # clone: yeni iş parçacığı
            self.gecis = ("yeni", b, t.uc.reg_read(X.UC_X86_REG_R8) if a & 0x80000 else None)      # CLONE_SETTLS
            t.uc.emu_stop()
            return 5000 + len(self.isler)
        if no == 202 and b & 127 in (1, 10):            # futex: uyandır
            n = 0
            for x in self.isler:
                if x and x[1] == ("futex", a) and n < c:
                    x[1], x[2], n = None, None, n + 1
            return n
        if no in (35, 230, 202, 232, 281, 24):          # bekleme: sırayı başka iş parçacığına ver
            sure = None
            if no in (232, 281):
                ms = d & 0xFFFFFFFF
                sure = ms * 10 ** 6 if ms < 1 << 31 else None
                if sure == 0:
                    return 0
            elif no == 24:
                sure = 0
            else:
                if no == 202 and t.say(a, 4) != c & 0xFFFFFFFF:
                    return -11
                q = a if no == 35 else c if no == 230 else d
                if q:
                    x = t.bellek(q, 16)
                    if len(x) == 16:
                        x, n = struct.unpack("<QQ", x)
                        sure = min(x, 10 ** 6) * 10 ** 9 + n
            self.gecis = ("bekle", ("futex", a) if no == 202 else ("uyku", 0), None if sure is None else self.saat + sure, -110 if no == 202 else 0)
            t.uc.emu_stop()
            return 0
        if no == 60:                                    # iş parçacığı bitti
            self.gecis = ("bitti",)
            t.uc.emu_stop()
            return 0
        if no == 318:
            t.koy(a, bytes((i * 73 + 41) & 255 for i in range(min(b, 65536))))
            return b
        if no in (2, 257):
            ad = t.cyazi(b if no == 257 else a, 300).decode("utf-8", "replace")
            if not ad.startswith(("/sys/", "/proc/", "/dev/", "/etc/localtime", "/usr/share/zoneinfo", "/usr/lib/locale")):
                t.s.olay.append(("dosya açma", ad))
            return -2
        if no in (39, 186):
            return 4242
        if no in (102, 104, 107, 108):
            return 1000
        if no == 79:
            t.koy(a, b"/home/kali\0")
            return 11
        if no in (41, 42, 49):
            t.s.olay.append(("ağ bağlantısı", "soket"))
            return -101
        if no == 16:                                    # ioctl: uçbirim değil
            return -25
        if no in (4, 5, 6, 262, 332):
            return -2
        if no in (10, 11, 13, 14, 28, 27, 131, 72, 157, 200, 234, 62, 3, 233, 213, 291, 290, 292, 293, 302, 97, 160, 273, 218, 334, 435):
            return -38 if no in (334, 435) else 0
        return None

    # ------------------------------------------------------------ iş parçacıkları (sırayla yürütülür)
    def _sakla(self):
        uc = self.t.uc
        return uc.context_save(), uc.reg_read(X.UC_X86_REG_FS_BASE), uc.reg_read(X.UC_X86_REG_GS_BASE)

    def _don(self, b):
        uc = self.t.uc
        uc.context_restore(b[0])
        uc.reg_write(X.UC_X86_REG_FS_BASE, b[1])
        uc.reg_write(X.UC_X86_REG_GS_BASE, b[2])

    def yurut(self, bas, dur, son):
        """Bir iş parçacığı beklemeye geçince sıradakini yürüt"""
        t, uc = self.t, self.t.uc
        for _ in range(200_000):
            self.gecis = None
            uc.emu_start(bas, dur, timeout=max(1000, int((son - time.time()) * 1e6)))
            g = self.gecis
            if g is None or t.s.neden:
                return
            if time.time() > son:
                t.s.neden = "süre"
                return
            ip = t.r("ip")
            if t.bellek(ip, 2) == b"\x0f\x05":
                ip += 2
                t.w("ip", ip)
            if g[0] == "yeni":                          # yavru: aynı yazmaçlar, kendi yığını, RAX = 0
                ben = self._sakla()
                t.w("sp", g[1])
                t.w("a", 0)
                if g[2] is not None:
                    uc.reg_write(X.UC_X86_REG_FS_BASE, g[2])
                self.isler.append([self._sakla(), None, None, 0])
                self._don(ben)
                bas = ip
                continue
            self.isler[self.simdiki] = None if g[0] == "bitti" else [self._sakla(), g[1], g[2], g[3]]
            n = len(self.isler)
            sira = [(self.simdiki + 1 + i) % n for i in range(n)]
            k = next((i for i in sira if self.isler[i] and self.isler[i][1] is None), None)
            if k is None:                               # herkes bekliyor: saati ilk uyanacak olana kadar ileri al
                u = [(self.isler[i][2], j, i) for j, i in enumerate(sira) if self.isler[i] and self.isler[i][2] is not None]
                if not u:
                    t.s.neden = "girdi bekliyor"
                    return
                z, _, k = min(u)
                self.saat = max(self.saat, z)
                self.isler[k][3:] = [self.isler[k][3]]
                don = self.isler[k][3]
            else:
                don = 0
            self._don(self.isler[k][0])
            t.w("a", don & (1 << 64) - 1)
            self.isler[k] = [None, None, None, 0]
            self.simdiki = k
            bas = t.r("ip")
        t.s.neden = "girdi bekliyor"

    # ------------------------------------------------------------ başlangıç görüntüsü
    def hazirla(self, args, bas, sp, bitis):
        """Programı main.main'in girişine getir. Başaramazsa False"""
        t, uc = self.t, self.t.uc
        self.saat = 1_700_000_000_000_000_000
        g = self.goruntu.get(len(args))
        if g is not None:
            if not g:
                return False
            alan, parca, veri, baglam, obek, saat, isler, simdiki, arg_izi = g
            self.isler, self.simdiki = [x and list(x) for x in isler], simdiki
            for q in list(self.esli):
                if q not in parca:
                    uc.mem_write(q, b"\0" * DILIM)
            for q, v in parca.items():
                if q not in self.esli:
                    uc.mem_map(q, DILIM, UC_PROT_ALL)
                    self.esli[q] = 1
                for o, w in v:
                    uc.mem_write(q + o, w)
            self.alan = list(alan)
            for a, v in veri:
                uc.mem_write(a, v)
            self._don(baglam)
            for a, x in zip(t.arg_yer, t.args):         # os.Args: aynı sayıda başka argüman, hazırlığı yeniden yapmadan
                uc.mem_write(a, x + b"\0")
            for a, i in arg_izi:
                uc.mem_write(a, struct.pack("<QQ", t.arg_yer[i], len(t.args[i])))
            t.obek, self.saat = obek, saat
            return True
        for q in list(self.esli):
            uc.mem_unmap(q, DILIM)
            del self.esli[q]
        self.alan, self.sonraki = [], 0x7E0000000000
        self.isler, self.simdiki = [[None, None, None, 0]], 0
        # yığın: argc, argv, ortam değişkenleri (GOGC=off: çöp toplayıcı hiç çalışmasın), auxv
        o = t.argv + 0x800
        ort = []
        for x in (b"GOGC=off", b"HOME=/home/kali", b"PATH=/usr/bin:/bin", b"GOTRACEBACK=none"):
            uc.mem_write(o, x + b"\0")
            ort.append(o)
            o += len(x) + 16 & ~15
        uc.mem_write(o, bytes(range(16)))
        v = [len(t.args)] + t.arg_yer + [0] + ort + [0, 6, 4096, 25, o, 0, 0]
        sp = sp - 0x400 & ~15
        uc.mem_write(sp, b"".join(struct.pack("<Q", x) for x in v))
        t.w("sp", sp)
        t._kip("hizli")
        try:
            self.yurut(bas, self.ana, max(time.time() + 5, min(time.time() + 20, bitis + 10)))
        except UcError:
            pass
        if t.r("ip") != self.ana:
            self.neden = t.s.neden
            self.goruntu[len(args)] = ()
            return False
        parca = {}
        for q in self.esli:
            w = bytes(uc.mem_read(q, DILIM))
            p = []
            for o in range(0, DILIM, 0x4000):
                p.append((o, w[o:o + 0x4000]))
            bos = b"\0" * 0x4000
            # boş kalan yerler de yazılır: önceki denemenin artığı kalmasın
            i, c = 0, []
            while i < len(p):
                j = i
                while j + 1 < len(p) and (p[j + 1][1] == bos) == (p[i][1] == bos):
                    j += 1
                c.append((p[i][0], b"".join(x for _, x in p[i:j + 1])))
                i = j + 1
            parca[q] = c
        from .taklit import ORTAM, YIGIN, YIGIN_BOY
        veri = [(a, bytes(uc.mem_read(a, len(w)))) for a, w in t.yazilan] + [(YIGIN + YIGIN_BOY - 0x20000, bytes(uc.mem_read(YIGIN + YIGIN_BOY - 0x20000, 0x20000))), (ORTAM + 0x40000, bytes(uc.mem_read(ORTAM + 0x40000, 0x2000)))]
        izi = []
        for i, (a, x) in enumerate(zip(t.arg_yer, t.args)):
            ar = struct.pack("<QQ", a, len(x))
            for q, c in parca.items():
                for o, w in c:
                    j = w.find(ar)
                    while j >= 0:
                        izi.append((q + o + j, i))
                        j = w.find(ar, j + 8)
        self.goruntu[len(args)] = (list(self.alan), parca, veri, self._sakla(), t.obek, self.saat, [x and list(x) for x in self.isler], self.simdiki, izi)
        return True

    def cagir(self, f, arg, son):
        """main.main'in yerine bir fonksiyonu çağır (Go'nun yazmaç sırasıyla)"""
        t = self.t
        for r in ARG:
            t.uc.reg_write(r, 0)
        for r, x in zip(ARG, arg):
            t.uc.reg_write(r, x)
        sp = t.r("sp") - 0x200
        t.koy_say(sp, son)
        t.w("sp", sp)
        return f

    def donen(self):
        """Fonksiyon bitti: döndürdüğü yazı (adres RAX'te, boy RBX'te)"""
        t = self.t
        a, n = t.r("a"), t.r("b")
        if 3 <= n < 5000 and a > 0x1000:
            v = t.bellek(a, n)
            if len(v) == n and all(32 <= c < 127 or c >= 0xC2 or c in (9, 10, 13) for c in v):
                return v
        return None
