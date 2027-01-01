"""Pwn karnesi: korumalar, tehlikeli fonksiyonlar, kutu (buffer) uzaklıkları, çağrılmayan fonksiyonlar.
Yalnızca dosyayı okur ve anlatır. Programa veya sunucuya gönderilecek bir şey üretmez."""
import re

from .statik import _es

BOLUM = "PWN KARNESİ"
ARG64 = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
UCUCU = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
SAYI = re.compile(r"-?(?:0x[0-9a-f]+|\d+)")
BELLEK = re.compile(r"(?:(byte|word|dword|qword|xmmword) ptr )?(?:(\w\w):)?\[([^\]]+)\]")
# ad: (hedef kutu, sınır) kaçıncı bilgi. Sınır None: sınırsız
OKUYAN = {"gets": (0, None), "read": (1, 2), "fgets": (0, 1), "recv": (1, 2), "recvfrom": (1, 2), "fread": (0, None), "getline": None}
KOPYA = {"strcpy": (0, None), "stpcpy": (0, None), "strcat": (0, None), "sprintf": (0, None), "vsprintf": (0, None), "memcpy": (0, 2), "strncpy": (0, 2), "memmove": (0, 2)}
SCANF = {"scanf": 0, "__isoc99_scanf": 0, "__isoc23_scanf": 0, "fscanf": 1, "__isoc99_fscanf": 1, "__isoc23_fscanf": 1}
PRINTF = {"printf": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1, "snprintf": 2, "syslog": 1, "vprintf": 0}
STD = re.compile(r"(?i)(?:ld-|lib(?:c|m|dl|rt|pthread|stdc\+\+|gcc_s|crypt|crypto|ssl|z|ncurses\w*|readline|tinfo|seccomp|gmp|X11|SDL\S*|GL)\b)")
KAZANAN = re.compile(r"(?i)win|flag|shell|useful|secret|hidden|backdoor|hacked|admin|gizli|kazan|bayrak|arka_?kapi|unlock|give|print_?f")
ISE_YARAR = {"system", "execve", "execl", "execlp", "execvp", "popen", "fopen", "open", "sendfile"}
YAZAN = {"puts", "printf", "write", "putchar", "fputs", "fwrite"}


def _r(ad):
    return _es(ad)[0]


class Kare:
    """Bir fonksiyonu baştan sona okur, yığındaki yerleri dönüş adresine göre tutar (dönüş adresi = 0)."""

    def __init__(self, st, f):
        self.st, self.k, self.f = st, st.k, f
        self.w = st.k.bit // 8
        self.cagri, self.karsi = [], []
        self.canary = self.canary_yer = None
        self.hizali = False
        self.oku()

    def adres(self, s, seg=None):
        """[rbp - 0x40] → değer"""
        if seg in ("fs", "gs"):
            return ("canary",)
        t, d = None, 0
        for isaret, p in re.findall(r"([+-]?)\s*([\w*]+)", s):
            e = -1 if isaret == "-" else 1
            if SAYI.fullmatch(p):
                d += e * int(p, 0)
            elif p in ("rip", "eip"):
                t = ("s", self.sonraki)
            elif "*" not in p and t is None and self.reg.get(_r(p)):
                t = self.reg[_r(p)]
            else:
                return None
        if t is None:
            return ("s", d)
        return (t[0], t[1] + d) if t[0] in ("y", "s") else None

    def deger(self, s):
        s = s.strip()
        if SAYI.fullmatch(s):
            return ("s", int(s, 0))
        g = BELLEK.fullmatch(s)
        if g:
            a = self.adres(g.group(3), g.group(2))
            if a is None or a[0] == "canary":
                return a
            if a[0] == "y":
                return self.mem.get(a[1])
            return ("bellek", a[1])
        return self.reg.get(_r(s))

    def yaz(self, s, v):
        g = BELLEK.fullmatch(s.strip())
        if g:
            a = self.adres(g.group(3), g.group(2))
            if a and a[0] == "y":
                self.mem[a[1]] = v
                if v == ("canary",):
                    self.canary_yer = a[1]
        else:
            self.reg[_r(s.strip())] = v

    def arg(self, n):
        if self.k.bit == 64:
            return self.reg.get(ARG64[n]) if n < 6 else None
        return self.mem.get(self.sp + 4 * n)

    @property
    def sp(self):
        v = self.reg.get("rsp") or self.reg.get("esp")
        return v[1] if v and v[0] == "y" else 0

    @sp.setter
    def sp(self, v):
        self.reg[_r("rsp")] = self.reg[_r("esp")] = ("y", v)

    def oku(self):
        st, k, f = self.st, self.k, self.f
        self.reg, self.mem = {}, {}
        self.sp = 0
        if k.bit == 64:
            for n, r in enumerate(ARG64):
                self.reg[r] = ("bilgi", n)
        else:
            for n in range(6):
                self.mem[4 + 4 * n] = ("bilgi", n)
        i = st.yer[f.adres]
        govde, onceki = 0, ""
        for i in range(i, min(len(st.L), i + 6000)):
            a, n, m, o = st.L[i]
            if a >= f.son:
                break
            self.sonraki = a + n
            p = [x.strip() for x in o.split(", ")]
            if onceki in ("ret", "jmp", "hlt"):         # başka bir dal: gövdedeki yığın düzeni
                self.sp = govde
            if m == "push":
                v = self.deger(p[0])
                self.sp = self.sp - self.w
                self.mem[self.sp] = v
                if p[0] in ("rbp", "ebp") or not self.cagri and not SAYI.fullmatch(p[0]):
                    govde = min(govde, self.sp)
            elif m == "pop":
                self.yaz(p[0], self.mem.get(self.sp))
                self.sp = self.sp + self.w
            elif m == "leave":
                bp = self.reg.get(_r("rbp"))
                if bp and bp[0] == "y":
                    self.sp = bp[1] + self.w
            elif m in ("add", "sub") and len(p) == 2:
                v, x = self.deger(p[0]), self.deger(p[1])
                y = (v[0], v[1] + (x[1] if m == "add" else -x[1])) if v and x and v[0] in ("y", "s") and x[0] == "s" else None
                if _r(p[0]) in ("rsp", "esp"):
                    if y:
                        self.sp = y[1]
                        if m == "sub" and not self.cagri:
                            govde = min(govde, y[1])
                elif not BELLEK.fullmatch(p[0]):
                    self.yaz(p[0], y)
                    if onceki == "call" and m == "add":
                        pass
            elif m == "and" and _r(p[0]) in ("rsp", "esp"):
                self.hizali = True
            elif m == "lea" and len(p) == 2:
                g = BELLEK.fullmatch(p[1])
                v = self.adres(g.group(3)) if g else None
                if _r(p[0]) in ("rsp", "esp"):
                    if v and v[0] == "y":
                        self.sp = v[1]
                else:
                    self.yaz(p[0], v)
            elif m in ("mov", "movabs", "movzx", "movsx", "movsxd", "cdqe") and len(p) == 2:
                if _r(p[0]) in ("rsp", "esp"):
                    v = self.deger(p[1])
                    if v and v[0] == "y":
                        self.sp = v[1]
                else:
                    self.yaz(p[0], self.deger(p[1]))
            elif m == "xor" and len(p) == 2 and p[0] == p[1]:
                self.yaz(p[0], ("s", 0))
            elif m == "cmp" and len(p) == 2:
                self.karsilastir(a, p)
            elif m == "call" or m == "jmp" and o.startswith("0x") and int(o, 16) in st.plt:
                self.cagir(a, o)
            elif len(p) == 2 and p[0] and not BELLEK.fullmatch(p[0]) and m not in ("test", "nop") and m[0] != "j":
                self.reg[_r(p[0])] = None if _r(p[0]) not in ("rsp", "esp") else self.reg.get(_r(p[0]))
            onceki = m

    def cagir(self, a, o):
        st, k = self.st, self.k
        h = int(o, 16) if o.startswith("0x") else 0
        ad = st.plt.get(h) or (k.ithal.get(st._hedef(a, self.sonraki - a, o)) if not h else None)
        if h and not ad and h in st.yer:                # __x86.get_pc_thunk.bx
            j = st.yer[h]
            g = re.fullmatch(r"(e[a-ds][xip]), dword ptr \[esp\]", st.L[j][3]) if st.L[j][2] == "mov" else None
            if g and j + 1 < len(st.L) and st.L[j + 1][2] == "ret":
                self.reg[_r(g.group(1))] = ("s", self.sonraki)
                return
            ad = st.adlar.get(h, f"sub_{h:x}") if not getattr(k, "statik", False) else st.adlar.get(h, f"sub_{h:x}")
        ad = re.sub(r"^_IO_(?=\w)", "", (ad or "?").split("@")[0])
        ad = {"__printf": "printf", "__read": "read", "__libc_read": "read", "__libc_system": "system", "__fprintf": "fprintf"}.get(ad, ad)
        g = re.fullmatch(r"__(\w+)_chk", ad)
        if ad == "__stack_chk_fail" or ad.startswith("__stack_chk_fail"):
            self.canary = True
        arg, korumali = [self.arg(n) for n in range(6)], False
        if g:                                           # FORTIFY: __printf_chk(2, bicim), __read_chk(fd, kutu, n, boy)
            ad = g.group(1)
            if "printf" in ad:
                n = PRINTF.get(ad, 0)
                arg = arg[:n] + arg[n + (2 if ad in ("sprintf", "snprintf") else 1):] + [None]
            else:
                x = arg[{"gets": 1, "read": 3, "fgets": 1, "recv": 3, "strcpy": 2, "strcat": 2, "memcpy": 3, "memmove": 3, "strncpy": 3}.get(ad, 5)]
                korumali = bool(x and x[0] == "s" and x[1] not in (-1, 0xFFFFFFFF, (1 << 64) - 1))
                if ad == "fgets":
                    arg = [arg[0], arg[2]] + arg[3:]
        self.cagri.append((a, ad, arg, korumali))
        okuyan = {**SCANF, "sscanf": 1, "__isoc99_sscanf": 1, "__isoc23_sscanf": 1}
        if ad in okuyan and arg[okuyan[ad]]:              # scanf("%p %zu", &adres, &boy): bu değişkenleri sen dolduruyorsun
            n = okuyan[ad]
            for j, x in enumerate([x for x in re.findall(r"%(?!%)(\*?)\d*(?:hh|h|ll|l|q|j|z|t)?(\[|[a-zA-Z])", _oku_scanf(k, arg[n])) if not x[0]]):
                if x[1] in "pxXudi" and n + 1 + j < 6 and arg[n + 1 + j] and arg[n + 1 + j][0] == "y":
                    self.mem[arg[n + 1 + j][1]] = ("verilen", j)
        for r in UCUCU if k.bit == 64 else UCUCU[:3]:   # 32 bitte esi, edi çağrıdan sonra değişmez
            self.reg.pop(r, None)

    def karsilastir(self, a, p):
        """Yığındaki değişken veya fonksiyona verilen bilgi, sabit bir sayıyla karşılaştırılıyor mu?"""
        for x, y in (p, p[::-1]):
            v = self.deger(y)
            if not v or v[0] != "s":
                continue
            g = BELLEK.fullmatch(x)
            boy = {"byte": 1, "word": 2, "dword": 4, "qword": 8}.get(g.group(1), 4) if g else 8 if x[:1] == "r" and not x.endswith("d") else 4
            d = v[1] & (1 << 8 * boy) - 1
            yer = self.adres(g.group(3), g.group(2)) if g else None
            i = self.deger(x)
            if i and i[0] == "bilgi":
                self.karsi.append(("bilgi", i[1], d, boy))
            elif yer and yer[0] == "y":
                self.karsi.append(("yer", yer[1], d, boy))
            return


# ---------------------------------------------------------------- karne
def _oku_scanf(k, v):
    return k.yazi(v[1]) if v and v[0] == "s" and v[1] > 4096 else ""


def _ascii(d, boy):
    b = d.to_bytes(boy, "little").rstrip(b"\0")
    return f", yazı olarak {b.decode()!r}" if len(b) >= 3 and all(33 <= x < 127 for x in b) else ""


def _korumalar(k, st, canary):
    b = k.bilgi
    return [
        f"NX: {'açık. Yığına yazılan kod çalışmaz' if b.get('nx') else 'KAPALI. Yığına yazılan kod çalışabilir'}",
        f"PIE: {'açık. Fonksiyon adresleri her çalışmada değişir, buradaki adresler dosyanın başından uzaklıktır' if k.pie else 'KAPALI. Fonksiyon adresleri hep aynı kalır'}",
        f"Canary: {'VAR. Taşma dönüş adresine ulaşırsa program *** stack smashing detected *** yazıp kapanır' if canary else 'bazı fonksiyonlarda var ama taşma olan fonksiyonda YOK. Taşma fark edilmez' if canary is None else 'yok. Taşma fark edilmez'}",
        f"RELRO: {dict(tam='tam. GOT tablosu değiştirilemez', yok='yok. GOT tablosu yazılabilir').get(b.get('relro'), 'kısmi. GOT tablosu yazılabilir')}",
    ]


def karne(m, i, k, st):
    """ELF programı için karneyi rapora ekler"""
    if k.tur != "ELF" or k.mimari not in ("x86", "x64") or len(st.fonk) > 3000 and not getattr(k, "statik", False):
        return
    fs = [f for f in st.kullanici() if f.adet < 6000][:80]
    kare = {}
    for f in fs:
        try:
            kare[f.adres] = Kare(st, f)
        except (ValueError, TypeError, IndexError, KeyError, RecursionError):
            continue
    acik, notlar, tur, komut = [], [], [], False
    kanarya, tasan = any(x.canary for x in kare.values()), []
    for f in fs:
        q = kare.get(f.adres)
        if not q:
            continue
        for a, ad, arg, sinirli in q.cagri:
            yer = f"{f.ad} fonksiyonu, 0x{a:x}"
            if ad == "system":
                komut = True
            if ad in PRINTF and arg[PRINTF[ad]] and arg[PRINTF[ad]][0] == "y":
                acik.append(f"FORMAT STRING: {ad}, yazdığın metni doğrudan basıyor ({yer}). Kodda printf(\"%s\", yazi) yerine printf(yazi) yazılmış")
                tur.append("format")
            v_ = lambda n: arg[n] and arg[n][0] == "verilen"
            if ad in ("write", "send", "puts", "fwrite") and v_({"write": 1, "send": 1}.get(ad, 0)):
                acik.append(f"İSTEDİĞİN ADRESİ OKUMA: {ad}, adresini senin yazdığın yerdeki belleği ekrana basıyor ({yer})")
                tur.append("oku")
            elif ad in ("read", "recv", "fgets", "gets", "memcpy", "strcpy", "fread") and v_({"read": 1, "recv": 1}.get(ad, 0)):
                acik.append(f"İSTEDİĞİN ADRESE YAZMA: {ad}, senin yazdığın adrese veri koyuyor ({yer})")
                tur.append("yaz")
            hedefler = []
            if ad in SCANF:
                n = SCANF[ad]
                for j, s in enumerate(re.findall(r"%(?!%)(\*?)(\d*)[hlLqjzt]*(\[\^?\]?[^\]]*\]|[a-zA-Z])", _oku_scanf(k, arg[n]))):
                    if s[2][0] in "s[" and not s[0] and n + 1 + j < 6:
                        hedefler.append((arg[n + 1 + j], int(s[1]) + 1 if s[1] else None, f'{ad.replace("__isoc99_", "").replace("__isoc23_", "")}("%{s[1]}{s[2]}")', True))
            elif ad in OKUYAN and OKUYAN[ad]:
                h, s = OKUYAN[ad]
                x = arg[s] if s is not None else None
                if ad == "fread":
                    x = ("s", arg[1][1] * arg[2][1]) if arg[1] and arg[2] and arg[1][0] == arg[2][0] == "s" else ("?",)
                hedefler.append((arg[h], x[1] if x and x[0] == "s" else None if ad == "gets" else -1, ad, True))
            elif ad in KOPYA:
                h, s = KOPYA[ad]
                x = arg[s] if s is not None else None
                hedefler.append((arg[h], x[1] if x and x[0] == "s" else None if s is None else -1, ad, False))
            for h, s, ne, girdi in hedefler:
                if not h or h[0] != "y":
                    if ne == "gets" or s is None and girdi:
                        acik.append(f"SINIRSIZ OKUMA: {ne} ({yer}). Kutunun yeri bulunamadı, Ghidra ile bak")
                        tur.append("tasma")
                    continue
                uzak = -h[1]
                if uzak <= 0:
                    continue
                if s is not None and s != -1 and s <= 0:
                    continue
                tasar = s is None or s > uzak
                if sinirli and tasar:
                    notlar.append(f"{ne} kutudan fazlasını okumak isteyebilir ama FORTIFY koruması var ({yer}). Taşarsa program kendini kapatır")
                    continue
                yakin = sorted({(y - h[1], d, b) for t, y, d, b in q.karsi if t == "yer" and h[1] < y < 0 and (s is None or s > y - h[1])})
                if s == -1:
                    if girdi:
                        notlar.append(f"{ne} kaç bayt okuyacağını çalışırken belirliyor ({yer}). Bu sayıyı sen değiştirebiliyor musun, bak")
                    continue
                if not tasar and not yakin:
                    notlar.append(f"{ne} en fazla {s} bayt okuyor, dönüş adresine {uzak} bayt var ({yer}). Bu satırda taşma yok")
                    continue
                if not girdi:
                    if s is None:
                        notlar.append(f"{ne} uzunluğa bakmadan kopyalıyor ({yer}). Kopyalanan yazıyı sen veriyorsan taşma vardır, kutudan dönüş adresine {uzak} bayt var")
                        tur.append("belki")
                    continue
                blok = [f"TAŞMA: {ne} {'sınırsız okuyor' if s is None else f'{s} bayt okuyor, kutu bundan küçük'} ({yer})"]
                if q.hizali and f.adres == st.main and k.bit == 32:
                    blok.append("   Bu main fonksiyonu yığını hizalıyor: dönüş adresinin uzaklığı koddan okunamaz, gdb ile ölç (Pwn.md 4.3)")
                elif tasar:
                    blok.append(f"   Kutunun başından dönüş adresine: {uzak} bayt" + (f" ({k.bit} bit, son {self_bp(k)} baytı kayıtlı {'rbp' if k.bit == 64 else 'ebp'})" if q.mem.get(-k.bit // 8, 0) != 0 and bp_li(st, f) else ""))
                if q.canary_yer is not None and h[1] < q.canary_yer < 0:
                    blok.append(f"   Kutunun başından canary değerine: {q.canary_yer - h[1]} bayt")
                for y, d, b in yakin[:6]:
                    blok.append(f"   Kutudan {y} bayt sonra bir değişken var, " + (f"0x{d:x} ile karşılaştırılıyor{_ascii(d, b)}" if d else "0 mı diye bakılıyor. 0'dan farklı olması yetebilir"))
                    tur.append("degisken")
                if tasar:
                    tur.append("tasma")
                    tasan.append(bool(q.canary))
                acik.append("\n".join(blok))
    # çağrılmayan fonksiyonlar
    goren = set()
    for a, n, mn, o in st.L:
        if mn in ("lea", "mov", "push") and "0x" in o:
            h = st._hedef(a, n, o) or (int(o, 16) if re.fullmatch(r"0x[0-9a-f]+", o) else 0)
            if h in st.fonk:
                goren.add(h)
    kazan = []
    for f in fs:
        if not st.main or f.ad.endswith(".cold") or f.adres in st.ulasilan or f.adres == st.main or f.cagiran - {f.adres} or f.adres in goren or f.kitap:
            continue
        q = kare.get(f.adres)
        c = {x[1] for x in q.cagri} if q else set()
        komutlar = [k.yazi(x[2][0][1]) for x in q.cagri if x[1] in ("system", "execve", "popen", "execl", "execlp", "execvp") and x[2][0] and x[2][0][0] == "s"] if q else []
        puan = 3 * bool(c & ISE_YARAR) + 2 * bool(KAZANAN.search(f.ad)) + bool(c & YAZAN)
        if puan == 2 and c - {""}:
            notlar.append(f"{f.ad} (0x{f.adres:x}) hiç çağrılmıyor. Çağırdıkları: {', '.join(sorted(c - {''}))[:90]}")
        elif puan and not c - {""}:                       # içinde hiçbir çağrı yok: gidilecek bir yer değil
            if KAZANAN.search(f.ad):
                notlar.append(f"{f.ad} (0x{f.adres:x}) hiç çağrılmıyor ama içinde ekrana yazan veya dosya açan bir şey de yok. Yardımcı bir kod parçası olabilir")
        elif puan:
            kazan.append((-puan, f, [f'{x}("{komutlar[0]}")' if komutlar and komutlar[0] and x in ("system", "execve", "popen", "execl", "execlp", "execvp") else x for x in sorted(c & ISE_YARAR)], sorted({(x[1], x[2], x[3]) for x in q.karsi if x[0] == "bilgi"}) if q else []))
    kazan.sort(key=lambda x: (x[0], x[1].adres))
    if not acik:
        y = _heap(k, st, fs)
        if y:
            acik.append(y)
            tur.append("heap")
    ozel = [x for x in k.kitaplik if not STD.match(x)]
    if ozel and not acik and st.main:
        m.r.ekle("ELLE DEVAM ET", f"Programın asıl kodu kendi kitaplığında olabilir: {', '.join(ozel[:4])}. O dosyayı da araca ver")
    if not acik and not (kazan and notlar) and not "belki" in tur:
        return
    kanarya = kanarya if not tasan or all(tasan) else None      # programda var ama taşan fonksiyonda yok
    ekle = lambda s: m.r.ekle(BOLUM, s)
    ekle(f"{i.kisa()}: {k.bit} bit, {'işletim sistemi kitaplığı içine gömülü (statik)' if getattr(k, 'statik', False) else 'kitaplığı dışarıdan alıyor (libc)'}")
    ekle_ham(m, "Soruda 'nc adres port' verildiyse bu bölüm senin için. Yalnızca parola bulman isteniyorsa bu bölümü geç.")
    for s in ["Korumalar:"] + ["   " + x for x in _korumalar(k, st, kanarya)]:
        ekle_ham(m, s)
    for s in acik + (["Diğer okuma ve kopyalamalar:"] + ["   " + x for x in notlar[:8]] if notlar else []):
        ekle_ham(m, s)
    for _, f, c, b in kazan[:5]:
        ekle_ham(m, "\n".join([f"ÇAĞRILMAYAN FONKSİYON: {f.ad}, adresi 0x{f.adres:x}" + (f". İçinde {', '.join(c)} var" if c else "") + ". Program bu fonksiyona hiç gitmiyor"] + [f"   {n + 1}. bilgi (parametre) 0x{d:x} olmalı{_ascii(d, boy)}" for n, d, boy in b[:6]]))
    v = k.v
    if tur and (komut or "system" in {x.split("@")[0] for x in k.ithal.values()}):
        ekle_ham(m, "Programda system var" + (f", '/bin/sh' yazısı da var" if b"/bin/sh\0" in v else ""))
    ne, yer = _tur(tur, kazan, k, kanarya)
    ekle_ham(m, f"SORU TÜRÜ (tahmin): {ne}")
    ekle_ham(m, f"REHBER: Pwn.md, {yer}")
    m.r.ekle("ELLE DEVAM ET", f"Soruda 'nc adres port' verildiyse bu bir pwn sorusudur. '{BOLUM}' bölümünü ve Pwn.md dosyasında {yer} bölümünü oku")


def ekle_ham(m, s):
    """Rapor.ekle baştaki boşlukları siler; karnede girinti anlamlı"""
    m.r.b.setdefault(BOLUM, {}).setdefault(s[:1500], 1)


def self_bp(k):
    return k.bit // 8


def bp_li(st, f):
    j = st.yer[f.adres]
    return any(x[2] == "push" and x[3] in ("rbp", "ebp") for x in st.L[j:j + 3])


MENU = re.compile(rb"(?i)(?:^|\0|\n)\W*\d\W{1,3}\s?(?:[\w ]{0,20})(?:alloc|creat|add|new|ekle|olu\xc5\x9ftur|delet|remov|free|sil|edit|write|view|show|print|read)")


def _heap(k, st, fs):
    """Menülü bellek programı: malloc, free ve 1) Ekle 2) Sil gibi seçenekler"""
    al = {x.split("@")[0] for x in k.ithal.values()} | {s.ad for s in k.sembol if s.dis}
    if not ("free" in al and al & {"malloc", "calloc", "realloc"}) or len(MENU.findall(k.v)) < 2:
        return None
    c = ["HEAP: menüden bellek ayrılıyor (malloc) ve geri veriliyor (free)"]
    for f in fs:
        if f.kitap or f.adres not in st.yer:
            continue
        j = st.yer[f.adres]
        g = st.L[j:j + f.adet]
        for n, x in enumerate(g):
            if x[2] == "call" and st.adlar.get(st._hedef(*x[:2], x[3]) or (int(x[3], 16) if re.fullmatch(r"0x[0-9a-f]+", x[3]) else 0), "").split("@")[0] == "free":
                if not any(y[2] == "mov" and re.search(r"\[.*\], 0$", y[3]) or y[2] in ("and", "movups", "movaps") and "ptr [" in y[3].split(",")[0] for y in g[n + 1:n + 14]):
                    c.append(f"   free çağrısından sonra adres silinmiyor ({f.ad}, 0x{x[0]:x}): geri verilen bellek hâlâ kullanılabiliyor olabilir (use after free)")
    return "\n".join(c[:6])


def _tur(tur, kazan, k, canary):
    if "heap" in tur:
        return "heap: malloc, free ve menü (zor)", "6"
    if "yaz" in tur or "oku" in tur:
        return "istediğin adresi " + ("okuma ve yazma" if "yaz" in tur and "oku" in tur else "yazma" if "yaz" in tur else "okuma"), "6"
    if "degisken" in tur and not kazan:
        return "komşu değişkeni değiştirme", "4.1"
    if "format" in tur and not ("tasma" in tur and not canary):
        return "format string" + (" ile canary okuma, sonra taşma" if "tasma" in tur else ""), "4.2"
    if "tasma" in tur or "belki" in tur:
        if canary:
            return "canary korumalı taşma (zor). Önce canary değerini ekrana yazdıran başka bir açık gerekir", "6"
        if kazan and kazan[0][3]:
            return "bilgi isteyen ret2win: çağrılmayan fonksiyona doğru bilgilerle gitmek", "7"
        if kazan and kazan[0][2] and "(" in kazan[0][2][0] and not re.search(r"flag|sh\b|cat\b|bayrak", kazan[0][2][0]):
            return f"ROP: çağrılmayan fonksiyon {kazan[0][2][0]} çalıştırıyor, bu flag'i göstermez. Komutu değiştirmek gerekir", "6"
        if kazan:
            return "ret2win: çağrılmayan fonksiyona gitmek" + (". PIE açık olduğu için önce adres sızdırmak gerekebilir" if k.pie else ""), "7"
        if not k.bilgi.get("nx"):
            return "shellcode", "6"
        return "ret2libc veya ROP" + (". PIE açık olduğu için önce adres sızdırmak gerekir" if k.pie else ""), "6"
    return "belirsiz", "3"


# ---------------------------------------------------------------- C kaynak kodu
def kaynak(m, i, v):
    """Verilen .c dosyasında tehlikeli satırlar"""
    t = v.decode("utf-8", "replace")
    t = re.sub(r"/\*[\s\S]*?\*/", lambda g: "\n" * g.group(0).count("\n"), t)
    t = re.sub(r"(?m)(?<![:\"'])//.*$", "", t)
    if not re.search(r"\bmain\s*\(", t):
        return
    kutu = {g.group(1): g.group(2) for g in re.finditer(r"\bchar\s+(?:\w+\s*(?:\[[^\]]*\])?\s*(?:=[^,;]*)?,\s*)*(\w+)\s*\[\s*(\w+)\s*\]", t)}
    sabit = {g.group(1): g.group(2) for g in re.finditer(r"(?m)^\s*#\s*define\s+(\w+)\s+\(?(0x[0-9a-fA-F]+|\d+)\)?", t)}

    def sayi(s, der=0):
        """Sayı, #define, sizeof(kutu) ve çarpma / toplama: BUF_SIZE*5"""
        s = re.sub(r"\bsizeof\s*\(?\s*(\w+)\s*\)?", lambda g: str(kutu.get(g.group(1), "?")), s.strip())
        s = re.sub(r"[A-Za-z_]\w*", lambda g: sabit.get(g.group(0), g.group(0)), s)
        if re.search(r"[A-Za-z_]", s) and der < 3 and not re.fullmatch(r"0x[0-9a-fA-F]+", s):
            y = re.sub(r"[A-Za-z_]\w*", lambda g: sabit.get(g.group(0), g.group(0)), s)
            return sayi(y, der + 1) if y != s else None
        if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+|[-+*() ])+", s) or len(s) > 60 or "**" in s:
            return None
        try:
            return int(eval(re.sub(r"\b0+(?=[1-9])", "", s), {"__builtins__": {}}))   # yalnızca sayı ve + - * ( )
        except (SyntaxError, ValueError, TypeError, ArithmeticError):
            return None
    c = []
    for n, s in enumerate(t.split("\n"), 1):
        kisa = s.strip()[:90]
        for g in re.finditer(r"\bgets\s*\(\s*(\w+)", s):
            c.append((n, "tasma", f"gets sınırsız okur, {g.group(1)} kutusu {kutu.get(g.group(1), '?')} baytlık", kisa))
        for g in re.finditer(r"scanf\s*\(\s*(?:\w+\s*,\s*)?\"([^\"]*)\"", s):
            if re.search(r"%(?:s|\[)", g.group(1)):
                c.append((n, "tasma", "scanf(\"%s\") sınırsız okur", kisa))
        for g in re.finditer(r"\b(?:read|recv)\s*\(\s*\w+\s*,\s*(?:\([\w\s*]+\)\s*)?&?(\w+)\s*,\s*([^,;]+?)\s*[,)]\s*(?=[;,)&|=<>!]|0)", s):
            a, b = sayi(kutu.get(g.group(1), "")), sayi(g.group(2))
            if a and b and b > a:
                c.append((n, "tasma", f"{a} baytlık kutuya {b} bayt okunuyor", kisa))
        for g in re.finditer(r"\bprintf\s*\(\s*\"[^\"]*%(?:p|l{0,2}x)[^\"]*\"\s*,[^;]*?(?:&\s*(\w+)|\(\s*(\w+)\s*\))", s):
            a = g.group(1) or g.group(2)
            if g.group(1) or a in kutu:
                c.append((n, "sizinti", f"{a} değişkeninin bellekteki adresini kendisi söylüyor: adresler her çalışmada değişse bile bunu kullanabilirsin", kisa))
        for g in re.finditer(r"\bprintf\s*\(\s*\"[^\"]*%[^\"]*\"\s*,\s*\*\s*\(\s*[\w\s]+\*+\s*\)\s*\(?\s*(\w+)", s):
            c.append((n, "sizinti", f"{g.group(1)} adresinde ne varsa yazdırıyor. {g.group(1)} değerini sen giriyorsan istediğin yeri okuyabilirsin (canary, libc adresi)", kisa))
        for g in re.finditer(r"\bfgets\s*\(\s*(\w+)\s*,\s*(\w+)", s):
            a, b = sayi(kutu.get(g.group(1), "")), sayi(g.group(2))
            if a and b and b > a:
                c.append((n, "tasma", f"{a} baytlık kutuya {b} bayt okunuyor", kisa))
        for g in re.finditer(r"\b(strcpy|strcat|sprintf)\s*\(\s*(\w+)", s):
            if g.group(2) in kutu and not re.search(r"\b(?:strcpy|strcat)\s*\(\s*\w+\s*,\s*\"", s):
                c.append((n, "belki", f"{g.group(1)} uzunluğa bakmadan yazar, {g.group(2)} kutusu {kutu[g.group(2)]} baytlık", kisa))
        for g in re.finditer(r"\b(?:printf\s*\(\s*|[fd]printf\s*\(\s*\w+\s*,\s*)([A-Za-z_]\w*)\s*\)", s):
            c.append((n, "format", f"printf({g.group(1)}): yazdığın metin biçim komutu sayılır, format string", kisa))
        if re.search(r"\bsystem\s*\(\s*[A-Za-z_]", s):
            c.append((n, "komut", "system içinde değişken var: yazdığın oraya giriyorsa komut eklenebilir", kisa))
        if re.search(r"\bsrand\s*\(\s*time", s):
            c.append((n, "rand", "rastgele sayı saatten üretiliyor, tahmin edilebilir", kisa))
    tanim = [g.group(1) for g in re.finditer(r"(?m)^[A-Za-z_][\w\s*]*?\b(\w+)\s*\([^;{}]*\)\s*\{", t)]
    bos = [f for f in dict.fromkeys(tanim) if f not in ("main", "if", "while", "for", "switch") and len(re.findall(rf"\b{re.escape(f)}\b", t)) == len(re.findall(rf"(?m)^[A-Za-z_][\w\s*]*?\b{re.escape(f)}\s*\([^;{{}}]*\)\s*[;{{]", t))]
    if not c:
        return
    ekle_ham(m, f"{i.kisa()}: C kaynak kodu")
    for n, _, ne, s in c[:20]:
        ekle_ham(m, f"{n}. satır: {ne}")
        ekle_ham(m, f"      {n}| {s}")
    for f in bos[:5]:
        ekle_ham(m, f"ÇAĞRILMAYAN FONKSİYON: {f}. Kodda var ama hiçbir yerden çağrılmıyor")
    if any(x[1] in ("tasma", "belki", "format", "sizinti") for x in c):
        ekle_ham(m, "Adresleri ve uzaklıkları görmek için derlenmiş programı da araca ver. Rehber: Pwn.md, 3")


KIYAS = {"strcmp": 0, "strcasecmp": 0, "strncmp": 0, "strncasecmp": 0, "memcmp": 0, "bcmp": 0}


def sabit_kiyas(m, i, k, st):
    """Program hiç yürütülemese de (.so, sunucu, PAM modülü) koda yazılmış yazıyla karşılaştırmaları bulur"""
    if k.tur != "ELF" or k.mimari not in ("x86", "x64") or getattr(k, "statik", False) or len(st.fonk) > 3000:
        return
    n = 0
    for f in st.kullanici()[:400]:
        if f.adet > 6000 or not any("cmp" in str(x) for x in f.cagri):
            continue
        try:
            q = Kare(st, f)
        except (ValueError, TypeError, IndexError, KeyError, RecursionError):
            continue
        for a, ad, arg, _ in q.cagri:
            if ad not in KIYAS:
                continue
            y = [k.yazi(x[1]) if x and x[0] == "s" and x[1] > 4096 else "" for x in arg[:2]]
            if bool(y[0]) == bool(y[1]):
                continue
            s = y[0] or y[1]
            pam = f.ad in ("pam_sm_authenticate", "pam_sm_acct_mgmt") and ad == "strcmp"
            if n < 25 or pam:
                n += 1
                m.r.ekle("KARŞILAŞTIRILAN DEĞERLER", f"{f.ad} fonksiyonunda (0x{a:x}) {ad}: {s}" + ("   ← giriş kontrolünün içine elle yazılmış, ARKA KAPI parolası olabilir" if pam else ""))
            if pam:
                m.bilgi("ARKA KAPI OLABİLİR", f"{i.kisa()}: giriş yapılırken yazılan parola koddaki şu yazıyla karşılaştırılıyor: {s}   (fonksiyon {f.ad})")
