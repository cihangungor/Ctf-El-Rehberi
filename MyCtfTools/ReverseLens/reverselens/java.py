"""Java: .class ve JAR okuma, kendi sanal makinesinde güvenli yürütme; Android: dex ve kaynak yazıları."""
import io
import os
import re
import struct
import zipfile

OP = """nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 dconst_1 bipush:b sipush:h ldc:B ldc_w:H ldc2_w:H iload:B lload:B fload:B dload:B aload:B iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload baload caload saload istore:B lstore:B fstore:B dstore:B astore:B istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 iastore lastore fastore dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor ixor lxor iinc:I i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq:R ifne:R iflt:R ifge:R ifgt:R ifle:R if_icmpeq:R if_icmpne:R if_icmplt:R if_icmpge:R if_icmpgt:R if_icmple:R if_acmpeq:R if_acmpne:R goto:R jsr:R ret:B tableswitch:T lookupswitch:L ireturn lreturn freturn dreturn areturn return getstatic:H putstatic:H getfield:H putfield:H invokevirtual:H invokespecial:H invokestatic:H invokeinterface:N invokedynamic:D new:H newarray:B anewarray:H arraylength athrow checkcast:H instanceof:H monitorenter monitorexit wide:W multianewarray:M ifnull:R ifnonnull:R goto_w:X jsr_w:X""".split()


class Sinif:
    def __init__(self, v):
        if v[:4] != b"\xca\xfe\xba\xbe":
            raise ValueError("class değil")
        self.surum = struct.unpack(">H", v[6:8])[0]
        n, o = struct.unpack(">H", v[8:10])[0], 10
        cp = [None] * n
        i = 1
        while i < n:
            t = v[o]
            o += 1
            if t == 1:
                b = struct.unpack(">H", v[o:o + 2])[0]
                cp[i] = (1, _mutf(v[o + 2:o + 2 + b]))
                o += 2 + b
            elif t in (3, 4):
                cp[i] = (t, struct.unpack(">i" if t == 3 else ">f", v[o:o + 4])[0])
                o += 4
            elif t in (5, 6):
                cp[i] = (t, struct.unpack(">q" if t == 5 else ">d", v[o:o + 8])[0])
                o += 8
                i += 1
            elif t in (7, 8, 16, 19, 20):
                cp[i] = (t, struct.unpack(">H", v[o:o + 2])[0])
                o += 2
            elif t in (9, 10, 11, 12, 17, 18):
                cp[i] = (t, *struct.unpack(">HH", v[o:o + 4]))
                o += 4
            elif t == 15:
                cp[i] = (t, v[o], struct.unpack(">H", v[o + 1:o + 3])[0])
                o += 3
            else:
                raise ValueError("bozuk sabit havuzu")
            i += 1
        self.cp = cp
        self.bayrak, t, u, a = struct.unpack(">HHHH", v[o:o + 8])
        o += 8 + 2 * a
        self.ad, self.ust = self.sinif(t), self.sinif(u) if u else ""
        self.arayuz = [self.sinif(x) for x in struct.unpack(f">{a}H", v[o - 2 * a:o])]
        self.v = v
        self.alan, o = self._uyeler(o)
        self.yontem, o = self._uyeler(o)
        self.ek, o = self._ek(o)
        self.boot = []
        b = self.ek.get("BootstrapMethods")
        if b:
            k = 2
            for _ in range(struct.unpack(">H", b[:2])[0]):
                r, m = struct.unpack(">HH", b[k:k + 4])
                self.boot.append((r, struct.unpack(f">{m}H", b[k + 4:k + 4 + 2 * m])))
                k += 4 + 2 * m

    def u(self, i):
        x = self.cp[i] if 0 < i < len(self.cp) else None
        return x[1] if x and x[0] == 1 else ""

    def sinif(self, i):
        x = self.cp[i] if 0 < i < len(self.cp) else None
        return self.u(x[1]) if x and x[0] == 7 else ""

    def nt(self, i):
        return self.u(self.cp[i][1]), self.u(self.cp[i][2])

    def uye(self, i):
        x = self.cp[i]
        return (self.sinif(x[1]), *self.nt(x[2]))

    def _ek(self, o):
        n = struct.unpack(">H", self.v[o:o + 2])[0]
        o += 2
        d = {}
        for _ in range(n):
            a, b = struct.unpack(">HI", self.v[o:o + 6])
            d[self.u(a)] = self.v[o + 6:o + 6 + b]
            o += 6 + b
        return d, o

    def _uyeler(self, o):
        n = struct.unpack(">H", self.v[o:o + 2])[0]
        o += 2
        c = []
        for _ in range(n):
            f, a, t = struct.unpack(">HHH", self.v[o:o + 6])
            e, o = self._ek(o + 6)
            c.append((f, self.u(a), self.u(t), e))
        return c, o

    def sabit(self, i):
        x = self.cp[i]
        if x[0] == 8:
            return self.u(x[1])
        if x[0] == 7:
            return ("sinif", self.u(x[1]))
        return x[1]


def _mutf(b):
    try:
        return b.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def komutlar(kod):
    """[(yer, ad, değer, sonraki)]"""
    c, i = [], 0
    while i < len(kod):
        b, o = i, kod[i]
        i += 1
        if o >= len(OP):
            break
        ad, _, t = OP[o].partition(":")
        d = None
        if t == "b":
            d = struct.unpack(">b", kod[i:i + 1])[0]
            i += 1
        elif t == "B":
            d = kod[i]
            i += 1
        elif t == "h":
            d = struct.unpack(">h", kod[i:i + 2])[0]
            i += 2
        elif t == "H":
            d = struct.unpack(">H", kod[i:i + 2])[0]
            i += 2
        elif t == "R":
            d = b + struct.unpack(">h", kod[i:i + 2])[0]
            i += 2
        elif t == "X":
            d = b + struct.unpack(">i", kod[i:i + 4])[0]
            i += 4
        elif t == "I":
            d = struct.unpack(">Bb", kod[i:i + 2])
            i += 2
        elif t in "ND" and t:
            d = struct.unpack(">H", kod[i:i + 2])[0]
            i += 4
        elif t == "M":
            d = struct.unpack(">HB", kod[i:i + 3])
            i += 3
        elif t == "T":
            i = i + 3 & ~3
            v, al, us = struct.unpack(">iii", kod[i:i + 12])
            i += 12
            n = us - al + 1
            if not 0 <= n < 20000:
                break
            d = (b + v, {al + j: b + x for j, x in enumerate(struct.unpack(f">{n}i", kod[i:i + 4 * n]))})
            i += 4 * n
        elif t == "L":
            i = i + 3 & ~3
            v, n = struct.unpack(">ii", kod[i:i + 8])
            i += 8
            if not 0 <= n < 20000:
                break
            q = struct.unpack(f">{2 * n}i", kod[i:i + 8 * n])
            d = (b + v, {q[2 * j]: b + q[2 * j + 1] for j in range(n)})
            i += 8 * n
        elif t == "W":
            o2 = kod[i]
            ad = OP[o2].partition(":")[0]
            if ad == "iinc":
                d = struct.unpack(">Hh", kod[i + 1:i + 5])
                i += 5
            else:
                d = struct.unpack(">H", kod[i + 1:i + 3])[0]
                i += 3
        c.append((b, ad, d, i))
    return c


def liste(S, y):
    k = y[3].get("Code")
    if not k:
        return []
    n = struct.unpack(">I", k[4:8])[0]
    c = []
    for b, ad, d, _ in komutlar(k[8:8 + n])[:5000]:
        s = "" if d is None else str(d)
        try:
            if ad.startswith(("invoke", "get", "put")) and ad != "invokedynamic":
                s = ".".join(S.uye(d)[:2])
            elif ad.startswith("ldc"):
                s = repr(S.sabit(d))[:200]
            elif ad in ("new", "checkcast", "instanceof", "anewarray"):
                s = S.sinif(d)
            elif ad.startswith(("if", "goto")):
                s = f"→ {d}"
        except (IndexError, TypeError):
            pass
        c.append(f"    {b:5}  {ad:16} {s}")
    return c


# ==================== motor bağlantısı ====================

def siniflar(m, i, L, ana=""):
    """Sınıf listesi: yazılar, komut listesi, yürütme"""
    c = []
    yz = {}
    for S in L:
        for x in S.cp:
            if x and x[0] == 8:
                yz.setdefault(S.u(x[1]), S.ad)
        c.append(f"\n===== {S.ad}")
        for y in S.yontem:
            c += [f"  {y[1]}{y[2]}"] + liste(S, y)
        for y in S.alan + S.yontem:
            if m.b.desen.search(y[1].encode()):
                m.metin(y[1], i, "Java alan veya yöntem adı")
    m.metin("\n".join(x for x in yz if len(x) > 1), i, "Java yazıları", sozcuk=True)
    for x, ad in list(yz.items())[:3000]:
        if len(x) >= 4:
            m.metin(x, i, f"{ad} sınıfındaki yazı", sozcuk=len(x) < 80)
    y = m.t.cikti(f"{i.guvenli()}_java.txt", "\n".join(c)[:20_000_000])
    if y:
        m.r.ekle("KAYNAK KOD", f"{i.kisa()}: Java komut listesi: {y}")
    m.r.ekle("ELLE DEVAM ET", f"Java kaynak kodunu okumak için: jadx-gui {i.yol or i.yer}")
    vm = vm_kur(L, ana)
    for f in vm.statik().kullanici()[:60]:
        t = [x[2] for x in f.yazi if len(x[2]) > 2]
        m.r.ekle("ÖNEMLİ FONKSİYONLAR", f"{f.ad}  ({f.adet} komut)" + ("  yazıları: " + " | ".join(repr(x[:50]) for x in t[:5]) if t else ""))
    from .pykod import vm_coz
    if L and m.vakit():
        vm_coz(m, i, vm)


def vm_kur(L, ana=""):
    from .jvm import JavaVm
    return JavaVm(L, ana)


def vm_ac(v):
    if v[:2] == b"PK":
        L, ana = jar(v)
        return vm_kur(L, ana)
    return vm_kur([Sinif(v)])


def sinif(m, i):
    try:
        S = Sinif(i.v)
    except (ValueError, struct.error, IndexError, TypeError):
        m.not_al(f"{i.kisa()}: Java sınıfı okunamadı, bozuk olabilir.")
        return
    if getattr(i, "jar", False):
        return
    m.durum(f"{i.kisa()}: Java sınıfı (.class), Java {S.surum - 44}")
    m.r.ekle("PROGRAM", f"{i.kisa()}: Java sınıfı {S.ad}, Java {S.surum - 44}")
    m.t.metin(i.v, i.yer, i.zincir, asil=True, sozcuk=False)
    L = [S]
    if i.yol and i.yer == i.yol and os.path.isfile(i.yol):         # aynı klasördeki diğer sınıflar
        k = os.path.dirname(os.path.abspath(i.yol))
        for ad in sorted(os.listdir(k))[:200]:
            if ad.endswith(".class") and ad != os.path.basename(i.yol):
                try:
                    with open(os.path.join(k, ad), "rb") as f:
                        T = Sinif(f.read(5_000_000))
                    if T.ad != S.ad:
                        L.append(T)
                except (OSError, ValueError, struct.error, IndexError, TypeError):
                    continue
    siniflar(m, i, L, S.ad if any(y[1] == "main" for y in S.yontem) else "")


KITAP = re.compile(r"^(?:kotlin|kotlinx|java|javax|sun|jdk|org/(?:apache|slf4j|json|jetbrains|bouncycastle|intellij|objectweb|w3c|xml)|com/(?:google|sun|fasterxml|android)|android|androidx|scala|groovy|META-INF)/")


def jar(v):
    z = zipfile.ZipFile(io.BytesIO(v))
    L, ana, n = [], "", 0
    for u in z.infolist():
        if u.filename == "META-INF/MANIFEST.MF":
            g = re.search(rb"(?m)^Main-Class:\s*(\S+)", z.read(u))
            ana = g.group(1).decode().replace(".", "/") if g else ""
        elif u.filename.endswith(".class") and not KITAP.match(u.filename) and u.file_size < 5_000_000 and n < 3000:
            n += 1
            try:
                L.append(Sinif(z.read(u)))
            except (ValueError, struct.error, IndexError, TypeError, RuntimeError, zipfile.BadZipFile):
                continue
    return L, ana


def arsiv(m, i):
    """JAR: sınıfları birlikte yürüt. APK: MobilLens'e yönlendirilir."""
    try:
        z = zipfile.ZipFile(io.BytesIO(i.v))
        ad = z.namelist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        return
    if "AndroidManifest.xml" in ad:
        m.r.ekle("PROGRAM", f"{i.kisa()}: Android uygulaması (APK), {len(ad)} dosya")
        m.apk.append(i.yol or i.yer)
        m.not_al(f"{i.kisa()}: Android uygulaması. Flag'i MobilLens arar: mobillens quick {i.yol or i.yer} {m.b.adlar[0] if m.b.verildi else 'stmctf'}")
        return True
    elif any(x.endswith(".class") for x in ad):
        L, ana = jar(i.v)
        if L:
            m.durum(f"{i.kisa()}: JAR, {len(L)} sınıf" + (f", başlangıç {ana}" if ana else ""))
            m.r.ekle("PROGRAM", f"{i.kisa()}: Java programı (JAR), {len(L)} sınıf" + (f", başlangıç sınıfı {ana.replace('/', '.')}" if ana else ""))
            siniflar(m, i, L, ana)
            for S in L:
                m.gorulen.add((len(S.v), hash(S.v)))        # tek tek yeniden incelenmesin


# ==================== Android ====================

def havuz(v, o):
    """Android ikili XML / resources.arsc yazı havuzu"""
    t, hb, b, n, _, f, sb = struct.unpack("<HHIIIII", v[o:o + 24])
    if t != 1 or n > 2_000_000:
        return [], o + max(b, 8)
    y = struct.unpack(f"<{n}I", v[o + hb:o + hb + 4 * n])
    c = []
    for x in y:
        k = o + sb + x
        if f & 0x100:
            a = v[k]
            k += 2 if a & 0x80 else 1
            a = v[k]
            if a & 0x80:
                a = (a & 0x7F) << 8 | v[k + 1]
                k += 1
            c.append(v[k + 1:k + 1 + a].decode("utf-8", "replace"))
        else:
            a = struct.unpack("<H", v[k:k + 2])[0]
            k += 2
            if a & 0x8000:
                a = (a & 0x7FFF) << 16 | struct.unpack("<H", v[k:k + 2])[0]
                k += 2
            c.append(v[k:k + 2 * a].decode("utf-16-le", "replace"))
    return c, o + b


OLAGAN_A = re.compile(r"(?i)^(?:abc_|androidx?\b|com\.google|common_google|res/|@|#|mtrl_|material|m3_|design_|Widget|TextAppearance|Theme|Base\.|Platform\.|RtlOverlay|ShapeAppearance|sans-serif|status_bar|cardview|notification_|ThemeOverlay|https?://schemas)")


def apk_dosyalar(m, i, z):
    """Uygulamanın kendi dosyaları: kod, kitaplıklar (tek işlemci türü), assets, raw ve kendi resimleri"""
    al, res = [], {}
    abi = [a for a in ("x86_64", "x86", "arm64-v8a", "armeabi-v7a", "armeabi") if any(u.filename.startswith(f"lib/{a}/") for u in z.infolist())][:1]
    for u in z.infolist():
        a = u.filename
        t = os.path.basename(a)
        if u.is_dir() or not t or u.file_size > 100_000_000:
            continue
        if a.endswith(".dex") or a.startswith("assets/") or "/raw" in a or abi and a.startswith(f"lib/{abi[0]}/") and not re.match(r"lib(?:c\+\+_shared|flutter|unity|il2cpp|mono|reactnative|hermes|jsc|fbjni|folly|glog|crashlytics|sqlite|realm|crypto|ssl)", t) or "/" not in a and not a.endswith((".arsc", ".xml", ".properties", ".bin")):
            al.append(u)
        elif a.startswith("res/") and re.search(r"\.(?:png|jpe?g|webp|gif|bmp|mp3|wav|mp4)$", t) and not re.match(r"(?:ic_launcher|abc_|mtrl_|design_|common_|googleg|notification_|notify_|ic_menu|tooltip_|m3_|btn_|\$|exo_|com_facebook|places_|quantum_)", t):
            if t not in res or res[t].file_size < u.file_size:
                res[t] = u
        elif a.startswith("res/xml") or a.startswith("res/layout"):
            try:
                c, _ = havuz(z.read(u), 8)
            except (struct.error, IndexError, RuntimeError, zipfile.BadZipFile):
                continue
            c = [x for x in c if len(x) >= 4 and not OLAGAN_A.match(x) and re.search(r"[^\w.]|\d", x)]
            if c:
                m.metin("\n".join(c), i, f"APK'daki {a} yazıları", sozcuk=False)
    from stegolens import resim, yapi
    p = resim.parcali(m, i, z.read, [u.filename for u in al])
    al = [u for u in al if u.filename not in p]
    r = [] if not m.derin and m.t.ayir()[0] else sorted(res.values(), key=lambda u: -u.file_size)    # flag bulunduysa resimlerle uğraşma
    al += r[:200 if m.derin else 10]
    if len(r) > 10 and not m.derin:
        m.not_al(f"{i.kisa()}: APK'daki {len(r)} resmin en büyük 10 tanesine bakıldı. Hepsi için: mobillens deep, veya APK'yı unzip ile aç ve klasörü stegolens ile tarat.")
    for u in al[:400]:
        try:
            d = z.read(u)
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError):
            continue
        if len(d) >= 4:
            bozuk = re.search(r"(?i)\.(?:png|jpe?g|gif|bmp|webp|zip|pdf|mp3|wav)$", u.filename) and yapi.tur(d) is None     # başlığı bozulmuş: önce ona bak
            m.dosya(d, i, f"APK içindeki {u.filename}", ad=u.filename, onarim=bool(bozuk))


BOY = [1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2, 2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3] + [2] * 17 + [1] * 6 + [2] * 42 + [3] * 5 + [1] + [3] * 5 + [1] * 23 + [2] * 32 + [1] * 32 + [2] * 19 + [1] * 23 + [4, 4, 3, 3, 2, 2]
KITAP_D = re.compile(r"^L(?:android|androidx|java|javax|kotlin|kotlinx|dalvik|junit|okhttp3|okio|retrofit2|dagger|io/reactivex|rx|_COROUTINE|timber/log|no/nordicsemi|butterknife|bolts|coil|org/(?:checkerframework|codehaus|slf4j|objectweb|reactivestreams|threeten|joda|mozilla|osmdroid|conscrypt|tensorflow|chromium|apache|json|jetbrains|intellij|xmlpull|w3c|xml|bouncycastle|hamcrest)|net/sqlcipher|org/(?:cocos2dx|andengine|libsdl|greenrobot|spongycastle|webrtc)|io/(?:flutter|realm|sentry|grpc|perfmark|opencensus|ktor|netty|michaelrocks)|com/(?:badlogic|scottyab|journeyapps|huawei|microsoft/(?:appcenter|identity)|stripe|datatheorem|tencent|afollestad|jakewharton|amazonaws|onesignal|mopub|unity|epicgames|applovin|ironsource|google|android|facebook|squareup|bumptech|airbnb|unity3d|fasterxml|crashlytics))/|/R(?:\$\w+)?;$|/BuildConfig;$")


class Dex:
    """Uygulamanın kendi sınıflarındaki yazılar ve sayı dizileri"""
    def __init__(self, v):
        self.v = v
        (self.sn, so, tn, to, _, _, fn, fo, mn, mo, cn, co) = struct.unpack("<12I", v[56:104])
        self.so = struct.unpack(f"<{self.sn}I", v[so:so + 4 * self.sn])
        self.tip = struct.unpack(f"<{tn}I", v[to:to + 4 * tn])
        self.m = [struct.unpack("<HHI", v[mo + 8 * i:mo + 8 * i + 8]) for i in range(mn)]
        self.f = [struct.unpack("<HHI", v[fo + 8 * i:fo + 8 * i + 8]) for i in range(fn)]
        self.c = [struct.unpack("<8I", v[co + 32 * i:co + 32 * i + 32]) for i in range(cn)]

    def u(self, k):
        s = r = 0
        while True:
            b = self.v[k]
            k += 1
            r |= (b & 127) << s
            s += 7
            if b < 128:
                return r, k

    def s(self, i):
        _, k = self.u(self.so[i])
        return _mutf(self.v[k:self.v.find(b"\0", k)])

    def t(self, i):
        return self.s(self.tip[i])

    def siniflar(self):
        """[(sınıf adı, {yöntem: [yazılar]}, [diziler])]"""
        for c in self.c:
            ad = self.t(c[0])
            if KITAP_D.search(ad):
                continue
            y, d = {}, []
            if c[7]:                                    # static alanların ilk değerleri
                try:
                    n, k = self.u(c[7])
                    for _ in range(n):
                        b = self.v[k]
                        k += 1
                        t, a = b & 31, b >> 5
                        if t == 0x17:
                            y.setdefault("(sabit)", []).append(self.s(int.from_bytes(self.v[k:k + a + 1], "little")))
                        if t in (0x1C, 0x1D):
                            break
                        k += a + 1 if t not in (0x1E, 0x1F) else 0
                except IndexError:
                    pass
            if c[6]:
                k = c[6]
                q = []
                for _ in range(4):
                    x, k = self.u(k)
                    q.append(x)
                for _ in range(q[0] + q[1]):
                    _, k = self.u(k)
                    _, k = self.u(k)
                for n in q[2:]:
                    j = 0
                    for _ in range(n):
                        x, k = self.u(k)
                        _, k = self.u(k)
                        o, k = self.u(k)
                        j += x
                        y.setdefault(self.s(self.m[j][2]), [])
                        if o:
                            self.kod(o, y[self.s(self.m[j][2])], d)
            yield ad[1:-1].replace("/", "."), y, d

    def kod(self, o, y, d):
        v = self.v
        n = struct.unpack("<I", v[o + 12:o + 16])[0]
        b = o + 16
        i = 0
        while i < n:
            p = b + 2 * i
            x = v[p]
            if x == 0 and v[p + 1] in (1, 2, 3):
                g, z = struct.unpack("<HI", v[p + 2:p + 8]) if v[p + 1] == 3 else (0, 0)
                if v[p + 1] == 3:
                    if g in (1, 2, 4) and z < 100_000:
                        d.append((g, v[p + 8:p + 8 + g * z]))
                    i += (z * g + 1) // 2 + 4
                else:
                    z = struct.unpack("<H", v[p + 2:p + 4])[0]
                    i += z * 2 + 4 if v[p + 1] == 1 else z * 4 + 2
                continue
            if x == 0x1A:
                y.append(self.s(struct.unpack("<H", v[p + 2:p + 4])[0]))
            elif x == 0x1B:
                y.append(self.s(struct.unpack("<I", v[p + 2:p + 6])[0]))
            i += BOY[x]


def dex(m, i):
    for g in list(m.b.desen.finditer(i.v))[:100]:
        f = g.group(0)
        if m.b.guven(f, False) == "kesin":
            m.t.flag(f.decode("utf-8", "replace"), "kesin", f"{i.kisa()}, Android kodundaki yazılar", i.zincir, dosya=i.yol if i.zincir else "")
    try:
        D = Dex(i.v)
        L = []
        for x in D.siniflar():
            L.append(x)
            if len(L) > 5000:
                break
    except (struct.error, IndexError, ValueError):
        m.not_al(f"{i.kisa()}: dex okunamadı.")
        return
    m.durum(f"{i.kisa()}: Android kodu (dex), {len(D.c)} sınıf, uygulamanın kendi sınıfı {len(L)}")
    c, yz = [], {}
    for ad, y, d in L:
        for u, z in y.items():
            for q in z:
                yz.setdefault(q, f"{ad}.{u}")
            if z:
                c.append(f"{ad}.{u}: " + " | ".join(repr(q) for q in z))
                if len(ad) > 3 and any(len(q) > 2 for q in z):
                    m.r.ekle("ÖNEMLİ FONKSİYONLAR", f"{ad}.{u}  yazıları: " + " | ".join(repr(q[:50]) for q in z[:6]))
        for g, b in d:
            n = [int.from_bytes(b[j:j + g], "little") for j in range(0, len(b), g)]
            c.append(f"{ad}: dizi {n[:200]}")
            m.diziler(b, i, f"{ad} sınıfındaki dizi", "sayı dizisini al")
            if len(n) >= 4 and all(x < 256 for x in n):
                m.metin(bytes(n), i, f"{ad} sınıfındaki sayı dizisi", sozcuk=False)
    y = m.t.cikti(f"{i.guvenli()}_yazilar.txt", "\n".join(c))
    if y:
        m.r.ekle("KAYNAK KOD", f"{i.kisa()}: uygulamanın kendi sınıflarındaki yazılar: {y}")
    k = [x for x in yz if len(x) > 1]
    if len(k) <= 3000:
        m.metin("\n".join(k), i, "Android kodundaki yazılar", sozcuk=True)
    for x in k[:3000]:
        if len(x) >= 4:
            m.metin(x, i, f"{yz[x]} içindeki yazı", sozcuk=len(x) < 80)
    m.r.yazilar("\n".join(k).encode("utf-8", "replace"), i.ad)
