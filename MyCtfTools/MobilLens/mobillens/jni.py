"""Uygulamanın C/C++ kitaplıkları (.so): Java_... fonksiyonları sanal işlemcide, sahte JNI ortamıyla yürütülür."""
import re
import struct
import time

from reverselens import ikili, jvm, kitaplik, taklit
from reverselens.jbcl import dz, yz
from reverselens.netvm import I8, Dizi, NetHata, Nesne
from reverselens.taklit import ORTAM

ENV, TABLO, VMP, VMT = ORTAM + 0xD0000, ORTAM + 0xD0100, ORTAM + 0xD0010, ORTAM + 0xD0C00
TIP = ("Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double")
HARF = dict(zip(TIP, "LZBCSIJFD"))
KAYMA = 1 << 40


def _adlar():
    c = {4: "GetVersion", 5: "DefineClass", 6: "FindClass", 10: "GetSuperclass", 11: "IsAssignableFrom", 13: "Throw", 14: "ThrowNew", 15: "ExceptionOccurred", 16: "ExceptionDescribe", 17: "ExceptionClear", 18: "FatalError", 19: "PushLocalFrame", 20: "PopLocalFrame", 21: "NewGlobalRef", 22: "DeleteGlobalRef", 23: "DeleteLocalRef", 24: "IsSameObject", 25: "NewLocalRef", 26: "EnsureLocalCapacity", 27: "AllocObject", 28: "NewObject", 29: "NewObjectV", 30: "NewObjectA", 31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID", 94: "GetFieldID", 113: "GetStaticMethodID", 144: "GetStaticFieldID", 163: "NewString", 164: "GetStringLength", 165: "GetStringChars", 166: "ReleaseStringChars", 167: "NewStringUTF", 168: "GetStringUTFLength", 169: "GetStringUTFChars", 170: "ReleaseStringUTFChars", 171: "GetArrayLength", 172: "NewObjectArray", 173: "GetObjectArrayElement", 174: "SetObjectArrayElement", 215: "RegisterNatives", 216: "UnregisterNatives", 217: "MonitorEnter", 218: "MonitorExit", 219: "GetJavaVM", 220: "GetStringRegion", 221: "GetStringUTFRegion", 222: "GetPrimitiveArrayCritical", 223: "ReleasePrimitiveArrayCritical", 224: "GetStringCritical", 225: "ReleaseStringCritical", 226: "NewWeakGlobalRef", 227: "DeleteWeakGlobalRef", 228: "ExceptionCheck", 232: "GetObjectRefType"}
    for i, t in enumerate(TIP + ("Void",)):
        for j, e in enumerate(("", "V", "A")):
            c[34 + 3 * i + j] = f"Call{t}Method{e}"
            c[64 + 3 * i + j] = f"CallNonvirtual{t}Method{e}"
            c[114 + 3 * i + j] = f"CallStatic{t}Method{e}"
    for i, t in enumerate(TIP):
        c[95 + i], c[104 + i] = f"Get{t}Field", f"Set{t}Field"
        c[145 + i], c[154 + i] = f"GetStatic{t}Field", f"SetStatic{t}Field"
        if i:
            for b, a in ((175, "New{}Array"), (183, "Get{}ArrayElements"), (191, "Release{}ArrayElements"), (199, "Get{}ArrayRegion"), (207, "Set{}ArrayRegion")):
                c[b + i - 1] = a.format(t)
    return c


class Ortam:
    """Bir .so dosyası ve onun sahte JNI ortamı"""
    def __init__(self, k, ad):
        self.k, self.ad = k, ad
        self.t = t = taklit.Taklit(k)
        self.kayitli, self.yuklendi, self.vm = {}, False, None
        self.tut, self.uy = {}, []
        n = t.n
        A = _adlar()
        q = "<Q" if n == 8 else "<I"
        for i in range(235):
            ad_ = "JNI_" + A.get(i, "bos")
            if ad_ not in kitaplik.F:
                kitaplik.F[ad_] = (lambda t, u=A.get(i, ""): t.jni.cagri(t, u))
            t.uc.mem_write(TABLO + n * i, struct.pack(q, t.sahte(ad_)))
        for i in range(8):
            ad_ = f"JNI_VM{i}"
            kitaplik.F.setdefault(ad_, lambda t, i=i: (t.koy_say(t.arg(1), ENV), 0)[1] if i in (4, 6, 7) else 0)
            t.uc.mem_write(VMT + n * i, struct.pack(q, t.sahte(ad_)))
        t.uc.mem_write(ENV, struct.pack(q, TABLO))
        t.uc.mem_write(VMP, struct.pack(q, VMT))
        t.jni = self
        self.sembol = {s.ad: s.adres for s in k.sembol if s.adres and not s.dis}

    # ---- nesne tutamaçları
    def ver(self, x):
        """Java nesnesi → tutamaç"""
        if x is None:
            return 0
        for a, y in self.tut.items():
            if y is x:
                return a
        a = 0x7A000000 + 16 * (len(self.tut) + 1)
        self.tut[a] = x
        return a

    def al(self, a):
        return self.tut.get(a)

    def don(self, x, t):
        """Java değeri → yazmaç"""
        if t in "L[":
            return self.ver(x)
        if isinstance(x, float):
            return int.from_bytes(struct.pack("<f" if t == "F" else "<d", x), "little")
        return int(x or 0)

    def degis(self, x, t):
        """Yazmaç → Java değeri"""
        c = t[:1]
        if c in "L[":
            return self.yazi(x)
        if c == "J":
            return jvm.w64(I8(x))
        if c == "F":
            return struct.unpack("<f", struct.pack("<I", x & 0xFFFFFFFF))[0]
        if c == "D":
            return struct.unpack("<d", struct.pack("<Q", x & (1 << 64) - 1))[0]
        return jvm.kis(jvm.w32(x), c)

    def _arg(self, t, u, bas, q):
        """Call...Method parametreleri: değişken sayıda, va_list veya jvalue dizisi"""
        c = []
        if u.endswith("A"):
            p = t.arg(bas)
            return [self.degis(t.say(p + 8 * i, 8), x) for i, x in enumerate(q)]
        if u.endswith("V") and not u.endswith("ObjectV") or u == "NewObjectV":
            p = t.arg(bas)
            if t.x64:
                gp, fp, yg, kay = t.say(p, 4), t.say(p + 4, 4), t.say(p + 8), t.say(p + 16)
                for x in q:
                    if x in ("F", "D"):
                        z = t.say(kay + fp, 8) if fp < 176 else t.say(yg, 8)
                        fp, yg = (fp + 16, yg) if fp < 176 else (fp, yg + 8)
                        c.append(struct.unpack("<d", z.to_bytes(8, "little"))[0])
                        continue
                    z = t.say(kay + gp, 8) if gp < 48 else t.say(yg, 8)
                    gp, yg = (gp + 8, yg) if gp < 48 else (gp, yg + 8)
                    c.append(self.degis(z, x))
            else:
                for x in q:
                    n = 8 if x in ("J", "D", "F") else 4
                    z = t.say(p, n)
                    c.append(struct.unpack("<d", z.to_bytes(8, "little"))[0] if x == "F" else self.degis(z, x))
                    p += n
            return c
        i = bas
        for x in q:
            c.append(self.degis(t.arg(i), x))
            i += 1
        return c

    # ---- JNI fonksiyonları
    def cagri(self, t, u):
        vm, a = self.vm, t.arg
        m = re.fullmatch(r"Call(Static|Nonvirtual)?(\w+?)Method([VA]?)", u)
        if m or u.startswith("NewObject") and u != "NewObjectArray":
            yer = 4 if m and m.group(1) == "Nonvirtual" else 3
            y = self.al(a(yer - 1))
            if not isinstance(y, tuple):
                return 0
            c, ad, d = y
            q, dn = jvm.tanim(d)
            ar = self._arg(t, u if not m else "X" + m.group(3), yer, q)
            try:
                if not m:
                    from reverselens.jbcl import kurucu
                    o = Nesne(c)
                    n = vm.yon.get((c, "<init>", d))
                    if n is not None:
                        vm.cagir(n, [o, *ar])
                        return self.ver(o)
                    return self.ver(kurucu(vm, c, o, ar, q) or o)
                o = self.al(a(1)) if m.group(1) != "Static" else None
                r = vm.cagri(c, ad, d, o, ar, q, dn, "invokestatic" if m.group(1) == "Static" else "invokevirtual")
            except NetHata as h:
                self.uy.append(h)
                return 0
            return self.don(r, dn[0]) if dn != "V" else None
        if u in ("FindClass", "DefineClass"):
            return self.ver(self._sinif(t.cyazi(a(1), 500).decode("utf-8", "replace").strip("L;")))
        if u == "GetObjectClass":
            o = self.al(a(1))
            return self.ver(self._sinif(o.tip if isinstance(o, Nesne) else "java/lang/String" if isinstance(o, str) else "java/lang/Object"))
        if u == "GetSuperclass":
            o = self.al(a(1))
            return self.ver(self._sinif(getattr(vm.S.get(o.d.get("sinif")), "ust", "java/lang/Object") if isinstance(o, Nesne) else "java/lang/Object"))
        if u in ("GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            c = self.al(a(1))
            return self.ver((c.d.get("sinif", "") if isinstance(c, Nesne) else "", t.cyazi(a(2), 500).decode("utf-8", "replace"), t.cyazi(a(3), 2000).decode("utf-8", "replace")))
        m = re.fullmatch(r"([GS]et)(Static)?(\w+)Field", u)
        if m:
            y = self.al(a(2))
            if not isinstance(y, tuple):
                return 0
            c, ad, d = y
            o = self.al(a(1))
            if m.group(1) == "Get":
                if m.group(2):
                    vm.kur(c)
                    x = vm.st.get((c, ad), vm.sabit_alan(c, ad, d))
                else:
                    x = o.d.get(ad, vm.sifir(d)) if isinstance(o, Nesne) else 0
                return self.don(x, d[0])
            x = self.degis(a(3), d)
            if m.group(2):
                vm.st[c, ad] = x
            elif isinstance(o, Nesne):
                o.d[ad] = x
            return None
        if u in ("NewStringUTF", "NewString"):
            if u == "NewStringUTF":
                if not a(1):
                    return 0
                s = t.cyazi(a(1), 1 << 20).decode("utf-8", "replace")
            else:
                s = t.bellek(a(1), 2 * min(a(2), 1 << 20)).decode("utf-16-le", "replace")
            vm.uret(s, vm.s.yer)
            return self.ver(_Yazi(s))
        if u in ("GetStringUTFChars", "GetStringChars", "GetStringCritical"):
            s = yz(vm, self.yazi(a(1)))
            b = s.encode("utf-8", "surrogatepass") + b"\0" if u == "GetStringUTFChars" else s.encode("utf-16-le", "surrogatepass") + b"\0\0"
            p = t.ayir(len(b) + 8)
            t.koy(p, b)
            if a(2):
                t.koy_say(a(2), 1, 1)
            return p
        if u in ("GetStringLength", "GetStringUTFLength"):
            s = yz(vm, self.yazi(a(1)))
            return len(s) if u == "GetStringLength" else len(s.encode("utf-8", "surrogatepass"))
        if u == "GetStringUTFRegion" or u == "GetStringRegion":
            s = yz(vm, self.yazi(a(1)))[a(2) & 0xFFFFFFFF:][:a(3) & 0xFFFFFFFF]
            t.koy(a(4), s.encode() + b"\0" if "UTF" in u else s.encode("utf-16-le"))
            return None
        if u == "GetArrayLength":
            x = self.al(a(1))
            return len(x) if isinstance(x, list) else 0
        if u == "NewObjectArray":
            return self.ver(dz([self.yazi(a(3))] * min(a(1) & 0xFFFFFFFF, 100_000), "Ljava/lang/Object;"))
        if u == "GetObjectArrayElement":
            x, i = self.al(a(1)), a(2) & 0xFFFFFFFF
            return self.ver(x[i]) if isinstance(x, list) and i < len(x) else 0
        if u == "SetObjectArrayElement":
            x, i = self.al(a(1)), a(2) & 0xFFFFFFFF
            if isinstance(x, list) and i < len(x):
                x[i] = self.yazi(a(3))
            return None
        m = re.fullmatch(r"(New|Get|Release|Set)(\w+?)Array(Elements|Region|Critical)?", u)
        if m or u in ("GetPrimitiveArrayCritical", "ReleasePrimitiveArrayCritical"):
            return self._dizi(t, u, m)
        if u == "RegisterNatives":
            c = self.al(a(1))
            for i in range(min(a(3) & 0xFFFFFFFF, 500)):
                p = a(2) + 3 * t.n * i
                self.kayitli[c.d.get("sinif", "") if isinstance(c, Nesne) else "", t.cyazi(t.say(p), 500).decode("utf-8", "replace"), t.cyazi(t.say(p + t.n), 2000).decode("utf-8", "replace")] = t.say(p + 2 * t.n) - t.kayma
            return 0
        if u in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef", "PopLocalFrame"):
            return a(1)
        if u == "GetVersion":
            return 0x10006
        if u == "GetJavaVM":
            t.koy_say(a(1), VMP)
            return 0
        if u == "IsSameObject":
            return int(a(1) == a(2) or self.al(a(1)) is self.al(a(2)))
        if u == "ThrowNew":
            c = self.al(a(1))
            self.uy.append(NetHata(c.d.get("sinif", "java/lang/RuntimeException") if isinstance(c, Nesne) else "java/lang/RuntimeException", t.cyazi(a(2), 1000).decode("utf-8", "replace")))
            return 0
        if u == "FatalError":
            vm.yaz(t.cyazi(a(1), 1000).decode("utf-8", "replace") + "\n")
        if u in ("ExceptionCheck", "ExceptionOccurred"):
            return int(bool(self.uy))
        if u == "ExceptionClear":
            self.uy.clear()
        if u == "IsInstanceOf":
            c = self.al(a(2))
            return int(vm.tur_mu(self.al(a(1)), c.d.get("sinif", "") if isinstance(c, Nesne) else ""))
        return 0

    def yazi(self, a):
        x = self.al(a)
        return x.s if isinstance(x, _Yazi) else x

    def _sinif(self, ad):
        for y in self.tut.values():
            if isinstance(y, Nesne) and y.tip == "java/lang/Class" and y.d.get("sinif") == ad:
                return y
        o = Nesne("java/lang/Class")
        o.d["sinif"] = ad
        return o

    def _dizi(self, t, u, m):
        a = t.arg
        if m and m.group(1) == "New":
            h = HARF.get(m.group(2), "B")
            return self.ver(dz([self.vm.sifir(h)] * min(a(1) & 0xFFFFFFFF, 1_000_000), h))
        x = self.al(a(1))
        if not isinstance(x, list):
            return 0
        h = x.tip if isinstance(x, Dizi) else "B"
        n = {"Z": 1, "B": 1, "C": 2, "S": 2, "I": 4, "F": 4, "J": 8, "D": 8}.get(h, 1)
        p = lambda z: b"".join(self.don(y, h).__and__((1 << 8 * n) - 1).to_bytes(n, "little") for y in z)
        g = lambda b: [self.degis(int.from_bytes(b[i:i + n], "little"), h) for i in range(0, len(b) - n + 1, n)]
        if u.startswith("Get") and "Region" not in u:
            b = p(x)
            q = t.ayir(len(b) + 8)
            t.koy(q, b)
            if a(2):
                t.koy_say(a(2), 1, 1)
            return q
        if u.startswith("Release"):
            if a(3) & 0xFFFFFFFF != 2:
                x[:] = g(t.bellek(a(2), n * len(x)))
            return None
        i, k = a(2) & 0xFFFFFFFF, a(3) & 0xFFFFFFFF
        if u.startswith("Get"):
            t.koy(a(4), p(x[i:i + k]))
        else:
            y = g(t.bellek(a(4), n * min(k, 1_000_000)))
            x[i:i + len(y)] = y
            if h == "B" and len(y) >= 4:
                self.vm.uret(bytes(z & 255 for z in y), self.vm.s.yer)
        return None

    # ---- Java'dan çağrı
    def yurut(self, vm, adres, p):
        s = vm.s
        kalan = max(0.3, min(vm.bitis - time.time(), 20))
        r = self.t.calis(b"", [], sure=kalan, sinir=5_000_000, basla=adres, basla_arg=p, kip="izle")
        s.cikti += r.cikti
        s.kiyas += [(f"{a} (lib{self.ad}.so)", b, c, KAYMA + d) for a, b, c, d in r.kiyas]
        s.cmp += [(KAYMA + a, b, c, d) for a, b, c, d in r.cmp[:50_000]]
        s.blok |= {KAYMA + a for a in r.blok}
        s.olay += r.olay
        for x in r.uretilen:
            s.uretilen.setdefault(x, vm.s.yer)
        x = self.t.r("a")
        if r.neden not in ("bitti",) and "çıkış" not in r.neden:
            s.olay.append((f"lib{self.ad}.so yarıda kaldı", f"{r.neden}, 0x{r.yer:x}"))
        return x


class _Yazi:
    """NewStringUTF ile yaratılan yazı: aynı içerik başka tutamaç"""
    def __init__(self, s):
        self.s = s


kitaplik.F["__android_log_print"] = lambda t: (t.jni.vm.yaz(t.cyazi(t.arg(1)).decode("utf-8", "replace") + ": " + _log(t) + "\n") if getattr(t, "jni", None) else None, 0)[1]
kitaplik.F["__android_log_write"] = lambda t: (t.jni.vm.yaz(t.cyazi(t.arg(1)).decode("utf-8", "replace") + ": " + t.cyazi(t.arg(2)).decode("utf-8", "replace") + "\n") if getattr(t, "jni", None) else None, 0)[1]
kitaplik.F.setdefault("__strlen_chk", lambda t: len(t.cyazi(t.arg(0), 1 << 20)))
kitaplik.F.setdefault("__system_property_get", lambda t: (t.koy(t.arg(1), b"\0"), 0)[1])


def _log(t):
    try:
        return kitaplik.bicimle(t, t.cyazi(t.arg(2)), 3).decode("utf-8", "replace")
    except Exception:
        return t.cyazi(t.arg(2)).decode("utf-8", "replace")


def ad_yap(c, u, t=""):
    """JNI ad kuralı: Java_paket_Sinif_yontem"""
    k = lambda x: "".join(h if h.isascii() and h.isalnum() else {"/": "_", "_": "_1", ";": "_2", "[": "_3"}.get(h, f"_0{ord(h):04x}") for h in x)
    y = f"Java_{k(c)}_{k(u)}"
    return y + "__" + k(t[1:t.index(")")]) if t else y


def kitaplar(apk):
    """APK'daki .so dosyaları: x86_64, yoksa x86 yürütülür"""
    if getattr(apk, "jni", None) is None:
        apk.jni = []
        for abi in ("x86_64", "x86"):
            L = [a for a in apk.adlar if a.startswith(f"lib/{abi}/") and a.endswith(".so")]
            for a in L:
                ad = a.rsplit("/", 1)[-1][3:-3]
                if ad in ("c++_shared", "flutter", "app", "unity", "il2cpp", "main", "mono", "godot_android", "hermes", "reactnativejni", "fbjni", "jsc"):
                    continue
                try:
                    k = ikili.ac(apk.oku(a))
                    if k is not None:
                        apk.jni.append(Ortam(k, ad))
                except Exception:
                    continue
            if L:
                break
    return apk.jni


def cagir(vm, c, y, p):
    """native yöntem çağrısı"""
    u, t = y[1], y[2]
    q, dn = jvm.tanim(t)
    for o in kitaplar(vm.apk):
        o.vm = vm
        if not o.yuklendi:
            o.yuklendi = True
            if "JNI_OnLoad" in o.sembol:
                o.t.calis(b"", [], sure=5, sinir=5_000_000, basla=o.sembol["JNI_OnLoad"], basla_arg=(VMP, 0), kip="hizli")
        a = o.kayitli.get((c, u, t)) or o.sembol.get(ad_yap(c, u)) or o.sembol.get(ad_yap(c, u, t))
        if not a:
            continue
        o.tut, o.uy = {a_: x for a_, x in o.tut.items() if isinstance(x, Nesne) and x.tip == "java/lang/Class"}, []
        ben, ar = (o._sinif(c), p) if y[0] & 8 else (p[0], p[1:])
        L = [ENV, o.ver(ben)]
        for x, z in zip(ar, q):
            w = o.don(x, z[0])
            if o.t.x64 or z not in ("J", "D"):
                L.append(w & (1 << 64) - 1)
            else:
                L += [w & 0xFFFFFFFF, w >> 32 & 0xFFFFFFFF]
        r = o.yurut(vm, a, L)
        if o.uy:
            raise o.uy.pop()
        if dn == "V":
            return None
        x = o.degis(r, dn)
        x = x.s if isinstance(x, _Yazi) else x
        if dn == "J" and not o.t.x64:
            x = jvm.w64(I8(r | o.t.r("d") << 32))
        return x
    vm.s.olay.append(("bulunamayan native fonksiyon", f"{c.replace('/', '.')}.{u}"))
    return vm.sifir(dn) if dn != "V" else None
