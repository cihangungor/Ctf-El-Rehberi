"""MobilLens motoru: APK'yı açar, okur, kodunu sanal makinede yürütür."""
import hashlib
import io
import os
import re
import struct
import zipfile

from reverselens import java, pykod
from reverselens import motor as rm

from . import apk as A
from . import dalvik
from . import istek_rapor as IR
from .rapor import URapor

SONUC = "mobillens_sonuc"
KONTROL = re.compile(r"(?i)\bsu\b|supersu|magisk|busybox|test-keys|goldfish|ranchu|genymotion|emulator|sdk_gphone|frida|xposed|isDebuggerConnected|/system/xbin")


class Motor(rm.Motor):
    def __init__(self, *a):
        super().__init__(*a)
        self.r = URapor()
        self.uyg_say = 0
        self.vmler, self.js, self.adresler = [], [], []     # API istekleri raporu için

    def incele(self, i):
        v = i.v
        if v[:4] == b"PK\x03\x04" or v[:2] == b"PK":
            try:
                z = zipfile.ZipFile(io.BytesIO(v))
                ad = z.namelist()
            except (zipfile.BadZipFile, ValueError, NotImplementedError):
                ad = []
            if any(x.count("/") < 2 and x.rsplit("/", 1)[-1] in ("AndroidManifest.xml", "classes.dex") for x in ad):
                return self.uygulama(i)
            if any(x.endswith(".apk") for x in ad):  # .xapk, .apks, içinde APK olan ZIP
                for x in sorted((x for x in ad if x.endswith(".apk")), key=lambda x: (not re.search(r"base|universal", x), -z.getinfo(x).file_size))[:4]:
                    self.dosya(z.read(x), i, f"arşivden çıkar ({x})", ad=os.path.basename(x))
                return None
        if v[:4] == b"dex\n":
            self.r.ekle("UYGULAMA", f"{i.kisa()}: Android kodu (DEX)")
            java.dex(self, i)
            try:
                self.yurut(i, _DexTek(), [dalvik.DexDosya(v)])
            except (struct.error, IndexError, ValueError):
                self.not_al(f"{i.kisa()}: DEX yürütülemedi.")
            return None
        return super().incele(i)

    # ------------------------------------------------------------ uygulama
    def uygulama(self, i):
        self.uyg_say += 1
        r = self.r
        p = A.Apk(i.v)
        ad = i.kisa()
        self.durum(f"{ad}: Android uygulaması, paket adı {p.paket or 'bilinmiyor'}, {len(p.adlar)} dosya")
        for h in p.hata:
            self.not_al(f"{ad}: {h}, dosya bilerek bozulmuş olabilir.")
        self.kimlik(i, p)
        self.kaynaklar_yaz(i, p)
        D = []
        for a, v in p.dexler():
            try:
                D.append(dalvik.DexDosya(v))
            except (struct.error, IndexError, ValueError):
                self.not_al(f"{ad}: {a} okunamadı, bozulmuş olabilir.")
                continue
            java.dex(self, _Parca(i, v, a))
            self.gorulen.add((len(v), hash(v)))
        if D:
            self.yurut(i, p, D)
        self.teknoloji(i, p)
        self.sayfalar(p)
        java.apk_dosyalar(self, i, p.z)
        r.ekle("ELLE DEVAM ET", f"Kaynak kodunu okumak için: jadx-gui {i.yol or i.yer}")
        r.ekle("ELLE DEVAM ET", "Emülatörde açmak, kodu değiştirmek: Mobil.md rehberine bak")

    def kimlik(self, i, p):
        r, m = self.r, p.manifest
        r.ekle("UYGULAMA", f"{i.kisa()}: paket adı {p.paket}")
        if p.res and m:
            u = m.bul("application")
            e = p.coz(u[0].al("label")) if u else None
            if isinstance(e, str):
                r.ekle("UYGULAMA", f"  uygulama adı: {e}")
        if m:
            s = m.bul("uses-sdk")
            s = s[0] if s else None
            g = lambda x: f"{x} (Android {A.SDK[x]})" if x in A.SDK else str(x)
            r.ekle("UYGULAMA", f"  sürüm: {p.coz(m.al('versionName'))} ({m.al('versionCode')})" + (f"   en düşük Android: {g(s.al('minSdkVersion'))}   hedef: {g(s.al('targetSdkVersion'))}" if s else ""))
        r.ekle("UYGULAMA", f"  MD5: {hashlib.md5(i.v).hexdigest()}   SHA-256: {hashlib.sha256(i.v).hexdigest()}")
        for x in p.imza():
            r.ekle("UYGULAMA", "  " + x)
        for x in p.teknoloji():
            r.ekle("UYGULAMA", "  " + x)
        if not m:
            return
        for d in m.bul("uses-permission"):
            x = str(p.coz(d.al("name")))
            k = x.rsplit(".", 1)[-1]
            r.ekle("İZİNLER", x + (f"   ({A.TEHLIKELI[k]})" if k in A.TEHLIKELI else ""))
        for d in m.bul("permission"):
            r.ekle("İZİNLER", f"uygulamanın tanımladığı izin: {p.coz(d.al('name'))}")
        for tur, ad, acik, ey, bag, izin, bas in p.bilesen:
            if ad.startswith(("androidx/", "com/google/")):
                continue
            s = ad.replace("/", ".") + ("   ← ilk açılan ekran" if bas else "   (dışarıdan açılabilir: exported)" if acik else "")
            s += f"   izin: {p.coz(izin)}" if izin else ""
            if ey and not bas:
                s += "   eylem: " + ", ".join(ey[:4])
            for b in bag:
                s += f"   bağlantı: {b}"
            r.ekle("EKRANLAR" if tur.startswith("activity") else "SERVİSLER VE ALICILAR", s if tur.startswith("activity") else f"{tur}: {s}")
            if acik and not bas and tur.startswith("activity"):
                r.ekle("ELLE DEVAM ET", f"Gizli ekranı emülatörde açmak için: adb shell am start -n {p.paket}/{ad.replace('/', '.')}")
        for d in m.bul("meta-data"):
            x = p.coz(d.al("value") if d.al("value") is not None else d.al("resource"))
            if x not in (None, "") and not re.match(r"androidx|com\.google\.android\.(?:gms\.version|play)|android\.", str(p.coz(d.al("name")))):
                r.ekle("ADRESLER VE ANAHTARLAR", f"manifest: {p.coz(d.al('name'))} = {x}")
                if isinstance(x, str):
                    self.metin(x, i, f"AndroidManifest.xml, {p.coz(d.al('name'))}", sozcuk=True)
        u = m.bul("application")
        if u:
            for k, s in (("debuggable", "debuggable açık: uygulamaya hata ayıklayıcı bağlanabilir"), ("allowBackup", "allowBackup açık: verileri adb backup ile alınabilir"), ("usesCleartextTraffic", "usesCleartextTraffic açık: şifresiz HTTP kullanabilir")):
                if p.coz(u[0].al(k)) in (True, "true"):
                    r.ekle("GÜVENLİK AYARLARI", s)
        # manifestteki bütün değerler (gizlenmiş yazı olabilir)
        c = [f"{d.ad} {k}={p.coz(x)}" for d in m.hepsi() for k, x in d.oz.items()]
        self.t.cikti(f"{i.guvenli()}_AndroidManifest.txt", xml_yaz(m, p))
        self.metin("\n".join(dict.fromkeys(x.split("=", 1)[1] for x in c if len(x.split("=", 1)[1]) >= 4)), i, "AndroidManifest.xml", sozcuk=False)

    def kaynaklar_yaz(self, i, p):
        """strings.xml ve diğer değerler, adlarıyla"""
        if not p.res:
            return
        c, y = [], []
        for kim, (tur, ad, d) in p.res.k.items():
            for dil, x in d.items():
                if tur in ("string", "array", "plurals", "integer", "raw", "xml", "bool"):
                    for z in x if isinstance(x, list) else [x]:
                        z = p.coz(z)
                        c.append(f"{tur}/{ad}{f' ({dil})' if dil else ''} = {z}")
                        if tur == "string" and isinstance(z, str) and not java.OLAGAN_A.match(ad) and not re.match(r"(?:abc|mtrl|material|m3c?|common_google|exo|androidx|call_notification|bottom_sheet|character_counter|clear_text|error_icon|exposed_dropdown|fab_|icon_content|item_view|nav_|navigation|password_toggle|path_password|search_menu|searchbar|searchview|side_sheet|status_bar|appbar|hide_bottom|chip_text|error_a11y|project_id|gcm|google_)", ad):
                            y.append((ad, z, dil))
        self.t.cikti(f"{i.guvenli()}_strings.txt", "\n".join(c))
        self.adresler += [(z, f"strings.xml, {ad}") for ad, z, _ in y if "/" in z]
        cok = {}
        for ad, _, dil in y:
            cok[ad] = cok.get(ad, 0) + bool(dil)
        y = [x for x in y if cok[x[0]] < 25] or y       # 25'ten çok dile çevrilmiş yazı Android kitaplığınındır
        for ad, z, dil in sorted(y, key=lambda x: bool(x[2]))[:400]:
            if ad not in ("app_name",) or len(y) < 5:
                self.r.ekle("KAYNAKLARDAKİ YAZILAR", f"{ad}{f' ({dil})' if dil else ''} = {z}")
        self.metin("\n".join(z for _, z, _ in y), i, "strings.xml", sozcuk=len(y) < 1000)
        for ad, z, _ in y[:2000]:
            if len(z) >= 4:
                self.metin(z, i, f"strings.xml, {ad}", sozcuk=len(z) < 80)
        b = "\n".join(c).encode("utf-8", "replace")
        self.anahtarlar(b, "strings.xml")
        self.r.yazilar(b, "strings.xml")

    def anahtarlar(self, b, yer):
        for d, ad in A.ANAHTAR:
            for m in list(d.finditer(b))[:10]:
                self.r.ekle("ADRESLER VE ANAHTARLAR", f"{ad}: {m.group(0).decode('utf-8', 'replace')}   ({yer})")

    def yurut(self, i, p, D):
        """Dalvik kodunu sanal makinede yürüt"""
        from .cerceve import AndroidVm
        vm = AndroidVm(D, p)
        self.vmler.append(vm)
        n = sum(vm.kendi(s.ad) for s in vm.S.values())
        self.r.ekle("UYGULAMA", f"  {len(vm.S)} sınıf, uygulamanın kendi sınıfı {n}")
        c = []
        for s in vm.S.values():
            if vm.kendi(s.ad) and len(c) < 400_000:
                c.append(f"\n===== {s.ad.replace('/', '.')}  (üst sınıf {s.ust})")
                c += [f"  alan {a}: {t}" + (f" = {e['deger']!r}" if e.get("deger") is not None else "") for _, a, t, e in s.alan]
                for y in s.yontem:
                    c += [f"  {y[1]}{y[2]}" + ("   (native: kodu .so dosyasında)" if y[0] & 0x100 else "")] + dalvik.liste(s, y)
        y = self.t.cikti(f"{i.guvenli()}_kod.txt", "\n".join(c))
        if y:
            self.r.ekle("KAYNAK KOD", f"{i.kisa()}: uygulamanın kendi sınıflarının komut listesi: {y}")
        for s in vm.S.values():
            if vm.kendi(s.ad):
                for f, a, t, e in s.alan:
                    x = e.get("deger")
                    if isinstance(x, str) and "/" in x:
                        self.adresler.append((x, f"{s.ad.replace('/', '.')}.{a}"))
                    if isinstance(x, str) and len(x) >= 4:
                        self.metin(x, i, f"{s.ad.replace('/', '.')}.{a} sabiti", sozcuk=len(x) < 80)
        b = "\0".join({x for d in D for x in d._s.values()} | {d.s(k) for d in D for k in range(min(d.sn, 200_000))}).encode("utf-8", "replace")
        self.anahtarlar(b, "Android kodu")
        k = {}
        for s in vm.S.values():
            for n_, y in ((s.ad, y) for y in s.yontem if vm.kendi(s.ad)):
                if y[3].get("kod"):
                    try:
                        for _, ad, d, _ in s.D.komutlar(y[3]["kod"])[2]:
                            if ad == "const-string" and "/" in d[1] and len(d[1]) < 400:
                                self.adresler.append((d[1], f"{n_.replace('/', '.')}.{y[1]}"))
                            if ad == "const-string" and KONTROL.search(d[1]) and len(d[1]) < 60:
                                k.setdefault(f"{n_.replace('/', '.')}.{y[1]}", []).append(d[1])
                    except (struct.error, IndexError, ValueError):
                        continue
        for a, x in k.items():
            self.r.ekle("HATA AYIKLAYICI, ROOT VE EMÜLATÖR KONTROLLERİ", f"{a} şunlara bakıyor: {', '.join(dict.fromkeys(x))}")
        if not self.vakit():
            return
        if vm.ana_ekran:
            self.durum(f"{i.kisa()}: uygulama sanal olarak açılıyor, {vm.ana_ekran.replace('/', '.')} (telefonunda çalıştırılmaz)")
        c = pykod.vm_coz(self, i, vm)
        vm.ag.hesaplananlar()
        self.ekranlar(vm, p)
        for x in getattr(p, "jni", None) or []:
            self.r.ekle("KİTAPLIKLAR (.so)", f"lib{x.ad}.so: " + ", ".join([a for a in x.sembol if a.startswith("Java_")][:20] + [f"{k[1]} (0x{a:x})" for k, a in x.kayitli.items()][:20]))
        if [a for a in p.adlar if a.endswith(".so")] and not any(a.startswith("lib/x86") for a in p.adlar) and any(y[0] & 0x100 for s in vm.S.values() if vm.kendi(s.ad) for y in s.yontem):
            self.not_al(f"{i.kisa()}: native kitaplık yalnızca ARM işlemci için derlenmiş, yürütülemez. Ghidra ile aç: lib/arm64-v8a/")
        return c

    def ekranlar(self, vm, p):
        """Her ekranda ne görünüyor: yazılar, resimler, renkler (flag bazen yalnızca ekranda çizilidir)"""
        for e, k in vm.ekranda.items():
            if not vm.oz(e):
                continue
            c = []
            for kim in k:
                y = p.layout(kim)
                for d in y.hepsi() if y else ():
                    s = []
                    for q, on in (("text", ""), ("hint", "ipucu "), ("contentDescription", "açıklama "), ("src", "resim "), ("srcCompat", "resim "), ("background", "arka plan ")):
                        z = p.coz(d.al(q)) if d.al(q) is not None else None
                        if isinstance(z, str) and z and not z.startswith("@") and not (q == "background" and z.endswith(".xml")):
                            s.append(on + z)
                    if str(d.al("visibility")) in ("1", "2", "invisible", "gone") and s:
                        s.append("GİZLİ")
                    if s and d.ad not in ("include",) and (len(s) > 1 or not s[0].startswith("arka plan") or "Image" in d.ad or d.ad == "View"):
                        c.append(f"[{d.ad.rsplit('.', 1)[-1]}: {', '.join(s)}]" if not (len(s) == 1 and d.al("text") is not None) else s[0])
            if c:
                self.r.ekle("EKRANLARDA GÖRÜNENLER", f"{e.replace('/', '.')}{'' if e == vm.ana_ekran else '   (ilk ekran değil)'}: " + "  ".join(c[:60])[:3000])

    def teknoloji(self, i, p):
        """Kodu DEX dışında duran uygulamalar"""
        for a in p.adlar:
            k = a.rsplit("/", 1)[-1]
            if a == "assets/index.android.bundle":
                v = p.oku(a) or b""
                if v[:8] == bytes.fromhex("c61fbc03c103191f"):
                    self.not_al(f"{i.kisa()}: React Native kodu Hermes ile derlenmiş, yalnızca yazılarına bakıldı.")
                y = rm.yazilar(v, 4) if b"\0" in v[:4000] else re.findall(r"[\"'`]([^\"'`\n]{4,300})[\"'`]", v.decode("utf-8", "replace"))
                self._uzun(i, y, a)
            elif k in ("libapp.so", "global-metadata.dat") and ("arm64" in a or "x86_64" in a or k.endswith(".dat")):
                v = p.oku(a) or b""
                self._uzun(i, rm.yazilar(v, 5), a)
                if k == "libapp.so" and not getattr(self, "dart", None):
                    self.dart = sorted({x.decode() for x in re.findall(rb"package:(" + re.escape((re.search(rb"package:(\w+)/main\.dart", v) or [b"", b"-"])[1]) + rb"/[\w/]+\.dart)", v)})
                    if self.dart:
                        self.r.ekle("KAYNAK KOD", "Uygulamanın kendi Dart dosyaları: " + ", ".join(self.dart[:40]))
                    from flaglens.sonraki import YOL, Durum
                    self.t.adim.append(Durum(YOL + 0.3, "Bu bir Flutter uygulaması: kodu Java değil Dart, hepsi libapp.so içinde" + (f". Kendi dosyaları: {', '.join(x.split('/', 1)[1] for x in self.dart[:6])}" if self.dart else ""), "JADX bu kodu göstermez, araç da yürütemez", "Kodu blutter ile çıkar (github.com/worawit/blutter): `python3 blutter.py uygulama/lib/arm64-v8a cikti/`", "cikti/asm/ klasöründe uygulamanın adını taşıyan dosyaları oku: adresler, anahtarlar, fonksiyonlar", "Flag sunucudan geliyorsa trafiği izle. Flutter telefonun proxy ayarına uymaz, önce yama gerekir: `pip install reflutter` sonra `reflutter uygulama.apk` (Mobil.md)", uzun=False))
            elif re.search(r"assemblies(?:\.\w+)?\.blob$|libassemblies.*\.so$|assemblies/[^/]+\.dll$", a):
                v = p.oku(a) or b""
                L = [v] if v[:2] == b"MZ" else A.xamarin(v)
                for n, d in enumerate(L):
                    m = re.search(rb"\0([A-Za-z][\w.\-]{1,60})\.dll\0", d)
                    ad = m.group(1).decode() if m else k
                    if re.match(r"(?:System|Mono|Xamarin|Microsoft|mscorlib|netstandard|Java\.Interop|_Microsoft|GoogleGson|Jsr305)", ad):
                        continue
                    self.dosya(d, i, f"{a} içindeki {ad}.dll", ad=f"{ad}.dll", goster=30)
            elif a.startswith("assets/") and a.endswith((".gdc", ".pck")):
                v = p.oku(a) or b""
                if v[:4] in (b"GDSC", b"GDPC"):
                    self.dosya(v, i, f"APK içindeki {a}", ad=k, goster=60)
            elif a.endswith("Assembly-CSharp.dll"):
                self.dosya(p.oku(a) or b"", i, f"APK içindeki {a}", ad=k, goster=60)

    def sayfalar(self, p):
        """assets içindeki JavaScript ve HTML: fetch, axios, $.ajax. Kitaplıklardaki (.so) adresler"""
        for a in p.adlar:
            js = re.match(r"assets/.*\.(?:js|mjs|html?|bundle|jsx?|json|xml|txt|properties|cfg|conf|env)$", a)
            if not js and not (a.startswith(("lib/x86_64/", "lib/arm64")) and a.endswith(".so")):
                continue
            v = p.oku(a) or b""
            if len(v) > 40_000_000:
                continue
            if js:
                s = v.decode("utf-8", "replace")
                if b"\0" not in v[:4000]:
                    self.js += IR.js_istekler(s, a)
                    y = re.findall(r"[\"'`]([^\"'`\n]{4,300})[\"'`]", s) + IR.URL.findall(s)
                else:
                    y = rm.yazilar(v, 5)
            else:
                y = [x for x in rm.yazilar(v, 8) if "://" in x]
            self.adresler += [(x, a) for x in dict.fromkeys(y) if "/" in x][:5000]

    def api_yaz(self):
        """API istekleri raporu → [(yöntem ve adres, curl)]"""
        L, ad, yol, pin = IR.topla(self.vmler, self.js, self.adresler)
        s = IR.yaz(L, ad, yol, pin)
        if not s:
            return []
        with open(self.t.yol(IR.DOSYA), "w", encoding="utf-8") as f:
            f.write(s)
        for i in L[:60]:
            self.r.ekle("API İSTEKLERİ", f"{i.yontem} {i.url}")
        for u, y in ad[:20]:
            self.r.ekle("API İSTEKLERİ", f"kodda geçen adres: {u}   ({y})")
        self.r.ekle("API İSTEKLERİ", f"Hazır curl komutları ve açıklamaları: {IR.DOSYA}")
        return [(f"{i.yontem} {i.url}", IR.curl(i)) for i in L] + [(f"kodda geçen adres: {u}", f"curl -i {IR.tirnak(u)}") for u, _ in ad]

    def _uzun(self, i, y, a):
        y = list(dict.fromkeys(y))
        self.adresler += [(x, a) for x in y if "/" in x and len(x) < 400][:5000]
        z = self.t.cikti(f"{i.guvenli()}_{a.rsplit('/', 1)[-1]}_yazilar.txt", "\n".join(y))
        if z:
            self.r.ekle("KAYNAK KOD", f"{a} içindeki yazılar: {z}")
        b = "\n".join(y).encode("utf-8", "replace")
        for m in list(self.b.desen.finditer(b))[:100]:
            if self.b.guven(m.group(0), False) == "kesin":
                self.t.flag(m.group(0).decode("utf-8", "replace"), "kesin", f"{i.kisa()}, {a}", i.zincir + (f"{a} içindeki yazılar",))
        self.anahtarlar(b, a)
        self.r.yazilar(b, a)
        k = [x for x in y if 8 <= len(x) <= 300 and not re.search(r"\s", x) and re.search(r"[0-9=+/_{}]", x)]
        self.metin("\n".join(k[:3000]), i, f"{a} içindeki yazılar", sozcuk=False)


class _Parca:
    """APK içindeki DEX: APK'nın yeriyle birlikte"""
    def __init__(self, i, v, ad):
        self.i, self.v, self.ad = i, v, ad

    def __getattr__(self, a):
        return getattr(self.i, a)

    def kisa(self):
        return self.i.kisa() if self.ad == "classes.dex" else f"{self.i.kisa()} ▸ {self.ad}"

    def guvenli(self):
        return self.i.guvenli() + ("" if self.ad == "classes.dex" else "_" + re.sub(r"\W+", "_", self.ad))


class _DexTek:
    """Yalnızca .dex verilmişse boş uygulama"""
    res = manifest = None
    paket = uygulama = ""
    adlar, ekranlar, bilesen = [], [], []

    def oku(self, ad):
        return None

    def layout(self, kim):
        return None


def xml_yaz(d, p, g=0):
    s = " " * (2 * g) + f"<{d.ad}" + "".join(f' {k}="{p.coz(x)}"' for k, x in d.oz.items())
    if not d.cocuk:
        return s + "/>"
    return s + ">\n" + "\n".join(xml_yaz(c, p, g + 1) for c in d.cocuk) + "\n" + " " * (2 * g) + f"</{d.ad}>"

