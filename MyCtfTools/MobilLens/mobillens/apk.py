"""APK okuma: manifest, kaynaklar, imza, kullanılan teknoloji."""
import hashlib
import io
import re
import struct
import zipfile

from .kaynak import Arsc, axml

TEHLIKELI = {"READ_SMS": "SMS'leri okur", "RECEIVE_SMS": "gelen SMS'i yakalar", "SEND_SMS": "SMS gönderir", "READ_CONTACTS": "rehberi okur", "RECORD_AUDIO": "ses kaydeder", "CAMERA": "kamerayı kullanır", "ACCESS_FINE_LOCATION": "tam konumu alır", "ACCESS_COARSE_LOCATION": "yaklaşık konumu alır", "READ_CALL_LOG": "arama kayıtlarını okur", "CALL_PHONE": "arama yapar", "READ_PHONE_STATE": "telefon numarası ve IMEI okur", "SYSTEM_ALERT_WINDOW": "başka uygulamaların üstüne çizer", "BIND_ACCESSIBILITY_SERVICE": "ekranı okur ve dokunur (casusluk belirtisi)", "RECEIVE_BOOT_COMPLETED": "telefon açılınca çalışır", "REQUEST_INSTALL_PACKAGES": "başka uygulama kurar", "WRITE_EXTERNAL_STORAGE": "hafıza kartına yazar", "READ_EXTERNAL_STORAGE": "hafıza kartını okur", "BIND_DEVICE_ADMIN": "cihaz yöneticisi olur", "INTERNET": "internete bağlanır", "QUERY_ALL_PACKAGES": "kurulu uygulamaları görür"}
ANAHTAR = [(re.compile(p), ad) for p, ad in ((rb"AIza[0-9A-Za-z_\-]{35}", "Google API anahtarı"), (rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS erişim anahtarı"), (rb"\bgh[pousr]_[0-9A-Za-z]{36}\b", "GitHub anahtarı"), (rb"\bsk_live_[0-9a-zA-Z]{20,}", "Stripe anahtarı"), (rb"\bxox[abpr]-[0-9A-Za-z-]{10,}", "Slack anahtarı"), (rb"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*", "JWT"), (rb"[\w.-]+\.firebaseio\.com|[\w.-]+\.firebasedatabase\.app", "Firebase veritabanı"), (rb"[\w.-]+\.(?:appspot\.com|firebasestorage\.app)", "Firebase deposu"), (rb"-----BEGIN [A-Z ]+-----", "PEM anahtar veya sertifika"), (rb"\b\d{8,10}:AA[\w-]{33}\b", "Telegram bot anahtarı"), (rb"https://discord(?:app)?\.com/api/webhooks/[\w/-]+", "Discord webhook"))]
SDK = {14: "4.0", 15: "4.0.3", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16"}


class Apk:
    def __init__(self, v):
        self.z = zipfile.ZipFile(io.BytesIO(v))
        self.adlar = list(dict.fromkeys(self.z.namelist()))
        k = [a[:-19] for a in self.adlar if a.endswith("/AndroidManifest.xml") and a.count("/") == 1]
        self.kok = k[0] if k and "AndroidManifest.xml" not in self.adlar else ""       # klasör olarak yeniden ZIP'lenmiş APK
        if self.kok:
            self.adlar = [a[len(self.kok):] for a in self.adlar if a.startswith(self.kok) and len(a) > len(self.kok)]
        self.hata = []
        self.res = None
        r = self.oku("resources.arsc")
        if r:
            try:
                self.res = Arsc(r)
            except (struct.error, IndexError, ValueError):
                self.hata.append("resources.arsc okunamadı")
        self._l = {}
        self.manifest = None
        m = self.oku("AndroidManifest.xml")
        if m:
            try:
                self.manifest = axml(m)
            except Exception:
                self.hata.append("AndroidManifest.xml okunamadı")
        self.paket = (self.manifest.al("package") if self.manifest else "") or (self.res.paket if self.res else "") or ""
        self.uygulama, self.bilesen, self.ekranlar = "", [], []
        if self.manifest:
            self._bilesenler()

    def oku(self, ad):
        try:
            return self.z.read(self.kok + ad)
        except (KeyError, RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, ValueError, EOFError):
            return None
        except Exception:                           # bozuk sıkıştırma başlığı
            return None

    def coz(self, x):
        y = self.res.coz(x) if isinstance(x, tuple) and self.res else x
        return y if not isinstance(y, tuple) else f"@{y[1]:08x}"

    def tam(self, ad):
        """".MainActivity" → paket/MainActivity"""
        ad = str(ad or "")
        ad = self.paket + ad if ad.startswith(".") else ad if "." in ad else f"{self.paket}.{ad}"
        return ad.replace(".", "/")

    def _bilesenler(self):
        """[(tür, sınıf, dışarıya açık mı, [eylemler], [bağlantılar], izin, başlangıç mı)]"""
        u = self.manifest.bul("application")
        u = u[0] if u else None
        if u is None:
            return
        self.uyg = u
        if u.al("name"):
            self.uygulama = self.tam(self.coz(u.al("name")))
        for d in u.cocuk:
            if d.ad not in ("activity", "activity-alias", "service", "receiver", "provider"):
                continue
            ey, ka, bag = [], [], []
            for f in d.bul("intent-filter"):
                ey += [str(self.coz(x.al("name"))) for x in f.bul("action")]
                ka += [str(self.coz(x.al("name"))) for x in f.bul("category")]
                for x in f.bul("data"):
                    y = {k: str(self.coz(z)) for k, z in x.oz.items()}
                    if y.get("scheme") or y.get("host"):
                        bag.append(f"{y.get('scheme', '*')}://{y.get('host', '')}{y.get('path') or y.get('pathPrefix') or y.get('pathPattern') or ''}")
            acik = self.coz(d.al("exported"))
            acik = bool(ey) if acik is None else acik in (True, "true", -1, 1)
            ad = self.tam(self.coz(d.al("targetActivity") or d.al("name")))
            bas = "android.intent.action.MAIN" in ey and "android.intent.category.LAUNCHER" in ka
            self.bilesen.append((d.ad, ad, acik, ey, bag, d.al("permission"), bas))
        e = [b for b in self.bilesen if b[0].startswith("activity")]
        self.ekranlar = [b[1] for b in e if b[6]] + [b[1] for b in e if not b[6]]

    def layout(self, kim):
        if kim not in self._l:
            y = self.res.al(kim) if self.res else None
            v = self.oku(y) if isinstance(y, str) else None
            try:
                self._l[kim] = axml(v) if v else None
            except Exception:
                self._l[kim] = None
        return self._l[kim]

    def dexler(self):
        """classes.dex, classes2.dex ve başka adla saklanmış DEX'ler"""
        c = [(a, self.oku(a)) for a in self.adlar if a.endswith(".dex")]
        for a in self.adlar:
            if not a.endswith(".dex") and (a.startswith("assets/") or "/raw" in a):
                v = self.oku(a)
                if v and v[:4] == b"dex\n":
                    c.append((a, v))
        return sorted([(a, v) for a, v in c if v and v[:4] == b"dex\n"], key=lambda x: (x[0].count("/"), len(x[0]), x[0]))

    def teknoloji(self):
        A = "\n".join(self.adlar)
        c = []
        for d, ad in ((r"lib/[^/]+/libflutter\.so", "Flutter (Dart): kod lib/.../libapp.so içinde"), (r"assets/index\.android\.bundle", "React Native: kod assets/index.android.bundle içinde"), (r"assets/bin/Data/Managed/Assembly-CSharp\.dll", "Unity (C#): kod Assembly-CSharp.dll içinde"), (r"libil2cpp\.so", "Unity (IL2CPP): kod libil2cpp.so içinde, adlar global-metadata.dat içinde"), (r"libmonodroid|assemblies/|libassemblies", "Xamarin / .NET MAUI (C#): kod .dll dosyalarında"), (r"assets/www/", "Cordova / Ionic: kod assets/www/ içinde (HTML, JavaScript)"), (r"assets/(?:python|private\.mp3|private\.tar)", "Python (Kivy)"), (r"kotlin/|META-INF/\S*kotlin", "Kotlin")):
            if re.search(d, A):
                c.append(ad)
        return c

    def imza(self):
        """İmza sertifikası: SHA-256 ve sahibi"""
        v = next((self.oku(a) for a in self.adlar if re.match(r"META-INF/[^/]+\.(?:RSA|DSA|EC)$", a)), None)
        if v is None:                               # APK Signature Scheme v2
            f = self.z.fp
            f.seek(0)
            h = f.read()
            k = h.rfind(b"APK Sig Block 42")
            if k < 0:
                return []
            v = h[max(0, k - 20000):k]
        c = []
        i = 0
        while i < len(v) - 8 and len(c) < 2:
            if v[i] == 0x30 and v[i + 1] == 0x82 and v[i + 4] == 0x30 and v[i + 5] in (0x82, 0x81):
                n = 4 + int.from_bytes(v[i + 2:i + 4], "big")
                x = v[i:i + n]
                if len(x) == n and 300 < n < 5000 and b"\x55\x04" in x:
                    ad = [x[m.end():m.end() + x[m.end() - 1]].decode("utf-8", "replace") for m in re.finditer(rb"\x06\x03\x55\x04[\x03\x06\x07\x08\x0a\x0b][\x0c\x13\x16].", x, re.S)]
                    c.append(f"imza sertifikası SHA-256: {hashlib.sha256(x).hexdigest()}   SHA-1: {hashlib.sha1(x).hexdigest()}   sahibi: {', '.join(dict.fromkeys(ad))[:150]}")
                    i += n
                    continue
            i += 1
        return list(dict.fromkeys(c))


def lz4(v, boy):
    """LZ4 blok çözme (Xamarin DLL'leri)"""
    c, i, n = bytearray(), 0, len(v)
    while i < n and len(c) < boy:
        b = v[i]
        i += 1
        k = b >> 4
        if k == 15:
            while True:
                k += v[i]
                i += 1
                if v[i - 1] != 255:
                    break
        c += v[i:i + k]
        i += k
        if i >= n:
            break
        g = v[i] | v[i + 1] << 8
        i += 2
        k = (b & 15) + 4
        if k == 19:
            while True:
                k += v[i]
                i += 1
                if v[i - 1] != 255:
                    break
        if not g or g > len(c):
            break
        for _ in range(k):
            c.append(c[-g])
    return bytes(c)


def xamarin(v):
    """XALZ sarmalı veya assemblies.blob → [DLL baytları]"""
    c = []
    i = v.find(b"XALZ")
    while i >= 0 and len(c) < 400:
        n = struct.unpack("<I", v[i + 8:i + 12])[0]
        s = v.find(b"XALZ", i + 4)
        try:
            d = lz4(v[i + 12:s if s > 0 else len(v)], n)
            if d[:2] == b"MZ":
                c.append(d[:n])
        except IndexError:
            pass
        i = s
    if not c and v[:4] in (b"XABA", b"XABS"):       # sıkıştırılmamış depo
        for m in re.finditer(rb"MZ\x90\0\x03\0\0\0", v):
            c.append(v[m.start():m.start() + 5_000_000])
    return c
