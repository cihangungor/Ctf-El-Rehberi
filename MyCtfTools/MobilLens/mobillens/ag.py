"""Uygulamanın sunucuya attığı istekler. Gerçek ağ kullanılmaz: istek kaydedilir, uygulamaya uydurma bir yanıt verilir."""
import base64
import hashlib
import json
import re
from urllib.parse import quote, urlencode, urljoin, urlsplit

from reverselens import jbcl, jvm
from reverselens.jbcl import bayt_, dz, geri, yz
from reverselens.netvm import I8, Dizi, Kutu, Nesne

YOK = object()
YANIT = '{"SUNUCU_YANITI": 1}'                          # jbek: bu JSON'da olmayan her alan <ad> olarak döner
DIS = re.compile(r"^(?:okhttp3/|com/squareup/okhttp/|retrofit2/|com/android/volley/|org/apache/http/|com/loopj/android/http/|com/google/gson/|com/google/firebase/|com/google/android/gms/tasks/|kotlinx/coroutines/|java/net/(?:URL|URI|URLEncoder|URLDecoder|HttpURLConnection|URLConnection|Socket|InetSocketAddress)$|javax/net/ssl/(?:HttpsURLConnection|SSLSocket|SSLSocketFactory)$|javax/net/SocketFactory$|android/net/Uri(?:\$Builder)?$)")
ISARET = {b.decode() for b in (b"Qw7zKx1", b"Jd4pVn2", b"Hm9tRb3", b"Gs6fLc5")}
VOLLEY = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "TRACE", "PATCH")
FORM = "application/x-www-form-urlencoded"
OZET = (("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512"))


class Istek:
    def __init__(self, url="", yontem="GET", nasil=""):
        self.url, self.yontem, self.nasil = url, yontem, nasil
        self.baslik, self.govde, self.tur, self.parca, self.akis = [], None, "", [], None
        self.yer, self.girdi, self.dogrudan, self.kosullu, self.not_ = "", {}, False, False, []
        self.k, self.yol, self.beklenen = False, "", []  # curl -k gerekli mi? çağrı zinciri; yanıttan okunan alanlar

    def kopya(self):
        y = Istek(self.url, self.yontem, self.nasil)
        y.baslik, y.govde, y.tur, y.parca, y.akis, y.yer, y.yol = list(self.baslik), self.govde, self.tur, list(self.parca), self.akis, self.yer, self.yol
        return y

    def baslik_yaz(self, k, v, ekle=False):
        if not ekle:
            self.baslik = [x for x in self.baslik if x[0].lower() != k.lower()]
        self.baslik.append((k, v))


def nesne(tip, **d):
    o = Nesne(tip)
    o.d.update(d)
    return o


def akis(v):
    return nesne("java/io/ByteArrayInputStream", giris=[v, 0], metin=v.decode("latin-1"))


class Ag:
    def __init__(self, vm):
        self.vm, self.istek, self.pin, self.tabanlar, self.kullanilan, self.sertifika = vm, {}, [], [], set(), False
        self.sifirla()

    def sifirla(self):
        self.girdi, self.bu, self.ham, self.sayilar, self.son = {}, [], [], {}, None

    def alan(self, ad):
        """Uygulama yanıttaki bu alanı okuyor"""
        if self.son is not None and str(ad) not in self.son.beklenen and len(self.son.beklenen) < 40:
            self.son.beklenen.append(str(ad))

    def sayi(self, ad):
        """Yanıttan okunan sayı: isteğe girerse <ad> olarak gösterilsin diye tanınabilir bir değer"""
        if re.search(r"(?i)stat|code|kod$|succ|error|hata|result|sonuc|durum|count|total|size|len|adet|sayi|page|sayfa|limit|^ok$", str(ad)):
            return 1
        for n, a in self.sayilar.items():
            if a == ad:
                return n
        n = 7310000 + 37 * len(self.sayilar)
        self.sayilar[n] = str(ad)
        return n

    # ------------------------------------------------------------ kayıt
    def ham_istek(self, o):
        """Adları karıştırılmış (R8) OkHttp: Request nesnesinin alanlarından adresi, başlıkları, gövdeyi topla"""
        gor, yzl, dizi, bayt = set(), [], [], []

        def gez(x, der):
            if id(x) in gor or der > 4:
                return
            gor.add(id(x))
            if isinstance(x, str):
                yzl.append(x)
            elif isinstance(x, Dizi):
                if x.tip == "B":
                    bayt.append(bytes(z & 255 for z in x))
                elif x.tip == "Ljava/lang/String;" and len(x) % 2 == 0:
                    dizi.append([str(z) for z in x])
            elif isinstance(x, Nesne):
                for z in x.d.values():
                    gez(z, der + 1)
                if isinstance(x.x, list):
                    for z in x.x[:20]:
                        gez(z, der + 1)
        gez(o, 0)
        u = next((y for y in yzl if re.match(r"https?://", y)), None)
        if not u:
            return
        i = Istek(u, next((y for y in yzl if y in VOLLEY), "GET"), "OkHttp, adları karıştırılmış")
        i.baslik = [(a, b) for h in dizi for a, b in zip(h[::2], h[1::2]) if re.fullmatch(r"[\w-]+", a)]
        if bayt and i.yontem != "GET":
            i.govde = max(bayt, key=len).decode("utf-8", "replace")
            i.tur = next((y for y in yzl if re.match(r"[\w-]+/[\w.+-]+(?:;|$)", y)), "") or ("application/json" if re.match(r"\{\s*\"|\[", i.govde) else "")
        self.kaydet(i)

    def kaydet(self, i):
        if i in self.bu or len(self.bu) > 200:
            return
        vm = self.vm
        i.girdi = dict(self.girdi)
        self.yer(i)
        i.dogrudan, i.kosullu = vm.dogrudan, bool(vm.yama or vm.deger)
        self.bu.append(i)
        self.son = i
        for x in [i.url, *(v for _, v in i.baslik), i.govde]:
            if isinstance(x, str):
                vm.uret(x, vm.s.yer)

    def yer(self, i):
        """İsteği başlatan yöntem (ara katman veya getParams değil)"""
        n = self.vm.s.yer >> 20
        if not i.yer and n < len(self.vm.Y):
            s, y = self.vm.Y[n]
            i.yer = f"{s.ad.replace('/', '.')}.{y[1]}"
            c = []
            for n in self.vm.yigin[::-1]:
                s, y = self.vm.Y[n]
                a = f"{s.ad.split('/')[-1].split('$')[0]}.{y[1]}"
                if self.vm.kendi(s.ad) and not re.search(r"invoke|<|\$|^run$|onClick|access|lambda", y[1]) and a not in c:
                    c.append(a)
            i.yol = " → ".join(c[:3][::-1])

    def bitir(self):
        """Bir yürütme bitti: isteklerin son halini sakla"""
        for i in self.bu:
            if i.akis:
                i.govde = bytes(i.akis).decode("utf-8", "replace").rstrip("\r\n")
            i.girdi = {**self.girdi, **i.girdi}
            ham = self.yapraklar(i)
            i.url = self.ad_koy(i.url, i)
            if not re.match(r"(?i)(?:https?|wss?|tcp|tls)://[^/\s]", i.url):
                continue
            i.baslik = [(k, re.sub(r"(?i)^((?:bearer|token|jwt)?)\s*(?:null)?$", lambda m: (m.group(1) + " <token>").strip(), self.ad_koy(v, i)) if re.match(r"(?i)authorization$|.*token|cookie", k) else self.ad_koy(v, i)) for k, v in i.baslik]
            i.govde = self.ad_koy(i.govde, i) if i.govde is not None else None
            i.not_ = ["wscat kurulumu: sudo apt install node-ws"] * (i.nasil == "WebSocket") + [self.ad_koy(x, i) for x in i.not_]
            i.parca = [(a, self.ad_koy(v, i), f) for a, v, f in i.parca]
            u = urlsplit(i.url)
            if not i.dogrudan and not i.kosullu:
                self.vm.s.olay.append(("sunucuya istek", f"{i.yontem} {i.url}"[:300]))
            k = (i.yontem, u.netloc, re.sub(r"<[^>]*>|(?<=/)(?:\d+|null)?(?=/|$)", "*", u.path), tuple(sorted(x.split("=")[0] for x in u.query.split("&"))))
            self.ham.append((k, ham))
            e = self.istek.get(k)
            if e is None and len(self.istek) < 300 or e is not None and self.puan(i) > self.puan(e):
                self.istek[k] = i
        self.bu = []

    @staticmethod
    def yapraklar(i):
        """İstekteki bütün değerler: {ad: yazı}"""
        from urllib.parse import parse_qsl
        d = {k: v for k, v in [*i.baslik, *parse_qsl(urlsplit(i.url).query)] if isinstance(v, str)}

        def gez(x, ad):
            if isinstance(x, dict):
                for k, v in x.items():
                    gez(v, k)
            elif isinstance(x, list):
                for v in x:
                    gez(v, ad)
            elif isinstance(x, str):
                d[ad] = x
        if i.govde:
            try:
                gez(json.loads(i.govde), "gövde")
            except ValueError:
                d.update(parse_qsl(i.govde) or {"gövde": i.govde})
        return d

    def hesaplananlar(self):
        """İki farklı girdiyle yürüt: girdiden hesaplanan (şifrelenen, imzalanan) değerleri bul"""
        if not any(not i.dogrudan for i in self.istek.values()):
            return
        s = []
        for g in (b"Qw7zKx1\nJd4pVn2\nHm9tRb3\nGs6fLc5\n", b"Yb3kTw8\nMf5rZc4\nPv2nXg7\nLh6sDj9\n"):
            self.vm.calis(g, ["Qw7zKx1"], sure=3.0, sinir=3_000_000)
            s.append(self.ham)
            gir = dict(self.girdi)
            if len(s) == 1:
                ilk = gir
        a, b = ({k: h for k, h in x} for x in s)
        for k, h in a.items():
            i = self.istek.get(k)
            if i is None or k not in b:
                continue
            for ad, v in h.items():
                w = b[k].get(ad)
                if w is None or v == w or len(v) < 4 or self.ad_koy(v, i) != v:
                    continue
                y = f"<{ad} hesaplanıyor>"
                i.baslik = [(p, q.replace(v, y)) for p, q in i.baslik]
                i.govde = i.govde.replace(v, y) if i.govde else i.govde
                i.url = i.url.replace(v, y).replace(quote(v, safe=""), y)
                i.not_.append(f"{ad}: uygulama bu değeri senin yazdıklarından hesaplıyor (şifre, imza olabilir). Kutulara sırayla {', '.join(ilk) or 'deneme'} yazınca {v[:200]} gönderdi. Nasıl hesapladığını jadx ile oku: {i.yer}")

    @staticmethod
    def puan(i):
        return (not i.dogrudan, not i.kosullu, "null" not in i.url, bool(i.govde or i.parca), len(i.baslik), (i.url + (i.govde or "")).count("<"))

    def ad_koy(self, y, i):
        """Bizim deneme yazılarımızı kutunun adıyla değiştir; girdiden hesaplananları açıkla"""
        if not isinstance(y, str):
            return y
        for n, a in self.sayilar.items():
            y = y.replace(str(n), f"<{a}>")
        adlar = {**{v: "deger" for v in ISARET}, **{v: a for v, a in i.girdi.items() if v in ISARET}}
        for v, a in adlar.items():
            if v in y or quote(v) in y:
                y = y.replace(v, f"<{a}>")
        for v, a in adlar.items():
            b = v.encode()
            for h, ad in OZET:
                z = hashlib.new(h, b).hexdigest()
                for z in (z, z.upper()):
                    if z in y:
                        y = y.replace(z, f"<{ad}({a})>")
            z = base64.b64encode(b).decode()
            y = y.replace(z, f"<Base64({a})>")
        m = re.fullmatch(r"Basic ([A-Za-z0-9+/=]{4,})", y)
        if m:
            try:
                z = base64.b64decode(m.group(1)).decode()
                for v, a in adlar.items():
                    z = z.replace(v, f"<{a}>")
                if ":" in z and z.isprintable():
                    return "Basic\0" + z
            except ValueError:
                pass
        return y

    # ------------------------------------------------------------ yardımcılar
    def adres(self, x):
        if isinstance(x, str):
            return x
        if isinstance(x, Nesne):
            return x.d.get("adres") or x.d.get("dosya") or ""
        return ""

    def yazi(self, x):
        return "null" if x is None else yz(self.vm, x)

    def harita(self, m):
        return [(self.yazi(geri(k)), self.yazi(v)) for k, v in m.x.items()] if isinstance(m, Nesne) and isinstance(m.x, dict) else []

    def geri_cagir(self, f, adlar, ar):
        """Uygulamanın dinleyicisini (onResponse, onSuccess...) çağır"""
        vm = self.vm
        if isinstance(f, jvm.Lam):
            return vm.lam(f, ar)
        if isinstance(f, Nesne):
            for ad in adlar:
                n = next((n for (a, b, t), n in vm.yon.items() if a == f.tip and b == ad and not vm.Y[n][1][0] & 0x1040 and vm.yukle(n)), None)
                if n is not None:
                    q = vm.yukle(n)[5][0]
                    return vm.dene(n, [f] + (ar + [None] * len(q))[:len(q)])
        return None

    def doldur(self, o, c, der=0):
        """Yanıttan üretilen nesne: alanları <ad> yazısıyla doldur"""
        vm = self.vm
        o.d.pop("yanit", None)
        if c not in vm.S or der > 3 or DIS.match(c):
            return o
        o.tip = c
        adlar = self.json_adlari(c)
        for f, a, t, _ in vm.S[c].alan:
            if f & 8 or a in o.d:
                continue
            ic = t.strip("L;")
            self.alan(adlar.get(a, a))
            o.d[a] = f"<{adlar.get(a, a)}>" if t == "Ljava/lang/String;" else self.sayi(adlar.get(a, a)) if t == "I" else 1 if t in "ZBSC" else I8(self.sayi(adlar.get(a, a))) if t == "J" else 1.0 if t in "FD" else Kutu("int", 1) if ic == "java/lang/Integer" else Kutu("bool", 1) if ic == "java/lang/Boolean" else self.doldur(Nesne(ic), ic, der + 1) if ic in vm.S else None
        return o

    def json_adlari(self, c):
        """{alan: @SerializedName}"""
        s = self.vm.S.get(c)
        y = {}
        for a, n in (s.D.notlar(s)["alan"] if s else {}).items():
            for t, d in n.items():
                x = d.get("value") or d.get("name")
                if t.rsplit("/", 1)[-1] in ("SerializedName", "Json", "JsonProperty", "SerialName") and isinstance(x, str):
                    y[a] = x
        return y

    def json(self, x, der=0):
        """Nesne → JSON değeri (Gson.toJson ve Retrofit @Body)"""
        if x is None or isinstance(x, (str, float)) or der > 5:
            return x
        if isinstance(x, Kutu):
            return bool(x.x) if x.t in ("bool", "boolean") else x.x
        if isinstance(x, int):
            return int(x)
        if isinstance(x, (list, tuple)):
            return [self.json(z, der + 1) for z in x]
        if isinstance(x, Nesne):
            if "json" in x.d:
                return x.d["json"]
            if isinstance(x.x, dict):
                return {self.yazi(geri(k)): self.json(v, der + 1) for k, v in x.x.items()}
            if isinstance(x.x, list):
                return [self.json(z, der + 1) for z in x.x]
            y, c = {}, x.tip
            while c in self.vm.S and not DIS.match(c):
                adlar = self.json_adlari(c)
                for f, a, t, _ in self.vm.S[c].alan:
                    v = x.d.get(a, self.vm.sifir(t))
                    if not f & 0x88 and v is not None:
                        y[adlar.get(a, a)] = bool(v) if t == "Z" else self.json(v, der + 1)
                c = self.vm.S[c].ust
            return y
        return str(x)

    def jyaz(self, x):
        return json.dumps(self.json(x), ensure_ascii=False)

    # ------------------------------------------------------------ kurucular
    def kurucu(self, c, o, a):
        """→ True: işlendi"""
        k = c.split("/")[-1]
        d, x = o.d, a[0] if a else None
        if k in ("URL", "URI"):
            y = [z for z in a if isinstance(z, (str, Nesne))]
            d["adres"] = urljoin(self.adres(y[0]), self.adres(y[1])) if k == "URL" and len(y) > 1 and isinstance(y[0], Nesne) else self.adres(y[0]) if y else ""
            if d["adres"]:
                self.vm.uret(d["adres"], self.vm.s.yer)
            return True
        if k == "InetSocketAddress":
            d["konak"] = (self.yazi(x), a[1]) if len(a) > 1 else ("", x)
            return True
        if k == "Socket":
            if len(a) > 1 and isinstance(x, str):
                self.soket(o, x, a[1], "tcp")
            return True
        if c.startswith(("okhttp3/", "com/squareup/okhttp/")):
            if k in ("Request$Builder", "Builder") and "Request" in k:
                d["istek"] = Istek(nasil="OkHttp")
            elif k in ("FormBody$Builder", "FormEncodingBuilder"):
                d["form"] = []
            elif k == "MultipartBody$Builder":
                d["parca"] = []
            elif k in ("OkHttpClient$Builder", "OkHttpClient"):
                d["ara"] = []
            elif k == "HttpUrl$Builder":
                d.update(adres="", ayri=["https", "", None, [], []])
            return True
        if c.startswith("com/android/volley/"):
            if any(isinstance(z, str) for z in a) and ("Request" in k):
                n = next((z for z in a[:1] if isinstance(z, int) and not isinstance(z, bool)), None)
                i = Istek(next(z for z in a if isinstance(z, str)), nasil="Volley")
                g = next((z for z in a if isinstance(z, Nesne) and "json" in z.d), None)
                s = [z for z in a if isinstance(z, str)]
                if g is not None or "Json" in k and len(s) > 1:
                    i.govde, i.tur = self.jyaz(g) if g is not None else s[1], "application/json"
                i.yontem = VOLLEY[n] if n is not None and 0 <= n < 8 else "POST" if i.govde else "GET"
                d["istek"], d["json_mu"] = i, "JsonObject" in k
                d["dinle"] = [z for z in a if isinstance(z, (jvm.Lam, Nesne)) and z is not g]
            return True
        if c.startswith("org/apache/http/"):
            m = re.fullmatch(r"Http(Get|Post|Put|Delete|Head|Patch|Options)", k)
            if m:
                d["istek"] = Istek(self.adres(x), m.group(1).upper(), "Apache HttpClient")
            elif k == "StringEntity":
                d["govde"] = self.yazi(x)
            elif k == "UrlEncodedFormEntity":
                d.update(govde=urlencode([z.d["cift"] for z in jbcl.hep(self.vm, x) if "cift" in z.d]), tur=FORM)
            elif k in ("BasicNameValuePair", "BasicHeader"):
                d["cift"] = (self.yazi(x), self.yazi(a[1]))
            return True
        if c.startswith("com/loopj/"):
            if k == "RequestParams":
                d["form"] = self.harita(x) or [(self.yazi(p), self.yazi(q)) for p, q in zip(a[::2], a[1::2])]
            elif "HttpClient" in k:
                d["baslik"] = []
            return True
        if k in ("Retrofit$Builder",):
            d.update(taban="", istemci=None)
            return True
        return bool(DIS.match(c))

    def soket(self, o, h, p, tur):
        o.d["akis_"] = bytearray()
        i = Istek(f"{tur}://{h}:{int(p)}", "BAĞLAN", "Socket")
        i.akis = o.d["akis_"]
        self.kaydet(i)

    # ------------------------------------------------------------ çağrılar
    def cagir(self, c, u, t, o, a, dn):
        try:
            return self._cagir(c, u, t, o, a, dn)
        except (TypeError, KeyError, IndexError, AttributeError, ValueError):
            return YOK

    def _cagir(self, c, u, t, o, a, dn):
        if re.match(r"(?i)(?:set)?(?:default)?(?:sslSocketFactory|hostnameVerifier)$", u) and a:
            self.sertifika = True                       # kendi imzaladığı sertifika: curl -k gerekir
        k, x = c.split("/")[-1], a[0] if a else None
        d = o.d if isinstance(o, Nesne) else {}
        if "vekil" in d and c in self.vm.S:
            return self.vekil(o, c, u, t, a, dn)
        if c.startswith("java/net/") or c.startswith("javax/net/"):
            return self.java(k, u, o, d, a, x, dn)
        if c.startswith("android/net/Uri"):
            return self.uri(k, u, o, d, a, x, dn)
        if c.startswith(("okhttp3/", "com/squareup/okhttp/")):
            return self.okhttp(k, u, o, d, a, x, dn)
        if c.startswith("retrofit2/"):
            return self.retrofit(k, u, o, d, a, x, dn)
        if c.startswith("com/android/volley/"):
            return self.volley(k, u, o, d, a, x, dn)
        if c.startswith("org/apache/http/"):
            return self.apache(k, u, o, d, a, x, dn)
        if c.startswith("com/loopj/"):
            return self.loopj(k, u, o, d, a, x, dn)
        if c.startswith(("com/google/firebase/", "com/google/android/gms/tasks/")):
            return self.firebase(c, k, u, o, d, a, x, dn)
        if c.startswith("com/google/gson/"):
            if u == "toJson":
                y = self.jyaz(x)
                return y if dn != "V" else None
            if u == "fromJson":
                s = next((z for z in a[1:] if isinstance(z, Nesne)), None)
                s = s.d.get("sinif", "") if s else ""
                return self.jsondan(x if isinstance(x, str) else YANIT, s)
            return o if isinstance(o, Nesne) and dn.endswith("GsonBuilder;") else YOK
        if c.startswith("kotlinx/coroutines/"):
            if re.match(r"launch|async|runBlocking|withContext|withTimeout|coroutineScope|supervisorScope", u):
                for f in a:                             # son parametre çağıranın devamı (continuation), blok ondan önce
                    if isinstance(f, Nesne) and self.vm.bul(f.tip, "invokeSuspend", "(Ljava/lang/Object;)Ljava/lang/Object;") is not None:
                        y = self.vm.dene(self.vm.bul(f.tip, "invokeSuspend", "(Ljava/lang/Object;)Ljava/lang/Object;"), [f, None])
                        return y if not re.match(r"launch|async", u) else nesne("kotlinx/coroutines/Job", sonuc=y)
            if u in ("await", "join"):
                return d.get("sonuc")
        return YOK

    def jsondan(self, s, c):
        if "SUNUCU_YANITI" in s:
            if c in self.vm.S:
                return self.doldur(Nesne(c), c)
            return nesne("com/google/gson/JsonObject", yanit=1)
        try:
            j = json.loads(s)
        except ValueError:
            return None
        if c not in self.vm.S or not isinstance(j, dict):
            return jbcl._liste([]) if isinstance(j, list) else None
        o = Nesne(c)
        adlar = {v: k for k, v in self.json_adlari(c).items()}
        o.d.update({adlar.get(k, k): v for k, v in j.items() if isinstance(v, (str, int, float))})
        return o

    def java(self, k, u, o, d, a, x, dn):
        i = d.get("istek")
        if k in ("URLEncoder", "URLDecoder"):
            from urllib.parse import quote_plus, unquote_plus
            return quote_plus(self.yazi(x), safe="*-._") if k == "URLEncoder" else unquote_plus(self.yazi(x))
        if k in ("URL", "URI") and i is None:
            y = d.get("adres", "")
            if u in ("openConnection", "openStream", "getContent"):
                i = Istek(y, nasil="HttpURLConnection")
                self.kaydet(i)
                return nesne("java/net/HttpURLConnection", istek=i) if u == "openConnection" else akis(YANIT.encode())
            if u in ("toString", "toExternalForm", "toASCIIString"):
                return y
            if u in ("toURL", "toURI"):
                return nesne("java/net/" + u[2:], adres=y)
            if u == "create":
                return nesne("java/net/URI", adres=self.yazi(x))
            s = urlsplit(y)
            if u in ("getPort", "getDefaultPort"):
                return s.port or (-1 if u == "getPort" else 443 if s.scheme == "https" else 80)
            return {"getHost": s.hostname or "", "getPath": s.path, "getProtocol": s.scheme, "getScheme": s.scheme, "getQuery": s.query, "getFile": s.path + ("?" + s.query if s.query else "")}.get(u, YOK)
        if k == "InetSocketAddress":
            return YOK
        if "Factory" in k:
            if u == "createSocket":
                y = Nesne("java/net/Socket")
                if len(a) > 1 and isinstance(x, str):
                    self.soket(y, x, a[1], "tls" if "SSL" in k or "SSL" in o.tip else "tcp")
                return y
            return Nesne(dn.strip("L;")) if dn[0] == "L" else YOK
        if "Socket" in k:
            if u == "connect" and isinstance(x, Nesne) and "konak" in x.d:
                self.soket(o, *x.d["konak"], "tcp")
                return None
            if u == "getOutputStream":
                return nesne("java/io/OutputStream", cikis=d.setdefault("akis_", bytearray()))
            if u == "getInputStream":
                return akis(YANIT.encode() + b"\n")
            return 1 if u == "isConnected" else YOK
        if i is None:
            return YOK
        if u == "setRequestMethod":
            i.yontem = self.yazi(x)
        elif u in ("setRequestProperty", "addRequestProperty"):
            i.baslik_yaz(self.yazi(x), self.yazi(a[1]), u[0] == "a")
        elif u == "setDoOutput":
            i.yontem = "POST" if x and i.yontem == "GET" else i.yontem
        elif u == "getOutputStream":
            i.yontem = "POST" if i.yontem == "GET" else i.yontem
            i.akis = i.akis if i.akis is not None else bytearray()
            return nesne("java/io/OutputStream", cikis=i.akis)
        elif u in ("getInputStream", "getContent"):
            return akis(YANIT.encode())
        elif u == "getErrorStream":
            return None
        elif u == "getResponseCode":
            return 200
        elif u == "getResponseMessage":
            return "OK"
        elif u == "getHeaderField":
            return f"<{self.yazi(x)}>"
        elif u == "getURL":
            return nesne("java/net/URL", adres=i.url)
        elif u == "getRequestMethod":
            return i.yontem
        elif u == "getContentLength":
            return len(YANIT)
        else:
            return YOK
        return None

    def uri(self, k, u, o, d, a, x, dn):
        y = d.get("adres") or d.get("dosya") or ""
        if u == "parse" and o is None:
            self.vm.s.olay.append(("adres", self.yazi(x)))
            return nesne("android/net/Uri", adres=self.yazi(x))
        if u in ("encode", "decode") and o is None:
            from urllib.parse import unquote
            return quote(self.yazi(x), safe="_-!.~'()*") if u == "encode" else unquote(self.yazi(x))
        if u == "buildUpon":
            return nesne("android/net/Uri$Builder", adres=y)
        if k == "Uri$Builder":
            yol, _, sor = y.partition("?")
            if u in ("appendPath", "appendEncodedPath"):
                d["adres"] = yol.rstrip("/") + "/" + (quote(self.yazi(x)) if u == "appendPath" else self.yazi(x)) + ("?" + sor if sor else "")
            elif u == "appendQueryParameter":
                d["adres"] = y + ("&" if "?" in y else "?") + quote(self.yazi(x)) + "=" + quote(self.yazi(a[1]), safe="")
            elif u == "scheme":
                d["adres"] = self.yazi(x) + "://" + y.split("://")[-1]
            elif u in ("authority", "encodedAuthority"):
                d["adres"] = (y.split("://")[0] + "://" if "://" in y else "https://") + self.yazi(x)
            elif u in ("path", "encodedPath"):
                d["adres"] = "/".join(y.split("/")[:3]) + "/" + self.yazi(x).lstrip("/")
            elif u == "build":
                return nesne("android/net/Uri", adres=y)
            elif u == "toString":
                return y
            return o if dn[0] == "L" else YOK
        s = urlsplit(y)
        if u == "toString":
            return y
        if u == "getQueryParameter":
            from urllib.parse import parse_qs
            return parse_qs(s.query).get(self.yazi(x), [None])[0]
        return {"getHost": s.hostname, "getPath": s.path, "getScheme": s.scheme, "getQuery": s.query, "getLastPathSegment": s.path.rstrip("/").split("/")[-1]}.get(u, YOK)

    # ------------------------------------------------------------ OkHttp
    def okhttp(self, k, u, o, d, a, x, dn):
        P = "okhttp3/"
        i = d.get("istek")
        ana = k.split("$")[0]
        if u == "newBuilder":
            y = Nesne(dn.strip("L;"))
            y.d.update(d)
            if i:
                y.d["istek"] = i.kopya()
            if "ara" in d:
                y.d["ara"] = list(d["ara"])
            return y
        if ana == "MediaType" or u in ("toMediaType", "toMediaTypeOrNull"):
            return nesne(P + "MediaType", tur=self.yazi(x)) if u != "toString" else d.get("tur", "")
        if ana in ("RequestBody", "ResponseBody") and (u == "create" or u.startswith("toRequestBody") or u.startswith("create")):
            v = next((z for z in a if isinstance(z, (str, Dizi)) or isinstance(z, Nesne) and "dosya" in z.d), "")
            m = next((z.d["tur"] for z in a if isinstance(z, Nesne) and "tur" in z.d), "")
            return nesne(P + ana, govde="@" + (v.d["dosya"] or "dosya") if isinstance(v, Nesne) else v if isinstance(v, str) else bayt_(v).decode("utf-8", "replace"), tur=m)
        if "form" in d:
            if u in ("add", "addEncoded"):
                d["form"].append((self.yazi(x), self.yazi(a[1])))
                return o
            if u == "build":
                return nesne(P + "RequestBody", govde=urlencode(d["form"], safe="<>"), tur=FORM)
        if "parca" in d and "govde" not in d:
            if u == "addFormDataPart":
                f = a[-1] if isinstance(a[-1], Nesne) else None
                d["parca"].append((self.yazi(x), self.yazi(a[1]), f.d.get("tur", "") or "dosya" if f else None))
                return o
            if u == "build":
                return nesne(P + "RequestBody", parca=list(d["parca"]), govde=None, tur="multipart/form-data")
            return o if dn[0] == "L" else None
        if ana == "HttpUrl":
            return self.httpurl(k, u, o, d, a, x, dn)
        if ana == "Credentials":
            return "Basic " + base64.b64encode(f"{self.yazi(a[0])}:{self.yazi(a[1])}".encode()).decode()
        if ana == "CertificatePinner":
            if u == "add":
                self.pin.append(self.yazi(x))
            return Nesne(dn.strip("L;")) if u == "build" else o if dn[0] == "L" else None
        if ana == "Request" and i is not None:
            if u == "url" and a:
                i.url = self.adres(x)
            elif u in ("get", "head"):
                i.yontem = u.upper()
            elif u in ("post", "put", "patch", "delete", "method"):
                g = a[-1] if a and isinstance(a[-1], Nesne) else None
                i.yontem = self.yazi(x) if u == "method" else u.upper()
                if g:
                    i.govde, i.tur, i.parca = g.d.get("govde"), g.d.get("tur", ""), g.d.get("parca", [])
            elif u in ("header", "addHeader") and len(a) > 1:
                i.baslik_yaz(self.yazi(x), self.yazi(a[1]), u[0] == "a")
            elif u == "removeHeader":
                i.baslik = [z for z in i.baslik if z[0].lower() != self.yazi(x).lower()]
            elif u == "headers" and a:
                i.baslik += x.d.get("liste", [])
            elif u == "build":
                return nesne(P + "Request", istek=i.kopya())
            elif u in ("url", "getUrl"):
                return nesne(P + "HttpUrl", adres=i.url)
            elif u in ("method", "getMethod"):
                return i.yontem
            elif u == "header":
                return next((v for z, v in i.baslik if z.lower() == self.yazi(x).lower()), None)
            else:
                return o if dn.endswith("Builder;") else YOK
            return o if dn[0] == "L" else None
        if ana == "Headers":
            if u in ("add", "set", "addUnsafeNonAscii") and len(a) > 1:
                d.setdefault("liste", []).append((self.yazi(x), self.yazi(a[1])))
                return o
            if u in ("of",):
                h = [self.yazi(z) for z in jbcl.hep(self.vm, x)] if isinstance(x, Dizi) else []
                return nesne(P + "Headers", liste=list(zip(h[::2], h[1::2])))
            if u == "build":
                return nesne(P + "Headers", liste=list(d.get("liste", [])))
        if "ara" in d and i is None:
            if u in ("addInterceptor", "addNetworkInterceptor"):
                if x is not None:
                    d["ara"].append(x)
                return o
            if u in ("interceptors", "networkInterceptors"):
                return jbcl._liste(d["ara"])
            if u == "build":
                return nesne(P + "OkHttpClient", ara=list(d["ara"]))
            if u in ("newCall", "newWebSocket"):
                y = nesne(P + "Call", istek=x.d.get("istek", Istek()).kopya(), ara=d["ara"])
                if u == "newWebSocket":
                    y.d["istek"].url = re.sub("^http", "ws", y.d["istek"].url)
                    y.d["istek"].nasil = "WebSocket"
                    self.gonder(y.d["istek"], d["ara"])
                    self.geri_cagir(a[1], ("onOpen",), [nesne(P + "WebSocket", istek=y.d["istek"]), self.yanit_ok()])
                    return nesne(P + "WebSocket", istek=y.d["istek"])
                return y
            return o if dn.endswith("Builder;") else Nesne(dn.strip("L;")) if dn[0] == "L" else YOK
        if ana == "WebSocket" and u == "send" and i is not None:
            i.not_.append("Bağlanınca şunu gönderiyor: " + self.yazi(x) if isinstance(x, str) else "Bağlanınca ikili veri gönderiyor")
            return 1
        if ana == "Call" and i is not None:
            if u == "execute":
                self.gonder(i, d.get("ara", []))
                return self.yanit_ok()
            if u == "enqueue":
                self.gonder(i, d.get("ara", []))
                self.geri_cagir(x, ("onResponse",), [o, self.yanit_ok()])
                return None
            if u == "request":
                return nesne(P + "Request", istek=i)
        if ana == "Interceptor" and "kalan" in d:
            if u == "request":
                return nesne(P + "Request", istek=i)
            if u == "proceed":
                self.gonder(x.d.get("istek", i), d["kalan"])
                return self.yanit_ok()
        if ana == "Response" or ana == "ResponseBody":
            if u in ("string", "bytes", "byteStream", "charStream"):
                return YANIT if u == "string" else dz(YANIT.encode()) if u == "bytes" else akis(YANIT.encode())
            if u in ("code", "getCode"):
                return 200
            if u in ("isSuccessful",):
                return 1
            if u in ("body", "getBody", "peekBody"):
                return Nesne(P + "ResponseBody")
            if u == "header":
                return f"<{self.yazi(x)}>"
        return YOK

    def yanit_ok(self):
        return Nesne("okhttp3/Response")

    def gonder(self, i, ara):
        """İstek önce ara katmanlardan (Interceptor) geçer: Authorization gibi başlıklar orada eklenir"""
        self.yer(i)
        if ara:
            z = nesne("okhttp3/Interceptor$Chain", istek=i, kalan=ara[1:])
            n = len(self.bu)
            self.geri_cagir(ara[0], ("intercept",), [z])
            if len(self.bu) == n:                       # ara katman yürütülemedi
                self.gonder(i, ara[1:])
            return
        self.kaydet(i)

    def httpurl(self, k, u, o, d, a, x, dn):
        y = d.get("adres", "")
        if u in ("parse", "get", "toHttpUrl", "toHttpUrlOrNull"):
            return nesne("okhttp3/HttpUrl", adres=self.adres(x))
        if k == "HttpUrl$Builder":
            if u == "build" and "ayri" in d and d["ayri"][1]:
                s, h, p, yol, sor = d["ayri"]
                return nesne("okhttp3/HttpUrl", adres=f"{s}://{h}" + (f":{p}" if p else "") + "/" + "/".join(yol) + ("?" + "&".join(sor) if sor else ""))
            if u == "build":
                return nesne("okhttp3/HttpUrl", adres=y)
            z = d.get("ayri") if not y else None
            ad = self.yazi(x)
            if u == "scheme" and z:
                z[0] = ad
            elif u == "host" and z:
                z[1] = ad
            elif u == "port" and z:
                z[2] = ad
            elif u in ("addPathSegment", "addPathSegments", "encodedPath", "addEncodedPathSegment", "addEncodedPathSegments"):
                if z:
                    z[3].append(ad.strip("/"))
                else:
                    b, _, sor = y.partition("?")
                    d["adres"] = b.rstrip("/") + "/" + ad.lstrip("/") + ("?" + sor if sor else "")
            elif u in ("addQueryParameter", "setQueryParameter", "addEncodedQueryParameter"):
                p = quote(ad) + "=" + quote(self.yazi(a[1]), safe="")
                if z:
                    z[4].append(p)
                else:
                    d["adres"] = y + ("&" if "?" in y else "?") + p
            return o if dn[0] == "L" else None
        s = urlsplit(y)
        if u in ("toString", "url", "uri"):
            return y if u == "toString" else nesne("java/net/URL", adres=y)
        return {"host": s.hostname or "", "getHost": s.hostname or "", "encodedPath": s.path, "scheme": s.scheme, "port": s.port or (443 if s.scheme == "https" else 80), "query": s.query, "encodedQuery": s.query}.get(u, YOK)

    # ------------------------------------------------------------ Retrofit
    def retrofit(self, k, u, o, d, a, x, dn):
        if "taban" in d:
            if u == "baseUrl" and a:
                d["taban"] = self.adres(x)
                if d["taban"] and d["taban"] not in self.tabanlar:
                    self.tabanlar.append(d["taban"])
                return o
            if u == "client":
                d["istemci"] = x
                return o
            if u == "build":
                return nesne("retrofit2/Retrofit", taban=d["taban"], istemci=d["istemci"])
            if u == "create" and isinstance(x, Nesne) and x.d.get("sinif"):
                return nesne(x.d["sinif"], vekil=o)
            if u == "newBuilder":
                return nesne("retrofit2/Retrofit$Builder", taban=d["taban"], istemci=d["istemci"])
            return o if dn.endswith("Builder;") else YOK
        if "cagri" in d:
            if u == "enqueue":
                self.gonder(*d["cagri"])
                self.geri_cagir(x, ("onResponse",), [o, nesne("retrofit2/Response", govdesi=d["ytip"])])
                return None
            if u == "execute":
                self.gonder(*d["cagri"])
                return nesne("retrofit2/Response", govdesi=d["ytip"])
            if u == "clone":
                return o
        if "govdesi" in d:
            if u == "body":
                return self.govde_uret(d["govdesi"])
            return {"isSuccessful": 1, "code": 200, "message": "OK"}.get(u, YOK)
        return YOK

    def govde_uret(self, tip):
        if tip in self.vm.S and not DIS.match(tip):
            return self.doldur(Nesne(tip), tip)
        if tip == "okhttp3/ResponseBody":
            return Nesne(tip)
        if tip == "java/lang/String":
            return YANIT
        return nesne(tip or "java/lang/Object", yanit=1)

    def kalip(self, s, ad, t):
        """Retrofit arayüzündeki @GET/@POST notları → (yöntem, yol, başlıklar, [(tür, ad)], dönen sınıf)"""
        n = s.D.notlar(s)
        m = n["yontem"].get((ad, t), {})
        yon = yol = None
        bas, tip = [], ""
        for c, d in m.items():
            z = c.rsplit("/", 1)[-1]
            if z in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                yon, yol = z, d.get("value", "")
            elif z == "HTTP":
                yon, yol = d.get("method", "GET"), d.get("path", "")
            elif z == "Headers":
                bas = [tuple(p.strip() for p in x.split(":", 1)) for x in d.get("value", []) if ":" in x]
            elif z == "Signature":
                y = "".join(x for x in d.get("value", []) if isinstance(x, str))
                w = re.search(r"(?:Call|Continuation|Response|Observable|Single|Flowable|LiveData)<-?(?:Lretrofit2/Response<)?-?L([\w/$]+)", y.split(")")[-1] if "Continuation" not in y else y)
                tip = w.group(1) if w else ""
        pr = []
        for p in n["prm"].get((ad, t), []):
            z = next(((c.rsplit("/", 1)[-1], d.get("value")) for c, d in p.items() if c.rsplit("/", 1)[-1] in ("Path", "Query", "QueryMap", "Field", "FieldMap", "Body", "Header", "HeaderMap", "Part", "PartMap", "Url")), ("", None))
            pr.append(z)
        return (yon, yol or "", bas, pr, tip) if yon else None

    def kur_istek(self, taban, kalip, a=None):
        """a: gerçek değerler; yoksa <ad> yazılır"""
        yon, yol, bas, pr, _ = kalip
        i = Istek("", yon, "Retrofit")
        i.baslik = list(bas)
        sor, form = [], []
        for j, (tur, ad) in enumerate(pr):
            v = a[j] if a is not None and j < len(a) else None
            bos = a is None
            yz_ = f"<{ad or 'deger'}>" if bos else self.yazi(v)
            if not bos and v is None and tur != "Path":
                continue
            if tur == "Path":
                yol = yol.replace("{%s}" % ad, yz_ if bos else quote(yz_, safe="<>"))
            elif tur == "Query":
                sor += [(ad, yz_)]
            elif tur in ("QueryMap", "FieldMap", "HeaderMap"):
                z = [("<ad>", "<deger>")] if bos else self.harita(v)
                if tur == "HeaderMap":
                    i.baslik += z
                else:
                    (sor if tur[0] == "Q" else form).extend(z)
            elif tur == "Field":
                form.append((ad, yz_))
            elif tur == "Header":
                i.baslik.append((ad, yz_))
            elif tur == "Url":
                yol = "<adres>" if bos else self.adres(v) or yz_
            elif tur == "Body":
                i.govde, i.tur = (("{...}" if bos else v if isinstance(v, str) else v.d["govde"] if isinstance(v, Nesne) and "govde" in v.d else self.jyaz(v)), "application/json")
            elif tur == "Part":
                f = isinstance(v, Nesne)
                i.parca.append((ad or "file", "dosya" if f else yz_, "dosya" if f or not ad else None))
        if form:
            i.govde, i.tur = urlencode(form, safe="<>"), FORM
        if i.parca:
            i.tur = "multipart/form-data"
        i.url = urljoin(taban, yol) if taban else yol
        if sor:
            i.url += ("&" if "?" in i.url else "?") + urlencode(sor, safe="<>")
        return i

    def vekil(self, o, c, u, t, a, dn):
        """Retrofit arayüzünün yöntemi çağrıldı"""
        s, r = self.vm.S[c], o.d["vekil"].d
        k = self.kalip(s, u, t)
        if k is None:
            return YOK
        i = self.kur_istek(r["taban"], k, a)
        self.kullanilan.add((c, u))
        ara = (r["istemci"].d.get("ara") or []) if isinstance(r["istemci"], Nesne) else []
        if dn == "Lretrofit2/Call;":
            return nesne("retrofit2/Call", cagri=(i, ara), ytip=k[4])
        self.gonder(i, ara)
        if "Lkotlin/coroutines/Continuation;" in t:
            m = next((d for z, d in s.D.notlar(s)["yontem"].get((u, t), {}).items() if z.endswith("/Signature")), {})
            if "Lretrofit2/Response<" in "".join(x for x in m.get("value", []) if isinstance(x, str)):
                return nesne("retrofit2/Response", govdesi=k[4])
            return self.govde_uret(k[4])
        return nesne(dn.strip("L;"), yanit=1)

    # ------------------------------------------------------------ Firebase: aynı işin düz HTTP (REST) karşılığı
    def kaynak(self, ad):
        """google-services ayarları strings.xml içinde durur"""
        R = self.vm.apk.res
        y = R.al(R.ad.get(("string", ad), 0)) if R else None
        return y if isinstance(y, str) else ""

    def gorev(self, sonuc, hata=False):
        return nesne("com/google/android/gms/tasks/Task", sonuc=sonuc)

    def firebase(self, c, k, u, o, d, a, x, dn):
        P = "com/google/firebase/"
        if "gms/tasks" in c:
            if u == "getResult":
                return d.get("sonuc")
            if u in ("isSuccessful", "isComplete"):
                return 1
            if u == "await":
                return x.d.get("sonuc") if isinstance(x, Nesne) else None
            if u.startswith("add") and a:
                if "Failure" not in u and "Cancel" not in u:
                    self.geri_cagir(a[-1], ("onSuccess", "onComplete"), [o if "Complete" in u else d.get("sonuc")])
                return o
            return YOK
        if c.startswith(P + "database/"):
            if k == "FirebaseDatabase":
                if u == "getInstance":
                    y = next((z for z in a if isinstance(z, str)), "") or self.kaynak("firebase_database_url") or f"https://{self.kaynak('project_id') or '<proje>'}-default-rtdb.firebaseio.com"
                    return nesne(P + "database/FirebaseDatabase", adres=y.rstrip("/"))
                if u in ("getReference", "getReferenceFromUrl"):
                    y = d.get("adres", "")
                    return nesne(P + "database/DatabaseReference", adres=self.yazi(x) if "Url" in u else y + ("/" + self.yazi(x).strip("/") if a else ""), kok=y)
                return YOK
            if "adres" in d:
                def yolla(m, g=None):
                    i = Istek(d["adres"] + ("" if d["adres"] != d.get("kok") else "/") + ".json", m, "Firebase Realtime Database")
                    if g is not None:
                        i.govde, i.tur = self.jyaz(g), "application/json"
                    self.kaydet(i)
                if u == "child":
                    return nesne(P + "database/DatabaseReference", adres=d["adres"] + "/" + self.yazi(x).strip("/"), kok=d.get("kok"))
                if u == "push":
                    return nesne(P + "database/DatabaseReference", adres=d["adres"], kok=d.get("kok"), ekle=True)
                if u == "getKey":
                    return "<yeni_kayit>" if d.get("ekle") else d["adres"].rsplit("/", 1)[-1]
                s = nesne(P + "database/DataSnapshot", ad=d["adres"].rsplit("/", 1)[-1])
                if u in ("addValueEventListener", "addListenerForSingleValueEvent", "addChildEventListener"):
                    yolla("GET")
                    self.geri_cagir(x, ("onDataChange", "onChildAdded"), [s])
                    return x if dn != "V" else None
                if u == "get":
                    yolla("GET")
                    return self.gorev(s)
                if u in ("setValue", "updateChildren", "removeValue"):
                    yolla({"setValue": "POST" if d.get("ekle") else "PUT", "updateChildren": "PATCH"}.get(u, "DELETE"), x if u != "removeValue" else None)
                    return self.gorev(None)
                if dn.endswith("Query;"):               # orderByChild, equalTo, limitToFirst
                    return o
            if k in ("DataSnapshot", "MutableData"):
                ad = d.get("ad", "deger")
                if u == "getValue":
                    t = x.d.get("sinif", "") if isinstance(x, Nesne) else ""
                    self.alan(ad)
                    return self.doldur(Nesne(t), t) if t in self.vm.S and not DIS.match(t) else Kutu("int", self.sayi(ad)) if t in ("java/lang/Integer", "java/lang/Long") else f"<{ad}>"
                if u == "child":
                    return nesne(c, ad=self.yazi(x))
                if u == "getChildren":
                    return jbcl._liste([nesne(c, ad=ad)])
                if u in ("exists", "hasChildren", "hasChild"):
                    return 1
                if u == "getKey":
                    return ad
            return YOK
        if c.startswith(P + "firestore/"):
            if k == "FirebaseFirestore" and u == "getInstance":
                return nesne(P + "firestore/FirebaseFirestore", yol="")
            if u in ("collection", "document", "collectionGroup") and "yol" in d:
                return nesne(P + "firestore/" + ("CollectionReference" if u[0] == "c" else "DocumentReference"), yol=d["yol"] + "/" + (self.yazi(x) if a else "<yeni_belge>"), belge=u == "document")
            if "yol" in d:
                def yolla(m, g=None):
                    y = f"https://firestore.googleapis.com/v1/projects/{self.kaynak('project_id') or '<proje>'}/databases/(default)/documents{d['yol']}"
                    i = Istek(y + (f"?key={self.kaynak('google_api_key')}" if self.kaynak("google_api_key") else ""), m, "Firebase Firestore")
                    if g is not None:
                        g = self.json(g)
                        i.govde, i.tur = json.dumps({"fields": {q: {"booleanValue": v} if isinstance(v, bool) else {"integerValue": str(v)} if isinstance(v, int) else {"stringValue": str(v)} for q, v in g.items()}} if isinstance(g, dict) else g, ensure_ascii=False), "application/json"
                    self.kaydet(i)
                b = nesne(P + "firestore/QueryDocumentSnapshot", belge_=True)
                s = b if d.get("belge") else nesne(P + "firestore/QuerySnapshot", liste=[b])
                if u == "get":
                    yolla("GET")
                    return self.gorev(s)
                if u == "addSnapshotListener":
                    yolla("GET")
                    self.geri_cagir(a[-1], ("onEvent",), [s, None])
                    return Nesne(dn.strip("L;"))
                if u in ("set", "add", "update", "delete"):
                    yolla({"add": "POST", "delete": "DELETE"}.get(u, "PATCH"), x if u != "delete" else None)
                    return self.gorev(o)
                if u == "getId":
                    return d["yol"].rsplit("/", 1)[-1]
                if dn.endswith("Query;"):
                    if u.startswith("where") and len(a) > 1:
                        d["yol"] += ""
                    return o
            if "liste" in d:
                if u in ("iterator", "getDocuments", "toObjects"):
                    y = jbcl._liste(d["liste"])
                    return y if u != "iterator" else jbcl.cagir(self.vm, "java/util/List", "iterator", y, [], [], dn)
                return {"isEmpty": 0, "size": 1}.get(u, YOK)
            if "belge_" in d:
                if u in ("getString", "get", "getLong", "getBoolean", "getDouble") and a:
                    self.alan(self.yazi(x))
                    return f"<{self.yazi(x)}>" if u in ("getString", "get") else Kutu("long", self.sayi(x)) if u == "getLong" else Kutu("bool", 1) if u == "getBoolean" else Kutu("double", 1.0)
                if u == "toObject" and isinstance(x, Nesne):
                    return self.doldur(Nesne(x.d.get("sinif", "")), x.d.get("sinif", ""))
                if u == "exists":
                    return 1
                if u == "getId":
                    return "<belge>"
            return YOK
        if c.startswith(P + "storage/"):
            if u == "getInstance":
                return nesne(P + "storage/FirebaseStorage", yol="")
            if u in ("getReference", "child", "getReferenceFromUrl"):
                return nesne(P + "storage/StorageReference", yol=(d.get("yol", "") + "/" + self.yazi(x)).strip("/") if a else d.get("yol", ""))
            if u in ("getDownloadUrl", "getBytes", "getFile", "getStream", "listAll"):
                y = f"https://firebasestorage.googleapis.com/v0/b/{self.kaynak('google_storage_bucket') or '<depo>'}/o"
                self.kaydet(Istek(y if u == "listAll" else y + "/" + quote(d.get("yol", ""), safe="") + "?alt=media", nasil="Firebase Storage"))
                return self.gorev(nesne("android/net/Uri", adres=y) if u == "getDownloadUrl" else None)
            return YOK
        if c.startswith(P + "auth/"):
            m = {"signInWithEmailAndPassword": "signInWithPassword", "createUserWithEmailAndPassword": "signUp", "signInAnonymously": "signUp"}.get(u)
            if m:
                i = Istek(f"https://identitytoolkit.googleapis.com/v1/accounts:{m}?key={self.kaynak('google_api_key') or '<api_key>'}", "POST", "Firebase Auth")
                g = {"email": self.yazi(x), "password": self.yazi(a[1])} if len(a) > 1 else {}
                i.govde, i.tur = json.dumps({**g, "returnSecureToken": True}), "application/json"
                i.not_.append("Yanıttaki idToken değerini Firebase isteklerine ekle: Firestore için -H 'Authorization: Bearer idToken', Realtime Database için adresin sonuna ?auth=idToken")
                self.kaydet(i)
                return self.gorev(Nesne(P + "auth/AuthResult"))
            if u in ("getUid", "getEmail"):
                return f"<{u[3:].lower()}>"
        return YOK

    # ------------------------------------------------------------ diğer kitaplıklar
    def volley(self, k, u, o, d, a, x, dn):
        vm = self.vm
        if u == "add" and isinstance(x, Nesne) and "istek" in x.d:
            i = x.d["istek"].kopya()
            self.yer(i)
            for ad, t in (("getHeaders", "()Ljava/util/Map;"), ("getParams", "()Ljava/util/Map;"), ("getBody", "()[B"), ("getBodyContentType", "()Ljava/lang/String;")):
                n = vm.bul(x.tip, ad, t)
                if n is None:
                    continue
                y = vm.dene(n, [x])
                if ad == "getHeaders":
                    i.baslik += self.harita(y)
                elif ad == "getParams" and i.yontem != "GET":
                    i.govde, i.tur = urlencode(self.harita(y), safe="<>"), FORM
                elif ad == "getBody" and isinstance(y, list):
                    i.govde = bayt_(y).decode("utf-8", "replace")
                elif ad == "getBodyContentType" and isinstance(y, str):
                    i.tur = y
            self.kaydet(i)
            j = Nesne("org/json/JSONObject")
            j.d["json"] = json.loads(YANIT)
            if x.d["dinle"]:
                self.geri_cagir(x.d["dinle"][0], ("onResponse",), [j if x.d["json_mu"] else YANIT])
            return x
        return Nesne("com/android/volley/RequestQueue") if dn.endswith("RequestQueue;") else YOK

    def apache(self, k, u, o, d, a, x, dn):
        i = d.get("istek")
        if i is not None:
            if u in ("setHeader", "addHeader"):
                p = x.d["cift"] if isinstance(x, Nesne) and "cift" in x.d else (self.yazi(x), self.yazi(a[1]))
                i.baslik_yaz(*p, u[0] == "a")
            elif u == "setEntity" and isinstance(x, Nesne):
                i.govde, i.tur = x.d.get("govde"), x.d.get("tur", "")
            elif u == "setURI":
                i.url = self.adres(x)
            else:
                return YOK
            return None
        if u == "execute":
            y = next((z.d["istek"] for z in a if isinstance(z, Nesne) and "istek" in z.d), None)
            if y:
                self.kaydet(y)
            return Nesne("org/apache/http/HttpResponse") if dn != "Ljava/lang/Object;" else YANIT
        if u == "getStatusCode":
            return 200
        if k == "EntityUtils" and u == "toString":
            return YANIT
        if u == "getContent":
            return akis(YANIT.encode())
        if u == "setContentType":
            d["tur"] = self.yazi(x)
            return None
        return Nesne(dn.strip("L;")) if dn[0] == "L" and dn != "Ljava/lang/String;" else YOK

    def loopj(self, k, u, o, d, a, x, dn):
        if k == "RequestParams" and u in ("put", "add"):
            d.setdefault("form", []).append((self.yazi(x), self.yazi(a[1])))
            return None
        if u == "addHeader":
            d.setdefault("baslik", []).append((self.yazi(x), self.yazi(a[1])))
            return None
        if u in ("get", "post", "put", "delete", "patch", "head"):
            i = Istek(next((z for z in a if isinstance(z, str)), ""), u.upper(), "AsyncHttpClient")
            i.baslik = list(d.get("baslik", []))
            for z in a:
                if isinstance(z, Nesne) and z.d.get("form"):
                    if u in ("get", "delete", "head"):
                        i.url += ("&" if "?" in i.url else "?") + urlencode(z.d["form"], safe="<>")
                    else:
                        i.govde, i.tur = urlencode(z.d["form"], safe="<>"), FORM
                elif isinstance(z, Nesne) and "govde" in z.d:
                    i.govde, i.tur = z.d["govde"], z.d.get("tur", "") or next((y for y in a if isinstance(y, str) and "/" in y and "://" not in y), "")
            self.kaydet(i)
            return Nesne(dn.strip("L;")) if dn[0] == "L" else None
        return YOK
