"""API istekleri raporu: uygulama sunucuyla nasıl konuşuyor, aynı istek curl ile nasıl atılır?"""
import json
import re
from urllib.parse import parse_qsl, urljoin
from urllib.parse import urlsplit as _urlsplit

from . import ag

DOSYA = "api_istekleri.txt"
BASLIK = """MOBILLENS API İSTEKLERİ
============================================================
Uygulamanın sunucuya attığı istekler. MobilLens sunucuya BAĞLANMAZ, istekleri yalnızca okudu.
Denemek için komutu kopyala, Kali terminaline yapıştır.

- <...> yazan yerleri kendin doldur. Örnek: <parola> yerine 1234
- Yalnızca yarışmanın sana verdiği adrese istek at.
- Yanıtta flag, token veya yeni bir adres ara. En üstteki HTTP satırına da bak."""
KOD = """YANIT NE DEMEK?
------------------------------------------------------------
200          oldu, yanıtı oku
301 / 302    başka adrese yönlendiriyor: komuta -L ekle
400          eksik veya yanlış veri: gövdeyi ve başlıkları kontrol et
401 / 403    yetkin yok: token veya anahtar gerekiyor
404          böyle bir adres yok
405          yöntem yanlış: GET yerine POST dene (veya tersi)
500          sunucu hata verdi: gönderdiğin değer kontrol edilmiyor olabilir, Web.md rehberine bak"""

def urlsplit(u):
    try:
        return _urlsplit(u)
    except ValueError:                                  # http://[%s]:%d gibi kalıplar
        return _urlsplit("")


SIKICI = re.compile(r"(?i)^https?://(?:[\w.-]+\.)?(?:android\.com|w3\.org|adobe\.com|apache\.org|xmlpull\.org|google\.com|googlesource\.com|zetetic\.net|sqlite\.org|openssl\.org|llvm\.org|gstatic\.com|googlesyndication\.com|google-analytics\.com|googletagmanager\.com|doubleclick\.net|crashlytics\.com|github\.com|github\.io|githubusercontent\.com|jetbrains\.(?:com|org)|kotlinlang\.org|java\.sun\.com|oracle\.com|mozilla\.org|facebook\.com|reactjs\.org|reactnative\.dev|fb\.me|npmjs\.com|unpkg\.com|cloudflare\.com|jsdelivr\.net|jquery\.com|angularjs\.org|bit\.ly|goo\.gl|schema\.org|openid\.net|ietf\.org|iana\.org|whatwg\.org|stackoverflow\.com|wikipedia\.org|bouncycastle\.org|slf4j\.org|eclipse\.org|flutter\.dev|dart\.dev|microsoft\.com|squareup\.com|youtube\.com|twitter\.com|t\.co|gnu\.org|opensource\.org|creativecommons\.org|mopub\.com|unity3d\.com)(?::\d+)?(?:/|$)")
URL = re.compile(r"\b(?:[Hh][Tt][Tt][Pp][Ss]?|[Ww][Ss][Ss]?)://[^\s\"'`<>\\\x00-\x1f|^\x7f-\uffff]{3,300}")
YOL = re.compile(r"^/?(?:api|rest|v\d|auth|login|giris|register|kayit|user|users|kullanici|admin|yonetim|flag|bayrak|secret|gizli|token|graphql|account|profile|profil|debug|internal|upload|download|note|notes|not|message|mesaj|order|siparis|product|urun|hidden|backup|config)(?:[/?.][\w\-./{}?=&%:$]*)?$", re.I)
SABIT_BASLIK = re.compile(r"(?i)key|token|auth|secret|sign|imza|anahtar|session|cookie|admin|role")


def tirnak(s):
    return "'" + s.replace("'", "'\\''") + "'"


def alanlar(i):
    """Formdaki alanlar: [(ad, değer)]"""
    f = i.govde and (i.tur.startswith(ag.FORM) or re.match(r"[\w.\[\]%-]+=[^{]*$", i.govde))
    return parse_qsl(i.govde, keep_blank_values=True) if f else []


def curl(i):
    """İstekle aynı curl komutu"""
    if i.yontem == "BAĞLAN":
        u = urlsplit(i.url)
        on = f"echo {tirnak(i.govde)} | " if i.govde else ""
        return f"{on}nc {u.hostname} {u.port}" if u.scheme == "tcp" else f"{on}openssl s_client -quiet -connect {u.hostname}:{u.port}"
    if i.url.startswith("ws"):
        return f"wscat -c {tirnak(i.url)}" + "".join(f" -H {tirnak(f'{k}: {v}')}" for k, v in i.baslik)
    c = ["curl -i" + (" -k" if i.k and i.url.startswith("https") else "") + ("" if i.yontem in ("GET",) and i.govde is None or i.yontem == "POST" and (i.govde is not None or i.parca) else " -I" if i.yontem == "HEAD" else f" -X {i.yontem}") + " " + tirnak(i.url)]
    tur = any(k.lower() == "content-type" for k, _ in i.baslik)
    for k, v in i.baslik:
        if k.lower() in ("content-length", "host", "connection", "accept-encoding") or k.lower() == "content-type" and i.parca:
            continue
        c.append("-u " + tirnak(v[6:]) if v.startswith("Basic\0") else "-H " + tirnak(f"{k}: {v}"))
    if i.govde is not None and i.tur and not tur and not i.parca and i.tur.split(";")[0] != ag.FORM:
        c.append("-H " + tirnak(f"Content-Type: {i.tur}"))
    for a, v, f in i.parca:
        c.append("-F " + tirnak(f"{a}=@{v}" if f else f"{a}={v}"))
    if i.govde is not None and not i.parca:
        c.append(("--data-binary " if i.govde.startswith("@") else "-d ") + tirnak(i.govde))
    s = " ".join(c)
    return s if len(s) <= 110 else " \\\n  ".join(c)


def _b64(v):
    import base64
    try:
        y = base64.b64decode(v.replace("-", "+").replace("_", "/") + "=" * (-len(v) % 4))
    except ValueError:
        return False
    return len(y) > 5 and all(32 <= c < 127 for c in y)


def aciklama(i):
    """İstek hakkında öğrencinin bilmesi gerekenler"""
    c, u = [], urlsplit(i.url)
    hep = " ".join([i.url, i.govde or "", *(v for _, v in i.baslik)])
    for ad, h in re.findall(r"<(MD5|SHA-\d+|Base64)\(([^)]*)\)>", hep):
        k = {"MD5": "md5sum", "Base64": "base64"}.get(ad, ad.lower().replace("-", "") + "sum")
        s = f"<{ad}({h})>: uygulama {h} değerini {ad} ile çevirip gönderiyor. Hesapla: echo -n DEGER | {k}"
        if s not in c:
            c.append(s)
    b = next((k for k, v in i.baslik if re.search(r"(?i)auth|token|session|cookie", k) and "<" in v), None)
    if b:
        c.append(f"{b} başlığındaki değer giriş yanıtından geliyor. Önce giriş isteğini at, yanıttaki değeri buraya yaz.")
    for k, v in i.baslik:
        if SABIT_BASLIK.search(k) and "<" not in v and not v.startswith("Basic\0"):
            c.append(f"{k} değeri uygulamanın içinde sabit duruyor: {v[:120]}")
        elif re.match(r"(?i)x-", k) and "<" not in v:
            c.append(f"{k} bu uygulamaya özel bir başlık. Göndermezsen sunucu isteği reddedebilir.")
        if re.match(r"(?i)x-|authorization|.*(?:key|token)", k) and re.fullmatch(r"[A-Za-z0-9+/_-]{12,}={0,2}", v) and _b64(v):
            c.append(f"{k} değeri Base64 gibi duruyor. Çözmek için: echo '{v + '=' * (-len(v) % 4)}' | base64 -d")
        elif v.startswith("Basic\0") and "<" not in v:
            c.append(f"Kullanıcı adı ve parola uygulamanın içinde sabit duruyor: {v[6:]}")
    for k, v in [*i.baslik, *parse_qsl(u.query), *alanlar(i)]:
        if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", v):
            c.append(f"{k} değeri hash veya imza gibi görünüyor. Başka veri gönderince sunucu kabul etmezse nasıl üretildiğine bak: jadx'te {i.yer.rsplit('.', 1)[0] if i.yer else 'bu istek'}")
    return c + i.not_


def dene(i):
    """Bu istekte ne denenebilir?"""
    c, u = [], urlsplit(i.url)
    if not i.url.startswith(("http", "<")):
        return c
    if "Firebase" in i.nasil:
        if "Realtime" in i.nasil:
            k = i.url[:i.url.find("/", 9)]
            c.append(f"Veritabanı herkese açık bırakılmış olabilir, tamamını iste:\n  curl -s '{k}/.json'")
            if i.yontem in ("PUT", "DELETE", "PATCH"):
                c.append("Bu istek kaydı DEĞİŞTİRİR veya siler. Önce aynı adresi yalnızca curl -s ile oku.")
        elif "Firestore" in i.nasil:
            c.append("Yanıttaki fields bölümünü oku, değerler stringValue içinde yazar.")
        c.append('"Permission denied" (403) gelirse okuma kapalıdır: önce uygulamadaki giriş isteğini at, gelen idToken ile tekrar dene.')
        return c
    if re.search(r"(?i)admin|yonet|flag|bayrak|secret|gizli|debug|internal|test|backup|hidden", u.path):
        c.append("Adı dikkat çekici, mutlaka dene. Yetki isterse önce kayıt veya giriş isteğini at.")
    m = re.search(r"(?<=/)(\d{1,6}|<[^>]*(?:id|no|num)[^>]*>|<[\w]+>)(?=/|$)", u.path, re.I)
    q = next((k for k, v in parse_qsl(u.query) if re.search(r"(?i)(?:^|_)id$|Id$|^(?:no|num|user|uid)$", k) and (v.isdigit() or "<" in v)), None)
    if i.yontem == "GET" and (m or q) and not i.govde:
        y = i.url[:i.url.index(u.path) + m.start()] + "'$i'" + i.url[i.url.index(u.path) + m.end():] if m else re.sub(r"(?<=[?&]" + re.escape(q) + r"=)[^&]*", "'$i'", i.url)
        b = "".join(" -H " + tirnak(f"{k}: {v}") for k, v in i.baslik if "\0" not in v)
        c.append(f"Başkasının kaydı da geliyor mu? 1'den 20'ye kadar dene:\n  for i in $(seq 1 20); do echo \"== $i\"; curl -s{' -k' if i.k and i.url.startswith('https') else ''} '{y}'{b}; echo; done".replace("'$i''", "'$i"))
    al = []
    if i.govde and i.tur.startswith("application/json"):
        try:
            j = json.loads(i.govde)
            al = list(j) if isinstance(j, dict) else []
        except ValueError:
            pass
    al += [k for k, _ in parse_qsl(u.query)] + [k for k, _ in alanlar(i)]
    y = [k for k in al if re.search(r"(?i)admin|role|rol$|yetki|type|price|fiyat|amount|miktar|premium|is_|debug|score|skor", k)]
    if y:
        c.append(f"{', '.join(y[:4])} değerini değiştir (true, 1, admin, 0, -1 gibi). Sunucu kontrol ediyor mu?")
    if re.search(r"(?i)regist|sign_?up|kayit|uye", u.path):
        c.append("Kayıt isteği. Kendi kullanıcını oluştur, aynı bilgileri diğer isteklerde kullan.")
    elif not any("dikkat çekici" in x for x in c) and any(re.search(r"(?i)pass|parola|sifre|pwd", k) for k in al):
        c.append("Giriş isteği. Kodda sabit yazılmış kullanıcı adı veya parola varsa dene. SQL injection için: Web.md")
    return c


# ==================== kodu okuyarak bulunanlar ====================

def retrofit_kalan(vm):
    """Hiç çağrılmayan Retrofit yöntemleri de listelensin"""
    c = []
    A = vm.ag
    taban = next(iter(A.tabanlar), "")
    for s in vm.S.values():
        if vm.kendi(s.ad) and s.bayrak & 0x200:
            for y in s.yontem:
                k = A.kalip(s, y[1], y[2])
                if k and (s.ad, y[1]) not in A.kullanilan:
                    i = A.kur_istek(taban or "<adres>/", k)
                    i.url = i.url if "://" in i.url or i.url.startswith("<") else "<adres>/" + i.url.lstrip("/")
                    i.yer, i.dogrudan = f"{s.ad.replace('/', '.')}.{y[1]}", True
                    c.append(i)
    return c


def _js_nesne(s, x):
    """{user: u, 'pass': "1"} → [(ad, değer)]"""
    c = []
    for k, v, e in re.findall(r"[\"']?([\w\-]+)[\"']?\s*:\s*(\"[^\"]*\"|'[^']*'|`[^`]*`|[\w.$()]+)(?:\s*\+\s*([\w$.]+))?", s):
        e = f"<{e.split('.')[-1]}>" if e else ""
        c.append((k, re.sub(r"\$\{([^}]*)\}", lambda m: f"<{m.group(1).split('.')[-1]}>", v[1:-1]) + e if v[0] in "\"'`" else v if re.fullmatch(r"\d+|true|false|null", v) else f"<{k}>"))
    return c


def _esle(s, k):
    """k konumundaki { ile eşleşen } sonuna kadar"""
    d = 0
    for j in range(k, min(len(s), k + 4000)):
        d += (s[j] == "{") - (s[j] == "}")
        if not d:
            return s[k:j + 1]
    return s[k:k + 600]


def js_istekler(s, yer):
    """fetch, axios, $.ajax, XMLHttpRequest"""
    c = []
    s = re.sub(r"(?:\"\"|'')\.concat\(([^()]*)\)", lambda m: "+".join(m.group(1).split(",")), s)     # Babel: "".concat(a, "/b")
    deg = {a: v for a, v in re.findall(r"\b([\w$]+)\s*[=:]\s*[\"'`]((?:https?://|/)[^\"'`\s]{1,200})[\"'`]", s)}
    taban = next((v for a, v in deg.items() if re.search(r"(?i)base|host|api|server|url", a) and v.startswith("http")), "")

    def adres(y):
        y = re.sub(r"\$\{([^}]*)\}", lambda m: deg.get(m.group(1).split(".")[-1], "<" + re.sub(r"\W+", "_", m.group(1).split(".")[-1]).strip("_") + ">"), y)
        return y if "://" in y else urljoin(taban, y) if taban else "<adres>/" + y.lstrip("/")
    TIR = r"([\"'`])((?:(?!\{t}).)+)\{t}"
    t = lambda n: TIR.replace("{t}", str(n))
    IF = r"(?:([\w$.]+)\s*\+\s*)?"

    def url(on, y):
        o = deg.get((on or "").split(".")[-1], "")
        return adres(o + y) if o or not on else adres(y)
    for m in re.finditer(r"\bfetch\(\s*" + IF + t(2) + r"((?:\s*\+\s*[\w$.()]+)*)\s*(,\s*\{)?", s):
        i = ag.Istek(url(m.group(1), m.group(3)) + "".join(f"<{x.split('.')[-1]}>" for x in re.findall(r"\+\s*([\w$.]+)", m.group(4))), nasil="fetch")
        if m.group(5):
            o = _esle(s, m.end() - 1)
            y = re.search(r"method\s*:\s*[\"'`](\w+)", o)
            i.yontem = y.group(1).upper() if y else "GET"
            y = re.search(r"headers\s*:\s*\{", o)
            if y:
                i.baslik = _js_nesne(_esle(o, y.end() - 1), s)
            y = re.search(r"body\s*:\s*JSON\.stringify\(\s*\{", o)
            if y:
                i.govde, i.tur = json.dumps(dict(_js_nesne(_esle(o, y.end() - 1), s)), ensure_ascii=False), "application/json"
            elif re.search(r"\bbody\s*:", o):
                y = re.search(r"\bbody\s*:\s*[\"'`]([^\"'`]*)", o)
                i.govde, i.tur = y.group(1) if y else "{...}", ag.FORM if y and "=" in y.group(1) else ""
        c.append(i)
    for m in re.finditer(r"(?<![\w$])(?:axios|http|api|client|\$http|\$|jQuery)\.(get|post|put|patch|delete)\(\s*" + IF + t(3) + r"\s*(,\s*\{)?", s):
        i = ag.Istek(url(m.group(2), m.group(4)), m.group(1).upper(), "axios / jQuery")
        if m.group(5) and i.yontem != "GET":
            o = _js_nesne(_esle(s, m.end() - 1), s)
            jq = s[m.start()] in "$j"
            i.govde, i.tur = ("&".join(f"{a}={v}" for a, v in o), ag.FORM) if jq else (json.dumps(dict(o), ensure_ascii=False), "application/json")
        c.append(i)
    for m in re.finditer(r"\.open\(\s*[\"'`](GET|POST|PUT|DELETE|PATCH)[\"'`]\s*,\s*" + IF + t(3), s, re.I):
        i = ag.Istek(url(m.group(2), m.group(4)), m.group(1).upper(), "XMLHttpRequest")
        y = re.search(r"\.send\(\s*[\"'`]([^\"'`]+)", s[m.end():m.end() + 600])
        if y:
            i.govde, i.tur = y.group(1), ag.FORM
        i.baslik = re.findall(r"setRequestHeader\(\s*[\"'`]([^\"'`]+)[\"'`]\s*,\s*[\"'`]([^\"'`]+)", s[m.end():m.end() + 800])
        c.append(i)
    for m in re.finditer(r"\.ajax\(\s*\{", s):
        o = _esle(s, m.end() - 1)
        y = re.search(r"\burl\s*:\s*" + IF + t(2), o)
        if y:
            z = re.search(r"(?:type|method)\s*:\s*[\"'`](\w+)", o)
            i = ag.Istek(url(y.group(1), y.group(3)), z.group(1).upper() if z else "GET", "jQuery")
            z = re.search(r"data\s*:\s*\{", o)
            if z:
                i.govde, i.tur = "&".join(f"{a}={v}" for a, v in _js_nesne(_esle(o, z.end() - 1), s)), ag.FORM
            c.append(i)
    for m in re.finditer(r"(?:\$|jQuery)\.getJSON\(\s*" + IF + t(2), s):
        c.append(ag.Istek(url(m.group(1), m.group(3)), nasil="jQuery"))
    for m in re.finditer(r"(?is)<form\b([^>]*)>(.*?)</form>", s):
        oz = lambda x: {a.lower(): v for a, _, v in re.findall(r"([\w\-]+)\s*=\s*([\"']?)([^\"'>\s]*)\2", x)}
        f = oz(m.group(1))
        if f.get("action") and not f["action"].lower().startswith("javascript"):
            i = ag.Istek(adres(f["action"]), f.get("method", "get").upper(), "HTML formu")
            g = [oz(x) for x in re.findall(r"(?i)<(?:input|select|textarea)\b([^>]*)>", m.group(2))]
            i.govde, i.tur = "&".join(f"{x['name']}={x.get('value') or '<' + x['name'] + '>'}" for x in g if x.get("name")) or None, ag.FORM
            c.append(i)
    for i in c:
        i.yer, i.not_ = yer, []
        if i.yontem == "GET" and i.govde and "=" in i.govde:
            i.url, i.govde = i.url + ("&" if "?" in i.url else "?") + i.govde, None
    return c


# ==================== rapor ====================

def topla(vmler, js, yazilar):
    """→ (istekler, [(adres, yer)], [(yol, yer)], pin)"""
    L, pin, taban = [], [], []
    for vm in vmler:
        A = vm.ag
        pin += A.pin
        for i in A.istek.values():
            i.k = A.sertifika
        L += A.istek.values()
        g = {i.yer for i in A.istek.values()}
        gz = {(i.yontem, _kalip(i.url)) for i in A.istek.values()}
        A.tabanlar = A.tabanlar or [y for y, _ in yazilar if y.startswith("http") and y.endswith("/") and not SIKICI.match(y)]
        for i in retrofit_kalan(vm):
            i.k = A.sertifika
            if i.yer not in g and (i.yontem, _kalip(i.url)) not in gz:
                L.append(i)
    gz = {(i.yontem, _kalip(i.url)) for i in L}
    for i in js:
        k = (i.yontem, _kalip(i.url))
        if k not in gz and not SIKICI.match(i.url):
            gz.add(k)
            L.append(i)
    asil = {i.url for i in L if not i.dogrudan and not i.kosullu}
    L = [i for i in L if not SIKICI.match(i.url) and i.yontem in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "BAĞLAN") and (not (i.dogrudan or i.kosullu) or i.url not in asil and (i.nasil == "Retrofit" or i.yontem == "BAĞLAN" or re.sub(r"<[^>]*>|null|/", "", urlsplit(i.url).path) or urlsplit(i.url).query))]
    L.sort(key=lambda i: (i.url.startswith("<adres>"), i.dogrudan, i.kosullu))
    var = [i.url for i in L]
    ad, yol = {}, {}
    for y, yer in yazilar:
        y = y.strip()
        for u in URL.findall(y):
            u = u.rstrip(".,;)]}'\"")
            if not SIKICI.match(u) and not any(v == u or v.startswith(u) or re.sub(r"[?<].*", "", v) == re.sub(r"[?{%$].*", "", u) for v in var) and len(urlsplit(u).netloc) > 3:
                ad.setdefault(u, yer)
        if YOL.match(y) and len(y) > 3 and ("/" in y) and not re.search(r"(?i)\.(?:png|jpg|xml|js|css|html|ttf|java|kt)$|^/?(?:data|system|proc)/", y) and not any(y.strip("/") in v for v in var):
            yol.setdefault(y, yer)
    return L, list(ad.items())[:60], list(yol.items())[:60], list(dict.fromkeys(pin))


def _kalip(u):
    p = urlsplit(u)
    return p.netloc, re.sub(r"<[^>]*>|(?<=/)\d+(?=/|$)", "*", p.path).rstrip("/")


def yaz(L, ad, yol, pin):
    """→ rapor metni"""
    c = [BASLIK]
    ana = {f"{urlsplit(i.url).scheme}://{urlsplit(i.url).netloc}" for i in L if "://" in i.url}
    if ana:
        c += ["", "SUNUCU ADRESİ", "-" * 60, *sorted(ana)]
        if any(re.search(r"//(?:10\.0\.[23]\.2|localhost|127\.0\.0\.1)\b", x) for x in ana):
            c += ["Not: 10.0.2.2 ve localhost burada 'geliştiricinin kendi bilgisayarı' demek. Komutlarda onun yerine", "yarışmanın verdiği adresi yaz. Sunucuyu sen çalıştırıyorsan 127.0.0.1 yaz."]
    if pin:
        c += ["", f"Not: Uygulama yalnızca kendi sertifikasını kabul ediyor (SSL pinning: {', '.join(pin[:4])}). Burp ile trafiği yakalanmaz, ama aşağıdaki curl komutları bundan etkilenmez."]
    if any(i.k for i in L):
        c += ["", "Not: Uygulama kendi sertifikasını kontrol ediyor. Burp ile trafiği doğrudan yakalanmaz.", "curl'de sertifika hatasını geçmek için komutlara -k eklendi."]
    for n, i in enumerate(L, 1):
        c += ["", f"{n}) {i.yontem} {i.url}", "-" * 60]
        c.append("Nerede  : " + (i.yol if i.yol.count("→") else i.yer or "kodun içinde") + (f"   ({i.nasil})" if i.nasil else ""))
        if i.dogrudan:
            c.append("Ne zaman: Ekranları gezerken atılmadı, kodda duruyor. Gizli veya kullanılmayan bir istek olabilir")
        elif i.kosullu:
            c.append("Ne zaman: Uygulamadaki bir kontrol geçilince atılıyor")
        if i.baslik:
            c.append("Başlık  : " + "\n          ".join(f"{k}: {v.replace(chr(0), ' ')}" for k, v in i.baslik))
        if i.parca:
            c.append("Gövde   : " + ", ".join(f"{a} = {'dosya' if f else v}" for a, v, f in i.parca))
        elif i.govde is not None:
            c.append(f"Gövde   : {i.govde}")
        if i.beklenen:
            c.append("Yanıt   : uygulama yanıttan şunları okuyor: " + ", ".join(i.beklenen))
        c += ["", "Sen de dene:", curl(i)]
        for s in aciklama(i):
            c += ["", "Not: " + s]
        for s in dene(i):
            c += ["", "Fikir: " + s]
    if ad:
        c += ["", "KODDA GEÇEN DİĞER ADRESLER", "-" * 60, "İstek atılırken görülmedi ama kodda yazıyor. Dene:"] + [f"curl -i {tirnak(u)}    ({y})" for u, y in ad]
    if yol:
        t = sorted(ana)[0] if ana else ad[0][0].rstrip("/") if ad and urlsplit(ad[0][0]).path in ("", "/") else "http://ADRES"
        c += ["", "KODDA GEÇEN DİĞER YOLLAR", "-" * 60, "Sunucu adresinin sonuna ekleyip dene:"] + [f"curl -i {tirnak(t + '/' + p.lstrip('/'))}    ({y})" for p, y in yol]
    return "\n".join(c + ["", KOD]) + "\n" if L or ad or yol else ""
