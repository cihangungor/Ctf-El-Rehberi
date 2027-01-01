"""Flag bulunamadığında: ne yapıldı, neden kalındı, öğrencinin sıradaki adımı ne? (bütün Lens araçları ortak kullanır)"""
import os
import re
import textwrap

from .bicim import sahte

SON, YOL, YOK = 1, 2, 3
BASLIK = {SON: "SON ADIM SENDE", YOL: "YOL BULUNDU, BURADAN SONRASI SENDE", YOK: "ÇÖZEMEDİM, KESİN BİR İZ YOK"}
RESIM = re.compile(r"(?i)\.(?:png|jpe?g|gif|bmp|webp|tiff?)$")

# notlardaki engeller: (desen, ne yapıldı, neden kalındı)
ENGEL = [
    (r"ağ kaydı\. Bunu networklens", "Dosyanın bir ağ kaydı olduğunu buldum", "Ağ kaydını NetworkLens inceler"),
    (r"Android uygulaması\. Flag'i MobilLens", "Dosyanın bir Android uygulaması olduğunu buldum", "Android uygulamasını MobilLens inceler"),
    (r"BitLocker|LUKS", "Diskin bölümlerine baktım", "Bir bölüm parolayla şifreli"),
    (r"sertifikayla şifrelenmiş|parolayla şifrelenmiş", "İmajı açmayı denedim", "İmaj şifreli, parolası veya sertifikası bende yok"),
    (r"parolalı (?:arşiv|belge)|KeePass parola kasası", "İçinde parolalı bir dosya buldum, dosyalardaki kelimeleri parola olarak denedim", "Parola tutmadı"),
    (r"Wi-Fi el sıkışması", "Kaydın içinde Wi-Fi el sıkışması buldum", "Wi-Fi parolasını kırmak uzun sürer, onu ayrı araç yapar"),
    (r"TLS/HTTPS", "Ağ kaydındaki açık trafiği inceledim", "Trafiğin bir kısmı şifreli (HTTPS), anahtarı olmadan okunmaz"),
    (r"UPX ile paketlenmiş ama açılamadı|PyInstaller içindeki .* şifreli", "Programın paketlenmiş olduğunu buldum", "Paketi açamadım"),
    (r"JSFuck", "Kodun JSFuck ile yazıldığını buldum", "Bu kod tarayıcıda açılır"),
    (r"işlemcisi için derlenmiş|yalnızca ARM işlemci|sanal işlemcide yürütülmedi|\.NET yürütülemedi|\.NET bilgisi okunamadı|DEX yürütülemedi", "Programın yazılarına ve koduna baktım", "Programı sanal ortamda yürütemedim"),
    (r"sembol dosyasını bulamadı", "RAM imajındaki yazılara ve dosyalara baktım", "Bu işletim sisteminin sembol dosyası eksik, programlar ve komutlar okunamadı"),
    (r"Paint açık", "RAM imajını inceledim", "Paint açıkmış: çizim yalnızca gözle okunur"),
]


def _program(y):
    try:
        with open(y, "rb") as f:
            b = f.read(4)
        return b[:2] == b"MZ" or b == b"\x7fELF"
    except OSError:
        return False


GIZLI = re.compile(r"QR kodu|[Bb]arkod|Mors sesini|Telsiz yazısı|[Mm]odem sesi|steghide|outguess|stegsnow|[Gg]örünmez")


class Durum:
    """sira: küçük olan öne geçer (1: son adım, 2: yol, 3: çözemedim; arada kesirli olabilir)"""
    def __init__(self, sira, yaptim, neden, *simdi, uzun=True):
        self.uzun = uzun                            # deep işe yarar mı?
        self.sira, self.yaptim, self.neden, self.simdi = sira, yaptim, neden, [s for s in simdi if s]

    @property
    def seviye(self):
        return min(YOK, max(SON, int(self.sira)))

    def baslik(self):
        return BASLIK[self.seviye]

    def satirlar(self):
        c = []
        for ad, s in (("Ne yaptım", self.yaptim), ("Neden kaldım", self.neden)):
            c += _sar(f"  {ad:<12}: ", s)
        for n, s in enumerate(self.simdi, 1):
            c += _sar(f"  {'Şimdi sen' if n == 1 else '':<12}{':' if n == 1 else ' '} {n}) ", s)
        return c


def _sar(on, s):
    """Uzun açıklamayı böl. Komutlar bölünmez: ters tırnak içindeki parça tek satırda kalır"""
    p = re.split(r"\s*`([^`]+)`\s*", s)
    c = textwrap.wrap(p[0], 100 - len(on), break_long_words=False, break_on_hyphens=False) or [""]
    for k in range(1, len(p), 2):
        c.append("  " + p[k])
        c += textwrap.wrap(p[k + 1], 100 - len(on), break_long_words=False, break_on_hyphens=False)
    return [(on if n == 0 else " " * len(on)) + x for n, x in enumerate(c)]


def duz(s):
    return s.replace("`", "")


def gizli_durum(gizliler):
    y, (_, _, z) = max(gizliler.items(), key=lambda x: len(x[0]))
    m = re.match(r"gh:([\w-]+)$|(?:https?://\S+)", y)
    return Durum(YOL + 0.05, f"Yazının içinde görünmez karakterlerle saklanmış bir yazı buldum: {y[:300]}", "Bu yazı verdiğin flag biçiminde değil, sorunun sıradaki adımı olabilir",
                 (f"gh: GitHub demek olabilir, aç: `https://github.com/{m.group(1)}`" if m.group(1) else f"Linki tarayıcıda aç: `{y}`") if m else "", "Yazıyı oku: parola, kullanıcı adı veya adres olabilir. Sorudaki kilitli dosyada ve sitede dene", uzun=False)


def simdi(s):
    """En alttaki tek satır: birden çok komut varsa yalnızca ilki"""
    p = s.split("`")
    return duz("`".join(p[:2])) + " ..." if len(p) > 3 else duz(s)


def nottan(notlar):
    """'dosya: engel. Yapılacak iş' biçimindeki notlardan"""
    c = []
    for n in notlar:
        for k, (d, yaptim, neden) in enumerate(ENGEL):
            if re.search(d, n):
                c.append(Durum(YOL + 0.2 + k / 1000, yaptim, neden, n))
                break
    return c


def eksik_adim(eksik):
    return f"Bu bilgisayarda şu yardımcı araçlar kurulu değil: {', '.join(list(eksik)[:6])}. Aracın klasöründe bash kur.sh ile kur, sonra aynı komutu yeniden çalıştır" if eksik else ""


def sec(adaylar, eksik=(), deep="", bicim=True):
    """En iyi adayı seç, eksik araç, yazılmamış format ve deep adımını ekle"""
    a = [x for x in adaylar if x is not None]
    if not a:
        return None
    d = min(a, key=lambda x: x.sira)
    d.simdi = d.simdi[:4]
    if d.seviye != SON:
        e = eksik_adim(eksik)
        if e:
            d.simdi.insert(0 if d.seviye == YOK else len(d.simdi), e)
        if not bicim:                               # format bilinince çok daha fazla yöntem denenir
            d.simdi.insert(0 if d.seviye == YOK else len(d.simdi), "Yarışmanın flag formatını komutun sonuna yazıp yeniden çalıştır (stmctf gibi): format bilinince çok daha fazla yöntem denenir")
        if deep and d.uzun and not any(deep in s for s in d.simdi):
            d.simdi.append(f"Sonuç çıkmazsa daha uzun arat: `{deep}`")
    return d


CUZDAN = re.compile(rb"(?<![0-9A-Za-z])0x(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40})(?![0-9A-Za-z])")


def cuzdan(yazilar):
    """Metinde Ethereum adresi veya işlemi: devamı blok zincirinde olabilir"""
    for v in yazilar:
        m = CUZDAN.search(v)
        if m and re.search(rb"(?i)ethereum|sepolia|goerli|holesky|etherscan|wallet|c\xc3\xbczdan|cuzdan|ba\xc4\x9f\xc4\xb1\xc5\x9f|donat|blockchain|\beth\b", v):
            ag = re.search(rb"(?i)sepolia|goerli|holesky", v)
            yer = f"{ag.group(0).decode().lower()}.etherscan.io" if ag else "etherscan.io"
            a = m.group(0).decode()
            return [Durum(YOL + 0.12, f"Yazıda bir Ethereum {'işlemi' if len(a) > 50 else 'adresi'} buldum: {a}", "Sorunun devamı blok zincirinde, araç internete bağlanmaz", f"Adresi burada ara: `https://{yer}/{'tx' if len(a) > 50 else 'address'}/{a}`", "İşlemleri tek tek aç: Input Data > Click to show more > View Input As > UTF-8", "Blockchain.md, 5. bölüm", uzun=False)]
    return []


SUNUCU = re.compile(rb"socketserver|sys\.stdin|(?<!\w)input(?:imeout)?\(|\.listen\(|app\.run\(|Flask\(|express\(\)|createServer\(|ListenAndServe|FastAPI\(|uvicorn|<\?php|StreamRequestHandler|while\s+(?:True|1)\s*:[\s\S]{0,1500}input\(")
BAYRAK = re.compile(rb"(?i)open\([^)\n]{0,40}flag|environ[^\n]{0,20}FLAG|getenv\([^)\n]{0,10}FLAG|process\.env\.\w*FLAG|(?:import|from)\s+\w*(?:flag|secret)\w*|file_get_contents\([^)\n]{0,40}flag|(?m:^\s*(?:FLAG|flag)\s*=)|cat\s+/?flag|[(\[][\"\x27]FLAG[\"\x27][)\]]|\.FLAG\b")
# (kodda görünen, ne demek, yapılacaklar). Sıra önemli: ilk uyan söylenir
ZAYIF = [
    (rb"pow\(\s*(?:ord\(\s*\w+\s*\)|\w)\s*,[^\n\[\]]{1,40}\)\s*for\s+\w+\s+in\b", "Mesajın her harfi ayrı ayrı şifreleniyor: yalnızca 256 olasılık var", ("Sunucuya bağlan, şifreli flag'i al. Verdiği n sayısını ve harflerin sayılarını bir .txt dosyasına n = ... ve c = [...] biçiminde yaz, FlagLens'e ver: gerisini kendisi yapar", "Elle yapmak için: Python'da 256 harfin hepsini pow(harf, e, n) ile şifrele, çıkanları flag'in sayılarıyla karşılaştır. e yazmıyorsa 2'den başlayarak artır")),
    (rb"random\.seed\([^)\n]*time|srand\(\s*time|seed\(int\(", "Anahtar saatten üretiliyor: aynı saniyede bağlanan herkese aynı anahtar çıkar", ("Sunucuya bağlan, şifreli flag'i kopyala. Aynı bağlantıda flag'den uzun bir AAAA... yazısı gönder", "Cevabı AAAA... ile XOR'la: anahtar çıkar. Şifreli flag'i bu anahtarla XOR'la (CyberChef: From Hex, XOR)")),
    (rb"MODE_ECB|aes-\d+-ecb", "AES, ECB kipinde kullanılmış: aynı 16 harf hep aynı şifreli bloğa dönüşür", ("Sunucuya aynı harften 32 tane gönder, cevapta tekrarlayan blokları gör", "Google'a yaz: `ECB byte at a time ctf`")),
    (rb"PKCS1_v1_5|PKCS#?1|pkcs1", "RSA, eski dolgu yöntemiyle (PKCS#1 v1.5) kullanılmış", ("Sunucu yanlış dolguda farklı bir hata mı veriyor? Cevapları karşılaştır", "Google'a yaz: `RSA PKCS1 v1.5 padding oracle ctf`")),
    (rb"MODE_CBC|aes-\d+-cbc", "AES, CBC kipinde kullanılmış", ("Sunucu bozuk şifreli yazıda 'padding' hatası mı veriyor? Google'a yaz: `padding oracle ctf`", "Çerezin içindeki bir harfi değiştirmek yetiyorsa: `CBC bit flipping ctf`")),
    (rb"MODE_(?:CTR|OFB|GCM)|ChaCha20|ARC4", "Veri, anahtar akışıyla XOR'lanarak şifreleniyor", ("Her mesajda aynı nonce (sayaç) kullanılıyor mu, kodda bak. Aynıysa bildiğin bir yazıyı şifrelet, cevapla XOR'la: anahtar akışı çıkar", "Aynı akışla şifreli flag'i XOR'la (CyberChef: From Hex, XOR)")),
    (rb"(?:sha1|sha256|md5|sha512)\(\s*\w*(?:secret|key|SECRET|KEY)\w*(?:\.encode\(\))?\s*\+", "İmza hash(gizli + veri) biçiminde yapılıyor", ("Google'a yaz: `hash length extension attack ctf hashpump`",)),
    (rb"render_template_string\(|Template\([^)\n]*(?:request|\+|%|format)", "Yazdığın yazı sayfa şablonuna karışıyor olabilir (SSTI)", ("Web.md, 11. bölüm",)),
    (rb"(?i)(?:execute|query)\(\s*(?:f[\"']|[\"'`][^\n]{0,200}(?:[\"']\s*(?:\+|%|\.)|\$\{))", "Yazdığın yazı veritabanı sorgusuna karışıyor (SQL Injection)", ("Web.md, 6. bölüm",)),
    (rb"os\.system\(|shell\s*=\s*True|child_process|shell_exec\(|passthru\(", "Sunucu yazdığını komut satırına veriyor olabilir (Command Injection)", ("Web.md, 8. bölüm",)),
    (rb"jwt\.(?:encode|decode|sign|verify)|secret_key\s*=|SECRET_KEY", "Oturum bilgisi imzalı bir çerezde duruyor", ("Anahtar kodda yazıyorsa veya zayıfsa çerezi kendin imzalarsın: Web.md, 15. bölüm",)),
    (rb"requests\.get\(|urlopen\(|curl_exec|fetch\(\s*req", "Sunucu senin verdiğin adrese bağlanıyor olabilir (SSRF)", ("Web.md, 12. bölüm",)),
    (rb"send_file\(|file_get_contents\(|include\s*\(?\s*\$|sendFile\(|open\([^)\n]*request", "Sunucu adını senin verdiğin dosyayı okuyor olabilir (LFI)", ("Web.md, 9. bölüm",)),
    (rb"random\.(?:getrandbits|randbytes|random)\(|random\.rand(?:int|range)\([^)\n]*(?:\*\*|<<|\d{6})", "Rastgele sayılar Python'ın random modülünden geliyor: yeterince çıktı görülürse devamı hesaplanabilir", ("Google'a yaz: `mersenne twister predict randcrack`",)),
]


def sunucu_kodu(belgeler):
    """Verilen dosya sunucunun kaynak kodu: flag sunucuda. [(ad, içerik)]"""
    kod = [(a, v) for a, v in belgeler if len(v) < 300_000 and b"\0" not in v[:2000] and re.search(r"(?i)\.(?:py|sage|js|ts|php|go|rb)$", str(a))]
    s = [(a, v) for a, v in kod if SUNUCU.search(v)]
    hep = b"\n".join(re.sub(rb"(?m)^\s*(?:#|//).*$", b"", v) for _, v in kod)
    taze = re.search(rb"nonce\s*=\s*\w*\.?(?:token_bytes|urandom|get_random_bytes|randomBytes)", hep)       # nonce her seferinde yeniden üretiliyor
    bul = next(((n, y) for d, n, y in ZAYIF if re.search(d, hep) and not (taze and b"MODE_(?:CTR" in d)), None)
    web = re.search(rb"Flask\(|express\(|<\?php|FastAPI\(|ListenAndServe|createServer\(", hep)
    if not s or not web and not any(BAYRAK.search(v) for _, v in belgeler if len(v) < 300_000) or len(kod) > 200:
        return []
    return [Durum(YOL + 0.06, f"Bu, sunucunun kaynak kodu ({dosya_adi(s[0][0])}). Flag sana verilen dosyalarda yok, sunucuda duruyor" + (f". Koda baktım. {bul[0]}" if bul else ""), "Araç sunucuya bağlanmaz. Soruda verilen adrese sen bağlanacaksın",
                  *(bul[1] if bul else ("Kodda flag'in okunduğu satırı bul, oraya hangi koşulla gidildiğine bak",)), "Web.md, 18. bölüm (Kaynak kod verildiyse)" if web else "Crypto.md, 8. bölüm (Sunucunun kodu verildiyse)", uzun=False)]


def komut_karisan(belgeler):
    """C kodu: kullanıcının yazdığı yazı system() komutuna karışıyor"""
    for a, v in belgeler:
        if len(v) < 300_000 and re.search(r"(?i)\.(?:c|cc|cpp)$", str(a)) and re.search(rb"(?:sprintf|strcat|snprintf)\([^;]{0,300};[\s\S]{0,300}?\b(?:system|popen)\(\s*\w+\s*[,)]", v):
            return [Durum(YOL + 0.05, f"Kaynak kodu okudum ({dosya_adi(a)}). Yazdığın yazı, system() ile çalıştırılan komutun içine konuyor (Command Injection)", "Flag verilen dosyada yok, programın çalıştığı sunucuda", "Kodda system( yazan satırı ve komutun nasıl kurulduğunu oku: yazın tırnak içinde mi?", "Sunucuya bağlan, Web.md, 8. bölümdeki (Command Injection) denemeleri yap", uzun=False)]
    return []


OZET_SORU = re.compile(rb"(?i)(?:what(?:'s| is)|find|calculate|submit|give|nedir|ka[c\xc3][^\s]*t[\xc4i][^\s]*r)?[^\n.?]{0,40}\b(md5|sha-?1|sha-?256)\b[^\n.?]{0,20}(?:(?:hash|sum|checksum|digest)[^\n.?]{0,12}\bof\b[^\n.?]{0,25}\bfile|(?:hash|\xc3\xb6zet|de\xc4\x9fer)[^\n.?]{0,20}\bnedir)")


def ozet_sorusu(belgeler):
    """Soru metni 'bu dosyanın MD5 özeti nedir?' diyorsa: özetleri yaz (flag önermez)"""
    import hashlib
    for a, v in belgeler:
        g = OZET_SORU.search(v) if len(v) < 20_000 else None
        if g:
            ad = g.group(1).decode().lower().replace("-", "")
            c = [f"{dosya_adi(b)}: {getattr(hashlib, ad)(w).hexdigest()}" for b, w in belgeler if b != a and " ▸ " not in str(b) and not re.search(r"(?i)readme|\.md$", str(b))][:4]
            if c:
                return [Durum(SON + 0.3, f"Soru, verilen dosyanın {ad.upper()} özetini istiyor. Hesapladım", "Flag'i sorunun istediği biçimde sen yazacaksın", *c, f"Kendin hesaplamak için: `{ad}sum DOSYA`", uzun=False)]
    return []


def betik_durum(betikler, klasor):
    """Gizlenmiş PowerShell açıldı: {yazı: (dosya, zincir)}. Dosyaya yazar, nereye bağlandığını söyler"""
    import os
    if not betikler:
        return []
    yol = os.path.join(klasor, "powershell_acik.txt")
    with open(yol, "w", encoding="utf-8") as f:
        for y, (a, z) in betikler.items():
            f.write(f"# {dosya_adi(a)}: {' → '.join(z)}\n{y}\n\n{'#' * 60}\n")
    hep = "\n".join(betikler)
    dns = list(dict.fromkeys(re.findall(r"(?i)(?:Resolve-DnsName|nslookup)[^\n;|'\"]{0,40}['\"\s]+([\w-]+(?:\.[\w-]+)+)", hep)))[:3]
    url = list(dict.fromkeys(re.findall(r"https?://[^\s'\"<>)]{4,150}|(?<=-Uri )[\w.-]+\.\w+/[^\s'\"|]*", hep)))[:3]
    adim = [f"Açık hâlini oku: {yol}"]
    if dns:
        adim.append(f"Komutun devamı bir DNS TXT kaydında: `dig +short TXT {dns[0]}`")
    if url:
        adim.append("Komut şu adresten bir şey indiriyor, sorunun devamı orada olabilir (yalnızca sanal makinede aç): " + ", ".join(url))
    return [Durum(SON + 0.35 if dns or url else YOL + 0.2, "Gizlenmiş bir PowerShell komutu buldum, açtım (çalıştırmadım)", "Komutun içinde flag yok, devamı başka yerden geliyor olabilir" if dns or url else "Açılan komutta flag biçiminde bir yazı yok", *adim, uzun=False)]


def siklik_durum(f, g, ek=""):
    """Aynı anahtarla XOR'lanmış yazılardan harf sıklığıyla çıkan, bazı harfleri kararsız flag"""
    return Durum(SON + 0.05, f"Aynı anahtarla şifrelenmiş yazıları çözdüm, içinde flag var: {f}", f"Anahtarı harf sıklığından buldum. ? olan harfler yanlış olabilir: {g}", "Cümleye ve kelimelere bakıp yanlış harfleri düzelt, flag'i kendin yaz", ek, uzun=False)


def toplayicidan(t, notlar=True):
    """StegoLens ailesinin ortak bulgularından adaylar (t: Toplayici)"""
    c = []
    c += getattr(t, "adim", [])                     # modüllerin kendi yazdığı adımlar
    o = [b for b in t.flagler.values() if b.guven == "olasi"]
    gz = [x[1:] for x in sorted(t.gozle, key=lambda x: -x[0])]
    ocr = [b for b in o if b.kontrol.startswith("OCR") and not sahte(b.flag)]
    if ocr:
        y = next((b.dosya for b in ocr if b.dosya and not any("Şuna bak" in z for z in b.zincir)), None) or (gz[0][0] if gz else ocr[0].dosya)
        c.append(Durum(SON + 0.1, "Resimde flag'e benzeyen bir yazı buldum", "Harfleri kesin okuyamadım, karıştırmış veya eksik okumuş olabilirim", f"Şu resmi aç, flag'i gözünle oku ve kendin yaz: `{y}`", f"Yazı net değilse aynı resmin diğer hallerine bak: {t.klasor}/gozle_bak/"))
    if t.parcalar:
        c.append(Durum(SON + 0.2, "Flag'in bir parçasını buldum", "Kalan parçası bu dosyada çıkmadı", "Aşağıdaki FLAG PARÇALARI bölümüne bak, eksik parçayı sorunun diğer dosyalarında ara", "Soruda birden çok dosya varsa hepsini tek klasöre koyup klasörü ver"))
    if getattr(t, "kesik", None):
        k = t.kesik
        bas, son = next((x for _, x in k if "{" in x and "}" not in x), ""), next((x for _, x in k if "}" in x and "{" not in x), "")
        c.append(Durum(SON + 0.08, "Resmin yüksekliği küçük yazılmış, alt tarafı gizlenmiş. O bölümü geri getirip kestim" + (f". Okuyabildiğim: {' ve '.join(x for _, x in k if x)[:200]}" if any(x for _, x in k) else ""),
                       "Harfleri kesin okuyamadım" + (", flag iki resme bölünmüş görünüyor" if bas and son else ""), *[f"{'Bunu da' if j else 'Şu resmi'} aç, gözünle oku: `{y}`" for j, (y, _) in enumerate(k[:4])],
                       "Yazılar flag'in parçalarıysa sırayla birleştir" if len(k) > 1 and not (bas and son) else "",
                       f"Parçaları birleştir: `{bas}{son}` gibi olmalı, harfleri resimden düzelt" if bas and son else ""))
    prog = []
    ac = [(y, z) for y, _, z in getattr(t, "cikan", ()) if any(str(x).startswith("Parolayı dene (") for x in z)]
    if ac:
        par = next(x for x in ac[0][1] if str(x).startswith("Parolayı dene ("))[15:-1]
        prog = [y for y, _ in ac if _program(y)]
        ac = [x for x in ac if x[0] not in prog]
    if ac or prog:
        if prog and not ac:
            arac = "reverselens" in t.klasor
            c.append(Durum(YOL + 0.5 if arac else SON + 0.35, f"Parolalı arşivi açtım (parola: {par}), içinden {len(prog)} program çıktı", "Programlar flag'i doğrudan göstermiyor" if arac else "Programları bu araç incelemez", *(["Her programın ne yazdığına rapordan bak"] if arac else []) + [f"Programları ReverseLens'e ver, kendin çalıştırma: `reverselens {'deep' if arac else 'quick'} {os.path.dirname(prog[0])}`"]))
            ac = []
        if par.lower() in ("infected", "malware", "virus"):       # zararlı örneklerinin her zamanki parolası: çözüm adımı değil
            ac = []
        gor = [y for y, _ in ac if str(y).lower().endswith((".png", ".jpg", ".bmp", ".gif", ".webp"))] or [y for y, _ in ac]
        if ac:
            c.append(Durum(SON + 0.35, f"Parolalı arşivi açtım (parola: {par}), içinden {len(ac)} dosya çıktı", "Çıkanlarda okunur bir flag göremedim", *[f"{'Bunu da aç' if j else 'Şu dosyayı aç, gözünle bak'}: `{y}`" for j, y in enumerate(gor[:3])],
                       "Şekillerden oluşan bir şifreyse ve yanında tablosu varsa harf harf karşılaştır"))
    iyi = [x for x in t.gozle if x[0] >= 95 and ("cikan_dosyalar" in str(x[1]) or "uğultusu silinmiş" in str(x[2]))]      # spektrogram gibi her dosyada çıkanlar sayılmaz
    if iyi:
        _, d, a = max(iyi, key=lambda x: x[0])
        c.append(Durum(SON + 0.3, f"Dosyanın içinden bir resim çıkardım ({a})", "Resimde okuyabildiğim bir flag yok. Yazı eğik, soluk veya şekil olabilir", f"Resmi aç ve gözünle bak: `{d}`", f"Diğer resimler: {t.klasor}/gozle_bak/ ve {t.klasor}/cikan_dosyalar/"))
    for yer, z, v, asil, _ in t.belgeler.values():      # QR, Mors gibi gizli yerden çıkan ama flag biçiminde olmayan yazı
        m = GIZLI.search(z[-1]) if z else None
        y = " ".join(v[:400].decode("utf-8", "replace").split()) if m else ""
        if len(y) >= 6 and y.isprintable() and "\ufffd" not in y and len(set(y)) >= 5 and not y.startswith(("http://", "https://")):
            c.append(Durum(YOL + 0.05, f"Gizli bir yazı buldum ({z[-1]}): {y[:160]}", "Bu yazı verdiğin flag biçiminde değil", "Yazıyı oku: cevabın kendisi, bir parola veya sıradaki ipucu olabilir. Flag formatını doğru yazdığını da kontrol et", f"Şifreli görünüyorsa sor: `flaglens identify '{y[:120]}'`" if "'" not in y else "Şifreli görünüyorsa flaglens identify ile sor"))
            break
    if getattr(t, "egriler", None):
        from .egri import durum as egri_durum
        c += [egri_durum(r, t.klasor) for r in t.egriler]
    pdf = next((d for ad, d in getattr(t, "bilgi", ()) if ad == "PDF'TE GÖRÜNMEZ YAZI BLOKLARI VAR"), None)
    if pdf:
        c.append(Durum(YOL + 0.3, "PDF'te görünmeyen, içi boş yazı blokları buldum. Yalnızca harf aralığı sayıları var", "Sayıları doğrudan harfe çevirdim, okunur çıkmadı. Şifreli olabilir", f"Sayılara bak: `{str(pdf[0] if isinstance(pdf, list) else pdf).rsplit(': ', 1)[-1]}`", "0-255 arası sayılardan oluşan satırlar asıl veri, küçük ve eksili olanlar şaşırtma olabilir", "CyberChef: From Decimal, sonra XOR Brute Force veya sorudaki kelimeyle XOR", uzun=False))
    if getattr(t, "gizliler", None):
        c.append(gizli_durum(t.gizliler))
    if getattr(t, "jwtler", None):
        from .parola import jwt_durum
        c.append(jwt_durum(t.jwtler))
    if getattr(t, "depolar", None):
        from .depo import durum
        c.append(durum(t.depolar, t.klasor))
    if getattr(t, "bozuk_qr", None):
        c.append(Durum(SON + 0.25, "Resimde bozuk veya süslenmiş bir QR kod buldum", "Kutuların bir kısmı okunmuyor, hata düzeltmesi yetmedi", f"Önce telefonunun kamerasıyla dene: `{t.bozuk_qr[0]}`", "Okunmazsa GIMP ile aç: Colors > Levels ile koyu kutuları siyah, geri kalan her yeri beyaz yap, sonra zbarimg ile oku (Stego.md, 7. bölüm)", f"Karelerden çıkardığım taslak (tam değil): {t.klasor}/gozle_bak/"))
    if any(ad.startswith("BU BİR RSA") for ad, _ in t.bilgi):
        c.append(Durum(YOL + 0.25, "Bunun bir RSA sorusu olduğunu buldum, kolay yolları denedim", "Anahtar kolay yollarla kırılmıyor", f"RsaCtfTool daha çok yöntem dener, komutu hazır: `bash {t.klasor}/rsactftool.sh`" if os.path.isfile(os.path.join(t.klasor, "rsactftool.sh")) else "Crypto.md, 6. bölüm (RSA)"))
    c += cuzdan(v for _, _, v, asil, _ in t.belgeler.values() if asil and len(v) < 200_000)
    c += sunucu_kodu([(y, v) for y, _, v, asil, _ in t.belgeler.values() if asil])
    if getattr(t, "okunan", None):
        y, (_, z) = max(t.okunan.items(), key=lambda x: len(x[0]))
        c.append(Durum(YOL + 0.28, f"Şifreli bir yazıyı çözdüm ({str(z[-1])[:70]}): {' '.join(y.split())[:300]}", "Çıkan yazı flag biçiminde değil", "Yazıyı oku: cevap bu cümle olabilir veya sıradaki ipucunu verir"))
    if notlar:
        c += nottan(t.notlar)
    for ad, d in t.bilgi:
        if ad.startswith("GİZLİ YERDEN ÇIKAN LİNK") and d:
            c.append(Durum(YOL + 0.1, "Gizlenmiş bir yerden link çıktı", "Araç internete bağlanmaz, sorunun devamı bu linkte olabilir", f"Linki tarayıcıda aç: {d[0].split('   <- ')[0]}"))
    asil = b"\n".join(v for _, _, v, a, _ in t.belgeler.values() if a and len(v) < 200_000 and b"\0" not in v[:4000])
    t_hash = [h for h in t.hashler if str(h).encode() in asil]  # programın ürettiği uzun hex'ler değil, dosyada yazılı olanlar
    c += hash_durum({h: t.hashler[h] for h in t_hash}, getattr(t, "kirilan", {}), [(y, v) for y, _, v, a, _ in t.belgeler.values() if a], 0.8)
    return c


def hash_durum(hashler, kirilan, belgeler, sira):
    """Dosyada yazan hash: kırıldıysa parola, kırılmadıysa hazır komutlar"""
    from .parola import adimlar
    if kirilan:
        return [Durum(SON + 0.15, "Dosyadaki hash'i kırdım. " + ", ".join(f"{h} ({t}) = {p}" for h, (p, t) in list(kirilan.items())[:4]), "Çıkan yazı flag biçiminde değil", "Bu bir parola: sorudaki kilitli dosyada, hesapta veya sitede dene", "Soru yalnızca parolayı istiyorsa istediği flag biçimine kendin yaz", uzun=False)]
    if not hashler:
        return []
    h = min(hashler, key=lambda x: "$" not in x)
    ad = hashler[h]
    dosya = next((str(y) for y, v in belgeler if h.encode() in v and v.strip().count(b"\n") == 0 and len(v) < len(h) + 300 and os.path.isfile(str(y))), "")
    return [Durum(YOL + sira, f"Dosyada parola özeti (hash) buldum: {ad}", "Hash geri çözülmez, sözlükle kırılır. Yaygın parolalar tutmadı" if "$" not in h else "Hash geri çözülmez, sözlükle kırılır", *adimlar(h, ad, dosya), uzun="$" not in h)]


def dosya_adi(y):
    return os.path.basename(str(y))
