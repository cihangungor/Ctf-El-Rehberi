# Wordlistler

Parola kırmak, gizli sayfa bulmak ve web açıklarını denemek için hazır listeler. Tabloda işine uyanı bul, komutu kopyala.

> Yalnızca yarışmanın verdiği adreslerde kullan. **Kurallarda otomatik araç yasaksa** listeyi aç, satırları tek tek elle dene.

## Kurulum

```bash
sudo apt install ffuf gobuster john
```

Komutları bu klasörün içinde çalıştır:

```bash
cd Ctf-El-Rehberi/Wordlistler
```

## Parola listeleri

> Soru "parola sitedeki bir kelime" veya "adım ve doğum yılım" gibi ipucu veriyorsa → [CeWL ve Crunch ile kendi listeni üret](OzelListe.md)

| Dosya | Ne zaman? |
|---|---|
| `parola/rockyou_ilk_1000.txt` | Siteye veya SSH'a parola denerken. Kısa sürer |
| `parola/turkce_parolalar.txt` | Soru Türkçe. İsim, takım, şehir ve sonuna sayı eklenmiş halleri |
| `parola/rockyou_ilk_100000.txt` | RAR, 7z gibi yavaş kırılan dosyalarda |
| `parola/rockyou.txt.xz` | Hiçbiri olmadıysa. 14 milyon parola, önce açman gerekir |
| `parola/pin_4_haneli.txt` | Parola 4 haneli sayı |
| `parola/jwt_anahtarlari.txt` | JWT anahtarı (`eyJ` ile başlayan çerez) |
| `parola/kullanici_adlari.txt` | Kullanıcı adını bilmiyorsan |

**rockyou'yu aç** (bir kez):

```bash
xz -dk parola/rockyou.txt.xz
```

Kali'de zaten vardır: `sudo gunzip /usr/share/wordlists/rockyou.txt.gz`

**ZIP parolası:**

```bash
zip2john challenge.zip > hash.txt
john --wordlist=parola/turkce_parolalar.txt hash.txt
john --show hash.txt
```

**JWT anahtarı:** Çerezi `jwt.txt` dosyasına yapıştır.

```bash
john --format=HMAC-SHA256 --wordlist=parola/jwt_anahtarlari.txt jwt.txt
```

## Web: gizli sayfa bulma

| Dosya | İçinde ne var? |
|---|---|
| `web/sayfalar.txt` | **Önce bu.** En sık görülen sayfa ve klasörler |
| `web/sayfalar_turkce.txt` | `yonetim`, `giris`, `yedek`, `bayrak.txt` gibi Türkçe adlar |
| `web/gizli_dosyalar.txt` | `.git`, `.env`, yedekler, veritabanı dosyaları |
| `web/dosyalar.txt` | Sık görülen dosya adları |
| `web/sayfalar_buyuk.txt` | Diğerlerinde çıkmadıysa. Uzun sürer |
| `web/parametreler.txt` | `?id=`, `?page=` gibi gizli parametre adları |
| `web/yukleme_uzantilari.txt` | Dosya yükleme sorusunda denenecek uzantılar |

```bash
gobuster dir -u http://10.0.2.5 -w web/sayfalar.txt
gobuster dir -u http://10.0.2.5 -w web/sayfalar_turkce.txt -x php,txt
```

**Gizli parametre:**

```bash
ffuf -w web/parametreler.txt -u 'http://10.0.2.5/index.php?FUZZ=1' -ac
```

## Web: payload listeleri

Hangi açığı deneyeceğini bilmiyorsan önce [Web rehberi](../Web.md#4-ne-görüyorsun-ne-deneyeceksin) tablosuna bak.

| Dosya | Açık |
|---|---|
| `payload/sqli_giris.txt` | Giriş formunu atlatma (SQL Injection) |
| `payload/sqli.txt` | Arama kutusu, `?id=1` (SQL Injection) |
| `payload/nosql.txt` | MongoDB kullanan siteler |
| `payload/lfi.txt` | `?page=`, `?file=` ile dosya okuma (LFI) |
| `payload/linux_dosyalari.txt` | LFI bulduktan sonra okunacak dosyalar |
| `payload/komut.txt` | Ping gibi sayfalarda komut çalıştırma |
| `payload/ssti.txt` | Yazdığın `{{7*7}}` ekranda `49` oluyorsa |
| `payload/xss.txt` | Yazdığın HTML sayfada çalışıyorsa |
| `payload/xxe.txt` | Site XML kabul ediyorsa |

**Elle:** Listeyi aç, ilk 10-15 satırı sırayla dene. En sık işe yarayanlar en üstte.

**Otomatik:** Listedeki her satırı `FUZZ` yazan yere koyar.

```bash
# Giriş formu
ffuf -w payload/sqli_giris.txt -u http://10.0.2.5/login.php -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=FUZZ&password=x' -enc 'FUZZ:urlencode' -ac

# Dosya okuma
ffuf -w payload/lfi.txt -u 'http://10.0.2.5/index.php?page=FUZZ' -enc 'FUZZ:urlencode' -mr 'root:x:|yarismaformati{'

# Komut çalıştırma
ffuf -w payload/komut.txt -u http://10.0.2.5/ping.php -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'ip=FUZZ' -enc 'FUZZ:urlencode' -mr 'uid=|yarismaformati{'

# SSTI
ffuf -w payload/ssti.txt -u 'http://10.0.2.5/?ad=FUZZ' -enc 'FUZZ:urlencode' -mr '49|1764'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `STMCTF{`, `bayraksende{`. Büyük küçük harf önemlidir.

**Kendi sorunda değiştireceklerin:** adres, `login.php` gibi sayfa adı ve `username`, `password`, `ip`, `ad` gibi kutu adları. Kutu adını görmek için sayfada sağ tık → Kaynağı görüntüle → `name="..."`.

**Çıktıyı okuma:**

- Çıkan satır, sitenin **farklı cevap verdiği** satırdır. Tarayıcıda onu elle dene.
- Çıktıda `%27`, `+` gibi işaretler görürsün. Asıl halini görmek için CyberChef `URL Decode` kullan.
- `-ac` normal cevapları gizler. Hiçbir şey çıkmazsa `-ac` yazmadan dene.
- Status `500` olan satırlar da ipucudur: site o işarette bozuluyor demektir.

## Kaynak

Listelerin çoğu [SecLists](https://github.com/danielmiessler/SecLists) projesinden alındı ([MIT lisansı](LISANS_SecLists.txt)). Sunucuya zarar verebilecek ve dış adreslere giden satırlar çıkarıldı. Türkçe listeler bu rehber için hazırlandı.
