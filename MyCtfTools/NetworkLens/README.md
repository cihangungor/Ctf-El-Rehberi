# NetworkLens 1.1

Ağ kayıtlarında (`.pcap`, `.pcapng`, `.cap`) ve sunucu loglarında flag arar. Trafikten çıkan dosyaları da kendisi inceler. Bulunca **hangi konuşmada** ve **hangi yöntemle** bulduğunu yazar.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/NetworkLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik araç var mı diye bakmak için: `networklens check`

## Kullanım

```bash
networklens quick challenge.pcap stmctf
```

Bulamazsa:

```bash
networklens deep challenge.pcap stmctf
```

"Bu kayıtta ne var?" diye hızlıca bakmak için:

```bash
networklens identify challenge.pcap
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yazmazsan sorar.

| Elindeki | Yap |
|---|---|
| Kayıt + anahtar dosyası (`sslkeys.log`, `server.key`) | İkisini aynı klasöre koy, klasörü tarat: `networklens quick klasor stmctf`. HTTPS'i kendisi açar |
| Kayıt + parola ipucu | İpucunu `not.txt` dosyasına `parola: xxx` diye yaz, aynı klasöre koy |
| Log dosyası (`access.log`, `auth.log`) | Aynı komut: `networklens quick access.log stmctf` |

## Sonuç

```text
[+] FLAG: STMCTF{gizli_mesaj}
    Nerede   : challenge.pcap
    Zincir   : Siteden inen dosya: yedek.zip (10.0.2.5:80)  →  Parolayı dene (Fenerbahce1907)  →  ZIP içindeki flag.txt
```

Flag bulunamazsa ekranda trafiğin özeti yazar: kim kiminle konuşmuş, açık giden kullanıcı adı ve parolalar, web istekleri, aktarılan dosyalar, şüpheli DNS sorguları, port taraması. Sorunun cevabı bazen flag değil, bu bilgilerden biridir.

Her şey `networklens_sonuc/` klasörüne yazılır:

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bütün sonuçlar ve özet |
| `cikan_dosyalar/` | Trafikten çıkan resim, ZIP, ses, belge |
| `arac_ciktilari/` | TCP konuşmaları, web istekleri, DNS adları |
| `gozle_bak/` | Gizli yazı veya QR görünebilecek resimler |

## Neleri dener?

| Tür | Yöntemler |
|---|---|
| Web (HTTP) | Sayfalar, inen ve yüklenen dosyalar, formlar, çerez ve başlıklar, her isteğe bir harf saklama |
| Dosya aktarımı | FTP, TFTP, SMB, e-posta ekleri |
| Parolalar | FTP, Telnet, web formu, HTTP Basic, SMTP, POP3, IMAP. Bulduğu parolaları çıkan ZIP'lerde de dener |
| DNS | Alt adlara, TXT cevaplarına veya IP'lere bölünmüş veri |
| Gizli kanal | Ping (ICMP) verisi, TTL, IP kimliği, port numarası, paket boyu, TCP bayrakları, paketler arasındaki süre |
| HTTPS | Anahtar dosyası verilirse veya trafiğin içinden çıkarsa açar |
| Wi-Fi | Ağ adları, WPA parolası (dosyalardaki kelimeler ve rockyou), sonra şifreyi açma |
| USB | Klavyede yazılanlar (Türkçe Q dahil), farenin çizdiği yazı |
| Telefon | Görüşme sesini `telefon.wav` olarak çıkarır |
| Saldırı kaydı | Kör SQL injection ile sızdırılan veriyi isteklerden geri kurar (kayıtta da logda da) |
| Log | En çok istek yapan IP, saldırı izleri, başarılı ve başarısız girişler |

Çıkan dosyaları **StegoLens**, yazıları **FlagLens** yöntemleriyle çözer. İkisi de içinde gelir, ayrıca kurman gerekmez.

## quick mi, deep mi?

| | quick | deep |
|---|---|---|
| En fazla süre | 2,5 dakika | 20 dakika |
| Farkı | Bütün yöntemleri dener | Çıkan resim ve sesleri daha ayrıntılı inceler, Wi-Fi parolasını rockyou ile uzun süre dener |

## Flag'in yalnızca bir parçası çıktıysa

Ekranda **FLAG PARÇALARI** yazar ve hangi parçanın nerede olduğunu gösterir. Sorunun bütün dosyalarını aynı klasöre koy, sonra klasörü FlagLens ile tarat: `flaglens quick . stmctf`. Diğer araçların bulduğu parçalarla birleştirir.

## Neleri bulamaz?

- Anahtarı verilmeyen HTTPS, SSH ve VPN trafiğinin içi
- rockyou'da olmayan Wi-Fi parolaları
- Yarışmaya özel, belgelenmemiş protokoller: konuşmayı `arac_ciktilari/` klasöründen kendin oku
- Konuşma sesi: `telefon.wav` dosyasını kulakla dinle

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
networklens quick examples/dns_base32.pcap stmctf
```

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```

Testler için ek olarak `python3-scapy python3-qrcode python3-opencv` gerekir.
