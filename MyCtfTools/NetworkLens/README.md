# NetworkLens 1.4

Ağ kayıtlarında (`.pcap`, `.pcapng`, `.cap`) ve sunucu loglarında flag arar. Trafikten çıkan dosyaları da kendisi inceler. Bulunca **hangi konuşmada** ve **hangi yöntemle** bulduğunu yazar.

Her kayıt için ayrıca bir **ağ analizi raporu** hazırlar: saldırganın ve kurbanın IP adresi, port, MAC, indirilen dosyanın adı, linki, hash değeri ve daha fazlası.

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

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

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

## Soru flag değil, bilgi istiyorsa

"Saldırganın IP adresi nedir?", "İndirilen zararlının adı nedir?" gibi sorularda dosyanın içinde hazır flag yoktur. Aynı komutu çalıştır, sonra raporu aç:

```bash
networklens quick challenge.pcap stmctf
less networklens_sonuc/ag_analizi.txt
```

(`less` içinde aramak için `/` yaz, kelimeyi yaz, Enter'a bas. Çıkmak için `q`.)

| Soruda istenen | Rapordaki bölüm |
|---|---|
| Saldırganın veya kurbanın IP adresi | KİM KİMDİR? |
| Saldırı türü, kullanılan araç (nmap, sqlmap...), açık portlar | SALDIRI VE ŞÜPHELİ DAVRANIŞLAR |
| Zararlının adı, linki, MD5 / SHA1 / SHA256 değeri, kim kimden indirmiş | İNDİRİLEN VE GÖNDERİLEN ÖNEMLİ DOSYALAR |
| Saldırganın çalıştırdığı komut | ÇALIŞTIRILAN KOMUTLAR |
| MAC adresi, bilgisayar adı, işletim sistemi, sunucu yazılımı | CİHAZLAR |
| Ziyaret edilen site veya sayfa | LİNKLER |
| Forma yazılan, siteye gönderilen veri | SİTELERE GÖNDERİLEN VERİLER (POST) |
| Sitenin IP adresi, sorulan site adı | DNS |
| HTTPS sitesinin adı, sertifika, JA3 | ŞİFRELİ (HTTPS / TLS) BAĞLANTILAR |
| E-postayı kim kime göndermiş, konusu, eki | E-POSTALAR |
| Kullanıcı adı ve parola | AÇIK GİDEN KULLANICI ADI VE PAROLALAR |
| Saldırının saati | Her satırın yanındaki paket numarası ve saat |

> **⚠️ Rapor flag önermez.** Bilgiyi rapordan sen bulursun, flag'i yarışmanın istediği biçimde sen yazarsın. Örneğin soru `STMCTF{ip_port}` istiyorsa `STMCTF{10.0.2.5_4444}` yazarsın.

- "SALDIRGAN olabilir" yazısı bir tahmindir. Altındaki nedenleri oku, paket numarasını Wireshark'ta aç, doğrula: üstteki kutuya `frame.number == 412` yaz.
- Saatler UTC'dir, Türkiye saati de yazar. Sorunun hangisini istediğine dikkat et.
- Dosyanın yanında **EKSİK** yazıyorsa hash değerine güvenme.

Log dosyalarında (`access.log`, `auth.log`, Suricata `eve.json`) da aynı rapor çıkar: saldırgan IP, istek sayısı, ilk ve son saat, satır numarası, kullanılan araç, başarılı giriş.

## Sonuç klasörü

Her şey `networklens_sonuc/` klasörüne yazılır:

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bulunan flag'ler |
| `ag_analizi.txt` | IP, port, MAC, link, dosya, hash, saldırı izleri |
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
| Numaralı parçalar | Dosya paketlere bölünmüşse (`CHUNK_000:...`, `/data?chunk=0&data=...`) sıraya dizip birleştirir |
| Şifrelenip gönderilen dosyalar | Birkaç dosya aynı XOR anahtarıyla gönderilmişse anahtarı dosya başlıklarından hesaplar, hepsini açar |
| Gizli kanal | Ping (ICMP) verisi, TTL, IP kimliği, port numarası, paket boyu, TCP bayrakları, paketler arasındaki süre |
| HTTPS | Anahtar dosyası verilirse veya trafiğin içinden çıkarsa açar |
| Wi-Fi | Ağ adları, WPA parolası (dosyalardaki kelimeler ve rockyou), sonra şifreyi açma |
| USB | Klavyede yazılanlar (Türkçe Q dahil), farenin çizdiği yazı |
| Telefon | Görüşme sesini `telefon.wav` olarak çıkarır |
| Saldırı kaydı | Kör SQL injection ile sızdırılan veriyi isteklerden geri kurar (kayıtta da logda da) |
| Saldırı izleri | Port tarama, parola denemesi, SQL injection, web shell, ters bağlantı (reverse shell), ARP zehirleme, DNS tüneli, SYN seli, düzenli C2 bağlantısı |
| Log | En çok istek yapan IP, saldırı izleri, başarılı ve başarısız girişler |

Çıkan dosyaları **StegoLens**, yazıları **FlagLens** yöntemleriyle çözer. İkisi de içinde gelir, ayrıca kurman gerekmez.

## Flag çıkmazsa

Araç nerede kaldığını ve sıradaki adımını kutu içinde yazar. Önce `Şimdi sen` satırındaki **1 numaralı adımı** yap.

| Başlık | Anlamı |
|---|---|
| `SON ADIM SENDE` | Resim, dosya veya parola çıktı. Bakıp flag'i kendin yazacaksın |
| `YOL BULUNDU` | Sorunun ne olduğu belli. Araç bitiremedi, hangi araç veya rehber bölümüyle devam edeceğini yazar |
| `ÇÖZEMEDİM` | Kesin bir iz yok. Neleri denediğini ve elle nereden başlayacağını yazar |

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

`analiz_` ile başlayan dosyalarda flag yoktur, ağ analizi raporunu okumayı öğrenmek içindir. Soruları da CEVAPLAR.md dosyasında.

## Geliştirmek için

```bash
python3 tests/testler.py quick
python3 tests/analiz_test.py
bash paketle.sh
```

Testler için ek olarak `python3-scapy python3-qrcode python3-opencv` gerekir.
