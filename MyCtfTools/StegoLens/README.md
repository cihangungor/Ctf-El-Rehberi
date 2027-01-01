# StegoLens 1.11

Resim, ses, video, PDF, Office ve arşiv dosyalarına gizlenmiş flag'i arar. Bulunca **nerede** ve **hangi yöntemle** gizlendiğini yazar. Bulamazsa gözle bakman gereken resimleri hazırlar.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/StegoLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik araç var mı diye bakmak için: `stegolens check`

## Kullanım

```bash
stegolens quick challenge.png stmctf
```

Bulamazsa:

```bash
stegolens deep challenge.png stmctf
```

"Bu dosya aslında ne, içinde veya sonunda bir şey var mı?" diye sormak için:

```bash
stegolens identify challenge.png
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

Dosya yerine klasör de verebilirsin: `stegolens quick klasor stmctf`. **İki resim verildiyse ikisini aynı klasöre koy**, aralarındaki farka da bakar.

## Sonuç

```text
[+] FLAG: STMCTF{gizli_mesaj}
    Nerede   : challenge.jpg
    Zincir   : Dosyanın sonuna eklenmiş veri (bayt 57687)  →  ZIP içindeki resim.png  →  LSB: b1,rgb,msb,xy  →  Base64
```

Her şey `stegolens_sonuc/` klasörüne yazılır:

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bütün sonuçlar, parolalar, notlar |
| `gozle_bak/` | Gizli yazı veya QR görünebilecek resimler, spektrogramlar |
| `cikan_dosyalar/` | Dosyanın içinden çıkan resim, ZIP, ses... |
| `arac_ciktilari/` | exiftool ve zsteg çıktıları |
| `dinle/` | Sesin ters, yavaş ve hızlı halleri (yalnızca deep) |

**Flag bulunamadıysa önce `gozle_bak/` klasöründeki resimleri tek tek aç.** Ekrandaki listede en şüpheliler üstte yazar.

> "OCR harfleri karıştırabilir" yazıyorsa flag'i resimden kendin oku. Araç `0` ile `O` harfini, `_` ile boşluğu karıştırabilir.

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
| Farkı | Bütün yöntemleri dener | Daha çok bit ve piksel sırası, videonun daha çok karesi, daha çok parola |

## Neleri dener?

| Tür | Yöntemler |
|---|---|
| PNG, BMP, TIFF, WEBP | Alt bitler (bütün kanal, bit ve yönler), asal numaralı pikseller, gizli QR ve yazı, belirli aralıktaki piksellere gizlenmiş resim, saydam bölge, palet, değiştirilmiş yükseklik/genişlik (ortaya çıkan bölümü kesip okur), bozuk başlık ve parçalar, metin parçaları |
| JPG | Yorum ve EXIF, küçük resim, değiştirilmiş yükseklik, **steghide** (boş parola, dosyadaki kelimeler ve onların Base64 / Hex çözülmüş hali, yandaki dosyalardan çözülen yazılar, rockyou), outguess, jsteg |
| Renkli kutucuklar | Her karenin renk değerlerini yazıya veya dosyaya çevirir |
| GIF | Tek karelik gizli görüntü, kare süreleri, kareleri yan yana ve üst üste koyma, yorum |
| Numaralı resim parçaları (`part0.png`, `part1.png`...) | Yan yana, alt alta veya ızgara olarak birleştirir |
| İki resim | XOR, fark, toplam (aynı zip içindekiler de) |
| Ses | Spektrogram (sürekli uğultunun altında kalan yazıyı temizler), Mors (ters çevrilmiş de olur), telefon tuşları, alt bitler, iki kanalın farkı, SSTV, telsiz yazısı (PSK31, QPSK31), modem sesi, albüm kapağı, steghide |
| Video | Tek karelik gizli görüntü, yanıp sönen noktalar (0 ve 1), siyah beyaz noktalardan oluşan videodaki gizli dosya, altyazı, ek dosya, videonun sesi |
| PDF, Office | Görünmeyen yazı, Word'de boşluk ve sekmelerle yazılmış program (Whitespace dili), eski sürüm, ek dosya, içindeki resimler, gizli bilgi |
| JPG'nin gizli bölümleri | Görüntüleyicilerin atladığı bölümlere saklanmış resim. Aynı boydaki diğer resimle XOR'lar |
| Sinyal kaydı: `.sr`, `.vcd`, `.csv`, Saleae `.bin` | UART (hızı kendisi bulur), I2C, SPI, kumanda (NEC, RC-5), HDMI-CEC |
| Teletekst kaydı: `.t42` | Bütün sayfalar, REVEAL tuşuyla açılan gizli yazı ve çizimler |
| QR kod | Ters renkli, saydam, soluk, bölünmüş, dikdörtgen (rMQR), küçük (Mikro QR). Ortası boyanmış veya köşesi silinmiş olanı kutu kutu okuyup hata düzeltme kodlarıyla tamamlar |
| Metin | Görünmez karakterler, stegsnow |
| Parolalı zip, 7z, rar, PDF, LibreOffice, KeePass | Dosyalarda geçen kelimeler, spektrogramda okuduğu yazı, yaygın parolalar, sonra rockyou |
| Adı bir işlem olan zip (`12 + 30.zip`, `[682 gab 856]`) | İşlemin sonucunu parola olarak dener. İşaretin yerine uydurma kelime yazılmışsa hangi kelimenin hangi işlem olduğunu kendisi bulur. İç içe yüzlerce zip varsa hepsini sırayla açar |
| Bölünmüş dosya (`x.z01` + `x.zip`, `x.7z.001`, `x.part1.rar`, `parca1`, `parca2`) | Parçaları birleştirir, sonra açar. Klasörü ver |
| Hex dökümünün ekran görüntüsü | Resimdeki haneleri okuyup yeniden dosya yapar |
| Her dosya | Sonuna veya içine eklenmiş dosya ve sıkıştırılmış veri (gzip, bzip2, xz), ters çevrilmiş veya XOR'lanmış dosya, iç içe arşiv |

İçinden çıkan her dosyayı yeniden inceler. Çıkan her metni **FlagLens** ile çözer, o yüzden Base64, ROT13, XOR gibi ek adımları ayrıca yapman gerekmez.

## Flag'in yalnızca bir parçası çıktıysa

Ekranda **FLAG PARÇALARI** yazar ve hangi parçanın nerede olduğunu gösterir. Sorunun bütün dosyalarını aynı klasöre koy, sonra klasörü FlagLens ile tarat: `flaglens quick . stmctf`. Diğer araçların bulduğu parçalarla birleştirir.

## Neleri bulamaz?

- Parolası dosyalarda ve rockyou'da geçmeyen steghide, outguess ve arşivler
- F5, OpenStego, stegpy gibi araçların parolalı halleri (OpenStego ve stegpy izini görürse söyler)
- Konuşma sesi: `dinle/` klasöründeki dosyaları kulakla dinle
- Resmin **anlamında** saklı ipuçları: bayraklar, sembol alfabeleri, konum. Bunlara sen bakacaksın

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
stegolens quick examples/jpg_sonunda_zip.jpg stmctf
```

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```

Testler için ek olarak `python3-opencv python3-qrcode` gerekir. Yeni bir yöntemi kaçırırsa örneğini `tests/ornekler.py` dosyasına ekle.
