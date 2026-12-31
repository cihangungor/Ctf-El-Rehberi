# Steganography (Stego) — CTF El Rehberi

Bu rehber, temel ve orta seviye CTF sorularında resim, ses ve diğer dosyalara gizlenmiş flag'leri bulmak için hazırlanmıştır. Linux'u yeni öğrenen öğrenciler de kullanabilir.

> **Başlamadan önce:** Komutlardaki `resim.png`, `resim.jpg`, `ses.wav` gibi isimleri sana verilen dosyanın gerçek adıyla değiştir. Terminali dosyanın bulunduğu klasörde aç. `ls` ile dosyanın orada olduğunu kontrol et. Dosya adında boşluk varsa tırnak içine al. Orijinal dosyayı sakla. Komutları yalnızca izinli CTF dosyalarında kullan.
>
> **Yarışma kuralları:** Bu rehberi, internet sitelerini ve araçları ancak organizasyon izin veriyorsa kullan. Özellikle dCode Cipher Identifier yapay zekâ kullanır. AI yasaklı finallerde açıkça izin verilmedikçe kullanma. Yarışma dosyalarını izinsiz üçüncü taraf sitelerine yükleme. Kurulumları mümkünse yarışmadan önce yap; paketler zaten yüklüyse tekrar kurmana gerek yok.

## Elinde ne var?

Adım adım, soldan sağa dene. Bir sonraki adıma ancak öncekinden bir şey çıkmadıysa geç.

| Dosya | Sırayla |
|---|---|
| PNG | [İlk kontroller](#1-önce-bunlara-bak) → [Zsteg](#5-zsteg) → [Binwalk](#3-binwalk) → [StegSolve](#6-stegsolve-ve-renk-kanalları) → [PNGCheck](#8-pngcheck) |
| JPG, JPEG | [İlk kontroller](#1-önce-bunlara-bak) → [Steghide](#4-steghide-ve-stegcracker) (önce boş parola) → [Binwalk](#3-binwalk) → [StegCracker](#43-stegcracker--rockyou-ile-parola-deneme) |
| BMP | [İlk kontroller](#1-önce-bunlara-bak) → [Zsteg](#5-zsteg) → [Steghide](#4-steghide-ve-stegcracker) → [StegSolve](#6-stegsolve-ve-renk-kanalları) |
| GIF | [Karelere ayır](#10-gif-karelerini-ayırma) → [Binwalk](#3-binwalk) |
| WAV, MP3 ve diğer sesler | [Dinle ve spektrograma bak](#9-ses-analizi-spektrogram-ve-morse) → [Steghide](#4-steghide-ve-stegcracker) (yalnızca WAV) → [Binwalk](#3-binwalk) |
| Video | [Misc rehberi, Video](Misc.md#9-video) |
| Word, Excel, PowerPoint | [2.5](#25-word-excel-ve-powerpoint-dosyalarını-incele) |
| Açılmayan dosya, `file` sonucu `data` | [Dosya başlığı onarımı](#2-dosya-başlığı-onarımı-magic-bytes) |
| Birbirine benzeyen iki resim | İkisini aynı klasöre koy, [StegoLens](MyCtfTools/StegoLens/README.md)'e klasörü ver |

### Her soruda: ilk 2 dakika

- [ ] **Dosyayı aç, bak veya dinle.** Köşedeki küçük yazı, QR kod, bip sesi var mı?
- [ ] **Soru başlığını oku.** Parola veya yöntem ipucu olabilir.
- [ ] **StegoLens'e ver.** Aşağıdaki işlerin çoğunu kendisi dener: `stegolens quick resim.png yarismaformati` ([StegoLens](MyCtfTools/StegoLens/README.md))
- [ ] **Üç komut:** `file resim.png`, `strings resim.png`, `exiftool resim.png` → [1](#1-önce-bunlara-bak)

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir: `stmctf`, `bayraksende`, `mebrobot` gibi.

### Ne görüyorsun?

| Gördüğün | Git |
|---|---|
| `file` farklı bir tür gösterdi: adı `.png`, içi `JPEG` | Uzantısını düzelt → [1.1](#11-file--dosyanın-gerçek-türünü-öğren) |
| `exiftool` içinde garip bir not veya kelime | Parola olabilir → [4](#4-steghide-ve-stegcracker). Kodlanmışsa → [11](#11-kodlanmış-ve-şifreli-metinler) |
| `strings` sonunda dosya adı veya `PK` | İçinde ZIP saklı → [3](#3-binwalk) |
| Dosya görüntüsüne göre çok büyük | İçinde başka dosya olabilir → [3](#3-binwalk) |
| Resim açılıyor ama alt kısmı eksik veya hata veriyor | [8](#8-pngcheck), [2](#2-dosya-başlığı-onarımı-magic-bytes) |
| QR kod veya barkod | [7](#7-zbar-qr-kod-ve-barkod) |
| Resim tek renk, karıncalı veya çok soluk | Renk kanalları → [6](#6-stegsolve-ve-renk-kanalları) |
| Bip sesleri: kısa, uzun, kısa | Morse → [9.4](#94-morse-kodu) |
| Cızırtı, anlamsız gürültü | Spektrogram → [9](#9-ses-analizi-spektrogram-ve-morse) |
| Steghide parola istiyor | Önce boş bırak, sonra → [4.2](#42-şifreyi-nerede-aramalıyım) |
| Bir metin çıktı ama okunmuyor | [11](#11-kodlanmış-ve-şifreli-metinler), [Crypto rehberi](Crypto.md) |
| Hiçbir şey yok, internet serbest | [12. Aperi'Solve](#12-aperisolve) |

## 1. Önce bunlara bak

### 1.1. File — Dosyanın gerçek türünü öğren

**Kurulum:**

```bash
sudo apt install file
```

**Kullanım:**

```bash
file resim.png
```

Örnek çıktı: `resim.png: JPEG image data`

Dosyanın adı PNG olsa da içeriği JPEG olabilir. Bu durumda bir kopyasını doğru uzantıyla oluştur:

```bash
cp resim.png resim.jpg
```

Çıktı yalnızca `data` ise dosya başlığı bozulmuş olabilir. Bölüm 2'ye bak.

### 1.2. Strings — Dosya içindeki okunabilir yazıları bul

**Kurulum:**

```bash
sudo apt install binutils
```

**Kullanım:**

```bash
strings resim.png
```

Çok fazla çıktı varsa sayfa sayfa incele (`q` ile çık):

```bash
strings resim.png | less
```

Önce flag ara:

```bash
strings resim.png | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

Flag çıkmadıysa parola veya ipucu olabilecek yazıları filtrele:

```bash
strings resim.png | grep -iE 'flag|pito|password|parola|secret|key'
```

Yalnızca flag'in kendisini görmek istersen (format `CTF{...}` ise):

```bash
strings resim.png | grep -oEi 'CTF\{[^}]+\}'
```

`CTF` yerine yarışmanın gerçek flag ön ekini yaz. Örneğin `CTF{gizli_mesaj}` gibi bir çıktı doğrudan cevap olabilir. Anlamsız ama düzenli görünen metinleri de not et; Bölüm 11'de çözmeyi dene.

### 1.3. Exiftool — Dosyanın metadata bilgilerini incele

**Kurulum:**

```bash
sudo apt install libimage-exiftool-perl
```

**Kullanım:**

```bash
exiftool resim.png
```

Metadata, dosyanın içindeki açıklama, yazar, tarih gibi ek bilgilerdir. Özellikle `Comment`, `Description`, `Artist`, `Author`, `User Comment`, `GPS` alanlarına bak. Örneğin `Comment : password=summer2026` görürsen bu sonraki aşamanın şifresi olabilir.

## 2. Dosya başlığı onarımı (Magic Bytes)

Dosyanın uzantısı ne olursa olsun, dosya türünü tanımaya yarayan başlangıç baytları vardır. Bunlara **magic bytes** veya dosya imzası denir. CTF sorularında bir veya birkaç bayt bilerek değiştirilmiş olabilir.

### 2.1. Xxd — Başlangıç baytlarını görüntüle

**Kurulum:**

```bash
sudo apt install xxd
```

**Kullanım:**

```bash
xxd -g 1 -l 32 resim.png
```

`-g 1` baytları tek tek gösterir, `-l 32` ilk 32 baytı okur. Sol tarafta dosya konumu (offset), ortada hexadecimal (hex) baytlar, sağda okunabilir karakterler vardır.

### 2.2. Dosya türlerine göre doğru başlangıç baytları

| Dosya türü | Normal başlangıç imzası (hex) | Açıklama |
|---|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | 8 bayt |
| JPEG (.jpeg) | `FF D8 FF` | Sonraki bayt değişebilir |
| JPG (.jpg) | `FF D8 FF` | JPEG ile aynı format |
| BMP | `42 4D` | BM |
| GIF | `47 49 46 38 37 61` veya `47 49 46 38 39 61` | GIF87a / GIF89a |
| ZIP | `50 4B 03 04` | Normal ZIP; boş ZIP `50 4B 05 06` olabilir |
| RAR | `52 61 72 21 1A 07 00` | RAR 4 |
| RAR | `52 61 72 21 1A 07 01 00` | RAR 5 |
| ELF | `7F 45 4C 46` | Linux çalıştırılabilir dosya / nesne dosyası |
| DOCX | `50 4B 03 04` | ZIP tabanlı; içinde `word/` bulunur |
| XLSX | `50 4B 03 04` | ZIP tabanlı; içinde `xl/` bulunur |
| PDF | `25 50 44 46 2D` | %PDF- |
| PPTX | `50 4B 03 04` | ZIP tabanlı; içinde `ppt/` bulunur |
| EXE | `4D 5A` | MZ; modern Windows PE dosyalarında ayrıca PE imzası bulunur |

Bunlar yaygın dosya imzalarıdır. Tek başına imzanın doğru olması tüm dosyanın sağlam olduğunu göstermez. DOCX, XLSX, PPTX ve ZIP aynı başlangıca sahip olabilir; içeriği kontrol etmek gerekir. EXE için `MZ` tek başına kesin kanıt değildir; modern PE dosyalarında `50 45 00 00` imzası, `0x3C` konumundaki 4 baytlık little-endian değerin gösterdiği konumda bulunur. Bilinmeyen EXE veya ELF dosyalarını çalıştırma.

Daha fazla imza: [Gary Kessler — File Signatures](https://www.garykessler.net/library/file_sigs_GCK_latest.html)

### 2.3. Hexedit — Yanlış baytı düzelt (adım adım)

**Kurulum:**

```bash
sudo apt install hexedit
```

Örneğin açılmayan bir PNG dosyasının ilk baytları şöyle olsun:

```text
BOZUK: 88 50 4E 47 0D 0A 1A 0A
DOĞRU: 89 50 4E 47 0D 0A 1A 0A
```

İlk bayt `88` yerine `89` olmalı. Bu örnekte yalnızca bir bit yanlıştır (`10001000` yerine `10001001`). Bir bayt 8 bitten, iki hex karakterden oluşur.

Önce orijinal dosyanın kopyasını oluştur ve kopyayı aç:

```bash
cp resim.png duzeltilmis.png
hexedit duzeltilmis.png
```

1. Sol tarafta `00000000` konumunu bul. Bu ilk bayttır.
2. Ok tuşlarıyla ortadaki hex bölümünde yanlış değerin üzerine gel. Gerekirse `Tab` ile hex ve ASCII alanları arasında geçiş yap.
3. `88` değerinin ilk rakamının üzerine gelip klavyeden `89` yaz. Değerin değiştiğini gör.
4. `Ctrl+X` ile kaydedip çık. Onay sorulursa `y` tuşuna bas.
5. Dosyaya yeni bayt ekleme; var olan yanlış baytı değiştir.

**Kontrol:**

```bash
xxd -g 1 -l 8 duzeltilmis.png
file duzeltilmis.png
```

Çıktıda `89 50 4e 47 0d 0a 1a 0a` ve `PNG image data` görmeyi beklersin. Resmi açmayı da dene. Başka bozuk alanlar varsa yalnızca imza düzeltmek yeterli olmayabilir.

### 2.4. Aynı işlemi terminalden yap (isteğe bağlı)

`hexedit` yerine aşağıdaki komutla aynı örnekte ilk baytı düzeltebilirsin. `dd`, Linux'ta genellikle hazır gelir.

```bash
cp resim.png duzeltilmis.png
printf '\x89' | dd of=duzeltilmis.png bs=1 seek=0 conv=notrunc status=none
xxd -g 1 -l 8 duzeltilmis.png
file duzeltilmis.png
```

- `\x89`: yazılacak hex bayt.
- `seek=0`: dosyanın ilk baytını değiştir. İkinci bayt için `seek=1` kullan.
- `conv=notrunc`: dosyanın kalan kısmını silmeden değişiklik yap.

Bu komut örnekteki PNG hatası içindir; başka dosyada hangi baytın doğru olması gerektiğini tablodan ve dosyanın yapısından kontrol et.

### 2.5. Word, Excel ve PowerPoint dosyalarını incele

**Kurulum:**

```bash
sudo apt install unzip
```

**Kullanım:**

```bash
unzip -l belge.docx
unzip belge.docx -d belge_icerik
```

`word/`, `xl/` veya `ppt/` klasörlerine ve `media/` içindeki resimlere bak. DOCX için metin genellikle `word/document.xml` içindedir. XLSX için `xl/worksheets/` ve varsa `xl/sharedStrings.xml`, PPTX için `ppt/slides/` incelenebilir.

```bash
grep -riE 'yarismaformati{|flag{|password' belge_icerik
```

## 3. Binwalk

Resim veya ses dosyası içerisine ZIP, başka bir resim veya metin dosyası gizlenmiş olabilir.

**Kurulum:**

```bash
sudo apt install binwalk unzip
```

**Kullanım:**

```bash
binwalk resim.png
```

Örneğin `1024 ... Zip archive data` çıktısı, 1024. baytta ZIP imzası bulunduğunu gösterir. Her imza gerçek bir dosya olmayabilir.

Otomatik çıkartmayı dene:

```bash
binwalk -e resim.png
```

Oluşturulan klasörü `ls` ile bul. Binwalk sürümüne göre klasör adı değişebilir. Otomatik çıkaramazsa örnekteki 1024. bayttan itibaren manuel çıkar:

```bash
dd if=resim.png of=gizli.zip bs=1 skip=1024 status=none
file gizli.zip
unzip -l gizli.zip
unzip gizli.zip -d cikti
```

`1024` yerine kendi Binwalk çıktındaki **DECIMAL** konumunu yaz. Çıkan dosyaya yeniden `file`, `strings`, `exiftool` uygula. Bilinmeyen dosyaları çalıştırma.

## 4. Steghide ve StegCracker

Steghide JPEG/JPG, BMP, WAV ve AU dosyalarına gizlenmiş verileri çıkarmak için kullanılır. PNG desteklemez.

### 4.1. Steghide — Gizli dosyayı çıkar

**Kurulum:**

```bash
sudo apt install steghide
```

**Kullanım:**

```bash
steghide info resim.jpg
steghide extract -sf resim.jpg
```

Şifre sorarsa ilk olarak hiçbir şey yazmadan Enter'a bas. Boş şifre ile gizlenmiş dosyalar olabilir. `info` komutunun dosya türü ve kapasite göstermesi, mutlaka gizli veri olduğu anlamına gelmez.

Şifreyi biliyorsan örneğin `summer2026`:

```bash
steghide extract -sf resim.jpg -p 'summer2026'
```

Başarılı olursa çıktı dosyasının adı terminalde görünür. Örneğin `flag.txt` çıkarsa:

```bash
cat flag.txt
```

### 4.2. Şifreyi nerede aramalıyım?

- Soru başlığı ve açıklaması: Özellikle tırnak içindeki kelimeler, tarih, isim ve sayılar.
- Dosya adı: `secret_summer.jpg` için `summer` denenebilir.
- Metadata: `exiftool resim.jpg` ile yorum ve açıklama alanlarına bak.
- Okunabilir yazılar: `strings resim.jpg | grep -iE 'pass|key|secret|hint'` komutunu dene.
- Resimdeki yazılar, QR kodlar veya yanında verilen diğer dosyaları incele.
- Şifre Base64 veya Hex olarak saklanmış olabilir. Bölüm 11'e bak.

Birden fazla ipucu bulduysan kendi küçük parola listeni hazırla:

```bash
printf '%s\n' 'summer' 'Summer' 'summer2026' > sifreler.txt
```

Bunlar örnek kelimelerdir; kendi sorundan bulduklarını yaz.

### 4.3. StegCracker — RockYou ile parola deneme

Yalnızca yarışmanın sana verdiği stego dosyasının parolasını denemek içindir. Şifre bir kelime listesinde bulunuyorsa otomatik olarak bulabilir; her şifreyi bulamaz.

**Kurulum:**

```bash
sudo apt install stegcracker wordlists
```

Küçük ipucu listen varsa önce onu dene:

```bash
stegcracker resim.jpg sifreler.txt
```

RockYou, çok sayıda yaygın parola içeren bir kelime listesidir. Önce mevcut halini kontrol et:

```bash
ls -lh /usr/share/wordlists/rockyou.txt*
```

Eğer yalnızca `rockyou.txt.gz` varsa bir kez aç:

```bash
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

`rockyou.txt` zaten varsa bu adımı atla. Ardından:

```bash
stegcracker resim.jpg /usr/share/wordlists/rockyou.txt
```

Parolayı bulursa terminal çıktısında görürsün. Çıkardığı dosyanın yolunu da kontrol et (genellikle `resim.jpg.out`).

```bash
file resim.jpg.out
strings resim.jpg.out
```

Parolayı kullanarak Steghide ile de çıkarabilirsin. İşlem uzun sürüyorsa `Ctrl+C` ile durdurup diğer sorulara geç. RockYou içinde olmayan parolalar bulunamayabilir.

Resmi belgeler: [Kali StegCracker](https://www.kali.org/tools/stegcracker/) · [Kali wordlists](https://www.kali.org/tools/wordlists/) · [Steghide](https://www.kali.org/tools/steghide/)

## 5. Zsteg

PNG ve BMP resimlerinin renk değerlerinin en düşük bitlerine (LSB) saklanan yazı ve dosyaları arar.

**Kurulum:**

```bash
sudo apt install ruby
sudo gem install zsteg
```

**Kullanım:**

```bash
zsteg resim.png
```

Daha fazla yöntem denemek için:

```bash
zsteg -a resim.png
```

Örnek çıktı:

```text
b1,rgb,lsb,xy .. text: "CTF{gizli_yazi}"
```

`text:` satırlarına ve anlamlı dosya türlerine dikkat et. Rastgele karakterler gerçek veri olmayabilir. Örneğin `b1,rgb,lsb,xy` yöntemi bir dosya gösteriyorsa:

```bash
zsteg -E 'b1,rgb,lsb,xy' resim.png > gizli_veri.bin
file gizli_veri.bin
strings gizli_veri.bin
```

Yöntem adını kendi çıktına göre değiştir.

Kaynak: [Zsteg GitHub](https://github.com/zed-0xff/zsteg)

## 6. StegSolve ve renk kanalları

Gözle fark edilmeyen yazılar, renk kanallarına veya bit düzlemlerine saklanmış olabilir.

**Kurulum:**

```bash
sudo apt install default-jre
```

[StegSolve kaynak kodu ve sürümleri (Giotino topluluk sürümü)](https://github.com/Giotino/stegsolve/releases) üzerinden güvenilirliğini kontrol ederek JAR dosyasını yarışmadan önce edin. Dosyanın adını `stegsolve.jar` yap veya aşağıdaki komutta kendi dosya adını kullan.

**Kullanım:**

```bash
java -jar stegsolve.jar
```

1. `File > Open` ile resmi aç.
2. Programın ok düğmeleriyle `Red`, `Green`, `Blue`, `Alpha` bit düzlemlerini tek tek gez.
3. Gizli yazı, QR kod veya resim aramaya çalış.
4. İlgili görünümü kaydetmek için programdaki kayıt seçeneğini kullan.

**Alternatif: ImageMagick ile renk kanallarını ayırma**

Kurulum:

```bash
sudo apt install imagemagick
```

Kullanım:

```bash
convert resim.png -channel R -separate red.png
convert resim.png -channel G -separate green.png
convert resim.png -channel B -separate blue.png
```

Oluşan üç resmi ayrı ayrı aç. ImageMagick 7'de `convert` bulunamazsa aynı komutlarda `magick` kullan.

## 7. ZBar (QR kod ve barkod)

**Kurulum:**

```bash
sudo apt install zbar-tools
```

**Kullanım:**

```bash
zbarimg resim.png
```

Örnek çıktı: `QR-Code:CTF{qr_mesaj}`. QR kod okunmazsa resmi kırpmayı, renkleri ters çevirmeyi veya StegSolve ile farklı renk kanallarını incelemeyi dene. Bilinmeyen URL'leri otomatik açma.

## 8. PNGCheck

PNG dosyasındaki yapısal hataları ve veri bloklarını kontrol eder.

**Kurulum:**

```bash
sudo apt install pngcheck xxd
```

**Kullanım:**

```bash
pngcheck -v resim.png
```

`CRC error`, bozuk `IHDR` veya `IEND` sonrasındaki ekstra veri gibi mesajlara dikkat et. PNG imzası bozuksa Bölüm 2'ye dön. Dosyanın sonunda başka veri olabilir:

```bash
tail -c 256 resim.png | xxd -g 1
```

Bu komut son 256 baytı gösterir. Her CRC hatası veya ekstra veri flag olduğu anlamına gelmez.

## 9. Ses analizi (Spektrogram ve Morse)

Ses dosyası normal çalsa bile içerisinde flag, gizli yazı veya bip sesleriyle şifrelenmiş mesaj olabilir. Önce `file`, `strings`, `exiftool` ve gerekiyorsa `steghide` dene.

### 9.1. Audacity — Spektrogram

Spektrogram, sesin frekanslarını zaman boyunca resim olarak gösterir. Gizli harfler veya QR kodlar bu görünümde ortaya çıkabilir.

**Kurulum:**

```bash
sudo apt install audacity
```

**Kullanım:**

```bash
audacity ses.wav
```

1. Ses parçasının menüsünü aç (sürüme göre parça başlığındaki ok veya üç nokta).
2. `Spectrogram` görünümünü seç.
3. Görüntüde yazı, şekil veya desen olup olmadığına bak. Gerekirse yakınlaştır ve spektrogram ayarlarında frekans aralığını değiştir.
4. Stereo seslerde sağ ve sol kanalları da ayrı incele.

### 9.2. SoX — Terminalden spektrogram çıkar

**Kurulum:**

```bash
sudo apt install sox
```

**Kullanım:**

```bash
sox ses.wav -n spectrogram -o spektrogram.png
```

Oluşan `spektrogram.png` dosyasını aç. Ses tersten kaydedilmiş gibi geliyorsa:

```bash
sox ses.wav ters.wav reverse
```

`ters.wav` dosyasını dinle.

### 9.3. Online spektrogram araçları

İnternet ve dosya paylaşımı kuralları izin veriyorsa:

- [AudioCipher — Spectrogram](https://audiocipher.app/spectrogram)
- [Bench Audio Toolkit — Spectrogram](https://bench.progeni.live/audio/spectrogram/)

Ses dosyasını seç, oluşan frekans grafiğini incele. Online araçlar kullanılamıyorsa Audacity veya SoX yeterli bir alternatiftir.

### 9.4. Morse kodu

Düzenli kısa ve uzun bip sesleri duyuyorsan Morse olabilir. Kısa ses `.` (nokta), uzun ses `-` (çizgi) anlamına gelir. Harfler arasına boşluk, kelimeler arasına `/` koyabilirsin.

Örnek: `... --- ...` = `SOS`.

Yaygın harfler: `A .-`, `B -...`, `C -.-.`, `T -`, `F ..-.`, `S ...`, `O ---`, `E .`.

**Online seçenekler (izin varsa):**

- [Morse Code World — Translator](https://morsecode.world/international/translator.html): Nokta ve çizgilerden oluşan metni yapıştır.
- [Morse Code World — Audio Decoder](https://morsecode.world/international/decoder/audio-decoder-expert.html): Ses dosyasından Morse çözmeyi dene. Otomatik çözüm her kayıtta doğru olmayabilir.

İnternet yoksa Audacity'nin dalga biçimi veya spektrogramında kısa ve uzun sesleri elle not et. CyberChef'in çevrim dışı sürümünde `From Morse Code` işlemini kullanabilirsin.

## 10. GIF karelerini ayırma

Hareketli GIF dosyasının yalnızca bir karesinde flag olabilir.

**Kurulum:**

```bash
sudo apt install imagemagick
```

**Kullanım:**

```bash
mkdir -p kareler
convert hareketli.gif -coalesce kareler/kare-%03d.png
```

`kareler` klasöründeki PNG dosyalarını sırayla aç. ImageMagick 7'de gerekirse `convert` yerine `magick` kullan.

## 11. Kodlanmış ve şifreli metinler

`strings`, `exiftool`, QR kod veya başka bir araçtan anlamsız görünen bir metin çıkabilir. Bu her zaman şifreleme değildir. Base64, Hex ve Base32 gibi kodlamalar şifre gerektirmez.

| Örnek ipucu | Muhtemel tür | CyberChef işlemi |
|---|---|---|
| `Q1RGe2RlbW99` | Base64 | From Base64 |
| `4354467b64656d6f7d` | Hex | From Hex |
| `JBSWY3DP` | Base32 | From Base32 |
| `01000001 01000010` | Binary | From Binary |
| `%43%54%46` | URL encoding | URL Decode |
| `... --- ...` | Morse | From Morse Code |
| `PGS{qrzb}` | ROT13 (örnek) | ROT13 |

Bunlar yalnızca ipucudur; bir metin birden fazla yönteme uyabilir.

### 11.1. Terminalden Base64 ve Hex çözme

Base64 aracı genellikle Linux'ta hazırdır. Hex için gerekiyorsa:

```bash
sudo apt install xxd
```

```bash
printf '%s' 'Q1RGe2RlbW99' | base64 -d
printf '%s' '4354467b64656d6f7d' | xxd -r -p
```

İki örneğin de çıktısı `CTF{demo}` olur. Kendi bulduğun metni örneğin yerine yapıştır.

### 11.2. CyberChef

**Orijinal site:** [CyberChef — GCHQ](https://gchq.github.io/CyberChef/)

1. Bulduğun metni `Input` bölümüne yapıştır.
2. Sol taraftaki arama alanına örneğin `From Base64` yaz.
3. İşlemi ortadaki `Recipe` bölümüne sürükle.
4. `Output` kısmında sonucu oku.
5. Türünü bilmiyorsan ve kurallar izin veriyorsa `Magic` işlemi ile otomatik tespit seçeneklerini dene; sonuç kesin değildir.
6. Çıktı hâlâ kodlanmış görünüyorsa bir sonraki işlemi Recipe bölümüne ekle.

CyberChef'in resmi sürümü tarayıcıda yerel olarak çalışır. İnternet yasaksa [resmi GitHub Releases](https://github.com/gchq/CyberChef/releases) sayfasından çevrim dışı sürümünü önceden edin, ZIP'i çıkar ve HTML dosyasını tarayıcıda aç. Rehber ve araç kullanımı yine yarışma iznine bağlıdır.

### 11.3. dCode — Cipher Identifier

**Orijinal site:** [dCode Cipher Identifier](https://www.dcode.fr/cipher-identifier)

1. Şüpheli metni `Ciphertext to recognize` alanına yapıştır.
2. Varsa soru ipucunu `Clues/Keywords` alanına gir.
3. `Analyze` düğmesine bas.
4. Önerilen şifreleme/kodlama türlerini ve çözüm bağlantılarını incele. Tahminlerin doğru olduğunu ayrıca kontrol et.

**ÖNEMLİ:** dCode kendi dokümantasyonunda Cipher Identifier'ın yapay zekâ ve makine öğrenmesi kullandığını açıkça belirtiyor. AI yasaklı yarışmada organizatör özel olarak izin vermedikçe bu aracı kullanma. Antrenmanda veya izinli yarışmada kullanabilirsin. AI'sız finaller için yukarıdaki ipucu tablosu ve manuel CyberChef işlemleri alternatif olarak kullanılabilir (araçlar izinliyse).

## 12. Aperi'Solve

**Orijinal site:** [Aperi'Solve](https://www.aperisolve.com/)

Resim üzerinde birden fazla steganografi analizini tek sayfada yapar. Renk katmanları, strings, exiftool, binwalk, zsteg ve steghide gibi araçlardan sonuçlar gösterir. Araçların tümü her dosya türünde geçerli olmayabilir.

**Kullanım (yalnızca online analiz ve dosya yükleme izinliyse):**

1. Siteye gir ve yarışmanın izin verdiği resim dosyasını seç.
2. Şifren varsa `Password` alanına yaz (zorunlu değil).
3. `Analyze File` düğmesine bas.
4. Renk katmanlarını ve araç çıktılarındaki metinleri, metadata ve dosya imzalarını incele.
5. Gerekirse `Deep analysis` seçeneğini dene. Daha uzun sürebilir.

Otomatik analiz flag'i her zaman bulmaz. İnternet kapalıysa rehberdeki yerel araçları kullan.

## Son kontrol listesi

- [ ] Soru başlığını, açıklamasını ve verilen tüm dosyaları inceledim.
- [ ] `file`, `strings`, `exiftool` ve `binwalk` denedim.
- [ ] Açılmayan dosyanın magic bytes değerlerini kontrol ettim.
- [ ] Dosya türüne uygun stego araçlarını denedim.
- [ ] Parola gerekiyorsa ipuçlarına ve kelime listesine baktım.
- [ ] Renk kanalları, QR, GIF kareleri ve ses spektrogramını gerektiğinde inceledim.
- [ ] Kodlanmış metni çözmeyi denedim.
- [ ] Çıkardığım yeni dosyalara da ilk kontrolleri uyguladım.
- [ ] Bulduğum cevabın yarışmadaki flag formatına uyduğunu kontrol ettim.

> PİTO EduBounty — CTF El Rehberi. Kurulum komutları Kali Linux için hazırlanmıştır. Paketler ve araç davranışları sürüme göre değişebilir. Komutların tamamı yarışma bilgisayarında test edilmemiştir.
