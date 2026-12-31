# Misc (Karışık) — CTF El Rehberi

Başka kategoriye uymayan sorular buraya konur. Açığın veya şifrenin adını bilmene gerek yok: elindekini ve gördüğünü bul, ilgili bölüme git.

> Örneklerdeki `challenge.zip` gibi adları sana verilen dosyanın adıyla değiştir. Komutları dosyanın bulunduğu klasörde çalıştır.

## Elinde ne var?

| Elindeki | Git |
|---|---|
| Ne olduğunu bilmediğim bir dosya | [1](#1-dosyayı-tanı) |
| Parola isteyen ZIP, RAR, 7z, PDF, Word, Excel | [2](#2-parolalı-dosyalar) |
| İçinden sürekli arşiv çıkan ZIP, RAR, 7z | [3](#3-matruşka-iç-içe-zip) |
| Açılmayan, bozuk veya parçalı arşiv | [Arşiv açılmıyor](#arşiv-açılmıyor) |
| QR kod, barkod, binlerce QR | [4](#4-qr-kod-ve-barkod) |
| Boş veya normal görünen metin | [5](#5-görünmeyen-metin) |
| `.git` klasörü | [6](#6-git-deposu) |
| `nc adres port` | [7](#7-nc-ile-bağlanılan-sorular) |
| Sohbet botu, yapay zekâ | [8](#8-sohbet-botu) |
| Garip, anlamsız metin | [Crypto rehberi](Crypto.md) |
| Video | [9](#9-video) |
| Resim veya ses | [Stego rehberi](Stego.md) |

### Her soruda: ilk 2 dakika

- [ ] **Soru başlığını ve açıklamasını oku.** Parola veya yöntemin adı orada olabilir.
- [ ] **`file challenge`** yaz. Uzantıya değil bu sonuca inan → [1](#1-dosyayı-tanı)
- [ ] **StegoLens'e ver.** Dosyanın içini, iç içe arşivleri ve kodlanmış yazıları kendisi arar: `stegolens quick challenge yarismaformati` ([StegoLens](MyCtfTools/StegoLens/README.md))

### Ne görüyorsun?

| Gördüğün | Git |
|---|---|
| "Enter password", "Wrong password" | [2](#2-parolalı-dosyalar) |
| Soruda parolanın kuralı yazıyor ("7 haneli, ilk ikisi rakam") | [2](#2-parolalı-dosyalar), `--mask` bölümü |
| ZIP açıldı, içinden yine ZIP çıktı | [3](#3-matruşka-iç-içe-zip) |
| ZIP içindeki dosyanın adı bir işlem: `[682 gab 856]`, `12+30` | Parola işlemin sonucudur: `stegolens quick challenge.zip yarismaformati` |
| Sayılardan oluşan büyük tablo, "en kısa yol", "her 3 sayıdan biri" | `flaglens quick challenge.json yarismaformati` ([FlagLens](MyCtfTools/FlagLens/README.md)) |
| "Headers Error", "Unexpected end", "Can not open as archive" | [Arşiv açılmıyor](#arşiv-açılmıyor) |
| `file` sonucu `data` | [Stego rehberi, dosya başlığı](Stego.md#2-dosya-başlığı-onarımı-magic-bytes) |
| Metin dosyası boş görünüyor ama boyutu sıfır değil | [5](#5-görünmeyen-metin) |
| `=`, `#`, `█` veya 0 ve 1'lerden oluşan kare | Yazıyla çizilmiş QR → [4](#4-qr-kod-ve-barkod) |
| Bağlanınca çok hızlı matematik sorusu soruyor | [7](#7-nc-ile-bağlanılan-sorular) |
| Klasörde `.git` var veya "eski sürüm" deniyor | [6](#6-git-deposu) |
| Bir şey çıktı ama okunmuyor | [Crypto rehberi](Crypto.md) |

## 1. Dosyayı tanı

```bash
file challenge
strings challenge | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

Flag çıkmadıysa içine daha yakından bak:

```bash
strings challenge | head -50
xxd challenge | head
```

`file` sonucuna göre doğru uzantıyı ver veya aç:

| Sonuç | Yap |
|---|---|
| `Zip archive`, `7-zip` | `7z x challenge` |
| `RAR archive` | `unrar x challenge` (`sudo apt install unrar`) |
| `gzip`, `bzip2`, `XZ`, `tar`, `cpio`, `ISO 9660` | `7z x challenge` (çıkanı tekrar `file` ile kontrol et) |
| `Zstandard`, `LZ4`, `lzip`, `lzop` | `zstd -dc < challenge > cikti` (araç adı: `zstd`, `lz4`, `lzip`, `lzop`) |
| `Microsoft Word`, `Excel`, `OOXML` | `7z x challenge -oicerik`, sonra `grep -riE 'yarismaformati{\|flag{' icerik` |
| `ASCII text` | `cat challenge` |
| `data` | Dosya başlığı bozuk olabilir → [Stego rehberi, Bölüm 2](Stego.md) |

## 2. Parolalı dosyalar

**Önce bunları dene:** soru başlığı, açıklamadaki kelimeler, dosya adı, yarışma adı, `1234`, `password`, `infected`.

**Olmadıysa** hazırlık (bir kez):

```bash
sudo apt install john wordlists 7zip unrar
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

`gunzip` "No such file" derse dosya zaten açıktır, devam et.

**ZIP parolası kırma:**

```bash
zip2john challenge.zip > hash.txt
john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
john --show hash.txt
7z x challenge.zip
```

Bulunan parola `--show` çıktısında ilk iki noktadan sonra yazar. Son komut parolayı sorar.

**rockyou'da çıkmadı mı?** Türkçe parola listesini ve diğerlerini dene: [Wordlistler](Wordlistler/README.md#parola-listeleri)

**Diğer dosyalar:** Yalnızca ilk komut değişir. RAR'ı açarken `7z x` yerine `unrar x challenge.rar` yaz.

| Dosya | İlk komut |
|---|---|
| RAR | `rar2john challenge.rar > hash.txt` |
| 7z | `7z2john challenge.7z > hash.txt` |
| PDF | `pdf2john challenge.pdf > hash.txt` |
| Word, Excel, PowerPoint | `office2john challenge.docx > hash.txt` |
| SSH anahtarı | `ssh2john id_rsa > hash.txt` |
| KeePass | `keepass2john challenge.kdbx > hash.txt` |

"command not found" derse: `ls /usr/share/john/ | grep 2john`

**Parola 4-6 haneli sayıysa:**

```bash
john --incremental=digits hash.txt
```

**Parolanın kuralı verildiyse** ("7 haneli, ilk ikisi rakam, bir küçük harf..."): Her hane için bir işaret yaz, liste hazırlamana gerek kalmaz.

| İşaret | Anlamı |
|---|---|
| `?d` | Rakam |
| `?l` | Küçük harf |
| `?u` | Büyük harf |
| `?s` | İşaret (`!`, `@`, `_`) |
| `?a` | Hepsi (çok yavaş) |

İki rakam, iki büyük, bir küçük, iki büyük harf için:

```bash
john --mask='?d?d?u?u?l?u?u' hash.txt
john --show hash.txt
```

Bildiğin harfleri aynen yaz: `pendik` ve 4 rakam için `--mask='pendik?d?d?d?d'`

**Kendi kelime listen varsa** (soru ipuçlarından):

```bash
printf '%s\n' 'pendik' 'Pendik' 'pendik2026' > liste.txt
john --wordlist=liste.txt --rules=Jumbo hash.txt
```

Parola bir sitedeki kelimelerdense veya kalıbını biliyorsan (`pendik` + 4 rakam): [CeWL ve Crunch ile liste üret](Wordlistler/OzelListe.md)

### Arşiv açılmıyor

pip ile kütüphane kurman gerekmez.

RAR, 7z, ZIP fark etmez. **Önce bunu çalıştır**, türünü söyler ve açar:

```bash
sudo apt install 7zip unrar
python3 01_tani_ve_ac.py challenge
```

| Durum | Script |
|---|---|
| Tür belli değil, uzantı yanlış | [01_tani_ve_ac.py](HazirScriptler/misc/arsiv/01_tani_ve_ac.py) |
| Parola istiyor | [02_parola_bul.py](HazirScriptler/misc/arsiv/02_parola_bul.py) (sorudaki kelimeleri sonuna ekle) |
| Bozuk, ilk baytları değiştirilmiş, ters çevrilmiş veya Hex/Base64 yazısı | [03_bozuk_arsiv_onar.py](HazirScriptler/misc/arsiv/03_bozuk_arsiv_onar.py) |
| ZIP parola istiyor ama ipucu yok (sahte şifre) | [04_sahte_sifre.py](HazirScriptler/misc/arsiv/04_sahte_sifre.py) |
| `.part1.rar`, `.001`, `.z01`, `xaa` gibi parçalar | [05_parcali_arsiv.py](HazirScriptler/misc/arsiv/05_parcali_arsiv.py) |
| Şifreli arşivde 1-5 baytlık küçük dosyalar | [06_crc_ile_oku.py](HazirScriptler/misc/arsiv/06_crc_ile_oku.py) |

Script yoksa elle:

| Durum | Yap |
|---|---|
| Parçalı RAR | Hepsi aynı klasördeyken `unrar x challenge.part1.rar` |
| Parçalı 7z veya ZIP | `7z x challenge.7z.001` |
| `xaa`, `xab`, `xac` | `cat xa* > hepsi`, sonra `file hepsi` |
| RAR'da not var mı? | `unrar l challenge.rar` |
| İlk baytlar bozuk mu? | `xxd challenge \| head -1` → ZIP `504b 0304`, RAR `5261 7221`, 7z `377a bcaf` olmalı |

## 3. Matruşka: iç içe ZIP

ZIP açılıyor, içinden yine ZIP çıkıyor (matruşka). Aynısı RAR, 7z ve diğerleriyle de olur, scriptler hepsini tanır. Onlarca katman olabilir, elle açma. [HazirScriptler](HazirScriptler/misc/icicezip/README.md) klasöründe her türü için hazır script var.

pip ile kütüphane kurman gerekmez, aşağıdaki `apt` komutu yeter.

**Önce hepsini deneyeni çalıştır.** Script'i soru dosyasının yanına koy:

```bash
sudo apt install 7zip unrar john libimage-exiftool-perl zbar-tools
python3 00_hepsini_dene.py challenge.zip
```

**Olmazsa** ilk 2-3 katmanı elle aç, düzeni anla ve [sihirbazı](HazirScriptler/misc/icicezip/15_sihirbaz.py) çalıştır. Türlerin sırasını ve parolanın yerini sorar, ona göre açar:

```bash
python3 15_sihirbaz.py challenge.zip
```

**Soru sormayan, kısa bir script istersen** parolanın yerine göre seç:

| Parola nerede? | Script |
|---|---|
| Parola yok | [01_sifresiz.py](HazirScriptler/misc/icicezip/01_sifresiz.py) |
| Hepsinde aynı | [02_ayni_sifre.py](HazirScriptler/misc/icicezip/02_ayni_sifre.py) |
| Dosyanın adında | [03_sifre_dosya_adi.py](HazirScriptler/misc/icicezip/03_sifre_dosya_adi.py) |
| Yandaki yazı dosyasında | [04_sifre_txt_icinde.py](HazirScriptler/misc/icicezip/04_sifre_txt_icinde.py) |
| Yandaki dosyada, Base64 veya Hex olarak | [05_sifre_base64.py](HazirScriptler/misc/icicezip/05_sifre_base64.py) |
| Yandaki resmin EXIF bilgisinde | [06_sifre_exif.py](HazirScriptler/misc/icicezip/06_sifre_exif.py) |
| QR kodda | [07_sifre_qr.py](HazirScriptler/misc/icicezip/07_sifre_qr.py) |
| ZIP veya RAR'ın notunda (`unzip -z challenge.zip`, `unrar l challenge.rar`) | [08_sifre_zip_notunda.py](HazirScriptler/misc/icicezip/08_sifre_zip_notunda.py) |
| Her katmanda bir sayı (PIN) | [09_sifre_pin.py](HazirScriptler/misc/icicezip/09_sifre_pin.py) |
| İpucu yok, yaygın bir kelime | [10_sifre_wordlist.py](HazirScriptler/misc/icicezip/10_sifre_wordlist.py) |
| Hash olarak verilmiş | [11_sifre_hash.py](HazirScriptler/misc/icicezip/11_sifre_hash.py) |

**Benzer sorular:**

| Soru | Script |
|---|---|
| Resmin içinde ZIP, ZIP'in içinde resim | [12_resim_icinde_zip.py](HazirScriptler/misc/icicezip/12_resim_icinde_zip.py) |
| Çok sayıda ZIP, her birinde bir harf | [13_parcalari_birlestir.py](HazirScriptler/misc/icicezip/13_parcalari_birlestir.py) |
| Defalarca Base64 yapılmış yazı | [14_base64_matruska.py](HazirScriptler/misc/icicezip/14_base64_matruska.py) |

## 4. QR kod ve barkod

```bash
sudo apt install zbar-tools
zbarimg challenge.png
```

Okumadıysa veya çok sayıda QR varsa aşağıdaki scriptleri kullan. **Önce kütüphaneleri kur:**

```bash
sudo apt install python3-opencv python3-pyzbar poppler-utils
```

Bulamazsa pip ile: `pip install opencv-python pyzbar --break-system-packages`

| Durum | Script |
|---|---|
| PDF, resim, GIF veya klasörde yüzlerce, binlerce QR | [01_cok_qr.py](HazirScriptler/misc/qr/01_cok_qr.py) |
| Çok küçük, soluk, renkli veya renkleri ters QR | [01_cok_qr.py](HazirScriptler/misc/qr/01_cok_qr.py) |
| Köşedeki büyük kareler eksik | [02_kose_tamamla.py](HazirScriptler/misc/qr/02_kose_tamamla.py) |
| 0 ve 1, `#`, `█` veya koordinat olarak yazılmış QR | [03_yazidan_qr.py](HazirScriptler/misc/qr/03_yazidan_qr.py) |

```bash
python3 01_cok_qr.py challenge.pdf stmctf
```

`stmctf` yerine yarışmanın flag formatını yaz. Bütün QR'ları okur, flag'i arar, parçalıysa birleştirir ve diğerlerine benzemeyenleri gösterir. Ayrıntı: [QR scriptleri](HazirScriptler/misc/qr/README.md)

**Yine olmadıysa:** Hasarlı QR'ı [QRazyBox](https://merri.cx/qrazybox/) ile onar (bilgisayardan aç). Parçalara bölünmüş resmi bir resim düzenleyicide birleştir.

## 5. Görünmeyen metin

Metin normal görünüyor ama soru "burada bir şey var" diyorsa:

```bash
cat -A challenge.txt | head -30
```

| Gördüğün | Anlamı | Yap |
|---|---|---|
| Satır sonlarında çok sayıda boşluk ve `^I` | stegsnow | `sudo apt install stegsnow`, sonra `stegsnow -C challenge.txt` |
| `M-bM-^@M-^K` gibi tekrarlar | Görünmez karakter | [Zero-width çözücü](https://330k.github.io/misc_tools/unicode_steganography.html) → metni yapıştır → `Decode` |
| Yalnızca boşluk ve sekme (Word belgesinin altında da olabilir) | Whitespace dili | [FlagLens](MyCtfTools/FlagLens/README.md) veya [dCode Whitespace](https://www.dcode.fr/whitespace-language) |

`stegsnow` parola isterse: `stegsnow -C -p 'parola' challenge.txt`

Ayrıca her satırın veya kelimenin **ilk harfini** yan yana oku.

## 6. Git deposu

Silinen flag çoğu zaman geçmişte durur. Önce [FlagLens](MyCtfTools/FlagLens/README.md)'e klasörü ver, geçmişi kendisi tarar:

```bash
flaglens quick . yarismaformati
```

Bütün geçmiş `flaglens_sonuc/git_gecmisi.txt` dosyasındadır. Elle bakmak için:

```bash
git log --oneline --all
git log -p --all | grep -iE 'yarismaformati{|flag{|pass|secret|key'
git branch -a
git stash list
git tag
```

Şüpheli bir kaydın içini gör: `git show KAYITNO`

## 7. nc ile bağlanılan sorular

```bash
nc adres port
```

Ne sorduğunu oku ve cevap ver. Bağlanıp hiçbir şey yazmıyorsa `Enter`, `help` veya `?` dene.

**Çok hızlı, çok sayıda matematik sorusu soruyorsa** elle yetişemezsin. Hazır betik:

```bash
sudo apt install python3-pwntools
cat > coz.py <<'EOF'
from pwn import *
import re
r = remote('ADRES', 1337)          # adres ve port
while True:
    try:
        satir = r.recvuntil(b'=', timeout=5).decode()
    except EOFError:
        break
    bul = re.findall(r'[\d(][\d\s+*/().-]*', satir)
    if not bul:
        break
    islem = bul[-1].replace('/', '//')
    print(islem, '=', eval(islem))
    r.sendline(str(eval(islem)).encode())
print(satir if satir else '', r.recvall(timeout=3).decode())
EOF
nano coz.py
python3 coz.py
```

`nano` içinde yalnızca `ADRES` ve `1337` değerlerini değiştir, `Ctrl+X`, `Y`, `Enter`. Betik `12 + 7 =` biçimindeki soruları çözer. Soru `=` yerine `?` ile bitiyorsa `b'='` yerine `b'?'` yaz.

## 8. Sohbet botu

Flag'i saklayan bir botla konuşman gerekiyorsa → [AI rehberi](AI.md)

## 9. Video

Flag tek bir karede görünüp kaybolabilir. **Önce araçları ve kütüphaneleri kur:**

```bash
sudo apt install ffmpeg tesseract-ocr python3-opencv python3-pyzbar
```

Kütüphaneleri bulamazsa pip ile: `pip install opencv-python pyzbar --break-system-packages`

Sonra [01_video_tara.py](HazirScriptler/misc/video/01_video_tara.py) scriptini çalıştır:

```bash
python3 01_video_tara.py challenge.mp4 stmctf
```

`stmctf` yerine yarışmanın flag formatını yaz. Script gizli kareyi, QR'ı ve yazıyı arar; altyazıya, video bilgisine ve dosyanın sonuna eklenmiş ZIP'e de bakar.

**Flag ekrana yazılmadıysa** `video_sonuc/supheli_kareler.png` resmini aç. Bir an görünüp kaybolan her şey oradadır. Ayrıntı: [video scripti](HazirScriptler/misc/video/README.md)

**Elle bakmak için** bütün kareleri çıkar:

```bash
mkdir kareler
ffmpeg -i challenge.mp4 -vsync 0 kareler/%05d.png
```

## Takıldım

- [ ] Soru başlığını Google'da arattım.
- [ ] Çıkan her yeni dosyaya tekrar `file` ve `strings` uyguladım.
- [ ] Bulduğum garip metni CyberChef `Magic` ile denedim.
- [ ] Açılmayan arşivde `03_bozuk_arsiv_onar.py` ve `04_sahte_sifre.py` denedim.
- [ ] Video varsa şüpheli karelere ve sesin spektrogramına baktım.
- [ ] Resim varsa Stego rehberine baktım.
- [ ] Başlıktaki kelimeyi parola olarak denedim.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
