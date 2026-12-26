# Misc (Karışık) — CTF El Rehberi

Başka kategoriye uymayan sorular buraya konur. Tabloda elindekini bul, ilgili bölüme git.

> Örneklerdeki `challenge.zip` gibi adları sana verilen dosyanın adıyla değiştir. Komutları dosyanın bulunduğu klasörde çalıştır.

| Elindeki | Git |
|---|---|
| Ne olduğunu bilmediğim bir dosya | [1](#1-dosyayı-tanı) |
| Parola isteyen ZIP, RAR, 7z, PDF, Word, Excel | [2](#2-parolalı-dosyalar) |
| İçinden sürekli ZIP çıkan ZIP | [3](#3-iç-içe-zip) |
| QR kod veya barkod | [4](#4-qr-kod-ve-barkod) |
| Boş veya normal görünen metin | [5](#5-görünmeyen-metin) |
| `.git` klasörü | [6](#6-git-deposu) |
| `nc adres port` | [7](#7-nc-ile-bağlanılan-sorular) |
| Sohbet botu, yapay zekâ | [8](#8-sohbet-botu) |
| Garip, anlamsız metin | [Crypto rehberi](Crypto.md) |
| Resim veya ses | [Stego rehberi](Stego.md) |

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
| `Zip archive`, `7-zip`, `RAR` | `7z x challenge` |
| `gzip`, `bzip2`, `XZ`, `tar` | `7z x challenge` (çıkanı tekrar `file` ile kontrol et) |
| `Microsoft Word`, `Excel`, `OOXML` | `7z x challenge -oicerik`, sonra `grep -riE 'yarismaformati{\|flag{' icerik` |
| `ASCII text` | `cat challenge` |
| `data` | Dosya başlığı bozuk olabilir → [Stego rehberi, Bölüm 2](Stego.md) |

## 2. Parolalı dosyalar

**Önce bunları dene:** soru başlığı, açıklamadaki kelimeler, dosya adı, yarışma adı, `1234`, `password`, `infected`.

**Olmadıysa** hazırlık (bir kez):

```bash
sudo apt install john wordlists p7zip-full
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

**Diğer dosyalar:** Yalnızca ilk komut değişir.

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

**Kendi kelime listen varsa** (soru ipuçlarından):

```bash
printf '%s\n' 'pendik' 'Pendik' 'pendik2026' > liste.txt
john --wordlist=liste.txt --rules hash.txt
```

## 3. İç içe ZIP

ZIP açılıyor, içinden yine ZIP çıkıyor (matruşka). Onlarca katman olabilir, elle açma. [HazirScriptler](HazirScriptler/README.md) klasöründe her türü için hazır script var.

**Önce hepsini deneyeni çalıştır.** Script'i soru dosyasının yanına koy:

```bash
sudo apt install p7zip-full john libimage-exiftool-perl zbar-tools
python3 00_hepsini_dene.py challenge.zip
```

**Olmazsa** ilk 2-3 katmanı elle aç, parolanın nereden geldiğini anla ve uygun script'i seç:

| Parola nerede? | Script |
|---|---|
| Parola yok | [01_sifresiz.py](HazirScriptler/01_sifresiz.py) |
| Hepsinde aynı | [02_ayni_sifre.py](HazirScriptler/02_ayni_sifre.py) |
| Dosyanın adında | [03_sifre_dosya_adi.py](HazirScriptler/03_sifre_dosya_adi.py) |
| Yandaki yazı dosyasında | [04_sifre_txt_icinde.py](HazirScriptler/04_sifre_txt_icinde.py) |
| Yandaki dosyada, Base64 veya Hex olarak | [05_sifre_base64.py](HazirScriptler/05_sifre_base64.py) |
| Yandaki resmin EXIF bilgisinde | [06_sifre_exif.py](HazirScriptler/06_sifre_exif.py) |
| QR kodda | [07_sifre_qr.py](HazirScriptler/07_sifre_qr.py) |
| ZIP'in notunda (`unzip -z challenge.zip`) | [08_sifre_zip_notunda.py](HazirScriptler/08_sifre_zip_notunda.py) |
| Her katmanda bir sayı (PIN) | [09_sifre_pin.py](HazirScriptler/09_sifre_pin.py) |
| İpucu yok, yaygın bir kelime | [10_sifre_wordlist.py](HazirScriptler/10_sifre_wordlist.py) |
| Hash olarak verilmiş | [11_sifre_hash.py](HazirScriptler/11_sifre_hash.py) |

**Benzer sorular:**

| Soru | Script |
|---|---|
| Resmin içinde ZIP, ZIP'in içinde resim | [12_resim_icinde_zip.py](HazirScriptler/12_resim_icinde_zip.py) |
| Çok sayıda ZIP, her birinde bir harf | [13_parcalari_birlestir.py](HazirScriptler/13_parcalari_birlestir.py) |
| Defalarca Base64 yapılmış yazı | [14_base64_matruska.py](HazirScriptler/14_base64_matruska.py) |

## 4. QR kod ve barkod

```bash
sudo apt install zbar-tools
zbarimg challenge.png
```

**Okumadıysa sırayla dene:**

1. Renkleri ters çevir: `convert challenge.png -negate ters.png`, sonra tekrar `zbarimg ters.png`
2. Büyüt: `convert challenge.png -scale 400% buyuk.png`
3. Köşedeki büyük kareler eksikse resim düzenleyicide başka bir QR'dan kopyala.
4. Hasarlıysa [QRazyBox](https://merri.cx/qrazybox/) ile onar (bilgisayardan aç).

QR parçalara bölünmüşse parçaları bir resim düzenleyicide birleştir.

## 5. Görünmeyen metin

Metin normal görünüyor ama soru "burada bir şey var" diyorsa:

```bash
cat -A challenge.txt | head -30
```

| Gördüğün | Anlamı | Yap |
|---|---|---|
| Satır sonlarında çok sayıda boşluk ve `^I` | stegsnow | `sudo apt install stegsnow`, sonra `stegsnow -C challenge.txt` |
| `M-bM-^@M-^K` gibi tekrarlar | Görünmez karakter | [Zero-width çözücü](https://330k.github.io/misc_tools/unicode_steganography.html) → metni yapıştır → `Decode` |
| Yalnızca boşluk ve sekme | Whitespace dili | [dCode Whitespace](https://www.dcode.fr/whitespace-language) |

`stegsnow` parola isterse: `stegsnow -C -p 'parola' challenge.txt`

Ayrıca her satırın veya kelimenin **ilk harfini** yan yana oku.

## 6. Git deposu

Silinen flag çoğu zaman geçmişte durur:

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

## Takıldım

- [ ] Soru başlığını Google'da arattım.
- [ ] Çıkan her yeni dosyaya tekrar `file` ve `strings` uyguladım.
- [ ] Bulduğum garip metni CyberChef `Magic` ile denedim.
- [ ] Resim varsa Stego rehberine baktım.
- [ ] Başlıktaki kelimeyi parola olarak denedim.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
