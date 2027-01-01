# Kriptografi (Crypto) — CTF El Rehberi

Kripto sorularında sana anlamsız bir metin, sayı veya sembol verilir. Görevin onu **doğru araca yapıştırıp** flag'i bulmaktır. Şifrelerin nasıl çalıştığını bilmen gerekmez.

> Örneklerin çoğunun cevabı `CTF{kolay_soru}`. Kopyala, anlatılan araca yapıştır, kendin dene.
>
> İnternet sitelerini ve araçları yarışma kuralları izin veriyorsa kullan.

## Elinde ne var?

Metnin **görünüşüne** bak, uyan satıra git.

| Görünüş | Örnek | Git |
|---|---|---|
| Harf ve rakam karışık, sonunda `=` olabilir | `Q1RGe2tvbGF5fQ==` | CyberChef `Magic` → [1.1](#11-magic--önce-bunu-dene) |
| Yalnızca `0-9` ve `a-f` | `4354467b...` | `Magic` → [1.1](#11-magic--önce-bunu-dene) |
| Yine `0-9` ve `a-f` ama **tam 32, 40 veya 64 karakter** | `5f4dcc3b5aa7...` | Hash → [5](#5-hash-md5-sha-1-sha-256) |
| 0 ve 1'ler, sayılar, nokta ve çizgi, `%43%54` | `67 84 70` | `Magic` → [1.1](#11-magic--önce-bunu-dene) |
| Flag'e benziyor ama harfler yanlış | `FWI{nrodb_vrux}` | Sezar, Vigenère → [2.3](#23-en-sık-çıkan-şifreler) |
| Harfler doğru ama yerleri karışık | `CkyrT{oa_ouFls}` | Rail Fence → [2.3](#23-en-sık-çıkan-şifreler) |
| Uzun, kelimelere bölünmüş ama okunmayan metin | | Yerine koyma → [2.3](#23-en-sık-çıkan-şifreler) |
| Semboller, şekiller, bilinmeyen alfabe | | [2.2](#22-symbols-ciphers--semboller-ve-şekiller) |
| `n`, `e`, `c` sayıları veya `.pem`, `.pub` dosyası | `n = 6539...` | RSA → [6](#6-rsa) |
| `y^2 = x^3 + ...` denklemi ve `G = (..., ...)` noktaları | `mod 1044084760002127` | Eliptik eğri → [6.4](#64-eliptik-eğri-ecc-ecdh) |
| `$` ile başlayan uzun satır | `$zip2$*0*1*...`, `$6$...` | Parola özeti → [5](#5-hash-md5-sha-1-sha-256), FlagLens kırma komutunu yazar |
| `Key` ve `IV` verilmiş, "AES" yazıyor | | [7](#7-aes) |
| `U2FsdGVkX1` ile başlıyor veya dosyanın başında `Salted__` yazıyor | | Parolayla şifrelenmiş → [7](#openssl-ile-şifrelenmiş-dosya) |
| `eyJ` ile başlıyor | `eyJhbGci...` | JWT → [Web rehberi](Web.md#15-jwt-ve-çerezler) |
| Yalnızca `+ - < > [ ] . ,` | `++++[>+++<-]` | Brainfuck → [2.3](#23-en-sık-çıkan-şifreler) |
| Şifreleyen kod (`.py`, `.c`) ve çıktısı | | [CodingLens](MyCtfTools/CodingLens/README.md) |
| Sunucunun kodu (`server.py`) ve `nc adres port` | `random.seed(...)` | [8](#8-sunucunun-kodu-verildiyse) |
| Çok sayıda metin veya uzun dosya | | FlagLens → [3](#3-flaglens) |
| Hiçbiri | | [9. Google araması](#9-google-araması) |

### Her soruda: ilk 2 dakika

- [ ] **Soru başlığını oku.** Şifrenin adı veya anahtarı çoğu zaman oradadır ("Sezar'ın mektubu" gibi).
- [ ] **FlagLens'e ver.** Metni `challenge.txt` dosyasına kaydet: `flaglens quick challenge.txt yarismaformati` ([3](#3-flaglens))
- [ ] **CyberChef `Magic`** dene ([1.1](#11-magic--önce-bunu-dene)).

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir: `stmctf`, `bayraksende`, `mebrobot` gibi.

### Bir şey çıktı ama flag değil. Ne görüyorsun?

| Çıkan sonuç | Yap |
|---|---|
| Yine kodlanmış bir metin | Bir kat daha var. Sonucu yeniden `Magic`'e ver |
| `XYZ{...}` şekli var, harfler yanlış | Sezar, Atbash, Vigenère → [2.3](#23-en-sık-çıkan-şifreler) |
| Baştan sona ters: `}...{FTC` | CyberChef `Reverse` |
| Anlamsız karakterler, kutucuklar | XOR olabilir → [4](#4-xor) |
| `PK` ile başlıyor | ZIP dosyasıdır. CyberChef'te kaydet düğmesine bas, `.zip` adıyla kaydet, aç |
| `PNG`, `JFIF` yazısı | Resimdir. Kaydet, aç → [Stego](Stego.md) |
| Normal bir kelime | Flag o kelime olabilir, formatın içine yaz. Ya da başka bir şifrenin anahtarıdır |

## 1. CyberChef

**Adres:** [gchq.github.io/CyberChef](https://gchq.github.io/CyberChef/)

Önce ekranı tanı:

- **Input** (sağ üst): Metni buraya yapıştır.
- **Operations** (sol): İşlemi buradan ara.
- **Recipe** (orta): İşlemi buraya sürükle.
- **Output** (sağ alt): Sonuç burada çıkar.

### 1.1. Magic — Önce bunu dene

1. `Input` kutusuna yapıştır: `Q1RGe2tvbGF5X3NvcnV9`
2. Soldan `Magic` işlemini bul, `Recipe` alanına sürükle.
3. `Output` kutusundaki listede `CTF{kolay_soru}` satırını gör.

Magic; Base64, Base32, Base85, Hex, Binary, Decimal, Octal, URL, HTML ve Morse türlerini kendisi bulur. İki kat üst üste kodlanmış olsa da çözer. Şunu dene:

```text
NDM1NDQ2N2I2YjZmNmM2MTc5NWY3MzZmNzI3NTdk
```

**Bulamadıysa:** `Intensive mode` kutusunu işaretle ve `Crib` kutusuna yarışmanın flag ön ekini yaz (örneğin `CTF`). Böylece basit XOR'u da dener. Örnek: `01160439292d2e233b1d312d30373f`

### 1.2. Elle denemek istersen

Türü zaten tanıyorsan işlemi doğrudan ara:

| Görünüş | İşlem |
|---|---|
| Harf ve rakam karışık, sonda `=` | `From Base64` |
| Büyük harf ve 2-7 arası rakam | `From Base32` |
| Yalnızca 0-9 ve a-f | `From Hex` |
| Yalnızca 0 ve 1 | `From Binary` |
| `67 84 70` gibi sayılar | `From Decimal` |
| `%43%54%46` | `URL Decode` |
| `}uros_yalok{FTC` | `Reverse` |
| `eyJ` ile başlıyor | `JWT Decode` |

`From` çözer, `To` kodlar. Sana neredeyse her zaman `From` gerekir.

### 1.3. İnternet yoksa

**Yarışmadan önce** [bu sayfadan](https://github.com/gchq/CyberChef/releases) `CyberChef_v...zip` dosyasını indir. Sonra:

```bash
unzip CyberChef_v*.zip -d cyberchef
cd cyberchef
python3 -m http.server 8000
```

Tarayıcıda `http://localhost:8000` adresini aç, `CyberChef_v...html` dosyasına tıkla. Terminali kapatma.

> HTML dosyasına çift tıklayarak açma; bazı işlemler boş sonuç verebilir.

## 2. dCode

**Adres:** [dcode.fr](https://www.dcode.fr/en)

Magic; Sezar, Atbash, Vigenère gibi **şifreleri bulamaz**. Metin `FWI{nrodb_vrux}` gibi flag'e benziyor ama harfler yanlışsa dCode'a geç.

### 2.1. Cipher Identifier — "Bu hangi şifre?"

1. [Cipher Identifier](https://www.dcode.fr/cipher-identifier) sayfasını aç.
2. Metni `Ciphertext to recognize` kutusuna yapıştır.
3. Soruda ipucu varsa `Clues/Keywords` kutusuna yaz.
4. `Analyze` düğmesine bas.
5. Solda çıkan listenin **üstündeki** şifrelerden başla. Adına tıkla, açılan sayfada çöz.

Tahmin her zaman doğru değildir. İlk olmazsa ikinciyi, üçüncüyü dene.

### 2.2. Symbols Ciphers — Semboller ve şekiller

Soruda resim, şekil veya hiç bilmediğin bir alfabe varsa:

1. [Symbols Ciphers](https://www.dcode.fr/symbols-ciphers) sayfasını aç.
2. Aşağı in, sorudaki sembollere benzeyen satırı bul.
3. Yanındaki bağlantıya tıkla ve sembolleri sırayla gir.

Pigpen (mason), Braille, bayrak işaretleri, Wingdings, dans eden adamlar ve oyun/film alfabeleri gibi onlarca tür buradadır.

### 2.3. En sık çıkan şifreler

Şifrenin adını biliyorsan sayfasını doğrudan aç:

| Şifre | Dene | dCode'da yapılacak |
|---|---|---|
| [Sezar (Caesar), ROT13](https://www.dcode.fr/caesar-cipher) | `FWI{nrodb_vrux}` | `Decrypt (Bruteforce)` |
| [ROT47](https://www.dcode.fr/rot-47-cipher) | `r%uL<@=2J0D@CFN` | Yapıştır, çöz |
| [Atbash](https://www.dcode.fr/atbash-cipher) | `XGU{plozb_hlif}` | Yapıştır, çöz |
| [Vigenère](https://www.dcode.fr/vigenere-cipher) | `GER{kswmy_wzdu}` | Anahtarı yaz: `ELMA` |
| [Rail Fence (çit)](https://www.dcode.fr/rail-fence-cipher) | `CkyrT{oa_ouFls}` | `Keep punctuation and spaces` işaretle, `Automatic Decryption` |
| [Affine](https://www.dcode.fr/affine-cipher) | `SZH{galiy_uape}` | `Automatic Brute Force Decryption` |
| [Bacon](https://www.dcode.fr/bacon-cipher) | `ABAAB ABBAB ABABA` | Yapıştır, çöz |
| [Yerine koyma (Substitution)](https://www.dcode.fr/monoalphabetic-substitution) | Uzun, okunmayan metin | `Decrypt Automatically` |
| [Brainfuck](https://www.dcode.fr/brainfuck-language) | `++++[>+++<-]>.` | `Execute` |

**Anahtar gerekiyorsa** önce soru başlığındaki ve açıklamadaki kelimeleri dene.

**Vigenère anahtarını bilmiyorsan:** Anahtar yerine flag ön ekini (`CTF`) yaz. Çıkan ilk harfler anahtarın başıdır. Yukarıdaki örnekte `ELM` çıkar; devamını tahmin edersin: `ELMA`.

## 3. FlagLens

Kendi aracımızdır. Uzun çıktıları veya çok sayıda dosyayı tarar; flag, kodlama ve şifre izlerini öne çıkarır. Metinleri tek tek denemek yerine kullanabilirsin.

```bash
flaglens quick challenge.txt stmctf
```

`stmctf` yerine yarışmanın flag formatını yaz. Bulamazsa `quick` yerine `deep` yaz. Yalnızca şifrenin türünü sormak için: `flaglens identify 'SYNT{EBG13}'`

Kurulumu: [MyCtfTools/FlagLens](MyCtfTools/FlagLens/README.md)

## 4. XOR

**Ne zaman?** Metin Hex veya Base64'e benziyor ama çözünce anlamsız karakterler çıkıyor. Ya da soruda "XOR" geçiyor.

- **Anahtarı bilmiyorsan:** CyberChef'te `Magic` + `Intensive mode` + `Crib` dene ([1.1](#11-magic--önce-bunu-dene)). Olmazsa [dCode XOR](https://www.dcode.fr/xor-cipher) sayfasında `Automatic (Bruteforce 1 to 16 bytes)` seçeneğini kullan.
- **Aynı anahtarla şifrelenmiş birkaç dosya varsa** (`.locked`, `.enc` uzantılı bir klasör): [FlagLens](MyCtfTools/FlagLens/README.md)'e klasörü ver. Birinin şifresiz hali varsa (yarışmanın logosu gibi) onu da aynı klasöre koy: ikisinin XOR'u anahtarı verir.
- **Anahtarı biliyorsan:** CyberChef'te `From Hex` ekle, altına `XOR` ekle. Anahtarı `Key` kutusuna yaz ve yanındaki listeyi `HEX` yerine **`UTF8`** yap.

Denemen için: `06180b3a2e2321203c133e2e373930`, anahtar: `ELMA`

## 5. Hash (MD5, SHA-1, SHA-256)

Hash bir parolanın parmak izidir, çözülmez; bilinen parolalar arasında aranır. Uzunluğundan tanırsın: 32 karakter MD5, 40 karakter SHA-1, 64 karakter SHA-256.

**Örnek:** `5f4dcc3b5aa765d61d8327deb882cf99`

1. [CrackStation](https://crackstation.net/) sitesine yapıştır. Türünü kendisi bulur. Cevap: `password`
2. Bulamazsa hash'i olduğu gibi **Google'da arat**. Bilinen hash'ler sonuçlarda çıkabilir.
3. [FlagLens](MyCtfTools/FlagLens/README.md)'e ver: yaygın parolaları kendisi dener, tutmazsa hazır `john` komutunu yazar.
4. İnternet yoksa terminalden dene:

```bash
sudo apt install john wordlists
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
echo '5f4dcc3b5aa765d61d8327deb882cf99' > hash.txt
john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

`gunzip` satırı "No such file" derse dosya zaten açıktır, devam et. SHA-1 için `raw-md5` yerine `raw-sha1`, SHA-256 için `raw-sha256` yaz.

Flag çoğu zaman bulduğun kelimedir: `CTF{password}`

**Bir sürü hash alt alta verildiyse** her biri flag'in ilk 1, ilk 2, ilk 3... harfine ait olabilir. Dosyayı FlagLens'e ver, harf harf çözer.

## 6. RSA

Soruda `n`, `e`, `c` adlı büyük sayılar veya bir anahtar dosyası verilir.

| Elindeki | Kullan |
|---|---|
| `n`, `e`, `c` (veya `p`, `q`, `d`) sayıları | dCode RSA, olmazsa RsaCtfTool |
| `n` ikiden çok asal sayının çarpımı ("bir sürü asal kullandım") | [FlagLens](MyCtfTools/FlagLens/README.md), 1 dakika sürebilir. İnternet varsa [Alpertron](https://www.alpertron.com.ar/ECM.HTM): `n` sayısını yapıştır, çarpanlarını verir |
| Bir `n`, `e` ve **sayı listesi** (`[123..., 456..., ...]`) | Her harf ayrı şifrelenmiştir. [FlagLens](MyCtfTools/FlagLens/README.md)'e ver: 256 karakteri tek tek dener |
| Aynı `n` ve `e` ile **iki** şifreli sayı, ikinci mesaj birincinin değişmişi (`m + d`) | Hazır script: [rsa-iliskili-mesaj](HazirScriptler/crypto/rsa-iliskili-mesaj/README.md) |
| Fazladan bir değer (`p+q`, `p^q`, `C*n + 2*k`) veya Python kodu ve çıktısı | [CodingLens](MyCtfTools/CodingLens/README.md): kodu ve çıktıyı aynı klasöre koy, klasörü ver |
| Açık anahtar (`BEGIN PUBLIC KEY`) ve şifreli dosya | [FlagLens](MyCtfTools/FlagLens/README.md): ikisini aynı klasöre koy, klasörü ver. Olmazsa RsaCtfTool |
| Özel anahtar (`BEGIN PRIVATE KEY`) ve Base64 metin | [FlagLens](MyCtfTools/FlagLens/README.md) (yine klasörü ver) veya Devglan |
| Site sertifikası (`BEGIN CERTIFICATE`, `.crt`) ve büyük bir sayı | Sertifikanın içinde `n` ve `e` vardır. Sayıyı bir `.txt` dosyasına yaz, sertifikayla aynı klasöre koy, FlagLens'e ver |

### 6.1. dCode RSA — Sayılar verildiyse

[dCode RSA Cipher](https://www.dcode.fr/rsa-cipher) sayfasını aç, sayıları aynı harfli kutulara yaz, bilmediklerini boş bırak. `Calculate/Decrypt` düğmesine bas.

```text
n = 653903647128700963945051
e = 65537
c = 634634033251522213626536
```

Cevap: `CTF{demo}`

Çözemezse `n` sayısını [FactorDB](https://factordb.com/) sitesinde arat. İki sayı çıkarsa bunları dCode'da `P` ve `Q` kutularına yaz.

### 6.2. RsaCtfTool — Bilinen zayıflıkları sırayla dener

**Kurulum (yarışmadan önce, bir kez):**

```bash
sudo apt install pipx git
pipx ensurepath
pipx install git+https://github.com/RsaCtfTool/RsaCtfTool
```

Terminali kapatıp aç.

**Sayılar verildiyse:**

```bash
RsaCtfTool -n 653903647128700963945051 -e 65537 --decrypt 634634033251522213626536
```

**Anahtar ve şifreli dosya verildiyse:**

```bash
RsaCtfTool --publickey key.pub --decryptfile sifreli.bin
```

Çok yazı çıkar, normaldir. En alttaki `Decrypted data` bölümünde `utf-8` veya `STR` satırına bak. Flag, anlamsız karakterlerin **sonunda** olabilir.

### 6.3. Devglan — Özel anahtar verildiyse

1. [Devglan RSA](https://www.devglan.com/online-tools/rsa-encryption-decryption) sayfasında `RSA Decryption` bölümüne in.
2. Anahtar türünü `Private key` seç ve anahtarı yapıştır.
3. Şifreli Base64 metni `Encrypted text` kutusuna yapıştır, `Decrypt` düğmesine bas.
4. Hata verirse `Padding` seçeneğini değiştirip tekrar dene.

### 6.4. Eliptik eğri (ECC, ECDH)

**Ne zaman?** Soruda `y^2 = x^3 + ...` denklemi, `mod` sayısı ve parantez içinde nokta çiftleri var.

`G` herkesin bildiği başlangıç noktasıdır. Diğer noktalar `gizli sayı × G` ile bulunmuştur. Soru o gizli sayıyı veya iki kişinin **ortak anahtarını** ister.

Metni olduğu gibi `challenge.txt` dosyasına kaydet:

```bash
flaglens quick challenge.txt yarismaformati
```

| Kutuda yazan | Yap |
|---|---|
| Gizli sayı (k) ve ortak anahtar | Soru hangisini istiyorsa onu flag biçimine yaz. Ortak anahtar denince çoğu zaman noktanın `x` değeri kastedilir |
| Çözülemedi, `egri.sage` hazır | İnternet varsa dosyanın içini [SageMathCell](https://sagecell.sagemath.org/) sayfasına yapıştır, `Evaluate`'e bas |

Büyük ve sağlam eğriler kırılmaz. O zaman kodda başka bir hata ara.

## 7. AES

Anahtar (`Key`) mutlaka soruda veya dosyalarda bir yerdedir; tahminle bulunmaz.

```text
Metin: 0161ed7838495f92608fb35b2147c7d7
Key  : 0123456789abcdef
IV   : 0000000000000000
```

**Önce dene:** yukarıdaki gibi üç satırı `aes.txt` dosyasına yaz (veya anahtarın geçtiği kod dosyasını ver): `flaglens quick aes.txt yarismaformati`

Elle:

1. CyberChef'te `AES Decrypt` ekle, `Key` ve `IV` kutularını doldur.
2. İkisinin de yanındaki listeyi **`UTF8`** yap. Olmazsa `Hex` dene.
3. `Mode` olarak `CBC` seç. IV verilmediyse `ECB` dene.
4. Metin Base64 ise en üste `From Base64` ekle, `AES Decrypt` içindeki `Input` değerini `Raw` yap.

### OpenSSL ile şifrelenmiş dosya

Dosya `Salted__`, metin `U2FsdGVkX1` ile başlıyorsa **parola** gerekir. Parola soruda bir yerdedir (`elma` yerine onu yaz):

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -in challenge.enc -k elma
```

- Metin ise (`U2FsdGVkX1...`) dosyaya kaydet, komutun sonuna `-a` ekle.
- `bad decrypt` derse `-pbkdf2` kısmını silip tekrar dene (eski sürümle şifrelenmiştir).

## 8. Sunucunun kodu verildiyse

Soruda bir `.py` dosyası ve `nc adres port` varsa flag sana verilen dosyada **yoktur**. Kod, sunucuda çalışan programdır. Koddaki hatayı bulup cevabı sunucudan alırsın.

**Önce dene:** `flaglens quick server.py yarismaformati`. Kodda bilinen bir hata görürse ne olduğunu ve ne yapacağını yazar.

Elle, kodda şunları ara:

| Kodda gördüğün | Ne demek? | Yap |
|---|---|---|
| `random.seed(time...)` | Anahtar saatten üretiliyor, aynı saniyede hep aynı | Aşağıdaki örnek |
| `a ^ b` ve hep aynı `key` | Flag ile senin yazın aynı anahtarla XOR'lanıyor | Aşağıdaki örnek |
| `MODE_ECB` | Aynı 16 harf hep aynı şifreli bloğa dönüşür | Google: `ECB byte at a time ctf` |
| `MODE_CBC` ve "padding" hatası | Hata mesajı ipucu sızdırıyor | Google: `padding oracle ctf` |
| `MODE_CTR`, `nonce` sabit | Anahtar akışı tekrar kullanılıyor | Aşağıdaki örnek |
| `PKCS1_v1_5` | RSA'nın eski dolgu yöntemi | Google: `RSA PKCS1 v1.5 padding oracle ctf` |
| `sha256(secret + data)` | İmzanın sonuna ekleme yapılabilir | Google: `hash length extension ctf` |
| `random.getrandbits`, `random.randint` | Yeterince sayı görülürse devamı hesaplanır | Google: `randcrack mersenne twister` |

**Örnek: aynı anahtarla XOR.** Sunucu önce şifreli flag'i veriyor, sonra senin yazdığını aynı anahtarla şifreliyor.

1. Bağlan: `nc adres port`. Şifreli flag'i (hex) kopyala.
2. **Aynı bağlantıda** flag'den uzun bir yazı gönder: 60 tane `A`. Gelen cevabı kopyala.
3. CyberChef'te cevaba `From Hex`, sonra `XOR` uygula. Anahtar kutusuna `A` yaz (`UTF8`), en alta `To Hex` ekle. Çıkan, sunucunun anahtarıdır.
4. Yeni sayfada şifreli flag'e `From Hex`, sonra `XOR` uygula. Anahtar kutusuna 3. adımda çıkanı yapıştır, yanındaki listeyi `Hex` yap. Flag görünür.

Kod bir web sitesininse (`Flask`, `express`, `<?php`): [Web rehberi, 18. bölüm](Web.md#18-kaynak-kod-verildiyse).

## 9. Google araması

Takıldığında Google da bir araçtır. Neyi aratacağını bilmek önemlidir:

| Aradığın | Google'a yaz |
|---|---|
| Hash'in karşılığı | Hash'in kendisini yapıştır |
| Garip bir metin veya sabit sayı | Bir parçasını tırnak içinde: `"metnin bir parçası"` |
| İpucundaki kelime hangi şifre? | `ipucu kelimesi cipher` (örneğin `zigzag cipher`) |
| Tanımadığın semboller | [Google Görseller](https://images.google.com/) → resmi yükle, benzerlerini ara |
| Benzer soru nasıl çözülmüş? | `RSA small e ctf writeup` gibi: konu + `ctf writeup` |
| Çözücü araç | Şifrenin adı + `decoder` (örneğin `affine decoder`) |
| Hata mesajı | Mesajı aynen yapıştır |

- İngilizce arat, daha çok sonuç çıkar.
- "Writeup", bir CTF sorusunun çözüm yazısıdır. Benzer sorulardan yöntemi öğren.
- Yapay zekâ yasaksa Google'ın üstte gösterdiği yapay zekâ özetini kullanma. Arama sonuçlarında `Web` sekmesini seçersen yalnızca siteler görünür.

## 10. Takıldım, ne yapayım?

- [ ] Soru başlığını ve açıklamasını kelime kelime tekrar oku; şifrenin adı veya anahtar orada olabilir.
- [ ] Çıkan sonucu yeniden CyberChef'e koy; bir kat daha olabilir.
- [ ] `Reverse` dene; metin ters yazılmış olabilir.
- [ ] Cipher Identifier listesindeki ikinci ve üçüncü tahmini de dene.
- [ ] Başlıktaki kelimeyi Vigenère ve XOR anahtarı olarak dene.
- [ ] CyberChef'te anahtarın yanındaki liste doğru mu? (`UTF8` / `Hex`)
- [ ] Google'da arat.
- [ ] 15 dakika geçtiyse başka soruya geç, sonra dön.
- [ ] Cevabı yarışmanın flag formatına göre yaz.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
