# Kriptografi (Crypto) — CTF El Rehberi

Kripto sorularında sana anlamsız bir metin, sayı veya sembol verilir. Görevin onu **doğru araca yapıştırıp** flag'i bulmaktır. Şifrelerin nasıl çalıştığını bilmen gerekmez.

> Örneklerin çoğunun cevabı `CTF{kolay_soru}`. Kopyala, anlatılan araca yapıştır, kendin dene.
>
> İnternet sitelerini ve araçları yarışma kuralları izin veriyorsa kullan.

## Ne verildi, nereye gideceğim?

| Elindeki | İlk açacağın araç | Bölüm |
|---|---|---|
| Anlamsız bir metin | CyberChef → `Magic` | [1](#1-cyberchef) |
| Magic bulamadı | dCode → Cipher Identifier | [2](#2-dcode) |
| Semboller, şekiller, garip harfler | dCode → Symbols Ciphers | [2](#2-dcode) |
| Çok sayıda metin veya uzun çıktı | FlagLens | [3](#3-flaglens) |
| 32, 40 veya 64 karakterlik `5f4dcc3b...` | CrackStation | [5](#5-hash-md5-sha-1-sha-256) |
| `n`, `e`, `c` sayıları veya `.pem`, `.pub` dosyası | dCode RSA, RsaCtfTool, Devglan | [6](#6-rsa) |
| Key ve IV verilmiş, "AES" yazıyor | CyberChef → `AES Decrypt` | [7](#7-aes) |
| Hiçbiri | Google | [8](#8-google-araması) |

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
- **Anahtarı biliyorsan:** CyberChef'te `From Hex` ekle, altına `XOR` ekle. Anahtarı `Key` kutusuna yaz ve yanındaki listeyi `HEX` yerine **`UTF8`** yap.

Denemen için: `06180b3a2e2321203c133e2e373930`, anahtar: `ELMA`

## 5. Hash (MD5, SHA-1, SHA-256)

Hash bir parolanın parmak izidir, çözülmez; bilinen parolalar arasında aranır. Uzunluğundan tanırsın: 32 karakter MD5, 40 karakter SHA-1, 64 karakter SHA-256.

**Örnek:** `5f4dcc3b5aa765d61d8327deb882cf99`

1. [CrackStation](https://crackstation.net/) sitesine yapıştır. Türünü kendisi bulur. Cevap: `password`
2. Bulamazsa hash'i olduğu gibi **Google'da arat**. Bilinen hash'ler sonuçlarda çıkabilir.
3. İnternet yoksa terminalden dene:

```bash
sudo apt install john wordlists
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
echo '5f4dcc3b5aa765d61d8327deb882cf99' > hash.txt
john --format=raw-md5 --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

`gunzip` satırı "No such file" derse dosya zaten açıktır, devam et. SHA-1 için `raw-md5` yerine `raw-sha1`, SHA-256 için `raw-sha256` yaz.

Flag çoğu zaman bulduğun kelimedir: `CTF{password}`

## 6. RSA

Soruda `n`, `e`, `c` adlı büyük sayılar veya bir anahtar dosyası verilir.

| Elindeki | Kullan |
|---|---|
| `n`, `e`, `c` (veya `p`, `q`, `d`) sayıları | dCode RSA, olmazsa RsaCtfTool |
| Açık anahtar (`BEGIN PUBLIC KEY`) ve şifreli dosya | RsaCtfTool |
| Özel anahtar (`BEGIN PRIVATE KEY`) ve Base64 metin | Devglan |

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

## 7. AES

Anahtar (`Key`) mutlaka soruda veya dosyalarda bir yerdedir; tahminle bulunmaz.

```text
Metin: 0161ed7838495f92608fb35b2147c7d7
Key  : 0123456789abcdef
IV   : 0000000000000000
```

1. CyberChef'te `AES Decrypt` ekle, `Key` ve `IV` kutularını doldur.
2. İkisinin de yanındaki listeyi **`UTF8`** yap. Olmazsa `Hex` dene.
3. `Mode` olarak `CBC` seç. IV verilmediyse `ECB` dene.
4. Metin Base64 ise en üste `From Base64` ekle, `AES Decrypt` içindeki `Input` değerini `Raw` yap.

## 8. Google araması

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

## 9. Takıldım, ne yapayım?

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
