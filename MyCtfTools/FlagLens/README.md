# FlagLens 1.14

CTF dosyalarının ve araç çıktılarının içinde flag arar. Şifreli, kodlanmış, parçalanmış veya gizlenmiş olsa da dener, bulunca **nerede** ve **hangi işlemle** bulduğunu yazar.

## Kurulum

Ek kütüphane gerekmez. İndirdikten sonra internetsiz kurulur ve çalışır:

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/FlagLens
bash kur.sh
```

Kurmadan da çalışır: `python3 flaglens.pyz quick DOSYA stmctf`

## Kullanım

```bash
flaglens quick challenge.txt stmctf
```

Bulamazsa:

```bash
flaglens deep challenge.txt stmctf
```

"Bu hangi şifreleme?" diye sormak için:

```bash
flaglens identify 'SYNT{EBG13}'
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yazmazsan sorar. **Format vermek çok şey değiştirir:** araç XOR ve Vigenere anahtarını bu bilgiden hesaplar.

| Vermek istediğin | Örnek |
|---|---|
| Dosya | `flaglens quick challenge.png stmctf` |
| Bütün klasör (alt klasörleriyle) | `flaglens quick klasor stmctf` |
| Bir yazı | `flaglens quick 'U1RNQ1RGe21lcmhhYmF9' stmctf` |
| Başka aracın çıktısı | `tshark -r challenge.pcap -V \| flaglens quick - stmctf` |

## Yabancı (İngilizce) yarışmalar

Aynı komutları kullan, sona o yarışmanın formatını yaz:

| Yarışma | Flag böyleyse | Komut |
|---|---|---|
| picoCTF | `picoCTF{...}` | `flaglens quick challenge.txt picoCTF` |
| Hack The Box | `HTB{...}` | `flaglens quick challenge.txt HTB` |
| TryHackMe | `THM{...}` | `flaglens quick challenge.txt THM` |
| Başka | `crypto{...}`, `SEKAI{...}` | `{` işaretinden önceki kısmı yaz |

Formatı hiç bilmiyorsan sorduğunda Enter'a bas. Araç `SEKAI{...}` gibi tanımadığı adları da, içindeki kelimeler İngilizce veya Türkçe ise bulur. Yine de formatı biliyorsan yaz: kısa Vigenere ve XOR sorularının bir kısmı ancak öyle çözülür.

## Sonuç

```text
[+] FLAG: STMCTF{gizli_mesaj}
    Nerede   : ciktilar/stegolens/exiftool.txt, 12. satır
    Zincir   : Base64 (3 kez)  →  XOR (anahtar 'kedi')
    Şifreli  : VkZSU...
    CyberChef: From Base64 → From Base64 → From Base64 → XOR
```

- Her çalıştırmada rapor kendiliğinden oluşur: `flaglens_sonuc/rapor.txt`. Yeni aramada `flaglens_sonuc_2` açılır, eskisi silinmez.
- Şifrenin içinden resim, ZIP gibi bir dosya çıkarsa aynı klasöre kaydeder.
- Yüzlerce sahte flag varsa kurala uyan tek flag'i seçer (örneğin yalnızca birinin içi düzgün hex ise) ve nedenini yazar.
- Sunucunun kaynak kodunu verirsen (`server.py`) kodda gördüğü hatayı ve ne yapacağını yazar.
- **OLABİLİR** başlığı altındakiler tahmindir, gözle kontrol et.
- **Zincir**, flag'e ulaşana kadar yapılan çözme işlemleridir, soldan sağa okunur.
- İkili dosyalarda (exe, png) satır olmadığı için `bayt 20480 (0x5000)` gibi adres yazar.

## Bütün araçların çıktısını birlikte tarat

StegoLens, NetworkLens, exiftool, strings... Hepsinin çıktısını tek klasörde topla, sonra klasörü ver:

```bash
mkdir ciktilar
strings challenge.exe > ciktilar/strings.txt
exiftool challenge.jpg > ciktilar/exiftool.txt
flaglens quick ciktilar stmctf
```

StegoLens ve NetworkLens'in sonuç klasörlerini de okur. Parçalar resimden, trafikten ve bir metin dosyasından ayrı ayrı çıktıysa üçünü birleştirir:

```bash
stegolens quick challenge.png stmctf
networklens quick challenge.pcap stmctf
flaglens quick . stmctf
```

(Sondaki `.` "bulunduğum klasör" demek.)

## Flag parçalanmışsa

Parçaların **hepsini aynı klasöre** koy ve klasörü tarat. FlagLens birleştirmeyi kendisi dener ve her parçanın yerini yazar:

```text
[+] FLAG: STMCTF{gizli_mesaj}
    Nerede   : 3 dosyaya bölünmüş
      parça 1: STMCTF{   <- ciktilar/exiftool.txt, 10. satır
      parça 2: gizli_    <- ciktilar/http.txt, 25. satır
      parça 3: mesaj}    <- ciktilar/strings.txt, 48. satır
```

| Elindeki | Yap |
|---|---|
| Bir parçayı elle buldun | `parca1.txt`, `parca2.txt` diye kaydet, aynı klasöre koy |
| Parçaların sırasını bilmiyorsun | Herhangi bir adla kaydet, sırayı kendisi dener (en çok 7 dosya) |
| Parçalar ayrı ayrı kodlanmış | Olduğu gibi koy, önce çözmeyi dener |
| Ekranda **FLAG PARÇALARI** başlığı çıktı | Flag eksik demektir. Listedeki yerlere bak, kalan parçayı diğer dosyalarda ara |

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
| En fazla süre | 1 dakika | 15 dakika |
| Ne zaman? | Her zaman önce bu | quick bulamazsa |
| Farkı | Bütün türleri dener | Daha çok anahtar (rockyou dahil), daha uzun zincirler, gömülü sıkıştırılmış veriler |

Süre dolarsa söyler. O durumda bile açık yazılmış ve tek adımla kodlanmış flag'ler bütün dosyalarda aranmıştır.

## Neleri dener?

| Tür | Örnekler |
|---|---|
| Kodlama (üst üste de olabilir) | Base16, 32, 36, 45, 58, 62, 64, 85, 91, 92, binary, ondalık, sekizlik, URL, HTML, Unicode, UUEncode, Mors, Bacon, A1Z26, Braille, Brainfuck, Ook |
| Harf şifreleri | ROT13, Sezar, **29 harfli Türkçe Sezar**, Atbash, Affine, ROT47, Vigenere, Beaufort |
| Anahtarsız uzun metin | Harf sıklığına bakıp Vigenere, Beaufort ve harf değiştirme (substitution) şifresini kırar. Metin İngilizce veya Türkçe olabilir |
| Karışık sıra | Ters yazı, Rail Fence, sütunlu, Scytale, ikişerli/dörderli takas |
| XOR | Tek bayt, tekrarlı anahtar, dosyada geçen kelimeler, iki parçanın birbiriyle XOR'u, RC4 |
| Aynı anahtarla şifrelenmiş birkaç dosya | Klasörü veya zip'i ver. Uzun anahtarı dosya başlıklarından veya yazıları alt alta koyarak bulur. Dosyalardan birinin **şifresiz hali** sende varsa onu da aynı klasöre koy |
| Parçalanmış flag | Ayrı dosyalara, satırlara, sütunlara, JSON'a, DNS adlarına, numaralı parçalara, koda bölünmüş; `split` ile bölünmüş dosya |
| RSA | Dosyada n, e, c yazıyorsa: küçük e, birbirine yakın p ve q, küçük çarpan, çok sayıda asaldan oluşan n, Wiener, ortak n, Hastad, n sayılarının ortak çarpanı, üst üste şifreleme, n = p³, verilen p, q, d, `p+q` veya `p^q`. Her harf ayrı şifrelenmişse (sayı listesi) harf harf çözer |
| RSA dosyaları | Anahtar (`.pem`, `.pub`), site sertifikası (`.crt`) veya özel anahtar ile şifreli dosyayı (`flag.enc`) aynı klasöre koy, klasörü ver. İkisini kendisi eşleştirir |
| AES | Anahtar aynı dosyada yazıyorsa çözer: web sayfasının JavaScript kodu, Python kodu, `key = ...` satırları, `U2FsdGVkX1` ile başlayan metin (CryptoJS), içinde parolası yazan `openssl enc` komutu, Fernet (`gAAAAA...`, anahtarı başka dosyada olabilir). CBC, ECB, CTR ve GCM |
| JWT (`eyJ...`) | İçini okur, zayıf imza anahtarını yaygın parolalarla bulur |
| Git deposu | `.git` klasörünü (zip içinde de olabilir) okur: silinen dosyalar, eski sürümler, kayıt mesajları, diğer dallar. `git` kurulu olmasa da çalışır |
| Eliptik eğri | `y^2 = x^3 + ...` ve noktalar yazıyorsa: gizli sayıyı ve ECDH ortak anahtarını bulur. Eğri küçükse veya bilinen bir zayıflığı varsa kırılır. Yazılmamış `p` ve `b` değerlerini noktalardan hesaplar |
| Hash | MD5, SHA-1, SHA-256, SHA-512: dosyadaki kelimeleri ve yaygın parolaları dener. Alt alta hash'ler yazının ilk 1, 2, 3... harfine aitse harf harf çözer. `$zip2$`, `$6$` gibi parola özetlerini tanır, hazır `john` komutunu yazar |
| Sayı dizisi | "Her 3 sayıdan birini al, 123'e bölümünden kalana bak" gibi kurallar: adımı ve böleni kendisi bulur |
| Harita | Komşuluk matrisi veya yol listesi (JSON): en kısa yolu bulur, durakları harfe çevirir |
| Shamir | Sır birkaç paya (share) bölünmüşse yeterli pay varsa birleştirir |
| İki benzer metin | Aradaki farklı harfler |
| Etiketli zincir | `base32:...` gibi, başında sıradaki işlemin adı yazan iç içe kodlama (yüzlerce kat olabilir) |
| Gizlenmiş | Görünmez Unicode, boşluk/sekme, satır başları, her n. karakter, UTF-16, ikili dosyanın içi |
| PowerShell | Parçalanmış, ters çevrilmiş, sıkıştırılmış komutu açar (çalıştırmaz), bağlandığı adresi yazar |
| Dosya içleri | Parolasız ZIP, DOCX, TAR, GZ, BZ2, XZ, PDF metni, `xxd`/`hexdump`/Wireshark dökümü |

Flag çıkmadı ama okunur bir cümle veya link çözüldüyse **ÇÖZÜLEN YAZILAR** başlığında gösterir. Çoğu zaman sıradaki ipucudur.

## Neleri bulamaz?

Hiçbir araç her flag'i bulamaz. Şunlar için ilgili kategorinin rehberine geç:

- Resmin, sesin veya videonun **içine** gizlenmiş veri (LSB, steghide, spektrogram)
- Parolalı ZIP, RAR, 7z (parolalı dosya görürse söyler, [StegoLens](../StegoLens/README.md) dener)
- Anahtarı dosyada yazmayan AES gibi modern şifreler
- Zor RSA: RSA olduğunu söyler, `flaglens_sonuc/rsactftool.sh` dosyasına hazır RsaCtfTool komutunu yazar. Çalıştır: `bash flaglens_sonuc/rsactftool.sh`
- Üzerinde numara veya `stmctf{` / `}` gibi bir işaret olmayan **orta** parçalar, uzun bir raporun içindeyse
- Uzun ve hiçbir listede geçmeyen anahtarla yapılmış Vigenere veya XOR. Bazen anahtarın başını bulup yazar
- Harfleri rastgele eşleştirilmiş şifre (substitution), metin **kısaysa**. `identify` türünü söyler, quipqiup.com çözer

## Denemen için

İngilizce örnekler `examples/yabanci/` klasöründe.

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
flaglens quick examples/031_base64_hex_karisik_x10.txt stmctf
```

## Geliştirmek için

`flaglens/` klasöründe değişiklik yaptıktan sonra testleri çalıştır, sonra tek dosyayı yeniden üret:

```bash
python3 tests/testler.py quick
python3 tests/tanima_test.py
python3 tests/yer_test.py
python3 tests/rastgele.py 300 1
bash paketle.sh
```

Yeni bir soru türünü kaçırırsa örneğini `tests/testler.py` içindeki listeye ekle.
