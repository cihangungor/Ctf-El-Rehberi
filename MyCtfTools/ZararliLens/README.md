# ZararliLens 1.1

Zararlı yazılım (malware) ve fidye yazılımı (ransomware) sorularını çözer.

- **Fidye yazılımı:** Şifrelenmiş dosyayı geri açar, içinde flag arar.
- **Diğer zararlılar:** C2 adresini ve portunu, indirdiği dosyaları, içine gizlendiği işlemi, türünü bulup rapor yazar.

**Zararlıyı bilgisayarında çalıştırmaz.** Kendi içindeki sanal işlemcide, sahte dosyalarla taklit eder. İnternete bağlanmaz, dosyana dokunmaz.

> **⚠️ Zararlı dosyaya çift tıklama, `./` ile çalıştırma.** Kali sanal makinesinde çalış.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/ZararliLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik var mı diye bakmak için: `zararlilens check`

## Kullanım

| Elindeki | Yap |
|---|---|
| Yalnızca zararlı | `zararlilens quick zararli.exe stmctf` |
| Zararlı **ve** şifrelenmiş dosya | `zararlilens quick zararli.exe belge.docx.locked stmctf` |
| Üçten fazla dosya, ZIP veya klasör | Hepsini aynı klasöre koy: `zararlilens quick klasor stmctf` |
| Yalnızca şifrelenmiş dosya | `zararlilens quick belge.docx.locked stmctf` |
| Yalnızca hash, tür, VirusTotal sayfası lazım | `zararlilens identify zararli.exe` |

Bulamazsa `quick` yerine `deep` yaz.

Program dosya şifreliyorsa ve sen şifreli dosyayı vermediysen, araç **şifrelenmiş dosyanın adını sorar**. Yoksa Enter'a bas.

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

> Dosyalar ZIP içinde geldiyse **ZIP'i açmadan ver**. Bazı zararlılar anahtarı saatten üretir. Araç dosyanın tarihine bakar, tarih ZIP'in içinde durur. ZIP parolalıysa ve parolası `infected` ise kendisi açar.

Şu türlerin hepsi olur: `.exe`, `.dll`, Linux programı, `.py`, `.pyc`, `.ps1`, `.bat`, `.vbs`, `.js`, `.sh`, `.jar`, `.doc`, `.docm`, `.xlsm`, `.rtf`, `.pdf`, `.lnk`, Electron uygulaması (`app.asar`)

## Ekranda ne göreceksin?

| Yazan | Anlamı |
|---|---|
| `GERİ AÇILDI: zararlilens_sonuc/kurtarilan_dosyalar/belge.docx` | Şifreli dosya açıldı. Altında yöntem ve anahtar yazar. **Dosyayı kendin de aç**, flag resimde olabilir |
| `[+] FLAG: ...` | Flag bulundu |
| `ZARARLI İNCELEMESİ` | Zararlının yaptıkları. En üstteki **KISACA** bölümü çoğu soruya yeter |
| `ŞİFRELİ DOSYA AÇILAMADI` | Altında nedeni yazar, örneğin "anahtar başka bir dosyada" |

## Flag dosyada yoksa

Bu sorularda flag çoğu zaman zararlının içinde yazmaz. Soru bir **bilgi** ister, flag'i sen yazarsın. Örneğin C2 adresi `192.0.2.7`, port `4444` ise: `stmctf{192.0.2.7:4444}`

`zararlilens_sonuc/zararli_raporu.txt` dosyasını aç, şu tablodan bak:

| Soru | Rapordaki bölüm |
|---|---|
| Zararlı nereye bağlanıyor? C2 adresi ve portu ne? | C2 ADRESİ VE PORT |
| Hangi dosyayı indiriyor? Linki ne? | İNTERNETTEN İNDİRDİKLERİ |
| İçinden hangi dosya çıkıyor? (dropper) | İÇİNDEN ÇIKARDIĞI DOSYALAR |
| Hangi işlemin içine gizleniyor? | BAŞKA İŞLEME GİZLENME |
| Hangi komutları çalıştırıyor? | ÇALIŞTIRDIĞI KOMUTLAR |
| Bilgisayar yeniden açılınca nasıl çalışıyor? | KALICILIK, KAYIT DEFTERİ |
| Mutex adı ne? | MUTEX |
| Hangi parola veya e-posta gömülü? | KULLANICI ADI VE PAROLALAR |
| Saldırgana ne gönderiyor? | AĞA GÖNDERDİKLERİ |
| Şifreleme anahtarı, yöntemi, fidye notu, cüzdan? | FİDYE YAZILIMI |
| MD5, SHA-256, imphash, derlenme tarihi? | DOSYA KİMLİĞİ |
| Türü ne, hangi aileye benziyor? | KISACA, VIRUSTOTAL |
| Belgedeki makro boş görünüyor ama zararlı | SİLİNMİŞ MAKRO (VBA STOMPING) |
| MITRE ATT&CK numarası? | MITRE ATT&CK KARŞILIĞI |

Satırların sonundaki `[yürütünce görüldü]` yazısı en güvenilir olanlardır: program sanal işlemcide bunu gerçekten yaptı.

> **Rapor flag önermez.** Sorunun istediği bilgiyi bul, yarışmanın istediği biçimde kendin yaz.

## VirusTotal

İnternetin varsa rapordaki VirusTotal adresini tarayıcıda aç. Zararlının bilinen adını (`trojan.agenttesla` gibi) orada görürsün.

Sonuç doğrudan rapora gelsin istersen:

1. [virustotal.com](https://www.virustotal.com) sitesine ücretsiz üye ol.
2. Sağ üstte adına tıkla, **API key** sayfasından anahtarını kopyala.
3. Kali'de `ANAHTARIN` yazan yere yapıştır:

```bash
echo 'ANAHTARIN' > ~/.vt_api_key
```

Araç yalnızca dosyanın **hash'ini** sorar, dosyayı göndermez. Yarışma dosyasını VirusTotal'a kendin de yükleme, herkes görebilir. Yarışmaya özel yazılmış zararlılar VirusTotal'da çıkmaz, bu normaldir.

## Sonuç klasörü

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bulunan flag'ler |
| `zararli_raporu.txt` | Zararlı inceleme raporu |
| `kurtarilan_dosyalar/` | Geri açılan dosyalar |
| `inceleme.txt` | Programın kodu hakkında ayrıntı |
| `cikan_dosyalar/` | Zararlının içinden çıkan veya başka işleme yazdığı dosyalar |
| `arac_ciktilari/` | Makro kodları, açılmış gizli komutlar, programdaki yazılar |

## Şifreli dosyayı nasıl açar?

Programı sanal işlemcide, içi bilinen sahte bir dosyayla yürütür. Çıkan sonuca bakıp işlemi tersine çevirir.

| Durum | Ne yapar? |
|---|---|
| AES, DES, RC4, ChaCha20, Fernet kullanıyor | Anahtarı ve IV'yi program kullanırken yakalar |
| XOR, toplama, döndürme, karıştırma, zincirleme | Yöntemi bilmesine gerek yoktur, 256 değeri deneyip tersini çıkarır |
| Anahtar saatten üretilmiş (`time`, `srand`) | Dosyanın ve programın tarihi çevresindeki saniyeleri dener. Python programlarında 6 haftaya kadar geriye ve ileriye gider |
| IV veya anahtar rastgele ama dosyaya yazılmış | Yerini bulup okur. Ayrı bir `.key` dosyası varsa onu da aynı klasöre koy |
| Şifreleme kodu programın içinde yazılmış | Anahtarı sanal bellekte arar |
| PowerShell, JavaScript, Java, Go, Bash (`openssl`, `gpg`, `zip -P`) | Koddaki yazıları anahtar ve parola olarak dener |
| Program komut satırından çalışıyor (`Usage: sifrele.exe -e <input_file> -o <output_file>`) | Kullanım yazısını okuyup doğru seçeneklerle çalıştırır |
| Bilinen bir fidye yazılımı | Eski Jigsaw örneklerinin anahtarını bilir. Uzantıdan tanıdıklarında nomoreransom.org sayfasında aranacak adı söyler |
| Program hiç yok | Dosya türünün bilinen ilk baytlarından XOR anahtarını hesaplar |
| Program yok, aynı anahtarla şifrelenmiş birçok dosya var | Dosyaları birbiriyle karşılaştırıp anahtarı bulur. Birinin şifresiz hali varsa onu da klasöre koy |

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
| En fazla süre | 5 dakika | 40 dakika |
| Farkı | Çoğu soruya yeter | Saat için 1 hafta geriye bakar, daha çok anahtar dener, daha büyük dosyaları harf harf çözer |

## Neleri yapamaz?

- Anahtarı RSA ile şifreleyen veya yalnızca saldırgana gönderen fidye yazılımı. Anahtar ağ kaydındaysa (`.pcap`) o dosyayı da klasöre koy
- Go programını ve telefon (ARM) kodunu yürütemez, yalnızca içindeki yazılara ve anahtarlara bakar
- VMProtect, Themida gibi güçlü koruyucular
- C2 kapalıysa ikinci aşamada ne indiğini bilemez
- Ağ kaydındaki zararlı trafiği için [NetworkLens](../NetworkLens/README.md), disk ve RAM imajındaki zararlı için [ForensicsLens](../ForensicsLens/README.md) kullan. Çıkardıkları programı buraya ver

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
zararlilens quick examples/fidye_python_fernet stmctf
```

Rapor örnekleri parolalı ZIP içinde, çünkü antivirüsler zararlı sanabilir. Açmak için:

```bash
unzip -P infected examples/rapor_ornekleri.zip -d rapor_ornekleri
zararlilens quick rapor_ornekleri/soket.exe stmctf
```

**Örneklerin hepsi zararsızdır:** gerçek adreslere bağlanmaz, bulunduğu klasördeki tek bir dosyanın kopyasını şifreler. Yine de çalıştırma, araca ver.

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```
