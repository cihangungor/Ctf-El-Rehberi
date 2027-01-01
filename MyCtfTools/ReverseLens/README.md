# ReverseLens 1.3

Programların (EXE, ELF, C#, Python, Java, betik) içinde flag arar. Bulunca **nerede** ve **hangi yöntemle** bulduğunu yazar.

**Programı bilgisayarında çalıştırmaz.** Kendi içindeki sanal işlemcide taklit eder. Bu yüzden zararlı olabilecek soru dosyalarında da kullanabilirsin.

Ayrıca bir **inceleme raporu** hazırlar: programın dili ve derleyicisi, önemli fonksiyonları, girdini neyle karşılaştırdığı, kayıt defterine ne yazdığı, hata ayıklayıcı kontrolleri.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/ReverseLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik var mı diye bakmak için: `reverselens check`

## Kullanım

```bash
reverselens quick challenge.exe stmctf
```

Bulamazsa:

```bash
reverselens deep challenge.exe stmctf
```

"Bu program ne?" diye bakmak için:

```bash
reverselens identify challenge.exe
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yazmazsan sorar.

| Elindeki | Yap |
|---|---|
| `.exe` veya uzantısız Linux programı | Yukarıdaki komut |
| `.pyc`, `.py`, `.jar`, `.class` | Aynı komut |
| `.js`, `.ps1`, `.vbs`, `.bat`, `.asm` | Aynı komut |
| Oyun: "10.000 altın topla, flag'i al" | Aynı komut. Unity oyununda `Oyun_Data/Managed/Assembly-CSharp.dll` dosyasını ver |
| `.apk` (Android) | [MobilLens](../MobilLens/README.md) kullan |
| Kaynak kodu (`.c`, `.py`, `.java`) ve şifreli çıktısı | [CodingLens](../CodingLens/README.md) kullan |
| Programla birlikte başka dosyalar da var | Hepsini aynı klasöre koy, klasörü ver: `reverselens quick klasor stmctf` |

## Ekranda ne göreceksin?

| Yazan | Anlamı |
|---|---|
| `[+] FLAG: ...` | Flag bulundu. Altında yeri ve yöntemi yazar |
| `Programın kabul ettiği girdi: 57472599` | Doğru parola veya PIN bulundu. Soru bunu flag olarak istiyor olabilir. Formatına **sen** yazarsın |
| `Flag bulunamadı` | Altındaki kutuyu oku: [Flag çıkmazsa](#flag-çıkmazsa) |

Program içinde bilerek konmuş **sahte flag** olabilir. Birden fazla flag çıkarsa zincirlerine bak: açık yazılmış olan genelde sahtedir.

## Soru flag değil, bilgi istiyorsa

```bash
less reverselens_sonuc/inceleme.txt
```

(`less` içinde aramak için `/` yaz, kelimeyi yaz, Enter'a bas. Çıkmak için `q`.)

| Soruda istenen | Rapordaki bölüm |
|---|---|
| Hangi dille yazılmış, derleyicisi, paketleyicisi, derlenme tarihi, MD5 / SHA-256 | PROGRAM |
| Doğru parola, PIN, lisans anahtarı | PROGRAMIN KABUL ETTİĞİ GİRDİ, KARŞILAŞTIRILAN DEĞERLER |
| Kayıt defteri yolu, mutex adı, açtığı dosya, bağlandığı adres | PROGRAMIN YAPTIKLARI |
| "Debugger'ı nasıl anlıyor?" | HATA AYIKLAYICI VE SANAL MAKİNE KONTROLLERİ |
| Fonksiyon adı, adresi | ÖNEMLİ FONKSİYONLAR |
| `.wasm` dosyası neyi kontrol ediyor? | WEBASSEMBLY |
| Hiç çalışmayan gizli kod | HİÇ ÇAĞRILMAYAN FONKSİYONLAR |
| Link, IP, dosya yolu | DİKKAT ÇEKEN YAZILAR |

> **⚠️ Rapor flag önermez.** Bilgiyi rapordan sen bulursun, flag'i yarışmanın istediği biçimde sen yazarsın.

## Pwn karnesi (`nc adres port` verilen sorular)

Araç Linux programında veya `.c` dosyasında taşma ya da format string görürse rapora `PWN KARNESİ` ekler:

```text
Korumalar:
   NX: açık. Yığına yazılan kod çalışmaz
   PIE: KAPALI. Fonksiyon adresleri hep aynı kalır
TAŞMA: gets sınırsız okuyor (sor fonksiyonu, 0x4011f7)
   Kutunun başından dönüş adresine: 40 bayt
ÇAĞRILMAYAN FONKSİYON: kazandin, adresi 0x4011b6. Program bu fonksiyona hiç gitmiyor
SORU TÜRÜ (tahmin): ret2win: çağrılmayan fonksiyona gitmek
REHBER: Pwn.md, 7
```

Karne yalnızca dosyayı okur. Sunucuya bağlanmaz, çözüm betiği yazmaz. Betiği [Pwn rehberi](../../Pwn.md#7-ret2win-çağrılmayan-fonksiyona-gitmek) ile sen yazarsın.

## Sonuç klasörü

Her şey `reverselens_sonuc/` klasörüne yazılır:

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bulunan flag'ler |
| `inceleme.txt` | İnceleme raporu |
| `cikan_dosyalar/` | UPX'ten, PyInstaller'dan, kaynaklardan çıkan dosyalar |
| `arac_ciktilari/` | Programdaki bütün yazılar, Python / C# / Java komut listeleri, açılmış gizli kodlar, hazır angr dosyası |

## Neleri dener?

| Tür | Yöntemler |
|---|---|
| Hepsi | Açık yazı, UTF-16, Türkçe karakterli yazı, koda gömülü yazı, sayı dizileri (XOR, toplama, sıraya bağlı anahtar, bit döndürme) |
| EXE ve ELF | Sanal işlemcide yürütür. Karşılaştırılan parolayı görür ve yazar, PIN'i hesaplar, flag'i harf harf bulur, skor ve can gibi değişkenleri bellekte değiştirir, JE / JNE kontrollerini ters çevirir, hiç çağrılmayan fonksiyonları çağırır, bellekte oluşan yazıya bakar |
| Şifreleyip karşılaştıran programlar | TEA, XTEA, Feistel, S-kutusu, XOR ve döndürme: her işlemi kaydeder, sonuçtan geriye doğru çözer. C#, Java ve Python'da AES, DES, RC4: programın kendi anahtarıyla geri çözer |
| Yazdığını şifreleyen program ve şifreli metin | İkisini aynı klasöre koy (metin `mesaj.txt`), klasörü ver. Programa bütün karakterleri şifreletir, metni geri çözer |
| Sunucu ve giriş dosyaları (`pam_unix.so`) | Koda elle yazılmış arka kapı parolasını gösterir |
| Bomba soruları | Program aşama aşama parola soruyorsa her aşamayı sırayla öğrenir |
| Tuzaklar | Sahte flag, `ud2`, `ptrace`, `fork`, `/proc` ve süre kontrolleri. Programın kabul etmediği flag'leri `OLABİLİR` bölümüne ayırır |
| Birden çok küçük program | Her biri bir parça yazıyorsa hepsini yürütür, parçaları dosya tarihine, adına veya özetine göre sıralayıp birleştirir |
| Paketlenmiş | UPX (`UPX!` imzası veya bölüm adları değiştirilmişse onarır), PyInstaller |
| Go | Linux programlarını kendi çalışma ortamıyla yürütür, goroutine ve bekleme dahil |
| C++, Rust ve Nim | Windows ve Linux programlarını yürütür. Rust programları büyük olduğu için 10-60 saniye sürebilir |
| Yalnızca belirli bilgisayarda açılan program | Disk seri numarası, kullanıcı veya bilgisayar adı kontrol ediliyorsa beklenen değeri bulur, programa o değeri verip yürütür |
| C# (.NET) | Kodu kendisi yürütür, tek dosyalık (60-80 MB) programın içinden asıl `.dll` dosyasını çıkarır, pencereli programda düğmeye basar, kaynakları çıkarır. ConfuserEx korumasında şifreli kodu açar (anti tamper), programın çalışırken ürettiği kodu da yürütür |
| Python | `.pyc` (2.7 ve 3.6 - 3.14), iç içe `exec`, Base64, zlib, marshal katmanları |
| Godot oyunu | `.pck` paketini açar, derlenmiş betikleri (`.gdc`) okunur koda çevirir |
| WebAssembly (`.wasm`) | Fonksiyonlarını, karşılaştırdığı sayıları ve yazıları rapora yazar. Kodun içine gömülmüşse çıkarır |
| Yanındaki dosyayı okuyan program | Hepsini aynı klasöre koy veya zip'i açmadan ver: program dosyayı okuyabilir |
| Java | `.jar` ve `.class` dosyasını kendisi yürütür |
| Betik | JavaScript, PowerShell (`-enc` dahil), VBScript, Batch karıştırmalarını açar. Assembly kodunu derleyip sanal işlemcide yürütür. `bincrypter` ile şifrelenmiş kabuk betiğini çalıştırmadan çözer; makine kimliği gerekiyorsa soru metnini de aynı klasöre koy |

Çıkan resim ve belgeleri **StegoLens**, yazıları **FlagLens** yöntemleriyle çözer. İkisi de içinde gelir, ayrıca kurman gerekmez.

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
| En fazla süre | 3 dakika | 30 dakika |
| Farkı | Çoğu soruya yeter | Daha uzun yürütür, daha çok kontrolü ters çevirir |

## Neleri bulamaz?

- Her çalıştığında rastgele başka bir kontrol yapan programlar (`rand`). Rapor bunu söyler
- **Windows için** derlenmiş Go programlarını yürütemez, yalnızca yazılarına ve dizilerine bakar
- Flag'i `flag.txt` dosyasından okuyan sunucu programları: flag sende değil sunucudadır, araç ne yapacağını yazar
- Telefon için derlenmiş (ARM) kodu yürütemez
- VMProtect, Themida gibi güçlü koruyucular
- Parolanın hash'ini (SHA-256 gibi) karşılaştıran programlar. Hash'i rapordan al, [CrackStation](https://crackstation.net/)'da arat
- Harfleri birbiriyle karıştıran çok bilinmeyenli denklemler. Bunlar için hazır bir **angr** dosyası bırakır: `reverselens_sonuc/arac_ciktilari/angr_coz.py`. Kurulumu ve komutu dosyanın başında yazar
- Ekran kartı ve ses isteyen büyük oyunlar. Onlar için: [Cheat Engine](../../Reverse.md#9-oyunlar-cheat-engine)
- Taşma (buffer overflow) sorularının flag'ini: o sunucuda durur. Araç karneyi verir, gerisi [Pwn rehberinde](../../Pwn.md)

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
reverselens quick examples/parola_strcmp stmctf
```

`soru_kayit_mutex.exe` dosyasında flag yoktur, inceleme raporunu okumayı öğrenmek içindir. `soru_pwn_ret2win` ve `soru_pwn_degisken` dosyaları da pwn karnesi içindir.

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```

Örnekleri yeniden üretmek için (`gcc-multilib mingw-w64 mono-mcs default-jdk upx-ucl` gerekir): `python3 tests/ornekler.py KLASOR`
