# ReverseLens 1.1

Programların (EXE, ELF, C#, Python, Java, APK, betik) içinde flag arar. Bulunca **nerede** ve **hangi yöntemle** bulduğunu yazar.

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
| `.pyc`, `.py`, `.jar`, `.class`, `.apk` | Aynı komut |
| `.js`, `.ps1`, `.vbs`, `.bat`, `.asm` | Aynı komut |
| Programla birlikte başka dosyalar da var | Hepsini aynı klasöre koy, klasörü ver: `reverselens quick klasor stmctf` |

## Ekranda ne göreceksin?

| Yazan | Anlamı |
|---|---|
| `[+] FLAG: ...` | Flag bulundu. Altında yeri ve yöntemi yazar |
| `DOĞRU PAROLA BULUNDU` | Doğru parola veya PIN bulundu. Aşağıya bak |
| `Flag bulunamadı` | İnceleme raporunu aç, **ELLE DEVAM ET** bölümünü yap |

Program içinde bilerek konmuş **sahte flag** olabilir. Birden fazla flag çıkarsa zincirlerine bak: açık yazılmış olan genelde sahtedir.

## Parola flag'in kendisiyse

Bazı sorularda programın içinde hiç flag yoktur. Soru şöyle der: "Doğru parolayı bul, `flag{parola}` biçiminde gönder."

O zaman ekranda şunu görürsün:

```text
DOĞRU PAROLA BULUNDU
  r3v3rs1ng_1s_fun   (challenge, program şunu yazıyor: Access granted)
```

Göndereceğin cevap: `flag{r3v3rs1ng_1s_fun}`. `flag` yerine yarışmanın formatını yaz.

Programın mesajları İngilizce, Türkçe veya başka dilde olabilir. Denemek için: `examples/yabanci/english_password`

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
| Hiç çalışmayan gizli kod | HİÇ ÇAĞRILMAYAN FONKSİYONLAR |
| Link, IP, dosya yolu | DİKKAT ÇEKEN YAZILAR |

> **⚠️ Rapor flag önermez.** Bilgiyi rapordan sen bulursun, flag'i yarışmanın istediği biçimde sen yazarsın.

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
| EXE ve ELF | Sanal işlemcide yürütür. Karşılaştırılan parolayı görür ve yazar, PIN'i hesaplar, flag'i harf harf bulur, JE / JNE kontrollerini ters çevirir, hiç çağrılmayan fonksiyonları çağırır, bellekte oluşan yazıya bakar |
| Paketlenmiş | UPX (imzası bozulmuşsa onarır), PyInstaller |
| C# (.NET) | Kodu kendisi yürütür, pencereli programda düğmeye basar, kaynakları çıkarır |
| Python | `.pyc` (2.7 ve 3.6 - 3.14), iç içe `exec`, Base64, zlib, marshal katmanları |
| Java | `.jar` ve `.class` dosyasını kendisi yürütür |
| Android | Uygulamanın kendi sınıflarındaki yazılar, kaynaklar, resimler, içindeki kitaplıklar |
| Betik | JavaScript, PowerShell (`-enc` dahil), VBScript, Batch karıştırmalarını açar. Assembly kodunu derleyip sanal işlemcide yürütür |

Çıkan resim ve belgeleri **StegoLens**, yazıları **FlagLens** yöntemleriyle çözer. İkisi de içinde gelir, ayrıca kurman gerekmez.

## quick mi, deep mi?

| | quick | deep |
|---|---|---|
| En fazla süre | 3 dakika | 30 dakika |
| Farkı | Çoğu soruya yeter | Daha uzun yürütür, daha çok kontrolü ters çevirir, APK'daki bütün resimlere bakar |

## Neleri bulamaz?

- Go ve Rust programlarını **yürütemez**, yalnızca yazılarına ve dizilerine bakar
- Telefon için derlenmiş (ARM) kodu yürütemez
- VMProtect, Themida gibi güçlü koruyucular
- Girdiyi matematik denklemleriyle kontrol eden programlar. Bunlar için hazır bir **angr** dosyası bırakır: `reverselens_sonuc/arac_ciktilari/angr_coz.py`. Kurulumu ve komutu dosyanın başında yazar
- Android uygulamasının kodunu yürütmez. `jadx-gui challenge.apk` ile oku
- Taşma (buffer overflow) soruları. Onlar için: [Pwn rehberi](../../Pwn.md)

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
reverselens quick examples/parola_strcmp stmctf
```

`soru_kayit_mutex.exe` dosyasında flag yoktur, inceleme raporunu okumayı öğrenmek içindir.

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```

Örnekleri yeniden üretmek için (`gcc-multilib mingw-w64 mono-mcs default-jdk upx-ucl` gerekir): `python3 tests/ornekler.py KLASOR`
