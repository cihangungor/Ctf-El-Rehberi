# ForensicsLens 1.7

Disk imajı, RAM imajı ve adli dosyalarda (kayıt defteri, olay kaydı, tarayıcı geçmişi...) flag arar. **Silinmiş dosyalara** ve diskin boş alanına da bakar. Çıkan her dosyayı kendisi inceler. Bulunca **nerede** ve **hangi yöntemle** bulduğunu yazar.

Ayrıca bir **inceleme raporu** hazırlar: kullanıcılar, silinen dosyalar, takılan USB'ler, ziyaret edilen siteler, yazılan komutlar, çalışan programlar, şüpheli bulgular.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/ForensicsLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Sonunda "RAM sembolleri indirilsin mi?" diye sorar: internetsiz yarışmada Windows RAM imajı çözeceksen `e` yaz. Eksik araç var mı diye bakmak için: `forensicslens check`

## Kullanım

```bash
forensicslens quick challenge.img stmctf
```

Bulamazsa:

```bash
forensicslens deep challenge.img stmctf
```

"Bu dosya ne, disk mi RAM mi?" diye bakmak için:

```bash
forensicslens identify challenge.raw
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

| Elindeki | Yap |
|---|---|
| Disk imajı: `.img`, `.dd`, `.raw`, `.iso`, `.vmdk`, `.vdi`, `.vhd`, `.vhdx`, `.qcow2` | Yukarıdaki komut |
| `.E01`, `.E02`, ... veya `.ad1`, `.ad2`, ... veya `.001`, `.002`, ... | Hepsi aynı klasörde dursun, **ilkini** ver: `forensicslens quick challenge.E01 stmctf` |
| FTK Imager ile parolalanmış imaj | Aynı komut. Parolayı sorar, bilmiyorsan Enter: yaygın parolaları dener. Soruda ipucu dosyası varsa ikisini aynı klasöre koy, klasörü ver |
| RAM imajı: `.raw`, `.mem`, `.vmem`, `.dmp`, `.lime` | Aynı komut. Disk mi RAM mi kendisi anlar |
| Tek dosya: `NTUSER.DAT`, `SYSTEM`, `Security.evtx`, `History`, `$MFT`, `mail.eml`... | Aynı komut |
| Diskten kopyalanmış bir klasör | Klasörü ver: `forensicslens quick klasor stmctf` |
| `.ova` veya içinde disk imajı olan `.zip`, `.7z`, `.tar`, `.gz` | Aynı komut. Kendin açmana gerek yok, içindeki diski bulur |
| Cihaz yazılımı veya çip dökümü: `.bin`, `.ubi`, `.squashfs`, ESP32 `flash.bin` | Aynı komut |
| `.pcap` veya yalnızca log dosyası | [NetworkLens](../NetworkLens/README.md) |

## Soru flag değil, bilgi istiyorsa

"Zararlının adı nedir?", "Hangi USB takılmış?" gibi sorularda içeride hazır flag yoktur. Aynı komutu çalıştır, sonra raporu aç:

```bash
less forensicslens_sonuc/inceleme.txt
```

(`less` içinde aramak için `/` yaz, kelimeyi yaz, Enter'a bas. Çıkmak için `q`.)

| Soruda istenen | Rapordaki bölüm |
|---|---|
| İmajın MD5 / SHA1 / SHA256 değeri, inceleyenin adı, vaka no | DELİL |
| Bölümler, diskin etiketi, seri no | DİSK BÖLÜMLERİ |
| Bilgisayar adı, işletim sistemi, saat dilimi, IP adresi | BİLGİSAYAR |
| Kullanıcı adı, son giriş, parola hash'i | KULLANICILAR, PAROLA HASH'LERİ |
| Saldırı izleri, zararlı program ve hash'i | ŞÜPHELİ BULGULAR |
| Silinen dosyanın adı | SİLİNEN DOSYALAR |
| Dosyanın eski hâli, tarihi değiştirilmiş dosya | GÖLGE KOPYALAR, ŞÜPHELİ BULGULAR |
| Cihazın Wi-Fi adı, parolası | CİHAZ YAZILIMI |
| Yazılan komutlar | YAZILAN KOMUTLAR |
| Çalıştırılan program, kaç kez, ne zaman | ÇALIŞTIRILAN PROGRAMLAR |
| Her açılışta çalışan program, zararlı servis | AÇILIŞTA ÇALIŞANLAR |
| Kim, hangi IP'den, ne zaman girmiş | GİRİŞLER VE ÇIKIŞLAR |
| USB belleğin markası, seri numarası, takılma saati | TAKILAN USB AYGITLARI |
| İndirilen dosya ve linki | İNDİRİLEN DOSYALAR |
| Ziyaret edilen site, aranan kelime | ZİYARET EDİLEN SAYFALAR, İNTERNET ARAMALARI |
| Açılan belgeler | SON AÇILAN DOSYALAR |
| E-posta, SMS, WhatsApp | E-POSTALAR, MESAJLAR VE ARAMALAR |
| RAM: programlar (PID), bağlantılar | ÇALIŞAN PROGRAMLAR (RAM), AĞ BAĞLANTILARI (RAM) |
| "Önce ne oldu, sonra ne oldu?" | `zaman_cizelgesi.csv` dosyası (Excel ile de açılır) |

> **⚠️ Rapor flag önermez.** Bilgiyi rapordan sen bulursun, flag'i yarışmanın istediği biçimde sen yazarsın.

- "Şüpheli" ve "olabilir" yazanlar tahmindir. Nedenini oku, dosyayı kendin aç, doğrula.
- RAM'den çıkan resimler `gozle_bak/ram_resimleri_1.png` gibi tek sayfada toplanır. Oradaki numarayla büyüğünü `cikan_dosyalar/kurtarilan/` klasöründe bul.
- Windows Defender açık bir bilgisayarın RAM'inde virüs tanımları da durur. **Tehlikeli komut yazıları** bölümü bu yüzden ayrıdır, kanıt sayma.
- Saatler UTC'dir, yanında Türkiye saati de yazar. Sorunun hangisini istediğine dikkat et.
- Diskten çıkan programları **çalıştırma**.

## Sonuç klasörü

Her şey `forensicslens_sonuc/` klasörüne yazılır:

| Klasör / dosya | İçinde ne var? |
|---|---|
| `rapor.txt` | Bulunan flag'ler |
| `inceleme.txt` | İnceleme raporu |
| `zaman_cizelgesi.csv` | Bütün olaylar saat sırasıyla |
| `cikan_dosyalar/silinen_dosyalar/` | Kurtarılan silinmiş dosyalar |
| `cikan_dosyalar/dosyalar/` | Diskteki ilginç dosyalar |
| `cikan_dosyalar/kurtarilan/` | Adı kalmamış, boş alandan kurtarılan dosyalar |
| `arac_ciktilari/` | Bütün dosya listesi, kayıt defteri, olaylar, veritabanları, Volatility çıktıları |

## Neleri dener?

| Tür | Yöntemler |
|---|---|
| Bozuk disk | Silinmiş bölüm tablosu, tablodan silinmiş bölüm, bozuk önyükleme sektörü (yedeğinden onarır) |
| Dosyalar | NTFS, FAT, exFAT, ext2/3/4, HFS+, ISO. Silinenler, çöp kutusu, gizli veri akışı (ADS), yanlış uzantı, çift uzantı |
| Diskin her baytı | Açık yazı, UTF-16, Base64, hex, ROT13, ters yazı. Hangi dosyada olduğunu da söyler |
| Boş alan | Resim, ZIP, PDF, veritabanı kurtarma |
| Windows | Kayıt defteri, olay kayıtları (evtx), Prefetch, kısayollar, çöp kutusu, `$MFT`, `$UsnJrnl`, zamanlanmış görevler |
| Linux | `passwd`, `shadow`, komut geçmişi, cron, servisler, SSH anahtarları, `wtmp`, `/var/log` |
| Gölge kopyalar (VSS) | Windows'un geri yükleme için sakladığı eski hâller: bugün silinmiş veya değiştirilmiş dosyalar |
| BitLocker | Parola veya 48 haneli kurtarma anahtarı dosyalarda yazıyorsa diski açar (BitLocker To Go dahil). Sen biliyorsan `parola.txt` dosyasına yaz, imajla aynı klasöre koy, klasörü ver |
| Cihaz yazılımı | SquashFS, UBI, UBIFS, JFFS2, ESP32 bölümleri ve ayarları. NAND çip dökümündeki yedek alanları ayıklar |
| Tarayıcı | Chrome, Edge, Firefox, Safari: geçmiş, indirilenler, aramalar. **Silinmiş kayıtlar** da |
| Telefon | Android ve iPhone SMS, arama, rehber, WhatsApp veritabanları |
| E-posta | `.eml`, `.mbox`, Outlook `.pst`: mesajlar ve ekler |
| Office | Makro kodunu çıkarır |
| Parola | Windows ve Linux parola hash'lerini diskteki kelimeler ve rockyou ile dener. Komutlarda geçen parolaları arşivlerde dener |
| RAM | Volatility 3 ile programlar, komutlar, bağlantılar, açık dosyalar, parola hash'leri, Not Defteri'ndeki yazı, RAM'deki kayıt defteri. Volatility veya sembol olmasa da web adresleri, aramalar, küçük dosyalar ve resimler çıkar |
| macOS | `.DS_Store`: silinmiş olsa bile klasörde bir zamanlar bulunan dosyaların adları |

Çıkan dosyaları **StegoLens**, yazıları **FlagLens**, pcap ve logları **NetworkLens** yöntemleriyle çözer. Üçü de içinde gelir, ayrıca kurman gerekmez.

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
| En fazla süre (disk) | 5 dakika | 40 dakika |
| En fazla süre (RAM) | 15 dakika | 60 dakika |
| Farkı | En ilginç dosyalara bakar | Çok daha fazla dosyaya bakar, parola kırmaya daha uzun süre ayırır |

Diskin boyu kadar boş yerin olsun: E01, VMDK gibi imajlar geçici olarak açılır, iş bitince silinir.

## RAM sembolleri

Volatility'nin RAM'i okuyabilmesi için o işletim sistemi sürümüne ait **sembol dosyası** gerekir. İnternet varsa kendisi indirir. İnternetsiz yarışma için:

- **Windows:** `kur.sh` sorduğunda `e` de. Sonradan indirmek istersen [windows.zip](https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip) dosyasını **açmadan** imajın yanındaki `semboller` klasörüne koy.
- **Linux:** Her çekirdek sürümünün dosyası ayrıdır. [volatility3-symbols](https://github.com/Abyss-W4tcher/volatility3-symbols) sayfasından doğru sürümü indir, `semboller/linux` klasörüne koy.

## Neleri bulamaz?

- Parolası dosyalarda ve yaygın parolalarda geçmeyen BitLocker; LUKS, VeraCrypt. Şifreli olduğunu ve açma komutunu yazar
- XFS, Btrfs, APFS: dosya listesi çıkaramaz, yalnızca ham tarama yapar
- Bit hataları olan NAND dökümü: okuyabildiği kadarını çıkarır, hatayı düzeltmez
- `.L01` ve **sertifikayla** şifrelenmiş `.ad1`: FTK Imager'da aç, en üst klasöre sağ tıkla, **Export Files** ile bir klasöre çıkar. Sonra klasörü tarat: `forensicslens quick klasor stmctf`
- `.Ex01`, `.aff`: FTK Imager'da aç, sağ tıkla, **Export Disk Image** ile Raw (dd) olarak kaydet
- Üzerine yeni veri yazılmış silinmiş dosyalar
- Tarayıcıda kayıtlı parolalar (Windows hesabına bağlı şifrelidir)

## Denemen için

`examples/` klasöründe denenmiş örnekler var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
forensicslens quick examples/fat_silinen.img stmctf
```

`vaka_` ile başlayan iki imajda flag yoktur, inceleme raporunu okumayı öğrenmek içindir. Soruları da CEVAPLAR.md dosyasında.

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```

Örnekleri yeniden üretmek için (`python3-qrcode mtools ntfs-3g ewf-tools genisoimage qemu-utils` gerekir): `sudo python3 tests/ornekler.py KLASOR`
