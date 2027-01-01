# Forensics (Adli Bilişim) — CTF El Rehberi

Sana bir disk kopyası, bellek dökümü, log veya veritabanı verilir. Önce dosyanı, sonra sorunun ne istediğini tabloda bul.

> Örnek adlar: `challenge.img`, `challenge.raw`. Kendi dosyanın adıyla değiştir. Dosyanın bir kopyasıyla çalış.

## Elinde ne var?

| Dosya | Ne bu? | Git |
|---|---|---|
| `.img`, `.dd`, `.E01`, `.ad1`, `.iso`, `.vmdk` | Disk kopyası | [2](#2-disk) |
| `.raw`, `.mem`, `.vmem`, `.dmp` (genelde 1 GB ve üstü) | Bellek (RAM) dökümü | [3](#3-bellek-ram) |
| `access.log`, `auth.log` | Linux logları | [4](#4-linux-logları) |
| `.evtx` | Windows olay kaydı | [5](#5-windows-olay-kaydı-evtx) |
| `.db`, `.sqlite`, `History` | Veritabanı, tarayıcı geçmişi | [6](#6-veritabanı-ve-tarayıcı-geçmişi) |
| `.pdf`, `.docx`, `.docm` | Şüpheli belge | [7](#7-belge) |
| `.pcap`, `.pcapng` | Ağ trafiği | [Network rehberi](Network.md) |
| Telefon klasörleri (`data/data/...`) | Android imajı | [Mobil rehberi](Mobil.md#7-telefon-imajı-verildiyse) |
| Resim, ses | | [Stego rehberi](Stego.md) |
| Uzantısı yok, bilmiyorum | `file challenge` yaz | Sonucu bu tabloda ara |

`.raw` hem disk hem bellek olabilir. `mmls challenge.raw` bölüm listesi gösteriyorsa disktir.

> **Soruyu dikkatli oku.** Cevap her zaman gizli bir flag değildir. "Saldırganın IP adresi nedir?" gibi sorularda cevabı bulup flag formatına sen yazarsın.

### Her soruda: ilk 2 dakika

- [ ] **ForensicsLens'e ver.** Silinenleri çıkarır, flag arar, inceleme raporu yazar → [1](#1-her-dosyada-önce-bunu-dene)
- [ ] **Raporu aç:** `less forensicslens_sonuc/inceleme.txt`. Bilgi sorularının çoğunun cevabı buradadır.
- [ ] **Soruyu tekrar oku:** senden flag mi, yoksa bir bilgi mi istiyor? (IP, dosya adı, saat)

### Soru ne soruyor?

| Soru | Nereye bak |
|---|---|
| "Silinen dosyada ne vardı?" | [2.1](#21-en-kısa-yol-silinenler-dahil-her-şeyi-çıkar), [2.2](#22-yalnızca-silinen-dosyaları-gör) |
| "Dosyanın eski hâli?", "tarihi değiştirilmiş dosya hangisi?" | [2.6](#26-windows-gölge-kopyaları-vss) |
| "Dosya ne zaman silindi?" | [2.6](#26-windows-gölge-kopyaları-vss), en alttaki `$UsnJrnl` satırı |
| "Kullanıcı hangi siteye girdi, ne indirdi?" | [6](#6-veritabanı-ve-tarayıcı-geçmişi) |
| "Hangi komut yazıldı?" | Windows: olay 4104 → [5](#5-windows-olay-kaydı-evtx), PowerShell geçmişi → [2.5](#25-diskin-içinde-nereye-bakmalıyım). Linux: `.bash_history` |
| "Hangi program çalışıyordu?", "zararlı hangisi?" | Bellek → [3](#3-bellek-ram). Olay kaydı → [5](#5-windows-olay-kaydı-evtx) |
| "Kullanıcının parolası ne?" | Bellek → [3](#3-bellek-ram), `windows.hashdump` |
| "Saldırganın IP adresi?" | Log → [4](#4-linux-logları). Bellek → [3](#3-bellek-ram), `windows.netscan`. Olay 4624, 4625 → [5](#5-windows-olay-kaydı-evtx) |
| "Hangi USB takıldı?", "hangi program kuruldu?" | ForensicsLens raporu |
| "Saat kaçta oldu?" | [8](#8-saat-ve-tarih). Saat dilimine dikkat |
| "Belge ne yapıyor?" | [7](#7-belge) |
| Yalnızca "flag'i bul" | [1](#1-her-dosyada-önce-bunu-dene), sonra dosya türünün bölümü |

### Ne görüyorsun?

| Gördüğün | Yap |
|---|---|
| `mmls` bölüm listesi verdi | Disktir → [2](#2-disk) |
| `mmls` hata verdi | Tek bölümlük disk olabilir: `-o 2048` yazmadan dene. Dosya 1 GB ve üstüyse bellektir → [3](#3-bellek-ram) |
| Klasörler boş, dosya yok | Silinmiştir → [2.1](#21-en-kısa-yol-silinenler-dahil-her-şeyi-çıkar) |
| Dosya çıktı ama açılmıyor | `file dosya` yaz. Uzantısı değiştirilmiş olabilir |
| `.ova` dosyası | Sanal makinedir. ForensicsLens'e ver veya `tar -xf challenge.ova` ile aç, çıkan `.vmdk` disktir → [2](#2-disk) |
| Router, kamera gibi bir cihazın dökümü (`.bin`) | [IoT rehberi](IoT.md#1-firmware) |
| Parolalı ZIP veya belge | [Misc rehberi](Misc.md#2-parolalı-dosyalar) |
| `-enc` ve çok uzun bir metin | PowerShell → [5](#5-windows-olay-kaydı-evtx) sonu |
| `.locked`, `.enc`, "dosyaların şifrelendi" notu | [ZararliLens](MyCtfTools/ZararliLens/README.md) |

## 1. Her dosyada önce bunu dene

**En kolayı: [ForensicsLens](MyCtfTools/ForensicsLens/README.md).** Bu sayfadaki işlerin çoğunu kendisi yapar: silinen dosyaları çıkarır, diskin her yerinde flag arar, inceleme raporu yazar.

```bash
forensicslens quick challenge.img stmctf
less forensicslens_sonuc/inceleme.txt
```

Bulamazsa veya kurulu değilse elle devam et:

```bash
file challenge.img
strings challenge.img | grep -iE 'yarismaformati{|flag{'
strings -e l challenge.img | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

Şanslıysan flag burada çıkar. `-e l` Windows'un kullandığı yazıları gösterir, ikisini de çalıştır.

Flag çıkmadıysa ipucu ara:

```bash
strings challenge.img | grep -iE 'flag|pass|parola|secret' | head -50
```

## 2. Disk

**Kurulum:**

```bash
sudo apt install sleuthkit foremost autopsy
```

### 2.1. En kısa yol: Silinenler dahil her şeyi çıkar

```bash
mmls challenge.img
```

Çıktıda `Start` sütununa bak. En büyük bölümün başlangıç sayısını al (çoğu zaman `2048`) ve aşağıya yaz:

```bash
mkdir -p cikti
tsk_recover -e -o 2048 challenge.img cikti
find cikti -type f | head -100
grep -raiE 'yarismaformati{|flag{' cikti
```

`mmls` hata veriyorsa `-o 2048` kısmını silip dene.

### 2.2. Yalnızca silinen dosyaları gör

```bash
fls -r -p -o 2048 challenge.img | grep '\*'
```

Örnek satır: `r/r * 6: _izli.txt`. Buradaki `6` dosyanın numarasıdır. Kendi gördüğün numarayı yazıp dosyayı oku:

```bash
icat -o 2048 challenge.img 6
```

USB belleklerde silinen dosyanın ilk harfi `_` görünür, normaldir.

### 2.3. Dosyalar bozuksa veya çıkmıyorsa

```bash
foremost -i challenge.img -o oyulan
ls -R oyulan
```

### 2.4. Menülü araç istersen

- **Windows:** [Autopsy](https://www.autopsy.com/download/) → `New Case` → dosyayı ekle → soldan `Deleted Files`, `Web History`, `Keyword Search`. FTK Imager de dosyaları gezmek için yeterlidir.
- **Kali:** `sudo autopsy` yaz, terminalde görünen adresi tarayıcıda aç.

`.E01` dosyasında aynı komutları dene. Açılmazsa Autopsy veya FTK Imager kullan.

### 2.5. Diskin içinde nereye bakmalıyım?

| Windows | Linux |
|---|---|
| `Users/<isim>/Desktop`, `Documents`, `Downloads` | `/home/<isim>`, `/root` |
| `$Recycle.Bin` (çöp kutusu) | `/home/<isim>/.bash_history` |
| `Users/<isim>/AppData/Local/Google/Chrome/User Data/Default/History` | `/var/log` |
| `.../PowerShell/PSReadLine/ConsoleHost_history.txt` (yazılan komutlar) | `/etc/passwd`, `/etc/crontab` |
| `Windows/System32/winevt/Logs` | `/tmp`, `/opt`, `/var/www` |

### 2.6. Windows gölge kopyaları (VSS)

Windows bazen diskin **eski bir hâlini** saklar (geri yükleme noktası). Bugün silinmiş veya değiştirilmiş dosya orada sağlam durabilir.

ForensicsLens bunları kendisi açar. Raporda **GÖLGE KOPYALAR** başlığına bak. Kurtarılan dosyalar `cikan_dosyalar/` klasöründedir.

Elle yapmak için (`2048` yerine `mmls` çıktısındaki sayı, `512` ile çarpılır):

```bash
sudo apt install libvshadow-utils
vshadowinfo -o $((2048*512)) challenge.img
mkdir -p golge
sudo vshadowmount -o $((2048*512)) challenge.img golge
sudo fls -r -p golge/vss1 | head -100
```

`golge/vss1` diskin en eski hâlidir, `vss2` bir sonrakidir. Dosyayı okumak için 2.2'deki gibi: `sudo icat golge/vss1 NUMARA`

| Soru | Nasıl bulunur? |
|---|---|
| Hangi dosyanın tarihi değiştirilmiş? | Aynı dosyanın gölge kopyadaki ve bugünkü oluşturma tarihini karşılaştır. Farklıysa odur. ForensicsLens bunu **ŞÜPHELİ BULGULAR** bölümüne yazar |
| Dosya ne zaman silindi, adı neydi? | `$UsnJrnl` kaydı: ForensicsLens `arac_ciktilari/` klasörüne tablo olarak yazar. Tabloda dosyanın adını ara |

### 2.7. BitLocker ile şifrelenmiş disk

Araç "BitLocker" diyorsa parola veya 48 haneli kurtarma anahtarı gerekir. Sorunun metninde, başka bir dosyada veya ağ kaydında yazar.

1. Parolayı `parola.txt` dosyasına yaz, imajla aynı klasöre koy.
2. Klasörü ver:

```bash
forensicslens quick klasor yarismaformati
```

Elle açmak istersen (`dislocker` diski açar, `mount` içindekileri gösterir):

```bash
sudo apt install -y dislocker
sudo mkdir -p /mnt/bl /mnt/disk
sudo dislocker -V challenge.img -u'PAROLA' -- /mnt/bl
sudo mount -o loop,ro /mnt/bl/dislocker-file /mnt/disk
ls /mnt/disk
```

Kurtarma anahtarı için `-u'PAROLA'` yerine `-p'111111-222222-...'` yaz.

## 3. Bellek (RAM)

**Kurulum (yarışmadan önce):**

```bash
sudo apt install pipx
pipx ensurepath
pipx install volatility3
```

Terminali kapatıp aç.

**Sırayla çalıştır:**

```bash
vol -f challenge.raw windows.info
vol -f challenge.raw windows.pstree
vol -f challenge.raw windows.cmdline
vol -f challenge.raw windows.netscan
vol -f challenge.raw windows.filescan | grep -iE 'flag|desktop|\.txt|\.zip|\.kdbx'
vol -f challenge.raw windows.hashdump
```

| Soru | Komutun sonu |
|---|---|
| Hangi programlar çalışıyordu? | `windows.pstree` |
| Hangi komut yazılmış? Parola var mı? | `windows.cmdline`, `windows.consoles` |
| Hangi IP adresine bağlanılmış? | `windows.netscan` |
| Hangi dosyalar açıktı? | `windows.filescan` |
| Kullanıcının parolası ne? | `windows.hashdump` → son bölümü [CrackStation](https://crackstation.net/)'a yapıştır |
| Şüpheli program hangisi? | `windows.malfind` |
| Gizli değişken var mı? | `windows.envars` |

**Dosyayı bellekten çıkar:** `filescan` satırının başındaki adresi yaz.

```bash
mkdir -p cikti
vol -f challenge.raw -o cikti windows.dumpfiles --virtaddr 0xADRES
```

Boş çıkarsa `--virtaddr` yerine `--physaddr` yaz.

**Şüpheli program ipuçları:** `svch0st.exe` gibi yanlış yazım, `Temp` veya `Downloads` klasöründen çalışan program, Word'ün açtığı `powershell.exe`.

> **İnternetsiz yarışma:** Volatility, Windows için gereken sembol dosyalarını internetten indirir. Yarışmadan önce [windows.zip](https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip) dosyasını indir, açmadan `semboller` klasörüne koy ve şöyle çalıştır: `vol -s semboller -f challenge.raw windows.info`

## 4. Linux logları

**Web sunucusu (`access.log`):**

```bash
# En çok istek atan IP adresleri
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head

# Kullanılan araçlar (sqlmap, nikto, gobuster...)
awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -rn | head

# Saldırı izleri
grep -iE 'union|select|\.\./|passwd|<script|cmd=|%27' access.log

# Saldırganın başarılı istekleri (IP adresini değiştir)
grep '^10.0.0.5 ' access.log | grep '" 200 '
```

`%27` gibi kodlanmış satırları CyberChef `URL Decode` ile çöz.

**Giriş kayıtları (`auth.log`):**

```bash
# Başarısız girişler hangi IP adresinden?
grep 'Failed password' auth.log | grep -oE 'from [0-9.]+' | sort | uniq -c | sort -rn

# Başarılı girişler
grep 'Accepted' auth.log

# Çalıştırılan sudo komutları ve yeni kullanıcılar
grep -E 'COMMAND=|useradd|new user' auth.log
```

Bir IP çok kez `Failed`, sonra `Accepted` ise parola deneyerek girmiştir. `.gz` dosyalarda `grep` yerine `zgrep` kullan.

## 5. Windows olay kaydı (EVTX)

**Windows'ta:** Dosyaya çift tıkla, sağdan `Filter Current Log` seç, olay numarasını yaz.

**Kali'de:**

```bash
sudo apt install python3-evtx
evtx_dump.py challenge.evtx > olaylar.xml
grep -iE 'yarismaformati{|flag{' olaylar.xml
grep -A 45 -E '<EventID[^>]*>4624<' olaylar.xml | less
```

| Numara | Anlamı |
|---|---|
| 4624 | Başarılı giriş (`LogonType 10`: uzak masaüstü) |
| 4625 | Başarısız giriş |
| 4688 | Program çalıştırıldı |
| 4720 | Yeni kullanıcı oluşturuldu |
| 4732 | Kullanıcı gruba eklendi |
| 1102 | Güvenlik logu silindi |
| 7045 | Yeni servis kuruldu |
| 4104 | PowerShell komutu |
| 1 (Sysmon) | Program çalıştırıldı |
| 3 (Sysmon) | Ağ bağlantısı |

PowerShell'de `-enc` sonrasındaki uzun metni CyberChef'te çöz: `From Base64`, altına `Decode text` ekle ve `UTF-16LE` seç.

## 6. Veritabanı ve tarayıcı geçmişi

En kolayı menülü araçtır: `sudo apt install sqlitebrowser`, sonra `sqlitebrowser challenge.db` → `Browse Data`.

Terminalden bütün veritabanında ara:

```bash
sqlite3 challenge.db .dump | grep -iE 'yarismaformati{|flag{|pass'
strings challenge.db | grep -iE 'yarismaformati{|flag{|pass'
```

İkinci komut **silinmiş** kayıtları da gösterebilir.

**Tarayıcı geçmişi:**

```bash
# Chrome, Edge ("History" dosyası)
sqlite3 History "SELECT datetime(last_visit_time/1000000-11644473600,'unixepoch'), url, title FROM urls ORDER BY last_visit_time;"
sqlite3 History "SELECT target_path, tab_url FROM downloads;"

# Firefox ("places.sqlite" dosyası)
sqlite3 places.sqlite "SELECT datetime(last_visit_date/1000000,'unixepoch'), url, title FROM moz_places ORDER BY last_visit_date;"
```

Telefon imajı ise [Mobil rehberine](Mobil.md) bak.

## 7. Belge

**PDF:**

```bash
sudo apt install poppler-utils
pdftotext challenge.pdf - | grep -iE 'yarismaformati{|flag{'
pdfdetach -list challenge.pdf
pdfimages -all challenge.pdf resim
exiftool challenge.pdf
```

Ayrıca PDF'i aç, `Ctrl+A` ile hepsini seç; beyaz yazılar ortaya çıkar.

**Word, Excel:** `7z x challenge.docx -oicerik`, sonra `icerik` klasörüne bak. Makro varsa (`.docm`, `.xlsm`):

```bash
pipx install oletools
olevba challenge.docm
```

Çok sayıda makrolu belge varsa veya makro boş görünüyorsa klasörü [ZararliLens](MyCtfTools/ZararliLens/README.md)'e ver. Okunur kodu silinmiş makroyu (VBA stomping) derlenmiş kodundan okur:

```bash
zararlilens quick belgeler yarismaformati
```

## 8. Saat ve tarih

| Gördüğün | Ne? | Çevir |
|---|---|---|
| `1735689600` (10 hane) | Unix, saniye | `date -u -d @1735689600` |
| `1735689600000` (13 hane) | Unix, milisaniye | Son 3 haneyi sil, aynı komut |
| `13380163200000000` (17 hane) | Chrome | `date -u -d @$((13380163200000000/1000000-11644473600))` |

Üçü de 1 Ocak 2025 00:00 UTC'dir. Türkiye saati **UTC + 3**'tür. Soru hangi saati istiyor, mutlaka bak.

## Takıldım

- [ ] `strings` ve `strings -e l` ikisini de denedim.
- [ ] Diskte silinen dosyalara baktım.
- [ ] Çıkardığım her dosyaya tekrar `file` uyguladım.
- [ ] Parolalı arşiv çıktıysa [Misc rehberine](Misc.md#2-parolalı-dosyalar) baktım.
- [ ] Garip metinleri CyberChef `Magic` ile denedim.
- [ ] Saat dilimini kontrol ettim.
- [ ] Olay numarasını veya dosya adını Google'da arattım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
