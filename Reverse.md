# Tersine Mühendislik (Reverse) — CTF El Rehberi

Reverse sorularında sana bir program verilir. Görevin içine saklanmış flag'i veya doğru parolayı bulmaktır. Önce elindeki dosyayı, sonra programı açınca ne gördüğünü tabloda bul.

> Örneklerde dosya adı `challenge.exe`. Komutlarda bunu sana verilen dosyanın adıyla değiştir.
>
> **Güvenlik:** Tanımadığın programı kendi bilgisayarında değil, sanal makinede çalıştır.
>
> Araçları yarışmadan önce kur ve yarışma kuralları izin veriyorsa kullan. Orijinal dosyanın bir kopyasını sakla.
>
> Android (APK) soruları ayrı rehberde: [Mobil.md](Mobil.md)

## Elinde ne var?

| Elindeki | Git |
|---|---|
| `.exe`, `.dll` veya uzantısız Linux programı | Aşağıdaki ilk 2 dakika |
| `.apk` | [Mobil rehberi](Mobil.md) |
| `.jar`, `.class` (Java) | JADX ile aç, okunur kod çıkar → [Mobil rehberi, JADX](Mobil.md#1-jadx-ile-aç) |
| `.pyc` (Python) | [4.2](#42-python-programı), 2. adım |
| Oyun: "1 milyon puan topla" | [9](#9-oyunlar-cheat-engine) |
| Kaynak kodu: `.py`, `.c`, `.java`, bozuk kod | [CodingLens](MyCtfTools/CodingLens/README.md) |
| Şifreleyen program **ve** şifrelenmiş metin veya dosya | İkisini aynı klasöre koy, klasörü [ReverseLens](MyCtfTools/ReverseLens/README.md)'e ver. Dosya şifrelenmişse [ZararliLens](MyCtfTools/ZararliLens/README.md) |
| Zararlı yazılım: "hangi adrese bağlanıyor?" | [ZararliLens](MyCtfTools/ZararliLens/README.md) |
| Program **ve** `nc adres port` | [Pwn rehberi](Pwn.md) |

### Her soruda: ilk 2 dakika

- [ ] **ReverseLens'e ver:** `reverselens quick challenge.exe yarismaformati` → [8](#8-reverselens)
- [ ] **DIE ile türüne bak** → [1](#1-die-ile-türüne-bak)
- [ ] **Yazılarına bak** → [2](#2-yazılara-strings-bak)

### DIE ne gösterdi?

| Gördüğün | Program | Araç | Git |
|---|---|---|---|
| `Packer: UPX` | Paketlenmiş | Önce UPX ile aç, sonra DIE'a **tekrar** bak | [3](#3-upx-varsa-aç) |
| `PE` + `.NET` | Windows, C# | dnSpy | [4.1](#41-net-programı--dnspy) |
| `PE` veya `ELF` + `PyInstaller` | Python | pyinstxtractor + PyLingual | [4.2](#42-python-programı) |
| `PE` + `C/C++`, `MinGW`, `Visual C++` | Windows, C/C++ | Ghidra | [4.3](#43-cc-programı--ghidra) |
| `ELF` + `GCC` | Linux, C/C++ | ltrace, sonra Ghidra | [5](#5-linux-elf) |
| `Go` veya `Rust` | Binlerce fonksiyonlu büyük program | Önce ReverseLens. Ghidra'da yalnızca `main.` ile başlayan fonksiyonlara bak | [8](#8-reverselens) |

`PE` Windows programı (EXE), `ELF` Linux programı demektir.

### Programı açınca ne görüyorsun?

Sanal makinede çalıştır.

| Gördüğün | Yap |
|---|---|
| Parola veya lisans anahtarı soruyor | Linux: `ltrace` → [5](#5-linux-elf). Windows: "Yanlış" mesajını Ghidra'da bul → [6](#6-ghidra-windows-ve-linux) |
| "Yanlış parola" deyip kapanıyor | Kontrolü ters çevir → [7](#7-patch-kontrolü-tersine-çevir) |
| Doğru parolayı buldum, flag çıkmadı | Flag parolanın kendisi olabilir, formatın içine yaz |
| Hiçbir şey yazmıyor, hemen kapanıyor | Terminalden çalıştır. Yine boşsa yazılarına ve kullanılmayan fonksiyonlara bak → [6](#6-ghidra-windows-ve-linux) |
| "Debugger detected", "sanal makinede çalışmaz" | Bu mesajın kontrolünü ters çevir → [7](#7-patch-kontrolü-tersine-çevir). ReverseLens bunu kendisi geçer |
| Çok uzun bekletiyor | Bekleme komutu (`Sleep`) var. ReverseLens beklemez |
| Hiç çalışmıyor: "cannot execute", `ARM` | Çalıştırman gerekmez, kodu oku → [6](#6-ghidra-windows-ve-linux) |
| Birden çok küçük program var, her biri birkaç harf yazıyor | Parçaları sıraya diz: `ls -lrt` ile tarihlerine bak. ReverseLens'e klasörü ver, kendisi dizer |
| Yazıların hepsi anlamsız | Paketlenmiş olabilir → [3](#3-upx-varsa-aç) |

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir: `stmctf`, `bayraksende`, `mebrobot` gibi.

## 1. DIE ile türüne bak

DIE (Detect It Easy), bir programın hangi dille yazıldığını ve paketlenip paketlenmediğini gösterir. **Her reverse sorusunda ilk adımın budur.**

**Kurulum:**

- **Windows:** [İndirme sayfasından](https://github.com/horsicq/DIE-engine/releases) `portable` yazan ZIP'i indir, çıkar, `die.exe` dosyasını aç.
- **Kali:**

```bash
sudo apt install detect-it-easy
```

**Kullanım:** Programı DIE penceresine sürükle. Kali'de terminalden de bakabilirsin:

```bash
diec challenge.exe
```

Örnek çıktı:

```text
PE64
    Compiler: MinGW
    Packer: UPX(4.22)[NRV, best]
```

Bu dosya bir Windows programıdır ve UPX ile paketlenmiştir. Yukarıdaki tablodan devam et.

## 2. Yazılara (strings) bak

Kolay sorularda flag veya parola programın içinde düz yazı olarak durur.

**DIE ile:** Sağ üstteki `Advanced` kutusunu işaretle, `Strings` düğmesine bas. Arama kutusuna aşağıdaki tablodaki kelimeleri sırayla yaz.

**Kali'de:**

```bash
strings challenge.exe | grep -iE 'yarismaformati{|flag{'
strings -e l challenge.exe | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

İkinci komut önemlidir: Windows ve .NET programlarındaki bazı yazılar yalnızca `-e l` ile görünür.

**Flag çıkmadıysa** parola ve ipucu ara:

```bash
strings challenge.exe | grep -iE 'flag|pass|pwd|parola|ifre|key|anahtar|secret|gizli|token|serial|lisans|licen|login|giri|user|admin|correct|wrong|dogru|yanl|success|fail|congrat|tebrik|http'
strings -e l challenge.exe | grep -iE 'flag|pass|pwd|parola|ifre|key|anahtar|secret|gizli|token|serial|lisans|licen|login|giri|user|admin|correct|wrong|dogru|yanl|success|fail|congrat|tebrik|http'
```

**Hangi kelimeleri aramalıyım?**

| Ne arıyorsun? | Kelimeler |
|---|---|
| Flag | **Yarışmanın flag formatı**, `flag`, `{` |
| Parola | `pass`, `password`, `pwd`, `parola`, `sifre`, `şifre` |
| Anahtar | `key`, `anahtar`, `secret`, `gizli`, `token`, `serial`, `license`, `lisans` |
| Giriş | `login`, `giris`, `user`, `kullanici`, `admin`, `root` |
| Sonuç mesajı | `correct`, `wrong`, `success`, `fail`, `invalid`, `congrat`, `dogru`, `yanlis`, `tebrik`, `hatali` |
| Bağlantı ve dosya | `http`, `www`, `.txt`, `.dat`, `.enc` |

Komuttaki `ifre`, `giri`, `yanl` kelimeleri bilerek eksiktir; böylece hem `sifre` hem `şifre` yakalanır.

Çok az sonuç çıktıysa bütün yazıları sayfa sayfa oku (`q` ile çık):

```bash
strings -n 6 challenge.exe | less
```

Türkçe harfli yazılar (ş, ğ, ı) görünmüyorsa:

```bash
strings -e S challenge.exe | less
```

**Nelere dikkat edeyim?**

- `CTF{...}` gibi doğrudan flag
- "Doğru", "Yanlış", "Correct", "Wrong" mesajları ve **hemen yanlarındaki** kelimeler; parola orada olabilir
- Base64 veya Hex'e benzeyen metinler → [Kripto rehberi](Crypto.md)
- İnternet adresleri ve dosya adları

Anlamlı hiçbir yazı yoksa program paketlenmiş olabilir. DIE sonucuna tekrar bak.

## 3. UPX varsa aç

UPX programı sıkıştırır. Açmadan bakarsan yazıları ve kodu göremezsin.

**Kurulum:** Kali için aşağıdaki komut, Windows için [UPX sayfası](https://github.com/upx/upx/releases).

```bash
sudo apt install upx-ucl
```

**Kullanım:** (Windows'ta aynı komutu UPX klasöründe açtığın terminale yaz.)

```bash
upx -d challenge.exe -o acik.exe
```

`acik.exe` dosyasını **yeniden DIE'a at** ve strings'e tekrar bak. Linux programlarında da komut aynıdır.

`file is modified/hacked/protected` hatası alırsan yarışmacıyı uğraştırmak için `UPX!` imzası değiştirilmiştir. [ReverseLens](MyCtfTools/ReverseLens/README.md) bunu onarıp açar: `reverselens quick challenge.exe stmctf`

## 4. Windows (EXE)

### 4.1. .NET programı — dnSpy

.NET (C#) programları neredeyse orijinal koduyla geri açılır. En kolay türdür.

**Kurulum:** Windows'ta [dnSpyEx](https://github.com/dnSpyEx/dnSpy/releases) sayfasından ZIP'i indir, çıkar, `dnSpy.exe` dosyasını aç.

**Kodu okuma:**

1. EXE dosyasını dnSpy'ın sol paneline sürükle.
2. Sol panelde programın adına sağ tıkla, `Go to Entry Point` seç. Program buradan başlar.
3. EXE çok büyükse (60 MB ve üstü) ve içinde yalnızca başlatıcı görüyorsan asıl program pakettedir: `reverselens quick challenge.exe yarismaformati` çalıştır, `reverselens_sonuc/cikan_dosyalar/` içindeki `.dll` dosyasını dnSpy ile aç.
4. Parola karşılaştırmasını ara:

```csharp
if (parola == "elma2026")
    Console.WriteLine("Doğru");
```

Bu örnekte parola `elma2026`. Butonlu bir programsa `button1_Click` gibi fonksiyonlara bak.

**Kodu değiştirme (patch):** Parola karmaşık hesaplanıyorsa kontrolü tersine çevir.

1. Kodun üzerine sağ tıkla, `Edit Method (C#)...` seç.
2. `==` işaretini `!=` yap (veya tersini).
3. Sağ alttaki `Compile` düğmesine bas.
4. `File > Save Module` ile **yeni bir adla** kaydet ve sanal makinede çalıştır. Yanlış parola yazsan da doğru sayılır.

**Kod okunmuyor mu?** Fonksiyonların içi boş veya hatalıysa program ConfuserEx gibi bir araçla korunmuştur. [ReverseLens](MyCtfTools/ReverseLens/README.md)'e ver: `reverselens quick challenge.exe stmctf`. Korumayı açabilirse okunabilir hali `reverselens_sonuc/cikan_dosyalar/` klasöründedir, onu dnSpy ile aç.

### 4.2. Python programı

DIE `PyInstaller` gösterdiyse program aslında Python'dur. İki adımda kaynak koda ulaşırsın. Linux'taki Python programlarında da aynı yol izlenir.

**1. Paketi aç:** [pyinstxtractor-web](https://pyinstxtractor-web.netlify.app/) sayfasına programı yükle, çıkan ZIP'i indir. İnternet yoksa (yarışmadan önce kur):

```bash
sudo apt install pipx
pipx ensurepath
pipx install pyinstxtractor-ng
```

Terminali kapatıp aç, sonra:

```bash
pyinstxtractor-ng challenge.exe
ls challenge.exe_extracted
```

**2. `.pyc` dosyasını koda çevir:** Klasörde adı soruya benzeyen `.pyc` dosyasını bul (örneğin `challenge.pyc`). `pyi` ile başlayanları geç; onlar sisteme aittir. Dosyayı [PyLingual](https://pylingual.io/) sitesine yükle, Python kodunu oku.

**İnternet yoksa** en azından yazılarına bak, flag orada olabilir:

```bash
strings challenge.pyc
```

### 4.3. C/C++ programı — Ghidra

Windows'taki C/C++ programlarını Ghidra ile aç: [Bölüm 6](#6-ghidra-windows-ve-linux).

Programı çalışırken değiştirmek istersen [x64dbg](https://x64dbg.com/) kullan: [Bölüm 7](#7-patch-kontrolü-tersine-çevir).

## 5. Linux (ELF)

Linux programlarında genellikle `.exe` gibi bir uzantı olmaz. Buradaki örnek dosyanın adı `challenge`.

**1. Çalıştır ve ne istediğini gör** (sanal makinede):

```bash
chmod +x challenge
./challenge
```

**2. ltrace dene.** Birçok kolay soruda doğru parolayı doğrudan gösterir:

```bash
sudo apt install ltrace
ltrace -s 100 ./challenge
```

Parola sorunca `deneme` yaz ve `strcmp` satırını ara:

```text
strcmp("deneme", "elma2026") = -1
```

Program senin yazdığını `elma2026` ile karşılaştırıyor. Parola budur.

**3. ltrace sonuç vermediyse** programı Ghidra ile aç.

**4. Hiç çalışmıyorsa** DIE sonucuna bak. `ARM` yazıyorsa bilgisayarında çalışmaz; yalnızca Ghidra ile okuyabilirsin.

## 6. Ghidra (Windows ve Linux)

Ghidra, programı okunabilir C koduna çevirir.

**Kurulum:** Kali'de aşağıdaki komut. Windows'ta [Ghidra sayfasından](https://github.com/NationalSecurityAgency/ghidra/releases) ZIP'i indir; ayrıca Java (JDK 21) gerekir.

```bash
sudo apt install ghidra
```

**Programı açma:**

1. `File > New Project > Non-Shared Project` ile proje oluştur.
2. Programı pencereye sürükle, çıkan ekranları `OK` ile geç.
3. Listedeki programa çift tıkla. "Analyze?" sorusuna `Yes`, sonra `Analyze` de ve bitmesini bekle.

**Doğru yeri bulma (en kolay yol yazılardır):**

1. `Search > For Strings...` ile yazıları listele, `Search` düğmesine bas.
2. "Yanlis", "Wrong", "Correct" gibi mesajı bul ve tıkla.
3. Ortadaki pencerede yazının yanındaki `XREF` bağlantısına çift tıkla. Mesajı gösteren koda gidersin.
4. Sağdaki `Decompile` penceresinde kodu oku.

Sol tarafta `Functions` altında `main` varsa doğrudan onu da açabilirsin.

**Ne arıyorsun?**

```c
iVar1 = strcmp(girdi, "elma2026");
if (iVar1 == 0) {
    puts("Dogru parola!");
}
```

| Kodda gördüğün | Anlamı |
|---|---|
| `strcmp(girdi, "...")` | Doğru parola tırnak içinde |
| `girdi[0] == 'C'`, `girdi[1] == 'T'` | Harfler tek tek kontrol ediliyor, sırayla topla |
| `^ 0x42` | XOR var → [Kripto rehberi, XOR](Crypto.md#4-xor) |
| Hiç kullanılmayan `flag`, `win`, `secret` adlı fonksiyon | İçine bak, flag orada olabilir |

**Ghidra kurulu değilse:** [Decompiler Explorer](https://dogbolt.org/) sitesine programı yükle (2 MB altı). Birkaç aracın çıkardığı kodu tarayıcıda gösterir.

## 7. Patch: Kontrolü tersine çevir

Program parolayı kontrol ederken bir **karar noktası** vardır: doğruysa bir yere, yanlışsa başka yere atlar. Bu atlamayı ters çevirirsen program yanlış parolayı doğru sanar.

| Komut | Anlamı | Değiştir |
|---|---|---|
| `je` veya `JZ` | Eşitse atla | `jne` / `JNZ` yap |
| `jne` veya `JNZ` | Eşit değilse atla | `je` / `JZ` yap |

`je` ile `JZ`, `jne` ile `JNZ` aynı şeydir. **Ghidra `JZ` ve `JNZ` yazar**, x64dbg `je` ve `jne` yazar.

### 7.1. Ghidra ile (Windows ve Linux)

1. `Decompile` penceresinde `if (...)` satırına tıkla. Ortadaki pencere ilgili yere gider.
2. Oradaki `JNZ` veya `JZ` satırına sağ tıkla, `Patch Instruction` seç.
3. `JNZ` yazısını `JZ` yap (veya tersini). Yanındaki adresi değiştirme. `Enter` ile onayla.
4. `File > Export Program...` aç, `Format` olarak **`Original File`** seç, yeni bir ad ver ve kaydet.
5. Sanal makinede çalıştır, rastgele bir parola yaz. Windows'ta çift tıklaman yeterli, Linux'ta:

```bash
chmod +x challenge_yeni
./challenge_yeni
```

### 7.2. x64dbg ile (yalnızca Windows)

1. Programı aç. 32-bit ise `x32dbg`, 64-bit ise `x64dbg` kullan; DIE bunu gösterir.
2. `F9` ile bir kez çalıştır. Kod penceresine sağ tıkla: `Search for > Current Module > String references`.
3. "Wrong" veya "Yanlis" yazısını bul, çift tıkla.
4. Hemen üstündeki `je` veya `jne` satırına tıkla, `Boşluk` tuşuna bas, tersini yaz.
5. `Ctrl+P` ile değişiklikleri aç, `Patch File` ile yeni adla kaydet.

> **Patch her zaman flag vermez.** Program flag'i yazdığın paroladan üretiyorsa çıkan sonuç anlamsız olur. O zaman doğru parolayı bulman gerekir.

## 8. ReverseLens

Kendi aracımızdır. Bu sayfadaki işlerin çoğunu kendisi yapar: türüne bakar, UPX ve PyInstaller'ı açar, karşılaştırılan parolayı bulur, JE / JNE kontrolünü ters çevirir, hiç çağrılmayan fonksiyonları dener. **Programı bilgisayarında çalıştırmaz**, taklit eder.

```bash
reverselens quick challenge.exe stmctf
```

> **⚠️ `stmctf` yerine yarışmanın flag formatını yaz.**

Soru flag değil bilgi istiyorsa (kayıt defteri yolu, mutex adı, derleyici, doğru parola...) raporu oku:

```bash
less reverselens_sonuc/inceleme.txt
```

Kurulumu ve örnekleri: [ReverseLens](MyCtfTools/ReverseLens/README.md). Bulamazsa raporun **ELLE DEVAM ET** bölümüne bak, sonra bu sayfadaki adımlara geç.

## 9. Oyunlar: Cheat Engine

"1.000.000 altın topla", "bütün bölümleri geç, flag'i al" gibi sorular. Oyunu oynaman beklenmez, sayıyı değiştirmen beklenir.

| Elindeki | Yap |
|---|---|
| Küçük oyun (EXE, Linux, Java, Python) | Önce `reverselens quick oyun.exe stmctf`. Skoru kendisi değiştirir |
| Unity oyunu (yanında `Oyun_Data` klasörü var) | `Oyun_Data/Managed/Assembly-CSharp.dll` dosyasını ReverseLens'e ver, sonra [dnSpy](#41-net-programı--dnspy) ile aç |
| Godot oyunu (yanında `.pck` var) | `reverselens quick oyun.pck stmctf`. Kodu okunur hale getirir. Sahneler ve resimler için: [GDRE Tools](https://github.com/GDRETools/gdsdecomp) |
| Android oyunu (`.apk`) | `mobillens quick oyun.apk stmctf` |
| Tarayıcı oyunu | `F12` → `Console`. `score`, `win`, `flag` geçen değişkenleri koddan bul, elle değiştir → [Web.md](Web.md) |
| Kayıt dosyası olan oyun (`save.json`, `save.dat`) | Kayıttaki sayıyı değiştir, oyunu yeniden aç |
| Hamleleri dosyadan okuyan oyun (`--replay`, `--moves`) | Skoru yükseltmek yetmez, doğru hamle dizisi aranır. Raporda **PROGRAMIN KULLANIMI** bölümünü oku, kuralları Ghidra'da bul, hamleleri küçük bir Python programına denet |
| Yukarıdakiler olmadı | Cheat Engine, aşağıda |

**Cheat Engine**, çalışan programın belleğindeki sayıyı bulup değiştirir. Windows'ta çalışır: [cheatengine.org](https://www.cheatengine.org/). Kurulumda önerilen ek programları reddet. Kali'de aynı işi GameConqueror yapar:

```bash
sudo apt install gameconqueror
sudo gameconqueror
```

> **⚠️ Yalnızca sana verilen soru dosyasında kullan.** Çevrimiçi oyunlarda kullanmak yasaktır, hesabın kapanır. Oyunu sanal makinede aç.

**Skoru değiştir:**

1. Oyunu aç. Cheat Engine'de sol üstteki **bilgisayar simgesine** tıkla, oyunu seç.
2. `Value` kutusuna ekrandaki skoru yaz (örneğin `15`), `First Scan` düğmesine bas.
3. Oyunda skoru değiştir (örneğin `18` olsun). Yeni sayıyı yaz, `Next Scan` düğmesine bas.
4. Solda 1-2 satır kalana kadar 3. adımı tekrarla. Kalan satıra çift tıkla, aşağıya iner.
5. Aşağıdaki satırın `Value` sütununa çift tıkla, gereken sayıyı yaz (örneğin `1000000`).
6. Oyunda bir kez daha skor al. Oyun koşulu yeniden kontrol eder, flag çıkar.

| Sorun | Yap |
|---|---|
| Hiç sonuç çıkmıyor | `Value Type` kutusunu `Float`, sonra `Double` yap, baştan başla |
| Can bir çubuk, sayı görünmüyor | `Scan Type`: `Unknown initial value`. Can azalınca `Decreased value`, artınca `Increased value` ile tara |
| Can sürekli düşüyor | Satırın solundaki kutuyu işaretle: değer sabit kalır |
| Kaç gerektiğini bilmiyorsun | `reverselens_sonuc/inceleme.txt` içinde **KARŞILAŞTIRILAN DEĞERLER** bölümüne bak |
| Sayıyı değiştirdin, flag bozuk çıktı | Oyun flag'i skordan üretiyor. **Tam** istenen sayıyı yaz, fazlasını yazma |
| Oyun zaman sınırlı | `Enable Speedhack` kutusunu işaretle, hızı `0.1` yap |

## 10. Kendin dene

Aşağıdakini Kali terminaline yapıştır. `challenge` adlı küçük bir soru oluşur:

```bash
cat > soru.c <<'EOF'
#include <stdio.h>
#include <string.h>
int main() {
    unsigned char g[] = {1,22,4,57,41,45,46,35,59,29,49,45,48,55,63};
    char p[64];
    printf("Parola: ");
    scanf("%63s", p);
    if (strcmp(p, "elma2026") == 0) {
        for (int i = 0; i < 15; i++) putchar(g[i] ^ 0x42);
        puts("\nDogru parola!");
    } else puts("Yanlis parola!");
}
EOF
gcc soru.c -o challenge
```

Kaynak koda bakmadan sırayla dene:

1. DIE ile türünü öğren.
2. `strings` ile parolayı bul.
3. `ltrace` ile parolayı bul.
4. Ghidra ile patch yap, **yanlış** parolayla flag'i al.

Cevap: `CTF{kolay_soru}`

## 11. Takıldım, ne yapayım?

- [ ] ReverseLens denedim mi, inceleme raporunu okudum mu?
- [ ] DIE ile baktım mı? UPX'i açtıktan sonra **tekrar** baktım mı?
- [ ] `strings` ve `strings -e l` komutlarının ikisini de denedim mi?
- [ ] Doğru/Yanlış mesajını bulup onu kullanan koda gittim mi?
- [ ] Linux programında `ltrace` denedim mi?
- [ ] Garip metinleri CyberChef `Magic` ile denedim mi?
- [ ] Patch denedim mi?
- [ ] DIE'ın gösterdiği tür adını Google'da arattım mı? Örnek: `pyinstaller reverse ctf writeup`
- [ ] Bulduğum parola flag'in kendisi mi, yoksa programa girince mi flag çıkıyor?
- [ ] Cevabı yarışmanın flag formatına göre yazdım mı?

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
