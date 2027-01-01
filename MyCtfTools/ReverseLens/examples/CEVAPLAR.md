# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `assembly_kaynak.asm` | `STMCTF{assembly_kaynak}` | assembly kodunu derle (nasm)  →  programı sanal işlemcide yürüt |
| `batch_parcali.bat` | `STMCTF{batch_parcali}` | Koddaki yazıları birleştir |
| `bomba_asamali` | `STMCTF{bomba_asamali}` | programın sırayla istediği 3 satırı karşılaştırmalardan öğren |
| `cagrilmayan_fonksiyon` | `STMCTF{cagrilmayan_fonksiyon}` | koda gömülü diziyi al → diziyi çöz: XOR 0x33 |
| `cpp_parola.exe` | `STMCTF{cpp_parola}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{cpp_parola}) |
| `csharp_gizli_yontem.exe` | `STMCTF{csharp_gizli_yontem}` | G::Coz fonksiyonunu doğrudan yürüt |
| `csharp_parola.exe` | `STMCTF{csharp_parola}` | sayı dizisini al → diziyi çöz: XOR 0x11 |
| `csharp_uretilen_kod.exe` | `STMCTF{csharp_uretilen_kod}` | sayı dizisini al → diziyi çöz: XOR 0x75 |
| `girdi_xor_kontrol` | `STMCTF{girdi_xor_kontrol}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{girdi_xor_kontrol}) |
| `go_parola` | `stmctf{go_da_yuruyor}` | girdiyi harf harf bul (stmctf{go_da_yuruyor}) |
| `godot_oyunu.pck` | `STMCTF{godot_oyunu}` | Godot paketindeki oyun.gdc  →  Godot betiğini (.gdc) koda çevir  →  Koddaki parçalı yazıları birleştir ("a" + "b")  →  Base64 |
| `hata_ayiklayici` | `STMCTF{hata_ayiklayici}` | koda gömülü diziyi al → diziyi çöz: XOR 0x21 |
| `hex_anahtar` | `STMCTF{6865785f696c655f79617a696c616e21}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{6865785f696c655f79617a696c616e21}) |
| `java_kontrol.jar` | `STMCTF{java_kontrol}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{java_kontrol}) |
| `java_xorshift.jar` | `STMCTF{java_xorshift}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{java_xorshift}) |
| `javascript_karisik.js` | `STMCTF{javascript_karisik}` | _0x1 dizisindeki yazıları kullanım sırasıyla birleştir  →  Baştan sona ters çevir |
| `oyun_motor.exe` | `STMCTF{oyun_motor}` | Oyuncu::Update fonksiyonunu doğrudan yürüt, değişkenin değerini değiştir (Cheat Engine gibi): Oyuncu::Update içinde (IL_001d) 1000000 ile karşılaştırılan değişken → 1000000 ve Oyuncu::Update içinde (IL_0029) 3 ile karşılaştırılan değişken → 3 |
| `oyun_skor` | `STMCTF{oyun_skor}` | değişkenin değerini değiştir (Cheat Engine gibi): 0x1308 adresinde 31336 ile karşılaştırılan değişken → 31337 |
| `ozel_base64` | `STMCTF{ozel_base64}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{ozel_base64}) |
| `parcali_programlar.zip` | `stmctf{her_biri_bir_parca}` | 7 programı sanal işlemcide yürüt  →  yazdıklarını değiştirilme tarihi sırasıyla birleştir (kedi, aslan, zebra, fil, maymun, balik, tilki) |
| `parola_strcmp` | `STMCTF{parola_strcmp}` | koda gömülü diziyi al → diziyi çöz: XOR 0x5a |
| `pin_kodu` | `STMCTF{pin_kodu}` | .rodata bölümündeki veriyi al → diziyi çöz: XOR 0x11 |
| `powershell_gizli.ps1` | `STMCTF{powershell_gizli}` | PowerShell -EncodedCommand'ı aç  →  Koddaki yazıları birleştir |
| `python_katmanli.py` | `STMCTF{python_katmanli}` | Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → sabiti al → diziyi çöz: her bayttan 1 çıkar |
| `python_kontrol.pyc` | `STMCTF{python_kontrol}` | sabiti al → diziyi çöz: XOR (5 + sıra × 1) |
| `rust_parola` | `STMCTF{rust_parola}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{rust_parola}) |
| `sifreleyici_program.zip` | `STMCTF{sifreleyici_program}` | ZIP içindeki sifreleyici  →  sifreli_mesaj.txt dosyasındaki şifreli metni, programa bütün karakterleri şifreletip geri çöz |
| `tea_blok_sifreli` | `STMCTF{tea_blok_sifreli}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{tea_blok_sifreli}) |
| `tek_tek_harf` | `STMCTF{tek_tek_harf}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{tek_tek_harf}) |
| `toplama_sira` | `STMCTF{toplama_sira}` | .data bölümündeki veriyi al → diziyi çöz: her bayttan 0 + sıra × 3 çıkar |
| `uc_asamali` | `STMCTF{uc_asamali}` | koda gömülü diziyi al → diziyi çöz: XOR 0x44 |
| `ud2_tuzagi` | `STMCTF{ud2_tuzagi}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (tuzak_komutu) |
| `upx_imzasi_degismis.exe` | `STMCTF{upx_imzasi_degismis}` | UPX paketini aç (upx -d) (UPX! yerine yazılmış 'KEDI' imzasını düzelt, değiştirilmiş bölüm adlarını düzelt) |
| `upx_paketli.exe` | `STMCTF{upx_paketli}` | UPX paketini aç (upx -d)  →  koda gömülü diziyi al → diziyi çöz: XOR 0x1d |
| `windows_disk_seri.exe` | `STMCTF{windows_disk_seri}` | programı beklediği bilgisayardaymış gibi yürüt (disk seri numarası 1923CAFE) |
| `windows_kayit_defteri.exe` | `STMCTF{windows_kayit_defteri}` | koda gömülü diziyi al → diziyi çöz: XOR 0x66 |
| `windows_parola.exe` | `STMCTF{windows_parola}` | koda gömülü diziyi al → diziyi çöz: XOR 0x4d |
| `yan_dosya.zip` | `STMCTF{ea8f07fccd2f196d826811288c0ddd8c}` | ZIP içindeki parola_md5  →  denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (kedi evde uyuyor) |
| `yigin_yazisi` | `STMCTF{yigin_yazisi}` | main fonksiyonunda koda gömülü yazı |
| `zaman_kapisi` | `STMCTF{zaman_kapisi}` | koda gömülü diziyi al → diziyi çöz: XOR 0x3c |

## Bilgi sorusu

`soru_kayit_mutex.exe` dosyasında flag yok. `reverselens_sonuc/inceleme.txt` raporunu okuyarak cevapla, sonra buraya bak.

| Soru | Cevap | Rapordaki bölüm |
|---|---|---|
| Programın oluşturduğu mutex'in adı nedir? | `Global\KEDI_2024` | PROGRAMIN YAPTIKLARI |
| Kayıt defterinde hangi anahtarı oluşturuyor? | `Software\KEDI\Ayarlar` | PROGRAMIN YAPTIKLARI |
| Lisans anahtarı nedir? | `MEBI-1923-CTF` | PROGRAMIN KABUL ETTİĞİ GİRDİ |
| Debugger'ı hangi fonksiyonla anlıyor? | `IsDebuggerPresent` | HATA AYIKLAYICI VE SANAL MAKİNE KONTROLLERİ |

## WebAssembly sorusu

`soru_wasm_kontrol.wasm` dosyasında flag yok. Rapordaki `WEBASSEMBLY` bölümünü oku: iki sayı hangi değerde kabul ediliyor?

<details><summary>Cevap</summary>

Birinci sayı `2719` olmalı. İki sayının XOR'u `1881` olmalı, demek ki ikinci sayı `2719 ^ 1881 = 3526`. XOR yapıldığını görmek için kodu `wasm-decompile` ile aç.

</details>

## Pwn örnekleri

Bunlarda da flag yok. `PWN KARNESİ` bölümünü oku, sonra [Pwn rehberi](../../../Pwn.md) ile çöz.

| Dosya | Amaç | Karne ne diyor? | Rehber |
|---|---|---|---|
| `soru_pwn_ret2win` | `Buraya hiç gelinmiyordu` yazdırmak | Dönüş adresine 40 bayt, `kazandin` adresi `0x4011b6` | [7](../../../Pwn.md#7-ret2win-çağrılmayan-fonksiyona-gitmek) |
| `soru_pwn_degisken` | `DEGISTI` yazdırmak | 44 bayt sonraki değişken `0x41424344` olmalı | [4.1](../../../Pwn.md#41-taşma-buffer-overflow) |

## İngilizce örnekler (`yabanci/`)

Bunlarda format `flag`. Programın içinde flag yok, bulduğun parola flag'in kendisi.

| Dosya | Program ne diyor? | Flag |
|---|---|---|
| `english_password` | `Access granted` | `flag{r3v3rs1ng_1s_fun}` (parolayı `flag{...}` içine sen yazarsın) |
| `english_license` | `Correct! Submit the key as flag{key}` | `flag{n0_m0re_tr1als}` (araç kendisi yazar, çünkü program kalıbı söylüyor) |
