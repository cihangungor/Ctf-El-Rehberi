# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `assembly_kaynak.asm` | `STMCTF{assembly_kaynak}` | assembly kodunu derle (nasm)  →  programı sanal işlemcide yürüt |
| `batch_parcali.bat` | `STMCTF{batch_parcali}` | Koddaki yazıları birleştir |
| `cagrilmayan_fonksiyon` | `STMCTF{cagrilmayan_fonksiyon}` | koda gömülü diziyi al → diziyi çöz: XOR 0x33 |
| `csharp_gizli_yontem.exe` | `STMCTF{csharp_gizli_yontem}` | G::Coz fonksiyonunu doğrudan yürüt |
| `csharp_parola.exe` | `STMCTF{csharp_parola}` | sayı dizisini al → diziyi çöz: XOR 0x11 |
| `girdi_xor_kontrol` | `STMCTF{girdi_xor_kontrol}` | girdiyi harf harf bul (STMCTF{girdi_xor_kontrol}) |
| `hata_ayiklayici` | `STMCTF{hata_ayiklayici}` | koda gömülü diziyi al → diziyi çöz: XOR 0x21 |
| `java_kontrol.jar` | `STMCTF{java_kontrol}` | girdiyi harf harf bul (STMCTF{java_kontrol}) |
| `javascript_karisik.js` | `STMCTF{javascript_karisik}` | _0x1 dizisindeki yazıları kullanım sırasıyla birleştir  →  Baştan sona ters çevir |
| `ozel_base64` | `STMCTF{ozel_base64}` | girdiyi harf harf bul (STMCTF{ozel_base64}) |
| `parola_strcmp` | `STMCTF{parola_strcmp}` | koda gömülü diziyi al → diziyi çöz: XOR 0x5a |
| `pin_kodu` | `STMCTF{pin_kodu}` | .rodata bölümündeki veriyi al → diziyi çöz: XOR 0x11 |
| `powershell_gizli.ps1` | `STMCTF{powershell_gizli}` | PowerShell -EncodedCommand'ı aç  →  Koddaki yazıları birleştir |
| `python_katmanli.py` | `STMCTF{python_katmanli}` | Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → Base64 → Zlib → sabiti al → diziyi çöz: her bayttan 1 çıkar |
| `python_kontrol.pyc` | `STMCTF{python_kontrol}` | sabiti al → diziyi çöz: XOR (5 + sıra × 1) |
| `tek_tek_harf` | `STMCTF{tek_tek_harf}` | girdiyi harf harf bul (STMCTF{tek_tek_harf}) |
| `toplama_sira` | `STMCTF{toplama_sira}` | .data bölümündeki veriyi al → diziyi çöz: her bayttan 0 + sıra × 3 çıkar |
| `uc_asamali` | `STMCTF{uc_asamali}` | koda gömülü diziyi al → diziyi çöz: XOR 0x44 |
| `upx_paketli.exe` | `STMCTF{upx_paketli}` | UPX paketini aç (upx -d)  →  koda gömülü diziyi al → diziyi çöz: XOR 0x1d |
| `windows_kayit_defteri.exe` | `STMCTF{windows_kayit_defteri}` | koda gömülü diziyi al → diziyi çöz: XOR 0x66 |
| `windows_parola.exe` | `STMCTF{windows_parola}` | koda gömülü diziyi al → diziyi çöz: XOR 0x4d |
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

## İngilizce örnekler (`yabanci/`)

Bunlarda format `flag`. Programın içinde flag yok, bulduğun parola flag'in kendisi.

| Dosya | Program ne diyor? | Flag |
|---|---|---|
| `english_password` | `Access granted` | `flag{r3v3rs1ng_1s_fun}` (parolayı `flag{...}` içine sen yazarsın) |
| `english_license` | `Correct! Submit the key as flag{key}` | `flag{n0_m0re_tr1als}` (araç kendisi yazar, çünkü program kalıbı söylüyor) |
