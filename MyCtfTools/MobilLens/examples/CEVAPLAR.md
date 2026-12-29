# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `aes_asset.apk` | `STMCTF{aes_asset}` | programı sanal işlemcide yürüt |
| `db_assets.apk` | `STMCTF{db_assets}` | APK içindeki assets/veriler.db  →  Base64 |
| `gizli_ekran.apk` | `STMCTF{gizli_ekran}` | karşılaştırılan parolayı öğren (kedi42), programa yaz |
| `jni_kayitli.apk` | `STMCTF{jni_kayitli}` | girdiyi harf harf bul (STMCTF{jni_kayitli}) |
| `native_strcmp.apk` | `STMCTF{native_strcmp}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{native_strcmp}) |
| `parola_equals.apk` | `STMCTF{parola_equals}` | sayı dizisini al → diziyi çöz: 32 bitlik sayılar, XOR 0x2b |
| `pin_ayar.apk` | `STMCTF{pin_ayar}` | com.kedi.h.MainActivity.flag fonksiyonunu doğrudan yürüt |
| `pin_md5.apk` | `STMCTF{pin_md5}` | değişkenin değerini değiştir (Cheat Engine gibi): com.kedi.pin.MainActivity.tikla içinde (76. bayt) 0 ile karşılaştırılan değişken → 1, programın yazdığı  →  XOR (anahtar 0x66440e4b) |
| `react_native.apk` | `STMCTF{react_native}` | APK içindeki assets/index.android.bundle  →  Koddaki yazı  →  Hex |
| `sayac_oyunu.apk` | `STMCTF{sayac_oyunu}` | değişkenin değerini değiştir (Cheat Engine gibi): com.oyun.tikla.MainActivity.tikla içinde (44. bayt) 1000000 ile karşılaştırılan değişken → 1000000 |
| `strings_acik.apk` | `STMCTF{strings_acik}` | strings.xml  →  Base64 |
| `tea_dalvik_uygul.apk` | `STMCTF{tea_dalvik_uygul}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{tea_dalvik_uygul}) |

## Bilgi sorusu

`bilgi_sorusu.apk` dosyasında flag yok. `mobillens_sonuc/uygulama_raporu.txt` raporunu okuyarak cevapla, sonra buraya bak.

| Soru | Cevap | Rapordaki bölüm |
|---|---|---|
| Uygulamanın paket adı nedir? | `com.casus.uygulama` | UYGULAMA |
| Bilgileri hangi adrese ve porta gönderiyor? | `toplama.example`, port `8443` | UYGULAMANIN YAPTIKLARI |
| Hangi token'ı kaydediyor? | `Kd9-anahtar-77` | UYGULAMANIN YAPTIKLARI |
| Google API anahtarı nedir? | `AIzaSyA1234567890abcdefghijklmnopqrstuv` | ADRESLER VE ANAHTARLAR |
| SMS'leri okumak için hangi izni istiyor? | `android.permission.READ_SMS` | İZİNLER |

Bu uygulama zararsızdır, adresi gerçek değildir. Örnek için yazıldı.
