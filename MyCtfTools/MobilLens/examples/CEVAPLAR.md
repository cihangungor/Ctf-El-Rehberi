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
| Bilgileri hangi adrese ve porta gönderiyor? | `toplama.example`, port `8443` | API İSTEKLERİ |
| Hangi token'ı kaydediyor? | `Kd9-anahtar-77` | UYGULAMANIN YAPTIKLARI |
| Google API anahtarı nedir? | `AIzaSyA1234567890abcdefghijklmnopqrstuv` | ADRESLER VE ANAHTARLAR |
| SMS'leri okumak için hangi izni istiyor? | `android.permission.READ_SMS` | İZİNLER |

## API sorusu

`api_sorusu.apk` flag'i sunucudan alıyor. Önce sunucuyu başlat: `python3 examples/api_sunucu.py`. Sonra `mobillens_sonuc/api_istekleri.txt` dosyasındaki komutları dene.

<details><summary>Çözümü göster</summary>

1. `strings.xml` içinde hazır bir kullanıcı var: `misafir` / `misafir123`. Giriş isteğini at, `token` değerini al:

```bash
curl -i 'http://127.0.0.1:5000/api/giris' -H 'X-Uygulama-Anahtari: kedi-mobil-2026' -H 'Content-Type: application/json' -d '{"kullanici":"misafir","parola":"misafir123"}'
```

2. Uygulama yalnızca 7 numaralı notu istiyor. Raporun **Fikir** satırındaki gibi numarayı değiştir. 1 numara yöneticinin notudur:

```bash
curl -i 'http://127.0.0.1:5000/api/notlar/1' -H 'Authorization: Bearer misafir-7f3a91'
```

Flag: `STMCTF{api_sorusu}`. Bu açığın adı **IDOR**: sunucu, notun sana ait olup olmadığını kontrol etmiyor.

</details>

`bilgi_sorusu.apk` zararsızdır, adresi gerçek değildir. Örnek için yazıldı.
