# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `aes_asset.apk` | `STMCTF{aes_asset}` | programı sanal işlemcide yürüt |
| `db_assets.apk` | `STMCTF{db_assets}` | APK içindeki assets/veriler.db  →  Base64 |
| `gizli_ekran.apk` | `STMCTF{gizli_ekran}` | karşılaştırılan parolayı öğren (kedi42), programa yaz |
| `godot_oyunu.apk` | `stmctf{eeafbf4d9b3957b139da7b7f2e7f2d4a}` | APK içindeki assets/scripts/odul.gdc  →  Godot betiğini (.gdc) koda çevir  →  Addaki alt çizgilerin yerine { ve } koy |
| `jni_kayitli.apk` | `STMCTF{jni_kayitli}` | girdiyi harf harf bul (STMCTF{jni_kayitli}) |
| `native_strcmp.apk` | `STMCTF{native_strcmp}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{native_strcmp}) |
| `parcali_anahtar.apk` | `STMCTF{parcali_anahtar}` | com.kedi.kasa.Kasa sınıfındaki 8 fonksiyonun döndürdüğü parçaları birleştir, anahtar 4b6564694d616d617369323032362121 (Hex), bu anahtarla 'RNImH6P/gnv6Mi4KJ568PiVqyPePfoBGvd5JwQfckDU=' yazısını çöz (Base64 → AES-ECB) |
| `parola_equals.apk` | `STMCTF{parola_equals}` | sayı dizisini al → diziyi çöz: 32 bitlik sayılar, XOR 0x2b |
| `piksel_okuma.apk` | `STMCTF{piksel_okuma}` | programı sanal işlemcide yürüt |
| `pin_ayar.apk` | `STMCTF{pin_ayar}` | com.kedi.h.MainActivity.flag fonksiyonunu doğrudan yürüt |
| `pin_md5.apk` | `STMCTF{pin_md5}` | değişkenin değerini değiştir (Cheat Engine gibi): com.kedi.pin.MainActivity.tikla içinde (76. bayt) 0 ile karşılaştırılan değişken → 1, programın yazdığı  →  XOR (anahtar 0x66440e4b) |
| `react_native.apk` | `STMCTF{react_native}` | APK içindeki assets/index.android.bundle  →  Koddaki yazı  →  Hex |
| `sayac_oyunu.apk` | `STMCTF{sayac_oyunu}` | değişkenin değerini değiştir (Cheat Engine gibi): com.oyun.tikla.MainActivity.tikla içinde (44. bayt) 1000000 ile karşılaştırılan değişken → 1000000 |
| `strings_acik.apk` | `STMCTF{strings_acik}` | strings.xml  →  Base64 |
| `tea_dalvik_uygul.apk` | `STMCTF{tea_dalvik_uygul}` | denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz (STMCTF{tea_dalvik_uygul}) |
| `yanlis_yazi.apk` | `STMCTF{yanlis_yazi}` | com.kedi.anahtar.MainActivity.ac fonksiyonuna 'buraya_dogru_anahtar' yerine uygulamadaki 'sut_kabi_mutfakta' yazısını ver, uygulamayı baştan yürüt |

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

## Firebase sorusu

`firebase_sorusu.apk` flag içermez, adresi gerçek değildir. İki isteği `api_istekleri.txt` dosyasında bul:

| İstek | Ne yapıyor? |
|---|---|
| `GET .../ayarlar/duyuru.json` | Duyuruyu okuyor |
| `PUT .../skorlar/kedi.json` | Skoru yazıyor |

Gerçek bir soruda ilk deneyeceğin: `curl -s 'https://ADRES/.json'`

`bilgi_sorusu.apk` zararsızdır, adresi gerçek değildir. Örnek için yazıldı.
