# Mobil (Android) — CTF El Rehberi

Sana `.apk` dosyası verilir. Kolay soruların çoğu uygulamayı hiç çalıştırmadan, yalnızca kodunu okuyarak çözülür.

> Örnek dosya adı `challenge.apk`. Çalıştırman gerekirse kendi telefonunda değil, emülatörde aç.

## Elinde ne var?

| Elindeki | Git |
|---|---|
| `.apk` | Aşağıdaki ilk 2 dakika |
| `.xapk`, `.apks` | ZIP'tir: `7z x challenge.xapk -oicerik`. İçinden çıkan en büyük `.apk` ile devam et |
| `.ipa` (iPhone) | ZIP'tir: `7z x challenge.ipa -oicerik`, sonra `grep -raiE 'yarismaformati{\|flag{' icerik` |
| Klasörler veya `.tar`: `data/data/...` | [7. Telefon imajı](#7-telefon-imajı-verildiyse) |
| APK ve sunucu adresi | [8. API](#8-uygulama-sunucuya-bağlanıyorsa-api) |

### Her soruda: ilk 2 dakika

- [ ] **MobilLens'e ver:** `mobillens quick challenge.apk yarismaformati` ([MobilLens](MyCtfTools/MobilLens/README.md))
- [ ] **Soru bilgi mi istiyor?** (paket adı, izin, sunucu adresi, API anahtarı) `mobillens_sonuc/uygulama_raporu.txt` dosyasını oku.
- [ ] **JADX ile aç, `flag` ara** → [1](#1-jadx-ile-aç), sonra [dört yere bak](#2-dört-yere-bak)

### Uygulamayı açınca ne görüyorsun?

Emülatörde aç → [5](#5-emülatörde-çalıştır)

| Gördüğün | Yap |
|---|---|
| Parola kutusu, internetsiz çalışıyor | Doğru parola kodun içindedir → [3](#3-ne-görüyorsun) |
| Giriş ekranı, "sunucuya bağlanılamadı" | Flag sunucudadır → [8](#8-uygulama-sunucuya-bağlanıyorsa-api) |
| Boş ekran veya yalnızca "Merhaba" | Gizli ekran olabilir: Manifest'te `exported="true"` → [5](#5-emülatörde-çalıştır) |
| "Root tespit edildi", "emülatörde çalışmaz" | Kontrolü ters çevir → [6](#6-kodu-değiştir-patch) |
| Düğmeye çok kez basmanı istiyor | Sayıyı kodda bul, değiştir → [6](#6-kodu-değiştir-patch) |
| Hiç açılmıyor | Açman gerekmez, kodu oku → [1](#1-jadx-ile-aç) |

Kodu açtın ama ne yaptığını anlamadın mı? → [3. Kodda ne görüyorsun?](#3-ne-görüyorsun)

## 1. JADX ile aç

JADX, uygulamayı okunabilir Java koduna çevirir.

**Kurulum:** Kali'de aşağıdaki komut. Windows'ta [JADX sayfasından](https://github.com/skylot/jadx/releases) adında `gui` ve `with-jre` geçen ZIP'i indir.

```bash
sudo apt install jadx
jadx-gui challenge.apk
```

**Hemen ara:** `Ctrl+Shift+F` ile metin aramasını aç, `Resource` kutusunu da işaretle, sırayla yaz:

```text
yarismaformati{   flag   pass   parola   sifre   key   secret   token   admin   http   firebase
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

**Terminalden:** Hepsini klasöre çıkarıp tek seferde ara.

```bash
jadx -d kod challenge.apk
grep -rniE 'yarismaformati{|flag{|passw|parola|sifre|secret|api_?key|firebase' kod/resources/res/values kod/sources | grep -vE 'sources/(android|androidx|com/google|kotlin)' | head -50
```

**Kurulum yapamıyorsan:** [decompiler.com](https://www.decompiler.com/) sitesine APK'yı yükle, kodu tarayıcıda oku (kurallar izin veriyorsa).

## 2. Dört yere bak

| Yer (JADX sol panel) | Ne arıyorsun? |
|---|---|
| `Resources > AndroidManifest.xml` | `package` adı, ilk açılan ekran (`MainActivity`), `exported="true"` olan ekranlar, `debuggable` |
| `Resources > resources.arsc > res > values > strings.xml` | Düz yazı flag, parola, adres |
| `Source code > paket adı > MainActivity` | Parola kontrolü: `equals("...")` |
| `Resources > assets` ve `res/raw` | Ek dosyalar: resim, veritabanı, metin |

`android`, `androidx`, `com.google`, `kotlin` klasörlerini **atla**; onlar hazır kütüphanedir. Yalnızca uygulamanın kendi paketine bak.

Ek dosyaları çıkarmak için:

```bash
7z x challenge.apk -oicerik
ls -R icerik/assets icerik/res/raw
```

## 3. Ne görüyorsun?

| Kodda gördüğün | Yap |
|---|---|
| `equals("elma2026")` | Doğru parola tırnak içinde |
| `getString(R.string.gizli)` | `strings.xml` içinde `gizli` satırına bak |
| `Base64.decode("...")` | Metni CyberChef `From Base64` ile çöz |
| `^ 5` veya `^ key` | XOR → [Crypto rehberi, XOR](Crypto.md#4-xor) |
| `Cipher.getInstance("AES...")` | `SecretKeySpec` satırındaki anahtarı al → [Crypto rehberi, AES](Crypto.md#7-aes) |
| `MessageDigest.getInstance("MD5")` | Karşılaştırılan hash'i [CrackStation](https://crackstation.net/)'da arat |
| `System.loadLibrary("native-lib")` ve `native` | Kontrol başka dosyada → [4](#4-native-kütüphane-so) |
| `https://....firebaseio.com` | Adresin sonuna `/.json` ekleyip tarayıcıda aç (yarışmanın adresiyse) |
| `http://...`, `Retrofit`, `OkHttpClient`, `@GET`, `@POST` | Flag sunucuda olabilir → [8](#8-uygulama-sunucuya-bağlanıyorsa-api) |
| `SharedPreferences`, `openOrCreateDatabase` | Flag çalışırken kaydediliyor olabilir → [5](#5-emülatörde-çalıştır) |
| Hiç kullanılmayan `getFlag()`, `decrypt()` | İçini oku, yaptığı işlemi CyberChef'te tekrarla |
| `a.a.b()` gibi anlamsız adlar | Kod karıştırılmış; adları boş ver, tırnak içindeki yazılara bak |
| `index.android.bundle` (assets) | React Native: dosyayı aç, `flag` ara |
| `assets/www` | Web tabanlı uygulama: HTML ve JS dosyalarını oku |
| `libflutter.so`, `libapp.so` | Flutter: JADX kodu göstermez. `strings libapp.so` çıktısında `flag` ara. Kod için [blutter](https://github.com/worawit/blutter), trafiği görmek için [reFlutter](https://github.com/Impact-I/reFlutter) |
| `libgodot_android.so`, `.gdc` dosyaları | Godot oyunu: `mobillens quick oyun.apk stmctf` betikleri okunur koda çevirir |
| `assemblies` klasörü, `.dll` dosyaları | Xamarin / Unity: DLL'i dnSpy ile aç → [Reverse rehberi](Reverse.md#41-net-programı--dnspy) |

## 4. Native kütüphane (.so)

```bash
7z x challenge.apk -oicerik
ls icerik/lib/*
strings icerik/lib/x86_64/lib*.so | grep -iE 'yarismaformati{|flag{|pass|key'
```

Çıkmadıysa `.so` dosyasını **Ghidra** ile aç, fonksiyon listesinde `Java_` ile başlayanı bul. Adımlar: [Reverse rehberi, Ghidra](Reverse.md#6-ghidra-windows-ve-linux).

## 5. Emülatörde çalıştır

[Android Studio](https://developer.android.com/studio) emülatörünü veya Genymotion'ı yarışmadan önce kur. APK'yı açık emülatörün üzerine sürükle ya da:

```bash
sudo apt install adb
adb install challenge.apk
```

**Uygulamanın yazdığı mesajları gör** (flag bazen buraya yazılır):

```bash
adb logcat | grep -iE 'yarismaformati{|flag{'
```

**Gizli ekranı aç:** Manifest'te `exported="true"` olan ekranın adını yaz:

```bash
adb shell am start -n com.ornek.uygulama/.GizliActivity
```

**Kaydedilen dosyalara bak** (emülatörde, Google Play'siz sürüm):

```bash
adb root
adb shell ls -R /data/data/com.ornek.uygulama
adb pull /data/data/com.ornek.uygulama kayitlar
```

`shared_prefs` içindeki XML'leri ve `databases` içindeki veritabanlarını oku → [Forensics rehberi, Veritabanı](Forensics.md#6-veritabanı-ve-tarayıcı-geçmişi).

`com.ornek.uygulama` yerine Manifest'teki `package` adını yaz.

## 6. Kodu değiştir (patch)

Parola kontrolünü ters çevirmek istersen:

```bash
sudo apt install apktool
apktool d challenge.apk -o duzenle
grep -rn 'if-eqz\|if-nez' duzenle/smali*/com/ornek | head
```

1. İlgili `.smali` dosyasını aç. `if-eqz` ile `if-nez` birbirinin tersidir; değiştir ve kaydet.
2. Paketle: `apktool b duzenle -o yeni.apk`
3. İmzala: [uber-apk-signer](https://github.com/patrickfav/uber-apk-signer/releases) indir, `java -jar uber-apk-signer.jar -a yeni.apk`
4. Eskisini kaldırıp çıkan APK'yı emülatöre kur.

## 7. Telefon imajı verildiyse

APK değil de klasörler veya `.tar` verildiyse:

| Konum | İçerik |
|---|---|
| `data/data/com.android.providers.telephony/databases/mmssms.db` | SMS |
| `data/data/com.android.providers.contacts/databases/contacts2.db` | Rehber |
| `data/data/com.whatsapp/databases/msgstore.db` | WhatsApp |
| `data/data/com.android.chrome/app_chrome/Default/History` | Tarayıcı geçmişi |
| `data/media/0/DCIM`, `Download`, `Pictures` | Fotoğraflar, indirilenler |

```bash
find . -name '*.db' -o -name '*.xml' | head -100
grep -raliE 'yarismaformati{|flag{' .
```

Veritabanlarını [Forensics rehberindeki](Forensics.md#6-veritabanı-ve-tarayıcı-geçmişi) gibi aç.

## 8. Uygulama sunucuya bağlanıyorsa (API)

Flag uygulamanın içinde değil sunucudadır. Uygulamanın attığı isteği sen `curl` ile atarsın, sonra değiştirip denersin.

**1. İstekleri çıkar.** MobilLens hazır komutlarla yazar:

```bash
mobillens quick challenge.apk stmctf
less mobillens_sonuc/api_istekleri.txt
```

**2. Komutları sırayla dene.** Örnek giriş isteği:

```bash
curl -i 'http://ADRES/api/login' -H 'Content-Type: application/json' -d '{"user":"deneme","pass":"1234"}'
```

| Parça | Anlamı |
|---|---|
| `-i` | Yanıtın başlıklarını da göster |
| `-H 'Ad: değer'` | Başlık ekle (token, API anahtarı) |
| `-d '...'` | Veri gönder. Bunu yazınca istek kendiliğinden POST olur |
| `-X PUT` | İstek yöntemini değiştir |
| `-L`, `-k` | Yönlendirmeyi izle, sertifika hatasını yok say |

**3. Şunları dene:**

| Gördüğün | Dene |
|---|---|
| `/users/7`, `?id=7` | Numarayı değiştir: 1, 2, 3... Başkasının kaydı gelebilir |
| Yanıtta `token` | Sonraki isteğe ekle: `-H 'Authorization: Bearer TOKEN'` |
| `eyJ...` ile başlayan token | JWT → [Web.md](Web.md#15-jwt-ve-çerezler) |
| Uygulamanın hiç kullanmadığı `/admin`, `/flag`, `/debug` | Önce onu dene |
| `"isAdmin": false`, `"role": "user"` | `true`, `"admin"` yapıp gönder |
| `strings.xml` içinde kullanıcı adı, parola, anahtar | Giriş isteğinde kullan |
| `https://...firebaseio.com` | Bütün veritabanını iste: `curl -s 'https://ADRES/.json'` |
| `firestore.googleapis.com` | Raporun verdiği komutu çalıştır, yanıttaki `fields` bölümünü oku |
| `10.0.2.2` | Emülatörde "bilgisayarın kendisi" demek. Yerine yarışmanın verdiği adresi yaz |

> **⚠️ Yalnızca yarışmanın verdiği adrese istek at.**

**MobilLens isteği bulamadıysa:** jadx'te `http`, `@GET`, `@POST`, `baseUrl`, `Request.Builder` ara. Ya da uygulamayı emülatörde aç, trafiğini Burp Suite ile izle.

## Takıldım

- [ ] MobilLens denedim, `uygulama_raporu.txt` dosyasını okudum.
- [ ] `strings.xml` ve `AndroidManifest.xml` dosyalarını baştan sona okudum.
- [ ] `assets` ve `res/raw` içindeki her dosyaya `file` uyguladım.
- [ ] Flag parçalara bölünmüş olabilir: kod, `strings.xml` ve `.so` dosyasına ayrı ayrı baktım.
- [ ] Garip metinleri CyberChef `Magic` ile denedim.
- [ ] Uygulamadaki resimlere [Stego rehberi](Stego.md) ile baktım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
