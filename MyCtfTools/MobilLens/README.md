# MobilLens 1.2

Android uygulaması (APK) verilen soruları çözer.

- **Flag arar:** kodda, `strings.xml` içinde, ek dosyalarda, resimlerde, `.so` kütüphanelerinde.
- **Uygulamayı sanal olarak açar:** ekranları gezer, düğmelere basar, gizli ekranlara girer, istenen parolayı bulur.
- **Oyunlarda** gereken skoru, canı veya tıklama sayısını kendisi ayarlar.
- **API isteklerini çıkarır:** uygulama sunucuya ne gönderiyor, aynı isteği `curl` ile nasıl atarsın?
- **Uygulama raporu** yazar: paket adı, izinler, sunucu adresleri, API anahtarları.

**Uygulamayı telefonunda veya bilgisayarında çalıştırmaz.** Kendi içindeki sanal makinede taklit eder.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/MobilLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik var mı diye bakmak için: `mobillens check`

## Kullanım

| Elindeki | Yap |
|---|---|
| `.apk` | `mobillens quick challenge.apk stmctf` |
| `.xapk`, `.apks`, `.dex` | Aynı komut |
| Birden çok dosya | Aynı klasöre koy: `mobillens quick klasor stmctf` |
| Yalnızca paket adı, izinler, sürüm lazım | `mobillens identify challenge.apk` |

Bulamazsa `quick` yerine `deep` yaz.

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

## Ekranda ne göreceksin?

| Yazan | Anlamı |
|---|---|
| `[+] FLAG: ...` | Flag bulundu |
| `DOĞRU PAROLA BULUNDU` | Uygulamanın kabul ettiği parola. Soruda "parolayı `flag{...}` içine yaz" deniyorsa cevap budur |
| `API İSTEKLERİ` | Uygulamanın sunucuya attığı istekler ve hazır `curl` komutları |
| `UYGULAMA RAPORU` | Uygulama ne yapıyor, nereye bağlanıyor |
| `OLABİLİR`, `GÖZLE BAK` | Emin olmadığı sonuçlar, gözle kontrol et |

## Uygulama bir sunucuya bağlanıyorsa

Bu sorularda flag uygulamanın içinde değil, **sunucudadır**. MobilLens sunucuya bağlanmaz, yalnızca istekleri çıkarır. Denemesi sende:

1. `mobillens_sonuc/api_istekleri.txt` dosyasını aç. Her istek için adres, başlıklar, gövde ve hazır `curl` komutu yazar.
2. Komutu terminale yapıştır. `<...>` yazan yerleri doldur.
3. Yanıtta flag, token veya yeni bir adres ara. Token geldiyse sonraki isteğe yaz.
4. **Not** ve **Fikir** satırlarını dene: numarayı değiştir, gizli isteği at, `isAdmin` değerini `true` yap.

| Raporda yazan | Anlamı |
|---|---|
| `<parola>`, `<kullanici>` | Kutuya yazdığın değer |
| `<token>`, `<jwt>` | Önceki isteğin yanıtından gelen değer |
| `<MD5(parola)>` | Uygulama parolayı MD5'e çevirip gönderiyor. Nasıl hesaplayacağın altında yazar |
| `<... hesaplanıyor>` | Uygulama bu değeri şifreliyor veya imzalıyor. Yazdığı yöntemi `jadx-gui` ile oku |
| `Yanıt: ... şunları okuyor` | Sunucudan gelecek cevapta hangi alanlar var (`token`, `flag` gibi) |
| `firebaseio.com/....json` | Firebase veritabanı. Adresin sonuna `.json` yazınca tarayıcıda veya `curl` ile okunur |
| `firestore.googleapis.com` | Firebase'in diğer veritabanı. Yanıttaki `fields` bölümünü oku |
| `-k` | Uygulama kendi sertifikasını kullanıyor, `curl` onu kabul etsin diye eklendi |
| `Ne zaman: ... kodda duruyor` | Hiç kullanılmayan, belki de gizli istek. **Önce bunu dene** |

> **⚠️ Yalnızca yarışmanın verdiği adrese istek at.**

Alıştırma: `examples/api_sorusu.apk`. Sunucusu da yanında. Bir terminalde sunucuyu başlat, diğerinde komutları dene (`10.0.2.2` yerine `127.0.0.1` yaz):

```bash
python3 examples/api_sunucu.py
```

Tanıdıkları: `HttpURLConnection`, OkHttp, Retrofit, Volley, Apache HttpClient, Firebase, WebSocket, Socket, WebView, sayfadaki `fetch`, axios, jQuery ve HTML formları.

## Soru flag değil bir bilgi istiyorsa

`mobillens_sonuc/uygulama_raporu.txt` dosyasını aç, şu tablodan bak:

| Soru | Rapordaki bölüm |
|---|---|
| Paket adı, sürüm, imza, hash | UYGULAMA |
| Hangi izinleri istiyor? | İZİNLER |
| Gizli ekranın adı ne? | EKRANLAR |
| Gizli ekranda ne yazıyor, hangi renkler var? | EKRANLARDA GÖRÜNENLER |
| Nereye bağlanıyor? | API İSTEKLERİ |
| Neyi kaydediyor? | UYGULAMANIN YAPTIKLARI |
| API anahtarı, sunucu adresi | ADRESLER VE ANAHTARLAR |
| Hangi fonksiyon ne yapıyor? | ÖNEMLİ FONKSİYONLAR |

> **Rapor flag önermez.** Sorunun istediği bilgiyi bul, yarışmanın istediği biçimde kendin yaz.

## Neleri çözer?

| Durum | Ne yapar? |
|---|---|
| Flag `strings.xml`, Manifest, `assets`, veritabanı veya resimde | Bütün dosyalara bakar, kodlanmışsa çözer |
| Resim numaralı parçalara bölünmüş (`part0.png`, `part1.png`...) | Birleştirir, üzerindeki yazıyı okur |
| Uygulama parola veya PIN soruyor | Doğru parolayı bulur, yazar, çıkan flag'i gösterir |
| Parola AES gibi bir şifreyle karşılaştırılıyor | Uygulamanın kendi anahtarıyla geri çözer |
| Şifre çözme anahtarı parçalanmış, kodda yanlış anahtar duruyor | Parçaları birleştirir, şifreli yazıyı çözer |
| Uygulama bir fonksiyona sahte yazı veriyor (`fakekey`) | Yerine uygulamadaki diğer yazıları dener |
| Flag bir resmin piksellerinden üretiliyor | Resmi okur, hesabı uygulamaya yaptırır |
| Araya sahte flag konmuş (`flag{fake_flag}`) | `OLABİLİR` bölümüne ayırır, asıl flag'i aramayı sürdürür |
| Kontrol `.so` dosyasında (`native`) | x86 veya x86_64 sürümünü sanal işlemcide yürütür |
| Root, emülatör, debugger kontrolü | Sorun çıkarmaz, geçer |
| Açılmayan gizli ekran, hiç çağrılmayan fonksiyon | Açar, çağırır |
| Oyun: "1.000.000 skora ulaş" | Skoru bellekte değiştirir |
| Godot oyunu | Oyunun betiklerini (`.gdc`) okunur koda çevirir |
| React Native, web tabanlı uygulama, Xamarin | İçindeki JavaScript yazılarını ve DLL dosyalarını inceler |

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
| En fazla süre | 3 dakika | 30 dakika |
| Farkı | Çoğu soruya yeter | Bütün resimlere bakar, daha uzun yürütür |

## Neleri yapamaz?

- Yalnızca ARM işlemci için derlenmiş `.so` dosyasını yürütemez. Rapor bunu söyler → [Ghidra](../../Reverse.md#6-ghidra-windows-ve-linux)
- Flutter ve Unity (IL2CPP) uygulamalarının kodunu yürütemez, yalnızca yazılarına bakar. Flutter'da kodu çıkaracak aracı ve komutunu yazar
- Sunucudaki flag'i kendisi alamaz. İstekleri verir, denemesi sende → [Web.md](../../Web.md)
- Adları karıştırılmış (R8, ProGuard) uygulamalarda Retrofit istekleri tanınmayabilir. O zaman yalnızca kodda geçen adresleri ve yolları listeler
- iPhone uygulaması (`.ipa`)

## Denemen için

`examples/` klasöründe denenmiş 19 örnek var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
mobillens quick examples/strings_acik.apk stmctf
mobillens quick examples/sayac_oyunu.apk stmctf
```

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```
