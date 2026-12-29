# MobilLens 1.0

Android uygulaması (APK) verilen soruları çözer.

- **Flag arar:** kodda, `strings.xml` içinde, ek dosyalarda, resimlerde, `.so` kütüphanelerinde.
- **Uygulamayı sanal olarak açar:** ekranları gezer, düğmelere basar, gizli ekranlara girer, istenen parolayı bulur.
- **Oyunlarda** gereken skoru, canı veya tıklama sayısını kendisi ayarlar.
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
| `UYGULAMA RAPORU` | Uygulama ne yapıyor, nereye bağlanıyor |
| `OLABİLİR`, `GÖZLE BAK` | Emin olmadığı sonuçlar, gözle kontrol et |

## Soru flag değil bir bilgi istiyorsa

`mobillens_sonuc/uygulama_raporu.txt` dosyasını aç, şu tablodan bak:

| Soru | Rapordaki bölüm |
|---|---|
| Paket adı, sürüm, imza, hash | UYGULAMA |
| Hangi izinleri istiyor? | İZİNLER |
| Gizli ekranın adı ne? | EKRANLAR |
| Nereye bağlanıyor, neyi kaydediyor? | UYGULAMANIN YAPTIKLARI |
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
| Kontrol `.so` dosyasında (`native`) | x86 veya x86_64 sürümünü sanal işlemcide yürütür |
| Root, emülatör, debugger kontrolü | Sorun çıkarmaz, geçer |
| Açılmayan gizli ekran, hiç çağrılmayan fonksiyon | Açar, çağırır |
| Oyun: "1.000.000 skora ulaş" | Skoru bellekte değiştirir |
| React Native, web tabanlı uygulama, Xamarin | İçindeki JavaScript yazılarını ve DLL dosyalarını inceler |

## quick mi, deep mi?

| | quick | deep |
|---|---|---|
| En fazla süre | 3 dakika | 30 dakika |
| Farkı | Çoğu soruya yeter | Bütün resimlere bakar, daha uzun yürütür |

## Neleri yapamaz?

- Yalnızca ARM işlemci için derlenmiş `.so` dosyasını yürütemez. Rapor bunu söyler → [Ghidra](../../Reverse.md#6-ghidra-windows-ve-linux)
- Flutter ve Unity (IL2CPP) uygulamalarının kodunu yürütemez, yalnızca yazılarına bakar
- Flag'i internetteki sunucudan alan uygulama. Rapordaki adresi al → [Web.md](../../Web.md)
- iPhone uygulaması (`.ipa`)

## Bulamadıysa

1. `mobillens_sonuc/uygulama_raporu.txt` dosyasını oku.
2. Kaynak kodunu aç: `jadx-gui challenge.apk`
3. [Mobil.md](../../Mobil.md) rehberindeki adımları izle.

## Denemen için

`examples/` klasöründe denenmiş 13 örnek var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
mobillens quick examples/strings_acik.apk stmctf
mobillens quick examples/sayac_oyunu.apk stmctf
```

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```
