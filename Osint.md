# OSINT (Açık Kaynak Araştırma) — CTF El Rehberi

Sana bir fotoğraf, kullanıcı adı, site veya kısa bir hikâye verilir. Cevabı internette herkese açık bilgilerle bulursun. Bu kategoride en önemli araç **iyi arama yapmaktır**.

> **Sınır:** Yalnızca yarışma için hazırlanmış hesapları araştır. Gerçek kişilere mesaj atma, hesaplara girmeye çalışma, bulduğun kişisel bilgileri paylaşma.

## Elinde ne var?

| Elindeki | Git |
|---|---|
| Fotoğraf: "Burası neresi?" | [1](#1-fotoğraf-burası-neresi) |
| Kullanıcı adı | [2](#2-kullanıcı-adı) |
| Site veya alan adı | [3](#3-site-veya-alan-adı) |
| Silinmiş veya değişmiş sayfa | [4](#4-silinmiş-sayfa) |
| Uçak, gemi, Wi-Fi, plaka, koordinat | [5](#5-özel-ipuçları) |
| Yalnızca bir cümle veya isim | [6](#6-google-ile-arama) |

### Her soruda: ilk 2 dakika

- [ ] **Soru metnindeki her isim, tarih ve sayıyı** tırnak içinde Google'da arat → [6](#6-google-ile-arama)
- [ ] **Dosya verildiyse** `exiftool challenge.jpg` yaz: konum, tarih, yazar adı çıkabilir.
- [ ] **Cevap nasıl yazılacak?** Yer adı mı, koordinat mı, tarih mi? Formatı şimdiden oku.

### Ne görüyorsun?

| Gördüğün | Yap |
|---|---|
| Fotoğrafta tabela, dükkân adı | Adı ve telefon kodunu Google Haritalar'da arat → [1](#1-fotoğraf-burası-neresi) |
| Bina, heykel, manzara; yazı yok | Yalnızca o parçayı kırp, görselle ara → [1](#1-fotoğraf-burası-neresi) |
| Uçak, gemi, plaka, Wi-Fi adı | [5](#5-özel-ipuçları) |
| `exiftool` içinde bir isim | Kullanıcı adı olabilir → [2](#2-kullanıcı-adı) |
| Hesap bulundu ama içi boş | Aynı adı diğer sitelerde ara, eski haline bak → [2](#2-kullanıcı-adı), [4](#4-silinmiş-sayfa) |
| "Bu sayfa bulunamadı", "artık yok" | [4](#4-silinmiş-sayfa) |
| GitHub hesabı | Eski kayıtlara (`Commits`) bak → [2](#2-kullanıcı-adı) |
| Alan adı var, site boş | DNS `TXT` kaydı → [3](#3-site-veya-alan-adı) |

## 1. Fotoğraf: "Burası neresi?"

**1. Gizli bilgiye bak.** Fotoğrafın konumu içinde yazıyor olabilir:

```bash
sudo apt install libimage-exiftool-perl
exiftool challenge.jpg | grep -iE 'gps|date|comment|author|artist|model|software'
```

Google Haritalar'a doğrudan yapıştırılacak biçimde konum:

```bash
exiftool -n -p '$GPSLatitude, $GPSLongitude' challenge.jpg
```

**2. Görselle ara.** Hepsini dene, sonuçları farklıdır:

| Site | Ne zaman iyi? |
|---|---|
| [Google Lens](https://lens.google.com/) | Bina, tabela, ürün, manzara |
| [Yandex Görseller](https://yandex.com/images/) | Bina, sokak |
| [Bing Görsel Arama](https://www.bing.com/visualsearch) | Genel |
| [TinEye](https://tineye.com/) | Aynı fotoğrafın internetteki ilk hali |

Fotoğrafın tamamı sonuç vermezse **yalnızca tabelayı, binayı veya heykeli kırpıp** tekrar ara.

**3. Fotoğraftaki ipuçlarını oku:**

- Tabela dili, dükkân adı, telefon kodu (`0212` İstanbul Avrupa)
- Plaka, trafik işaretleri, trafiğin akış yönü
- Bayrak, cami/kilise, dağ, köprü, otobüs hattı numarası
- Gölgenin yönü ve uzunluğu → saat için [SunCalc](https://www.suncalc.org/)

**4. Doğrula.** Bulduğun yeri [Google Haritalar](https://maps.google.com/) Sokak Görünümü'nde aç ve fotoğrafla karşılaştır.

## 2. Kullanıcı adı

```bash
sudo apt install sherlock
sherlock --print-found kullaniciadi
```

Sherlock adı yüzlerce sitede arar. Yanlış sonuç da verebilir; bulduğun adresleri tek tek aç.

**Elle bak:**

- Google: `"kullaniciadi"` (tırnakla)
- Instagram, X, GitHub, Reddit, Telegram (`t.me/kullaniciadi`), YouTube, LinkedIn, Steam, Spotify
- Biyografi, ilk gönderiler, yorumlar, etiketlenen kişiler, profil fotoğrafı

**GitHub hesabı bulduysan:** Depolardaki `Commits` geçmişine bak; silinen satırlar kırmızı görünür. `Gists` sekmesini de aç. Bir kaydın adresinin sonuna `.patch` yazarsan yazarın e-posta adresi görünebilir.

## 3. Site veya alan adı

```bash
sudo apt install whois dnsutils
whois challenge.site
dig challenge.site ANY +noall +answer
dig challenge.site TXT +short
```

Flag çoğu zaman **TXT** kaydındadır.

| Aradığın | Nerede? |
|---|---|
| Alt alan adları (`gizli.challenge.site`) | [crt.sh](https://crt.sh/) → alan adını yaz |
| Sitenin eski hali | [4](#4-silinmiş-sayfa) |
| Gizli sayfalar | `/robots.txt`, `/sitemap.xml` |
| Google'ın gördüğü sayfalar | `site:challenge.site` |
| Alan adının sahibi, kayıt tarihi | `whois` |

## 4. Silinmiş sayfa

1. [Wayback Machine](https://web.archive.org/) → adresi yapıştır → takvimden eski bir tarih seç.
2. [archive.ph](https://archive.ph/) → aynı adresi ara.
3. Silinmiş sosyal medya gönderisi için gönderinin tam adresini Wayback Machine'e yapıştır.

## 5. Özel ipuçları

| Gördüğün | Nerede ara? |
|---|---|
| `41.0082, 28.9784` (koordinat) | Google Haritalar'a yapıştır |
| `41°00'29"N 28°58'42"E` | Google Haritalar'a yapıştır |
| `8GHC2X5H+79` | Plus Code: Google Haritalar |
| `///kelime.kelime.kelime` | [what3words](https://what3words.com/) |
| Uçuş numarası, uçak kuyruk kodu (`TC-...`) | [Flightradar24](https://www.flightradar24.com/) |
| Gemi adı veya IMO numarası | [MarineTraffic](https://www.marinetraffic.com/) |
| Wi-Fi adı (SSID) veya MAC adresi | [WiGLE](https://wigle.net/) (üyelik ister) |
| E-posta adresi | Google'da tırnakla ara, `@` öncesini kullanıcı adı olarak dene |
| Telefon kodu, posta kodu | Google: `+44 area code 161` |
| Bitcoin adresi | [Blockchain Explorer](https://www.blockchain.com/explorer) |
| Barkod, ISBN | Numarayı Google'da ara |
| Hava durumu, eski tarih | Google: `weather history istanbul 12 may 2024` |

## 6. Google ile arama

| Yaz | Ne yapar? | Örnek |
|---|---|---|
| `"..."` | Aynen bu ifade | `"siber kartal 2026"` |
| `site:` | Yalnızca bu sitede | `site:github.com kullaniciadi` |
| `filetype:` | Dosya türü | `filetype:pdf "yarisma sonuclari"` |
| `intitle:` | Başlıkta geçen | `intitle:"index of" backup` |
| `inurl:` | Adreste geçen | `inurl:kullaniciadi` |
| `-kelime` | Bunu çıkar | `kartal -futbol` |
| `before:` / `after:` | Tarih aralığı | `after:2024-01-01 before:2024-06-01` |

- Aynı şeyi **Türkçe ve İngilizce** ara.
- Google'da çıkmazsa Bing, Yandex ve DuckDuckGo dene.
- Yabancı dildeki tabelayı Google Çeviri kamerasıyla oku.

## Cevabı yazmadan önce

- [ ] Cevabı iki ayrı kaynaktan doğruladım.
- [ ] Soru ne istiyor: yer adı mı, koordinat mı, tarih mi? Formatı kontrol ettim.
- [ ] Türkçe karakter, büyük/küçük harf, boşluk yerine `_` kuralına baktım.

## Takıldım

- [ ] Soru metnindeki **her** isim, tarih ve sayıyı ayrı ayrı arattım.
- [ ] Fotoğrafı kırparak tekrar aradım.
- [ ] Hesabın takip ettiklerine ve eski gönderilerine baktım.
- [ ] Bulduğum sitenin kaynak koduna (`Ctrl+U`) ve eski haline baktım.
- [ ] Fotoğrafa bir de [Stego rehberi](Stego.md) ile baktım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
