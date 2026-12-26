# Hazır Scriptler

İç içe açılan (matruşka) arşiv sorularını senin yerine çözen scriptler. Kod bilmen gerekmez.

## Önce bunu çalıştır

```bash
sudo apt install p7zip-full john libimage-exiftool-perl zbar-tools wordlists
python3 00_hepsini_dene.py challenge.zip
```

Bütün yolları sırayla dener: yandaki yazı dosyası, dosya adı, ZIP notu, EXIF, QR kod, Base64/Hex, hash, 4 haneli sayı, kelime listesi.

İlk ZIP'in parolasını soru sana verdiyse sonuna ekle:

```bash
python3 00_hepsini_dene.py challenge.zip parola
```

## Olmazsa soruya uygun olanı seç

| Script | Ne zaman? | Örnek soru |
|---|---|---|
| `01_sifresiz.py` | Parola yok, sadece çok katman var | ZIP → 7z → tar → ZIP → ... |
| `02_ayni_sifre.py` | Hep aynı parola veya elindeki birkaç parola | Parolaları dosyanın içindeki listeye yaz |
| `03_sifre_dosya_adi.py` | Parola dosyanın adı | `8372.zip` dosyasının parolası `8372` |
| `04_sifre_txt_icinde.py` | Parola yandaki yazı dosyasında | `sifre.txt` içinde: `Parola: elma2026` |
| `05_sifre_base64.py` | Yazı kodlanmış | `sifre.txt` içinde: `ZWxtYTIwMjY=` |
| `06_sifre_exif.py` | Parola resmin EXIF bilgisinde | `foto.jpg` → `Comment: elma2026` |
| `07_sifre_qr.py` | Parola QR kodda | `qr.png` |
| `08_sifre_zip_notunda.py` | Parola ZIP'in notunda | `unzip -z challenge.zip` bir yazı gösteriyor |
| `09_sifre_pin.py` | Her katmanda farklı bir sayı | Parola 1-6 haneli |
| `10_sifre_wordlist.py` | Hiç ipucu yok, yaygın kelime | rockyou listesi |
| `11_sifre_hash.py` | Parola hash olarak verilmiş | `sifre.txt` içinde: `5f4dcc3b...` |
| `12_resim_icinde_zip.py` | Resmin içinde ZIP, onun içinde resim | `challenge.jpg` |
| `13_parcalari_birlestir.py` | Çok sayıda ZIP, her birinde bir harf | `1.zip`, `2.zip` ... `50.zip` |
| `14_base64_matruska.py` | Arşiv değil, üst üste kodlanmış yazı | 30 kez Base64 yapılmış metin |

## Nasıl kullanılır?

1. Script'i ve soru dosyasını **aynı klasöre** koy.
2. O klasörde terminal aç, yaz (`challenge.zip` yerine kendi dosyanın adı):

```bash
python3 04_sifre_txt_icinde.py challenge.zip
```

3. Açılan her şey `matruska_cikti` klasörüne, katman numarasıyla konur. Flag'e benzeyen yazılar en altta gösterilir.

Her script tek başına çalışır; yalnızca birini indirmen de yeter.

## Yarıda kalırsa

- `AÇILAMADI` yazan satırdaki dosyaya elle bak. **Yanındaki dosyaları oku**; soru yazarı yöntemi değiştirmiş olabilir.
- Parolayı kendin bulduysan o dosyadan devam et: `python3 00_hepsini_dene.py matruska_cikti/0012/sonraki.zip buldugun_parola`
- Flag bulunamadıysa son klasördeki dosyaya `file` ve `strings` uygula. Resimse → [Stego rehberi](../Stego.md)
- Flag ortadaki bir katmanda da olabilir: `ls -R matruska_cikti`
- Kelime listesi hatası verirse bir kez çalıştır: `sudo gunzip /usr/share/wordlists/rockyou.txt.gz`
- Çok yavaşsa `Ctrl+C` ile durdur, soruya uygun tek script'i çalıştır.

> Yalnızca yarışmanın verdiği dosyalarda kullan. Kuralların hazır script kullanımına izin verdiğinden emin ol.
