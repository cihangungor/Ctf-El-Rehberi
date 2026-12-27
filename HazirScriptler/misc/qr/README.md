# QR Kod Scriptleri

## Kurulum

Kali'de (önerilen):

```bash
sudo apt install python3-opencv python3-pyzbar poppler-utils
```

`apt` bulamazsa pip ile:

```bash
sudo apt install libzbar0 poppler-utils
pip install opencv-python pyzbar --break-system-packages
```

| Kütüphane | Ne için? |
|---|---|
| `opencv` | Resmi açar, QR'ların yerini bulur |
| `pyzbar` | QR kodu okur |
| `poppler-utils` | PDF sayfalarını resme çevirir (yalnızca PDF'te gerekir) |

## Hangisi?

| Durum | Komut |
|---|---|
| Bir PDF, resim veya klasörde yüzlerce, binlerce QR | `python3 01_cok_qr.py challenge.pdf stmctf` |
| QR çok küçük, soluk, renkli veya renkleri ters | `python3 01_cok_qr.py challenge.png stmctf` |
| GIF veya videonun her karesinde ayrı QR | `python3 01_cok_qr.py challenge.gif stmctf` |
| QR'ın köşelerindeki büyük kareler yok | `python3 02_kose_tamamla.py challenge.png` |
| QR, 0 ve 1, `#`, `█` veya koordinat olarak yazılmış | `python3 03_yazidan_qr.py challenge.txt` |

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Bilmiyorsan hiç yazma.

## 01_cok_qr.py çıktısını okuma

| Yazan | Anlamı |
|---|---|
| `FLAG OLABİLİR` | Tek bir QR'ın içinde flag var. Çok sayıda çıkarsa çoğu sahtedir, farklı olan en üstte gösterilir |
| `PARÇALAR BİRLEŞTİ` | Flag birden çok QR'a dağılmıştı, birleştirildi |
| `Diğerlerine benzemeyenler` | Uzunluğu veya yazısı farklı olan QR'lar. **Flag çıkmadıysa önce bunlara bak** |
| `okunamadı` | Resimleri `qr_sonuc/okunamayan` klasöründe. Telefonla okut |

Bütün içerikler `qr_sonuc/hepsi.csv` dosyasında, sayfa, satır ve sütun numarasıyla durur.

## Flag çıkmadıysa

- `hepsi.txt` dosyasını aç, gözünle tara. Kendi kelimenle ara: `grep -i 'kelime' qr_sonuc/hepsi.txt`
- Sayfa yan veya baş aşağı duruyorsa sıra karışır. Önce döndür: `convert challenge.png -rotate 90 duz.png`
- Parçaların sırası başka bir ipucunda olabilir (sayfa numarası, dosya adı, renk).
- Flag formatını yanlış yazmış olabilirsin, formatsız dene: `python3 01_cok_qr.py challenge.pdf`
- QR'larda link varsa açmadan önce oku, yalnızca yarışmanın adresiyse aç.
