# Video Scripti

Videoda veya GIF'te tek bir karede görünüp kaybolan resim, yazı veya QR kodu bulur.

## Kurulum

Kali'de (önerilen):

```bash
sudo apt install ffmpeg tesseract-ocr python3-opencv python3-pyzbar
```

`apt` kütüphaneleri bulamazsa pip ile:

```bash
sudo apt install ffmpeg tesseract-ocr libzbar0
pip install opencv-python pyzbar --break-system-packages
```

## Çalıştır

```bash
python3 01_video_tara.py challenge.mp4 stmctf
```

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Bilmiyorsan hiç yazma.

Uzun sürebilir: 2 dakikalık video yaklaşık 3 dakika. Beklerken başka soruya bak.

## Çıkan dosyalar

Hepsi `video_sonuc` klasöründe. Flag ekrana yazılmadıysa sırayla aç:

| Dosya | İçinde ne var? |
|---|---|
| `supheli_kareler.png` | **Önce bunu aç.** Bir an görünüp kaybolan kareler, yan yana |
| `supheli_farklar.png` | Aynı kareler, yalnızca sonradan eklenen şey görünür. Soluk yazı burada belli olur |
| `supheli` klasörü | Aynı kareler tam boy |
| `genel_bakis.png` | Videonun genelinden kareler |
| `qr.txt`, `yazilar.txt` | Okunan QR'lar ve yazılar |
| `ses_spektrogram.png` | Sesin resmi. İçinde yazı var mı, gözle bak |
| `altyazi_1.srt`, `ek_dosya_1`, `sona_eklenen` | Varsa videoya eklenmiş dosyalar. `file` ile türüne bak |

**Resimden okunan flag'in harflerini mutlaka gözle kontrol et.** Program `0` ile `O`, `1` ile `l` harfini karıştırabilir.

## Bulamadıysa

Bütün kareleri klasöre çıkar, küçük resimler halinde gözle tara:

```bash
mkdir kareler
ffmpeg -i challenge.mp4 -vsync 0 kareler/%05d.png
```

- `-vsync 0` tanınmazsa yerine `-fps_mode passthrough` yaz.
- Kamera çok titriyorsa küçük veya çok soluk yazı gözden kaçabilir.
- Karelerin hepsinde ayrı QR varsa: `python3 01_cok_qr.py challenge.mp4 stmctf` ([qr klasörü](../qr/README.md))
- Şüpheli kareyi resim sorusu gibi incele → [Stego rehberi](../../../Stego.md)
