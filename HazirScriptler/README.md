# Hazır Scriptler

Sık çıkan soruları senin yerine çözen scriptler. Kod bilmen gerekmez. Konuna göre klasörü aç, içindeki tabloya bak.

| Kategori | Klasör | Ne zaman? |
|---|---|---|
| Crypto | [rsa-iliskili-mesaj](crypto/rsa-iliskili-mesaj/README.md) | RSA: aynı `N` ve `e` ile iki şifreli sayı, ikinci mesaj `m + d` gibi |
| Misc | [icicezip](misc/icicezip/README.md) | Arşivin içinden arşiv çıkıyor (matruşka) |
| Misc | [arsiv](misc/arsiv/README.md) | Tek bir RAR, 7z, ZIP: tanınmıyor, açılmıyor, parola istiyor, parçalı |
| Misc | [qr](misc/qr/README.md) | Binlerce QR kod, köşesi silinmiş QR, yazı olarak verilmiş QR |
| Misc | [video](misc/video/README.md) | Videonun veya GIF'in bir karesine gizlenmiş resim, yazı, QR |

## Yarışmadan önce

İnternet kapalıysa indiremezsin. Önceden hepsini al, araçları kur:

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi
sudo apt update
sudo apt install 7zip unrar john wordlists libimage-exiftool-perl zbar-tools zstd lz4 lzip lzop brotli lhasa
sudo apt install python3-opencv python3-pyzbar poppler-utils ffmpeg tesseract-ocr
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

Son komut "No such file" derse liste zaten açıktır.

**Python kütüphanesi gerekir mi?**

| Klasör | pip |
|---|---|
| icicezip, arsiv | Gerekmez, yukarıdaki araçlar yeter |
| rsa-iliskili-mesaj | `python-flint`: `pip install python-flint --break-system-packages` |
| qr, video | `opencv-python`, `pyzbar`. Kali'de yukarıdaki `apt` komutu ikisini de kurar |

## Nasıl kullanılır?

Script'i soru dosyasının yanına kopyala, o klasörde terminal aç:

```bash
python3 script_adi.py challenge.zip
```

Her script tek başına çalışır, yalnızca birini indirmen de yeter.

> Yalnızca yarışmanın verdiği dosyalarda kullan. Kuralların hazır script kullanımına izin verdiğinden emin ol.
