#!/bin/bash
# StegoLens kurulumu (Kali / Debian). Kullandığı araçları kurmak için internet gerekir, sonra internetsiz çalışır.
cd "$(dirname "$0")" || exit 1
[ -f stegolens.pyz ] || { echo "stegolens.pyz yok. Klasörü eksiksiz indirdiğinden emin ol."; exit 1; }
echo "[1/3] Gerekli paketler kuruluyor (parola isteyebilir)..."
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil || { echo "python3-numpy ve python3-pil kurulamadı. İnternetini kontrol et."; exit 1; }
# Tek tek kurulur: biri bulunamazsa diğerleri etkilenmez
for p in file libimage-exiftool-perl zbar-tools tesseract-ocr steghide stegseek outguess stegsnow ffmpeg minimodem multimon-ng 7zip unrar poppler-utils openssl john fcrackzip wordlists keepassxc-minimal ruby; do
    sudo apt install -y "$p" >/dev/null 2>&1 && echo "  tamam: $p" || echo "  kurulamadı, atlandı: $p"
done
command -v zsteg >/dev/null 2>&1 || sudo gem install zsteg >/dev/null 2>&1 && echo "  tamam: zsteg" || echo "  kurulamadı, atlandı: zsteg"
echo "[2/3] StegoLens kuruluyor..."
sudo install -m 755 stegolens.pyz /usr/local/bin/stegolens || { echo "Kurulamadı. Kurmadan kullan: python3 stegolens.pyz quick DOSYA stmctf"; exit 1; }
# Eski (pipx ile kurulan) sürüm varsa yenisi kurulduktan sonra kaldır
if command -v pipx >/dev/null 2>&1 && pipx list 2>/dev/null | grep -q "package stegolens "; then
    pipx uninstall stegolens
fi
hash -r
echo "[3/3] Kuruldu: $(/usr/local/bin/stegolens --version)"
/usr/local/bin/stegolens check
echo "Dene: stegolens quick challenge.png stmctf"
