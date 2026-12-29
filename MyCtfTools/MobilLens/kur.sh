#!/bin/bash
# MobilLens kurulumu (Kali / Debian). Kurulumda internet gerekir, sonra internetsiz çalışır.
cd "$(dirname "$0")" || exit 1
[ -f mobillens.pyz ] || { echo "mobillens.pyz yok. Klasörü eksiksiz indirdiğinden emin ol."; exit 1; }
echo "[1/3] Gerekli paketler kuruluyor (parola isteyebilir)..."
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil || { echo "Gerekli paketler kurulamadı. İnternetini kontrol et."; exit 1; }
# Tek tek kurulur: biri bulunamazsa diğerleri etkilenmez
for p in python3-unicorn python3-capstone jadx adb tesseract-ocr zbar-tools libimage-exiftool-perl; do
    sudo DEBIAN_FRONTEND=noninteractive apt install -y "$p" >/dev/null 2>&1 && echo "  tamam: $p" || echo "  kurulamadı, atlandı: $p"
done
echo "[2/3] Sanal işlemci denetleniyor..."
for p in unicorn capstone; do
    python3 -c "import $p" 2>/dev/null || { sudo apt install -y python3-pip >/dev/null 2>&1; sudo python3 -m pip install --break-system-packages "$p" >/dev/null 2>&1; }
    python3 -c "import $p" 2>/dev/null && echo "  tamam: $p" || echo "  kurulamadı: $p. .so dosyaları yürütülemez, gerisi çalışır"
done
echo "[3/3] MobilLens kuruluyor..."
sudo install -m 755 mobillens.pyz /usr/local/bin/mobillens || { echo "Kurulamadı. Kurmadan kullan: python3 mobillens.pyz quick challenge.apk stmctf"; exit 1; }
hash -r
echo "Kuruldu: $(/usr/local/bin/mobillens --version)"
/usr/local/bin/mobillens check
echo "Dene: mobillens quick examples/strings_acik.apk stmctf"
