#!/bin/bash
# ZararliLens kurulumu (Kali / Debian). Kurulumda internet gerekir, sonra internetsiz çalışır.
cd "$(dirname "$0")" || exit 1
[ -f zararlilens.pyz ] || { echo "zararlilens.pyz yok. Klasörü eksiksiz indirdiğinden emin ol."; exit 1; }
echo "[1/3] Gerekli paketler kuruluyor (parola isteyebilir)..."
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil || { echo "Gerekli paketler kurulamadı. İnternetini kontrol et."; exit 1; }
# Tek tek kurulur: biri bulunamazsa diğerleri etkilenmez
for p in python3-unicorn python3-capstone python3-cryptography upx-ucl nasm 7zip gnupg openssl file libimage-exiftool-perl zbar-tools ghidra; do
    sudo DEBIAN_FRONTEND=noninteractive apt install -y "$p" >/dev/null 2>&1 && echo "  tamam: $p" || echo "  kurulamadı, atlandı: $p"
done
echo "[2/3] Sanal işlemci denetleniyor..."
for p in unicorn capstone; do
    python3 -c "import $p" 2>/dev/null || { sudo apt install -y python3-pip >/dev/null 2>&1; sudo python3 -m pip install --break-system-packages "$p" >/dev/null 2>&1; }
    python3 -c "import $p" 2>/dev/null && echo "  tamam: $p" || echo "  kurulamadı: $p. EXE ve ELF programları yürütülemez, diğerleri çalışır"
done
echo "[3/3] ZararliLens kuruluyor..."
sudo install -m 755 zararlilens.pyz /usr/local/bin/zararlilens || { echo "Kurulamadı. Kurmadan kullan: python3 zararlilens.pyz quick DOSYA stmctf"; exit 1; }
hash -r
echo "Kuruldu: $(/usr/local/bin/zararlilens --version)"
/usr/local/bin/zararlilens check
echo "Dene: zararlilens quick examples/fidye_python_fernet stmctf"
