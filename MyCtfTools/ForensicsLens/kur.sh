#!/bin/bash
# ForensicsLens kurulumu (Kali / Debian). Kullandığı araçları kurmak için internet gerekir, sonra internetsiz çalışır.
cd "$(dirname "$0")" || exit 1
[ -f forensicslens.pyz ] || { echo "forensicslens.pyz yok. Klasörü eksiksiz indirdiğinden emin ol."; exit 1; }
echo "[1/4] Gerekli paketler kuruluyor (parola isteyebilir)..."
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil sleuthkit openssl || { echo "Gerekli paketler kurulamadı. İnternetini kontrol et."; exit 1; }
echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections 2>/dev/null
# Tek tek kurulur: biri bulunamazsa diğerleri etkilenmez
for p in qemu-utils john wordlists python3-impacket impacket-scripts pst-utils fcrackzip keepassxc-minimal file libimage-exiftool-perl zbar-tools tesseract-ocr steghide stegseek outguess ffmpeg minimodem multimon-ng 7zip unrar poppler-utils tshark brotli zstd squashfs-tools; do
    sudo DEBIAN_FRONTEND=noninteractive apt install -y "$p" >/dev/null 2>&1 && echo "  tamam: $p" || echo "  kurulamadı, atlandı: $p"
done
echo "[2/4] Volatility 3 (RAM incelemesi)..."
if command -v vol >/dev/null 2>&1; then
    echo "  zaten kurulu"
else
    sudo apt install -y pipx >/dev/null 2>&1
    pipx install volatility3 >/dev/null 2>&1 && pipx ensurepath >/dev/null 2>&1 && echo "  tamam: volatility3" || echo "  kurulamadı. Elle dene: pipx install volatility3"
fi
echo "[3/4] ForensicsLens kuruluyor..."
sudo install -m 755 forensicslens.pyz /usr/local/bin/forensicslens || { echo "Kurulamadı. Kurmadan kullan: python3 forensicslens.pyz quick DOSYA stmctf"; exit 1; }
S=/usr/local/share/forensicslens/semboller
if [ ! -s "$S/windows.zip" ] && [ -t 0 ]; then
    echo "[4/4] RAM sembolleri: internetsiz yarışmada Windows RAM imajı çözebilmek için gerekir. Büyük bir dosyadır, indirmesi uzun sürebilir."
    read -r -p "      Şimdi indirilsin mi? (e/h): " c
    if [ "$c" = "e" ] || [ "$c" = "E" ]; then
        sudo mkdir -p "$S"
        if sudo wget -c -O "$S/windows.zip.indiriliyor" https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip; then
            sudo mv "$S/windows.zip.indiriliyor" "$S/windows.zip" && echo "  tamam"
        else
            echo "  indirilemedi, sonra yeniden dene: bash kur.sh"
        fi
    fi
fi
hash -r
echo "Kuruldu: $(/usr/local/bin/forensicslens --version)"
/usr/local/bin/forensicslens check
echo "Dene: forensicslens quick challenge.img stmctf"
