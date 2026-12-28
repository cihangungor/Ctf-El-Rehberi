#!/bin/bash
# NetworkLens kurulumu (Kali / Debian). Kullandığı araçları kurmak için internet gerekir, sonra internetsiz çalışır.
cd "$(dirname "$0")" || exit 1
[ -f networklens.pyz ] || { echo "networklens.pyz yok. Klasörü eksiksiz indirdiğinden emin ol."; exit 1; }
echo "[1/3] Gerekli paketler kuruluyor (parola isteyebilir)..."
sudo apt update
sudo apt install -y python3 python3-numpy python3-pil || { echo "python3-numpy ve python3-pil kurulamadı. İnternetini kontrol et."; exit 1; }
# tshark kurulurken soru sormasın
echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections 2>/dev/null
# Tek tek kurulur: biri bulunamazsa diğerleri etkilenmez
for p in tshark aircrack-ng brotli zstd file libimage-exiftool-perl zbar-tools tesseract-ocr steghide stegseek outguess ffmpeg minimodem multimon-ng 7zip unrar poppler-utils openssl john fcrackzip wordlists keepassxc-minimal; do
    sudo DEBIAN_FRONTEND=noninteractive apt install -y "$p" >/dev/null 2>&1 && echo "  tamam: $p" || echo "  kurulamadı, atlandı: $p"
done
echo "[2/3] NetworkLens kuruluyor..."
sudo install -m 755 networklens.pyz /usr/local/bin/networklens || { echo "Kurulamadı. Kurmadan kullan: python3 networklens.pyz quick DOSYA stmctf"; exit 1; }
# Eski (pipx ile kurulan) sürüm varsa yenisi kurulduktan sonra kaldır
if command -v pipx >/dev/null 2>&1 && pipx list 2>/dev/null | grep -q "package networklens "; then
    pipx uninstall networklens
fi
hash -r
echo "[3/3] Kuruldu: $(/usr/local/bin/networklens --version)"
/usr/local/bin/networklens check
echo "Dene: networklens quick challenge.pcap stmctf"
