#!/bin/bash
# FlagLens kurulumu. İnternet gerekmez.
cd "$(dirname "$0")" || exit 1
if ! python3 flaglens.pyz --version >/dev/null 2>&1; then
    echo "flaglens.pyz çalışmadı. Klasörü eksiksiz indirdiğinden emin ol. (python3 3.9 veya üstü gerekir)"
    exit 1
fi
sudo install -m 755 flaglens.pyz /usr/local/bin/flaglens || { echo "Kurulamadı. Kurmadan kullan: python3 flaglens.pyz quick DOSYA stmctf"; exit 1; }
# Eski (pipx ile kurulan) sürüm varsa yenisi kurulduktan sonra kaldır
if command -v pipx >/dev/null 2>&1 && pipx list 2>/dev/null | grep -q "package flaglens "; then
    pipx uninstall flaglens
fi
hash -r
echo "Kuruldu: $(/usr/local/bin/flaglens --version)"
echo "Dene   : flaglens quick 'U1RNQ1RGe21lcmhhYmF9' stmctf"
