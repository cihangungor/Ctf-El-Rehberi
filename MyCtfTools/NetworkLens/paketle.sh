#!/bin/bash
# networklens/ klasöründe değişiklik yaptıysan tek dosyalık networklens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/networklens" "$G/stegolens" "$G/flaglens"
cp networklens/*.py "$G/networklens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
printf 'from networklens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o networklens.pyz -p "/usr/bin/env python3" -c && chmod +x networklens.pyz && echo "networklens.pyz hazır"
