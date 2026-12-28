#!/bin/bash
# stegolens/ klasöründe değişiklik yaptıysan tek dosyalık stegolens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/stegolens" "$G/flaglens" && cp stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
printf 'from stegolens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o stegolens.pyz -p "/usr/bin/env python3" -c && chmod +x stegolens.pyz && echo "stegolens.pyz hazır"
