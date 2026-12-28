#!/bin/bash
# forensicslens/ klasöründe değişiklik yaptıysan tek dosyalık forensicslens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/forensicslens" "$G/networklens" "$G/stegolens" "$G/flaglens"
cp forensicslens/*.py "$G/forensicslens/" && cp ../NetworkLens/networklens/*.py "$G/networklens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
printf 'from forensicslens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o forensicslens.pyz -p "/usr/bin/env python3" -c && chmod +x forensicslens.pyz && echo "forensicslens.pyz hazır"
