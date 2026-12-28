#!/bin/bash
# reverselens/ klasöründe değişiklik yaptıysan tek dosyalık reverselens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/reverselens" "$G/stegolens" "$G/flaglens"
cp reverselens/*.py reverselens/*.txt "$G/reverselens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
printf 'from reverselens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o reverselens.pyz -p "/usr/bin/env python3" -c && chmod +x reverselens.pyz && echo "reverselens.pyz hazır"
