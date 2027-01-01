#!/bin/bash
# zararlilens/ klasöründe değişiklik yaptıysan tek dosyalık zararlilens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/zararlilens" "$G/reverselens" "$G/forensicslens" "$G/stegolens" "$G/flaglens"
cp zararlilens/*.py "$G/zararlilens/" && cp ../ReverseLens/reverselens/*.py ../ReverseLens/reverselens/*.txt "$G/reverselens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
for a in __init__ ofis izler kayit zaman imaj; do cp "../ForensicsLens/forensicslens/$a.py" "$G/forensicslens/"; done
printf 'from zararlilens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o zararlilens.pyz -p "/usr/bin/env python3" -c && chmod +x zararlilens.pyz && echo "zararlilens.pyz hazır"
