#!/bin/bash
# codinglens/ klasöründe değişiklik yaptıysan tek dosyalık codinglens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/codinglens" "$G/zararlilens" "$G/reverselens" "$G/forensicslens" "$G/stegolens" "$G/flaglens"
cp codinglens/*.py "$G/codinglens/" && cp ../ZararliLens/zararlilens/*.py "$G/zararlilens/" && cp ../ReverseLens/reverselens/*.py ../ReverseLens/reverselens/*.txt "$G/reverselens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
for a in __init__ ofis izler kayit zaman; do cp "../ForensicsLens/forensicslens/$a.py" "$G/forensicslens/"; done
printf 'from codinglens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o codinglens.pyz -p "/usr/bin/env python3" -c && chmod +x codinglens.pyz && echo "codinglens.pyz hazır"
