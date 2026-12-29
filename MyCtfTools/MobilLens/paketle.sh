#!/bin/bash
# mobillens/ klasöründe değişiklik yaptıysan tek dosyalık mobillens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/mobillens" "$G/reverselens" "$G/stegolens" "$G/flaglens"
cp mobillens/*.py "$G/mobillens/" && cp ../ReverseLens/reverselens/*.py ../ReverseLens/reverselens/*.txt "$G/reverselens/" && cp ../StegoLens/stegolens/*.py "$G/stegolens/" && cp ../FlagLens/flaglens/*.py ../FlagLens/flaglens/*.txt "$G/flaglens/"
printf 'from mobillens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o mobillens.pyz -p "/usr/bin/env python3" -c && chmod +x mobillens.pyz && echo "mobillens.pyz hazır"
