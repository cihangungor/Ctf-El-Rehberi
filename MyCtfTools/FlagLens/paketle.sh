#!/bin/bash
# flaglens/ klasöründe değişiklik yaptıysan tek dosyalık flaglens.pyz'yi yeniden üretir
cd "$(dirname "$0")" || exit 1
G=$(mktemp -d)
mkdir "$G/flaglens" && cp flaglens/*.py flaglens/*.txt "$G/flaglens/"
printf 'from flaglens.cli import main\nmain()\n' > "$G/__main__.py"
python3 -m zipapp "$G" -o flaglens.pyz -p "/usr/bin/env python3" -c && chmod +x flaglens.pyz && echo "flaglens.pyz hazır"
