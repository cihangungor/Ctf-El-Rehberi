#!/bin/bash
# FlagLens, StegoLens ve NetworkLens'i sırayla kurar
cd "$(dirname "$0")" || exit 1
for a in FlagLens StegoLens NetworkLens; do
    echo; echo "===== $a ====="
    bash "$a/kur.sh" || echo "$a kurulamadı, yukarıdaki mesaja bak."
done
