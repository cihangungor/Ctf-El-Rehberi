#!/bin/bash
# FlagLens, StegoLens, NetworkLens, ForensicsLens, ReverseLens ve ZararliLens'i sırayla kurar
cd "$(dirname "$0")" || exit 1
for a in FlagLens StegoLens NetworkLens ForensicsLens ReverseLens ZararliLens; do
    echo; echo "===== $a ====="
    bash "$a/kur.sh" || echo "$a kurulamadı, yukarıdaki mesaja bak."
done
