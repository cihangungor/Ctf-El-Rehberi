#!/bin/bash
# FlagLens, StegoLens, NetworkLens, ForensicsLens, ReverseLens, ZararliLens, CodingLens ve MobilLens'i sırayla kurar
cd "$(dirname "$0")" || exit 1
for a in FlagLens StegoLens NetworkLens ForensicsLens ReverseLens ZararliLens CodingLens MobilLens; do
    echo; echo "===== $a ====="
    bash "$a/kur.sh" || echo "$a kurulamadı, yukarıdaki mesaja bak."
done
