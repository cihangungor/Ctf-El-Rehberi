#!/usr/bin/env python3
"""
ÇOK SAYIDA ZIP, HER BİRİNDE BİR PARÇA
Örnek: 1.zip, 2.zip ... 50.zip var ve her birinin içinde flag'in bir harfi yazıyor.
Numara sırasına göre açar ve içindekileri yan yana yazar (10, 2'den sonra gelir).

Kullanım:  python3 13_parcalari_birlestir.py klasor
           python3 13_parcalari_birlestir.py klasor parola
Kurulum:   sudo apt install 7zip unrar
"""
import os, re, subprocess, sys

if len(sys.argv) < 2 or not os.path.isdir(sys.argv[1]):
    sys.exit("Kullanım: python3 13_parcalari_birlestir.py klasor [parola]")
klasor = sys.argv[1]
parola = sys.argv[2] if len(sys.argv) > 2 else ""

def sira(ad):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", ad)]

sonuc = b""
for ad in sorted(os.listdir(klasor), key=sira):
    if not ad.lower().endswith((".zip", ".7z", ".rar", ".gz", ".bz2", ".xz")):
        continue
    komut = ["7z", "x", "-so", "-p" + parola]
    if ad.lower().endswith(".rar"):
        komut = ["unrar", "p", "-inul", "-p" + (parola or "-")]
    r = subprocess.run(komut + [os.path.join(klasor, ad)], capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        print("Açılamadı:", ad)
    sonuc += r.stdout.strip(b"\r\n")

print("Birleşik hali:")
print(sonuc.decode("utf-8", "replace"))
open("birlesik.bin", "wb").write(sonuc)
print("\nDosyaya da yazıldı: birlesik.bin  (resim olabilir, bak: file birlesik.bin)")
