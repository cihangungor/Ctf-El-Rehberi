#!/usr/bin/env python3
"""
SAHTE ŞİFRELİ ZIP
Bazı ZIP'ler parola ister ama aslında şifreli değildir; yalnızca "şifreliyim" işareti konmuştur.
Bu script işareti kaldırır ve dosyanın açılıp açılmadığına bakar.

Kullanım:  python3 04_sahte_sifre.py challenge.zip
"""
import os, sys, zipfile

if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
    sys.exit("Kullanım: python3 04_sahte_sifre.py challenge.zip")
if not zipfile.is_zipfile(sys.argv[1]):
    sys.exit("Bu dosya ZIP değil. Bu yöntem yalnızca ZIP'te çalışır.")

veri = bytearray(open(sys.argv[1], "rb").read())
with zipfile.ZipFile(sys.argv[1]) as z:
    dosyalar, yer = z.infolist(), z.start_dir

for d in dosyalar:
    veri[d.header_offset + 6] &= 0xFE               # dosyanın kendi başlığındaki işaret
    veri[yer + 8] &= 0xFE                           # listedeki işaret
    ad, ek, notu = (int.from_bytes(veri[yer + i:yer + i + 2], "little") for i in (28, 30, 32))
    yer += 46 + ad + ek + notu

hedef = "sifresiz.zip"
with open(hedef, "wb") as f:
    f.write(veri)
try:
    with zipfile.ZipFile(hedef) as z:
        bozuk = z.testzip()
except Exception:
    bozuk = True
if bozuk:
    os.remove(hedef)
    print("Şifre GERÇEK, işaret kaldırmak yetmiyor.")
    print("Parolayı ara: python3 02_parola_bul.py " + sys.argv[1])
else:
    print("Şifre SAHTEYDİ. Parolasız hali kaydedildi:", hedef)
    print("Aç: 7z x " + hedef)
