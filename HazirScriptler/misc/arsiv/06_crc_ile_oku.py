#!/usr/bin/env python3
"""
PAROLAYI BULMADAN KÜÇÜK DOSYALARI OKU (CRC32)
Arşivde 1-5 baytlık çok küçük dosyalar varsa içeriği, listede görünen CRC değerinden bulunur.
Anlamak için bak:  7z l -slt challenge.zip   (Size küçük ve CRC dolu mu?)

ZIP ve 7z'de çalışır. AES şifreli ZIP'te ve yeni RAR'da CRC gizlidir, çalışmaz.

Kullanım:  python3 06_crc_ile_oku.py challenge.zip
Kurulum:   sudo apt install 7zip
"""
import itertools, os, re, shutil, string, subprocess, sys, zlib

if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
    sys.exit("Kullanım: python3 06_crc_ile_oku.py challenge.zip")
if not shutil.which("7z"):
    sys.exit("Önce kur: sudo apt install 7zip")
HARFLER = (string.ascii_letters + string.digits + string.punctuation + " \n").encode()

TABLO = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
    TABLO.append(c)
TERS = {t >> 24: i for i, t in enumerate(TABLO)}

def son_dort(bas, crc):
    """bas + ? ? ? ? metninin CRC'si istenen değer olsun diye gereken 4 baytı hesaplar."""
    ileri, geri = zlib.crc32(bas) ^ 0xFFFFFFFF, crc ^ 0xFFFFFFFF
    for _ in range(4):
        i = TERS[geri >> 24]
        geri = ((geri ^ TABLO[i]) << 8 | i) & 0xFFFFFFFF
    return (geri ^ ileri).to_bytes(4, "little")

def bul(boyut, crc):
    if boyut < 4:
        return [bytes(d) for d in itertools.product(HARFLER, repeat=boyut) if zlib.crc32(bytes(d)) == crc]
    adaylar = (bytes(b) + son_dort(bytes(b), crc) for b in itertools.product(HARFLER, repeat=boyut - 4))
    return [a for a in adaylar if all(h in HARFLER for h in a)]

r = subprocess.run(["7z", "l", "-slt", "-ba", "-p", sys.argv[1]], capture_output=True, text=True,
                   errors="replace", stdin=subprocess.DEVNULL)
birlesik, sayi = "", 0
kayitlar = [dict(re.findall(r"^(Path|Size|CRC) = (.*)$", k, re.M)) for k in re.split(r"\n\s*\n", r.stdout)]
kayitlar = [k for k in kayitlar if k.get("CRC") and k.get("Size", "").isdigit() and 1 <= int(k["Size"]) <= 5]
kayitlar.sort(key=lambda k: [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", k["Path"])])
for k in kayitlar:
    bulunan = [b.decode() for b in bul(int(k["Size"]), int(k["CRC"], 16))]
    print(f"{k['Path']:25} {bulunan if bulunan else 'okunabilir karşılık yok'}")
    birlesik += min(bulunan, key=lambda b: sum(not (h.isalnum() or h in "{}_") for h in b)).strip("\n") if bulunan else "?"
if kayitlar:
    print("\nDosya adı sırasıyla birleşik hali:\n" + birlesik)
    print("\nBir satırda birden çok seçenek varsa anlamlı olanı kendin seç.")
else:
    print("CRC değeri görünen 1-5 baytlık dosya yok. Bu yöntem bu arşivde çalışmaz.")
