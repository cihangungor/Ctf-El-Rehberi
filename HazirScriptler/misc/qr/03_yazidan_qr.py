#!/usr/bin/env python3
"""
YAZI OLARAK VERİLMİŞ QR KODU RESME ÇEVİR VE OKU
Tanıdıkları:
  0 ve 1'lerden oluşan satırlar veya tek uzun satır (111111101...)
  # . █ boşluk gibi işaretlerle çizilmiş QR
  Siyah noktaların koordinatları (her satırda x, y)

Kullanım:  python3 03_yazidan_qr.py challenge.txt
Kurulum:   sudo apt install python3-opencv python3-pyzbar
Kali dışında: pip install opencv-python pyzbar
"""
import re, sys

try:
    import cv2
    import numpy as np
    from pyzbar import pyzbar
except ImportError as h:
    sys.exit(f"Eksik kütüphane: {h.name}\n"
             "Kali : sudo apt install python3-opencv python3-pyzbar\n"
             "Diğer: pip install opencv-python pyzbar")

if len(sys.argv) < 2:
    sys.exit("Kullanım: python3 03_yazidan_qr.py challenge.txt")
yazi = open(sys.argv[1], encoding="utf-8-sig", errors="replace").read().replace("\r", "").strip("\n")
satirlar = yazi.split("\n")

def dene(m):
    """m: 1 = siyah. Olduğu gibi ve renkleri ters olarak okur."""
    m = np.array(m, np.uint8)
    if m.ndim != 2 or min(m.shape) < 21 or m.size > 4_000_000:
        return
    k = max(1, 600 // max(m.shape))
    for siyah in (m, 1 - m):
        r = np.kron(255 - siyah * 255, np.ones((k, k), np.uint8)).astype(np.uint8)
        r = cv2.copyMakeBorder(r, 6 * k, 6 * k, 6 * k, 6 * k, cv2.BORDER_CONSTANT, value=255)
        sonuc = pyzbar.decode(r, symbols=[pyzbar.ZBarSymbol.QRCODE])
        cv2.imwrite("qr.png", r)
        if sonuc:
            for s in sonuc:
                print("OKUNDU:", s.data.decode("utf-8", "replace"))
            print("Resim: qr.png")
            sys.exit()

def dene_genis(m):
    m = np.array(m, np.uint8)
    dene(m)
    if m.ndim == 2 and m.shape[1] > 1.6 * m.shape[0]:       # her kare iki karakterle çizilmiş
        dene(m[:, ::2])

# 1) Koordinatlar
noktalar = [re.fullmatch(r"\D*(\d+)\D+(\d+)\D*", s) for s in satirlar if s.strip()]
if len(noktalar) > 100 and all(noktalar):
    p = np.array([[int(n.group(1)), int(n.group(2))] for n in noktalar])
    p -= p.min(axis=0)
    if p.max() < 2000:
        m = np.zeros((p[:, 1].max() + 1, p[:, 0].max() + 1), np.uint8)
        m[p[:, 1], p[:, 0]] = 1
        dene(m)

# 2) Yarım bloklar (▀ ▄ █): her satırda iki sıra kare var
if re.search("[▀▄]", yazi):
    en = max(map(len, satirlar))
    m = []
    for s in satirlar:
        s = s.ljust(en)
        m += [[h in "█▀" for h in s], [h in "█▄" for h in s]]
    dene(m)

# 3) Yalnızca 0 ve 1
sade = re.sub(r"[\s,;\[\]]", "", yazi)
if re.fullmatch("[01]+", sade):
    s01 = [re.sub(r"[\s,;\[\]]", "", s) for s in satirlar]
    s01 = [s for s in s01 if s]
    if len(s01) > 1 and len(set(map(len, s01))) == 1:
        dene_genis([[int(h) for h in s] for s in s01])
    kenar = int(len(sade) ** 0.5)
    if kenar * kenar == len(sade):
        dene([[int(h) for h in sade[i:i + kenar]] for i in range(0, len(sade), kenar)])

# 4) İki işaretle çizilmiş
en = max(map(len, satirlar))
doldur = [s.ljust(en) for s in satirlar]
for isaret in sorted(set("".join(doldur))):
    dene_genis([[h == isaret for h in s] for s in doldur])

print("Okunamadı. Denenen son resim qr.png, elle bak: köşelerde üç büyük kare görünüyor mu?")
print("Kareler eksikse: python3 02_kose_tamamla.py qr.png")
