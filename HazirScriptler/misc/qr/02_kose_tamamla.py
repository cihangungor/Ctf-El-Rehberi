#!/usr/bin/env python3
"""
KÖŞELERİ SİLİNMİŞ QR KODU TAMAMLA
QR'ın köşelerindeki üç büyük kare silinmiş, boyanmış veya kapatılmışsa yerine çizer ve okur.

Resmi önce kırp: içinde yalnızca QR kalsın, yazı veya çerçeve olmasın.

Kullanım:  python3 02_kose_tamamla.py challenge.png
Kurulum:   sudo apt install python3-opencv python3-pyzbar
Kali dışında: pip install opencv-python pyzbar
"""
import sys

try:
    import cv2
    import numpy as np
    from pyzbar import pyzbar
except ImportError as h:
    sys.exit(f"Eksik kütüphane: {h.name}\n"
             "Kali : sudo apt install python3-opencv python3-pyzbar\n"
             "Diğer: pip install opencv-python pyzbar")

if len(sys.argv) < 2:
    sys.exit("Kullanım: python3 02_kose_tamamla.py challenge.png")
resim = cv2.imread(sys.argv[1], cv2.IMREAD_GRAYSCALE)
if resim is None:
    sys.exit("Resim açılamadı: " + sys.argv[1])

KOSE = np.ones((9, 9), np.uint8) * 255          # köşe karesi ve çevresindeki beyaz şerit
KOSE[1:8, 1:8] = 0
KOSE[2:7, 2:7] = 255
KOSE[3:6, 3:6] = 0

def tamamla(q):
    n = len(q)
    q = q.copy()
    q[:8, :8] = KOSE[1:, 1:]
    q[:8, n - 8:] = KOSE[1:, :8]
    q[n - 8:, :8] = KOSE[:8, 1:]
    q[6, 8:n - 8] = q[8:n - 8, 6] = [0 if i % 2 == 0 else 255 for i in range(8, n - 8)]
    if n > 21:                                  # sağ alttaki küçük kare
        q[n - 9:n - 4, n - 9:n - 4] = 0
        q[n - 8:n - 5, n - 8:n - 5] = 255
        q[n - 7, n - 7] = 0
    return q

for ad, gri in (("", resim), ("renkleri ters", 255 - resim)):
    _, ikili = cv2.threshold(gri, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
    ys, xs = np.where(ikili == 0)
    if not len(ys):
        continue
    kesik = ikili[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
    u, g = kesik.shape
    for n in range(21, 178, 4):
        if min(u, g) < n:
            break
        y = ((np.arange(n) + 0.5) * u / n).astype(int)
        x = ((np.arange(n) + 0.5) * g / n).astype(int)
        q = kesik[np.ix_(y, x)]
        for deneme in (tamamla(q), q):
            buyuk = cv2.copyMakeBorder(np.kron(deneme, np.ones((8, 8), np.uint8)), 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
            sonuc = pyzbar.decode(buyuk, symbols=[pyzbar.ZBarSymbol.QRCODE])
            if sonuc:
                cv2.imwrite("tamamlanan.png", buyuk)
                print(f"OKUNDU ({n}x{n}{', ' + ad if ad else ''}):", sonuc[0].data.decode("utf-8", "replace"))
                print("Tamamlanmış resim: tamamlanan.png")
                sys.exit()
print("Okunamadı. Resmi yalnızca QR kalacak şekilde kırpıp yeniden dene.")
print("Başka yerleri de hasarlıysa: https://merri.cx/qrazybox/")
