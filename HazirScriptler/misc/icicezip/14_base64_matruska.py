#!/usr/bin/env python3
"""
YAZI MATRUŞKASI: ÜST ÜSTE KODLANMIŞ METİN
Örnek: Metin 30 kez Base64 yapılmış veya Base64, Hex, Base32 karışık uygulanmış.
Çözülecek bir şey kalmayana kadar devam eder.

Kullanım:  python3 14_base64_matruska.py challenge.txt
"""
import base64, re, sys

if len(sys.argv) < 2:
    sys.exit("Kullanım: python3 14_base64_matruska.py challenge.txt")
veri = open(sys.argv[1], "rb").read()

def dolgu(s, n):
    return s + b"=" * (-len(s) % n)

def coz(v):
    s = b"".join(v.split())
    if re.fullmatch(rb"[01]+", s) and len(s) % 8 == 0:
        return "Binary", bytes(int(s[i:i+8], 2) for i in range(0, len(s), 8))
    if re.fullmatch(rb"[0-9a-fA-F]+", s) and len(s) % 2 == 0:
        return "Hex", bytes.fromhex(s.decode())
    if re.fullmatch(rb"[A-Z2-7]+=*", s):
        return "Base32", base64.b32decode(dolgu(s.rstrip(b"="), 8))
    if re.fullmatch(rb"[A-Za-z0-9+/]+=*", s):
        return "Base64", base64.b64decode(dolgu(s.rstrip(b"="), 4))
    if re.fullmatch(rb"[A-Za-z0-9_-]+=*", s):
        return "Base64URL", base64.urlsafe_b64decode(dolgu(s.rstrip(b"="), 4))
    return None, None

adim = 0
while len(veri) > 3:
    try:
        ad, yeni = coz(veri)
    except Exception:
        break
    # Sonuç okunabilir değilse son adım yanlıştır, dur
    if not ad or not yeni or not all(b in (9, 10, 13) or 32 <= b < 127 or b > 127 for b in yeni):
        break
    try:
        yeni.decode("utf-8")
    except UnicodeDecodeError:
        break
    veri, adim = yeni, adim + 1
    print(f"[{adim}] {ad} çözüldü")

print("\nSonuç:")
print(veri.decode("utf-8", "replace")[:3000])
