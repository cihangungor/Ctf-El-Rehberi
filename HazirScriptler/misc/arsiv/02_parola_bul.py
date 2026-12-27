#!/usr/bin/env python3
"""
RAR, 7z VEYA ZIP PAROLASI BUL
Sırayla dener: verdiğin kelimeler ve türevleri → 1-6 haneli sayılar → rockyou listesi.

Kullanım:  python3 02_parola_bul.py challenge.rar
Soruda geçen kelimeleri sonuna ekle, çok işe yarar:
           python3 02_parola_bul.py challenge.rar pendik ctf ahmet
Kurulum:   sudo apt install john wordlists 7zip unrar
           sudo gunzip /usr/share/wordlists/rockyou.txt.gz

RAR ve 7z'de deneme hızı düşüktür. rockyou uzun sürebilir, bu yüzden önce kelime ver.
"""
import os, shutil, subprocess, sys, tempfile

LISTE = "/usr/share/wordlists/rockyou.txt"          # kendi listen varsa değiştir
SIK = ["password", "parola", "sifre", "infected", "flag", "ctf", "admin", "secret", "gizli", "test"]
EKLER = ["", "1", "12", "123", "1234", "12345", "!", ".", "?", "123!"] + [str(y) for y in range(2020, 2031)]

if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
    sys.exit("Kullanım: python3 02_parola_bul.py challenge.rar [kelime kelime ...]")
dosya = sys.argv[1]
with open(dosya, "rb") as f:
    bas = f.read(4)
arac = {b"PK": "zip2john", b"Ra": "rar2john", b"7z": "7z2john"}.get(bas[:2])
if not arac:
    sys.exit("Bu dosya ZIP, RAR veya 7z değil. Bak: python3 01_tani_ve_ac.py " + dosya)
if not shutil.which("john") or not shutil.which(arac):
    sys.exit("Önce kur: sudo apt install john")

gecici = tempfile.mkdtemp()
hash_dosyasi, liste = os.path.join(gecici, "hash.txt"), os.path.join(gecici, "liste.txt")
r = subprocess.run([arac, dosya], capture_output=True, text=True, errors="ignore")
if "$" not in r.stdout:
    sys.exit("Hash çıkmadı. Arşiv parolasız veya sahte şifreli olabilir:\n  python3 04_sahte_sifre.py " + dosya)
with open(hash_dosyasi, "w") as f:
    f.write(r.stdout)

def dene(baslik, yol, *ek):
    """john'u çalıştırır, parola bulunursa yazar ve çıkar."""
    print(f"\n>>> {baslik}")
    subprocess.run(["john", "--wordlist=" + yol, *ek, hash_dosyasi])
    r = subprocess.run(["john", "--show", hash_dosyasi], capture_output=True, text=True, errors="ignore")
    for satir in r.stdout.splitlines():
        if ":" in satir:
            parola = satir.split(":")[1]
            print("\n" + "=" * 40 + f"\nPAROLA: {parola}\n" + "=" * 40)
            ac = "unrar x" if arac == "rar2john" else "7z x"
            print(f"Aç: {ac} '-p{parola}' {dosya}")
            sys.exit()

def liste_yaz(kelimeler):
    with open(liste, "w") as f:
        f.writelines(k + "\n" for k in dict.fromkeys(kelimeler))

# 1) Kelimeler: büyük/küçük harf, Türkçe harfsiz hali, sonuna sayı veya yıl
kelimeler = []
for k in sys.argv[2:] + [os.path.splitext(os.path.basename(dosya))[0]] + SIK:
    sade = k.translate(str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU"))
    for b in (k, sade):
        kelimeler += [b, b.lower(), b.upper(), b.capitalize()]
liste_yaz(k + e for k in dict.fromkeys(kelimeler) for e in EKLER)
dene("Kelimeler ve türevleri", liste)

# 2) Sayılar
for hane in (4, 3, 2, 1, 5, 6):
    liste_yaz(f"{i:0{hane}d}" for i in range(10 ** hane))
    dene(f"{hane} haneli sayılar", liste)

# 3) rockyou
if os.path.isfile(LISTE):
    dene("rockyou listesi (durdurmak için q)", LISTE)
else:
    print("rockyou yok. Aç: sudo gunzip /usr/share/wordlists/rockyou.txt.gz")
print("\nBulunamadı. Soruyu tekrar oku, geçen kelimeleri komutun sonuna ekleyip yeniden dene.")
