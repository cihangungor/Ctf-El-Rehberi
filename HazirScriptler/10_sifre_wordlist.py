#!/usr/bin/env python3
"""
ŞİFRE KELİME LİSTESİNDE (rockyou)
Her katmanın parolası farklı ama yaygın bir kelimedir. Katman başına birkaç saniye sürebilir.

Kullanım:  python3 10_sifre_wordlist.py challenge.zip
İlk ZIP'in parolasını biliyorsan sonuna ekle:  python3 10_sifre_wordlist.py challenge.zip parola
Kurulum:   sudo apt install p7zip-full john wordlists
           sudo gunzip /usr/share/wordlists/rockyou.txt.gz
"""
import os, re, shutil, subprocess, sys, tempfile

GECICI = tempfile.mkdtemp()
PIN_LISTESI = os.path.join(GECICI, "pin.txt")

def john_kir(arsiv, liste):
    """zip2john + john ile parolayı arar."""
    with open(arsiv, "rb") as f:
        bas = f.read(4)
    arac = "zip2john" if bas[:2] == b"PK" else "rar2john" if bas == b"Rar!" else "7z2john"
    if not shutil.which(arac) or not shutil.which("john"):
        sys.exit("Önce kur: sudo apt install john")
    ozet = subprocess.run([arac, arsiv], capture_output=True, text=True, errors="ignore").stdout
    if not ozet.strip():
        return []
    ozet_dosyasi = os.path.join(GECICI, "ozet.txt")
    with open(ozet_dosyasi, "w") as f:
        f.write(ozet)
    k = subprocess.run(["john", "--wordlist=" + liste, ozet_dosyasi], capture_output=True, text=True,
                       errors="ignore", stdin=subprocess.DEVNULL)
    if k.returncode != 0:
        print("    john hata verdi:", (k.stderr or k.stdout).strip()[:300])
    r = subprocess.run(["john", "--show", ozet_dosyasi], capture_output=True, text=True, errors="ignore")
    return [s.split(":")[1] for s in r.stdout.splitlines() if ":" in s]

# Kendi listen varsa burayı değiştir
LISTE = "/usr/share/wordlists/rockyou.txt"

def adaylar(arsiv):
    if not os.path.isfile(LISTE):
        sys.exit("Liste yok. Aç: sudo gunzip /usr/share/wordlists/rockyou.txt.gz")
    print("    kelime listesi deneniyor...")
    return john_kir(arsiv, LISTE)

# ---------- Buradan aşağısını değiştirmene gerek yok ----------

# Her çalıştırmada yeni bir klasör açılır, eski dosyalar silinmez
CIKTI = "matruska_cikti"
_n = 1
while os.path.exists(CIKTI):
    _n += 1
    CIKTI = f"matruska_cikti_{_n}"

def arsiv_mi(yol):
    """Dosyanın uzantısına değil, ilk baytlarına bakar."""
    with open(yol, "rb") as f:
        bas = f.read(300)
    return (bas.startswith((b"PK\x03\x04", b"7z\xbc\xaf", b"Rar!", b"\x1f\x8b", b"BZh", b"\xfd7zXZ"))
            or bas[257:262] == b"ustar")

def ac(arsiv, klasor, parola):
    """Arşivi açmayı dener. Parola doğruysa True döner."""
    r = subprocess.run(["7z", "x", "-y", "-p" + parola, "-o" + klasor, arsiv],
                       capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode in (0, 1):
        return True
    shutil.rmtree(klasor, ignore_errors=True)
    return False

def dosyalar(klasor):
    return sorted(os.path.join(k, d) for k, _, ds in os.walk(klasor) for d in ds)

def komsular(arsiv):
    """Arşivin yanındaki, arşiv olmayan küçük dosyalar."""
    klasor = os.path.dirname(os.path.abspath(arsiv))
    if arsiv == sys.argv[1]:
        liste = [os.path.join(klasor, d) for d in sorted(os.listdir(klasor)) if not d.endswith((".py", ".md"))]
    else:
        liste = dosyalar(klasor)
    return [y for y in liste if os.path.isfile(y) and os.path.getsize(y) < 20_000_000 and not arsiv_mi(y)]

def metinler(arsiv):
    """Yandaki yazı dosyalarından parola olabilecek parçaları çıkarır."""
    parcalar = []
    for yol in komsular(arsiv):
        if os.path.getsize(yol) > 100_000:
            continue
        yazi = open(yol, "rb").read().decode("utf-8", "ignore").strip()
        if not yazi or "\x00" in yazi:
            continue
        parcalar.append(yazi)
        for satir in yazi.splitlines():
            satir = satir.strip()
            parcalar.append(satir)
            parcalar += [p.strip() for p in re.split(r"[:=]", satir, maxsplit=1)[1:]]
            parcalar += [k.strip("\"'.,;()<>") for k in satir.split()]
    return [p for p in dict.fromkeys(parcalar) if p and "\n" not in p]

def basla():
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        sys.exit("Kullanım: python3 " + os.path.basename(sys.argv[0]) + " challenge.zip [ilk_parola]")
    if not shutil.which("7z"):
        sys.exit("Önce kur: sudo apt install p7zip-full")
    bilinen = [""] + sys.argv[2:3]          # denenecek ve daha önce işe yaramış parolalar
    sira, no = [sys.argv[1]], 0
    while sira:
        arsiv = sira.pop(0)
        no += 1
        klasor = os.path.join(CIKTI, f"{no:04d}")
        for parola in dict.fromkeys(bilinen + [""]):
            if ac(arsiv, klasor, parola):
                break
        else:
            for parola in adaylar(arsiv):
                if ac(arsiv, klasor, parola):
                    break
            else:
                print(f"[{no}] AÇILAMADI: {arsiv}")
                print("    Bu dosyaya elle bak veya başka bir script dene.")
                continue
        print(f"[{no}] açıldı: {os.path.basename(arsiv)}" + (f"   parola: {parola}" if parola else ""))
        if parola:
            bilinen = [parola] + [b for b in bilinen if b != parola][:20]
        sira += [y for y in dosyalar(klasor) if arsiv_mi(y)]
    sonuc()

def sonuc():
    print("\n--- Çıkan son dosyalar ---")
    hepsi = [y for y in dosyalar(CIKTI) if not arsiv_mi(y)]
    for y in hepsi[-10:]:
        print(y)
    print("\n--- Flag'e benzeyenler ---")
    bulundu = False
    for y in hepsi:
        for f in dict.fromkeys(re.findall(rb"[A-Za-z0-9_]{2,20}\{[^{}\r\n]{3,150}\}", open(y, "rb").read())):
            if all(32 <= b < 127 or b > 127 for b in f):
                print(f.decode("utf-8", "replace"), "  <-", y)
                bulundu = True
    if not bulundu:
        print("Bulunamadı. '" + CIKTI + "' klasöründeki son dosyalara elle bak.")

if __name__ == "__main__":
    basla()
