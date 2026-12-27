#!/usr/bin/env python3
"""
ŞİFRE HASH OLARAK VERİLMİŞ (MD5, SHA-1, SHA-256, SHA-512)
Örnek: sifre.txt içinde 5f4dcc3b5aa765d61d8327deb882cf99 yazıyor. Karşılığı (password) sonraki parola.

Kullanım:  python3 11_sifre_hash.py challenge.zip
İlk ZIP'in parolasını biliyorsan sonuna ekle:  python3 11_sifre_hash.py challenge.zip parola
Kurulum:   sudo apt install 7zip unrar wordlists
           sudo gunzip /usr/share/wordlists/rockyou.txt.gz
"""
import os, re, shutil, subprocess, sys, tempfile
import hashlib

LISTE = "/usr/share/wordlists/rockyou.txt"
TURLER = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

def hash_kir(arsiv):
    """Yandaki dosyalarda hash bulur ve kelime listesinde karşılığını arar."""
    if not os.path.isfile(LISTE):
        return []
    aranan = {}
    for yazi in metinler(arsiv):
        for h in re.findall(r"\b[0-9a-fA-F]{32,128}\b", yazi):
            if len(h) in TURLER:
                aranan[h.lower()] = TURLER[len(h)]
    bulunan = []
    if aranan:
        print("    hash kırılıyor:", ", ".join(aranan))
        with open(LISTE, "rb") as f:
            for satir in f:
                kelime = satir.rstrip(b"\r\n")
                for tur in set(aranan.values()):
                    if hashlib.new(tur, kelime).hexdigest() in aranan:
                        bulunan.append(kelime.decode("utf-8", "ignore"))
                if len(bulunan) == len(aranan):
                    break
    return bulunan

def adaylar(arsiv):
    return hash_kir(arsiv)

# ---------- Buradan aşağısını değiştirmene gerek yok ----------

# Her çalıştırmada yeni bir klasör açılır, eski dosyalar silinmez
CIKTI = "matruska_cikti"
_n = 1
while os.path.exists(CIKTI):
    _n += 1
    CIKTI = f"matruska_cikti_{_n}"

def bas_oku(yol):
    with open(yol, "rb") as f:
        return f.read(33000)

# 7z'nin tek başına açtığı türler: ZIP, 7z, gz, bz2, xz, Z, lzma, cab, arj, wim, ar, cpio, squashfs
IMZALAR = (b"PK\x03\x04", b"7z\xbc\xaf", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"\x1f\x9d", b"MSCF", b"\x60\xea",
           b"MSWIM", b"!<arch>\n", b"070701", b"070707", b"\xc7\x71", b"hsqs")
# Ayrı araç isteyen türler
ARACLAR = {b"\x28\xb5\x2f\xfd": "zstd", b"\x04\x22\x4d\x18": "lz4", b"LZIP": "lzip", b"\x89LZO": "lzop"}

def arsiv_mi(yol):
    """Dosyanın uzantısına değil, ilk baytlarına bakar."""
    bas = bas_oku(yol)
    return (bas.startswith(IMZALAR) or bas.startswith(b"Rar!") or bas[:4] in ARACLAR
            or bas[257:262] == b"ustar" or bas[2:5] == b"-lh" or bas[32769:32774] == b"CD001"
            or (bas[:3] == b"\x5d\0\0" and bas[5:13] == b"\xff" * 8) or yol.endswith(".br"))

def arac_lazim(arac):
    if not shutil.which(arac):
        sys.exit(f"Bu arşiv için önce kur: sudo apt install {arac}")

def ac(arsiv, klasor, parola):
    """Arşivi açmayı dener. Parola doğruysa True döner."""
    bas = bas_oku(arsiv)
    tek = "brotli" if arsiv.endswith(".br") else ARACLAR.get(bas[:4])
    os.makedirs(klasor, exist_ok=True)
    if tek:                                 # zst, lz4, lz, lzo, br: tek dosya sıkıştırır
        arac_lazim(tek)
        hedef = os.path.join(klasor, os.path.splitext(os.path.basename(arsiv))[0])
        with open(arsiv, "rb") as giris, open(hedef, "wb") as cikis:
            r = subprocess.run([tek, "-dc"], stdin=giris, stdout=cikis, stderr=subprocess.DEVNULL)
    elif bas.startswith(b"Rar!"):
        arac_lazim("unrar")
        r = subprocess.run(["unrar", "x", "-y", "-p" + (parola or "-"), arsiv, klasor + "/"],
                           capture_output=True, stdin=subprocess.DEVNULL)
    else:
        r = subprocess.run(["7z", "x", "-y", "-p" + parola, "-o" + klasor, arsiv],
                           capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode in (0, 1):
        return True
    shutil.rmtree(klasor, ignore_errors=True)
    return False

def parola_alir(arsiv):
    return bas_oku(arsiv).startswith((b"PK", b"7z", b"Rar!"))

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
        sys.exit("Önce kur: sudo apt install 7zip")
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
            for parola in adaylar(arsiv) if parola_alir(arsiv) else []:
                if ac(arsiv, klasor, parola):
                    break
            else:
                print(f"[{no}] AÇILAMADI: {arsiv}")
                print("    Bu dosyaya elle bak veya başka bir script dene.")
                continue
        print(f"[{no}] açıldı: {os.path.basename(arsiv)}" + (f"   parola: {parola}" if parola else ""))
        if parola:
            bilinen = [parola] + [b for b in bilinen if b != parola][:20]
        # .part2.rar, .part3.rar ... ayrıca açılmaz, ilk parçayla birlikte açılır
        sira += [y for y in dosyalar(klasor) if arsiv_mi(y) and not re.search(r"\.part0*([2-9]|\d\d+)\.rar$", y)]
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
