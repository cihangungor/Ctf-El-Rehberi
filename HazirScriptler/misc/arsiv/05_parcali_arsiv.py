#!/usr/bin/env python3
"""
PARÇALANMIŞ ARŞİVİ BİRLEŞTİR
Bütün parçaları bir klasöre koy, klasörün adını ver. Tanıdıkları:
  challenge.part1.rar, .part2.rar ...      challenge.7z.001, .002 ...
  challenge.z01, .z02 ... challenge.zip    xaa, xab ... veya parca1, parca2 ... (düz bölünmüş)
Düz bölünmüş parçaların adları karışıksa 7 parçaya kadar bütün sıraları dener.

Kullanım:  python3 05_parcali_arsiv.py klasor
           python3 05_parcali_arsiv.py klasor parola
Kurulum:   sudo apt install 7zip unrar
"""
import itertools, os, re, shutil, subprocess, sys, tempfile

if len(sys.argv) < 2 or not os.path.isdir(sys.argv[1]):
    sys.exit("Kullanım: python3 05_parcali_arsiv.py klasor [parola]")
klasor = sys.argv[1]
parola = sys.argv[2] if len(sys.argv) > 2 else ""
IMZALAR = (b"PK\x03\x04", b"PK\x07\x08", b"Rar!", b"7z\xbc\xaf", b"\x1f\x8b", b"BZh", b"\xfd7zXZ")

hedef, n = "acilan", 1
while os.path.exists(hedef):
    n += 1
    hedef = f"acilan_{n}"

def ac(yol, sustur=False):
    with open(yol, "rb") as f:
        rar = f.read(4) == b"Rar!"
    if not shutil.which("unrar" if rar else "7z"):
        sys.exit("Önce kur: sudo apt install 7zip unrar")
    os.makedirs(hedef, exist_ok=True)
    komut = (["unrar", "x", "-y", "-p" + (parola or "-"), yol, hedef + "/"] if rar
             else ["7z", "x", "-y", "-p" + parola, "-o" + hedef, yol])
    r = subprocess.run(komut, capture_output=True, stdin=subprocess.DEVNULL)
    if r.returncode == 0:
        print("Açıldı →", hedef)
        for k, _, ds in os.walk(hedef):
            for d in sorted(ds)[:30]:
                print("  ", os.path.join(k, d))
        sys.exit()
    shutil.rmtree(hedef, ignore_errors=True)
    if b"assword" in r.stdout + r.stderr:
        sys.exit("Parçalar tamam ama parola istiyor veya parola yanlış.\n"
                 f"Parolayı biliyorsan: python3 05_parcali_arsiv.py {klasor} parola")
    if not sustur:
        print("Açılamadı:", yol, "(eksik parça olabilir)")

def sira(ad):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", ad)]

adlar = sorted((a for a in os.listdir(klasor) if os.path.isfile(os.path.join(klasor, a))
                and not a.endswith((".py", ".md", ".txt"))), key=sira)
yollar = [os.path.join(klasor, a) for a in adlar]
if not yollar:
    sys.exit("Klasörde parça yok.")

# 1) Adları düzgün parçalı arşivler: ilk parçayı açmak yeter
for ad, yol in zip(adlar, yollar):
    kucuk = ad.lower()
    if re.search(r"\.part0*1\.rar$", kucuk) or re.search(r"\.0*1$", kucuk):
        ac(yol)
    if kucuk.endswith(".zip") and any(a.lower().endswith(".z01") for a in adlar):
        ac(yol)
    if kucuk.endswith(".rar") and any(a.lower().endswith(".r00") for a in adlar):
        ac(yol)

# 2) Düz bölünmüş: arka arkaya ekle
parcalar = [open(y, "rb").read() for y in yollar]
gecici = os.path.join(tempfile.mkdtemp(), "birlesik")

def birlestir(siralama):
    with open(gecici, "wb") as f:
        for i in siralama:
            f.write(parcalar[i])
    ac(gecici, sustur=True)

hepsi = list(range(len(parcalar)))
print("Ad sırasıyla birleştiriliyor:", ", ".join(adlar[:10]))
birlestir(hepsi)

ilkler = [i for i in hepsi if parcalar[i].startswith(IMZALAR)]
if ilkler and len(hepsi) <= 7:
    print("Olmadı. Bütün sıralar deneniyor...")
    for ilk in ilkler:
        for kalan in itertools.permutations([i for i in hepsi if i != ilk]):
            birlestir((ilk,) + kalan)
print("Birleştirilemedi. Eksik parça olabilir veya dosyalar bir arşivin parçası değil.")
if not ilkler:
    print("Hiçbir parça arşiv başlığıyla başlamıyor. Başlık bozuksa: cat parcalar* > hepsi, sonra 03_bozuk_arsiv_onar.py")
