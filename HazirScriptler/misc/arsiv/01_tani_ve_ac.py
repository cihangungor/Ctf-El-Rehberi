#!/usr/bin/env python3
"""
BU NE ARŞİVİ? TANI VE AÇ
Uzantısı olmayan veya yanlış olan dosyanın türünü söyler, uygun araçla açar.
Araç kurulu değilse ne kuracağını yazar. Tek katman açar.

Kullanım:  python3 01_tani_ve_ac.py challenge
           python3 01_tani_ve_ac.py challenge parola
"""
import os, shutil, subprocess, sys

# (ilk baytlar, yeri, adı, araç, kurulacak paket)
TURLER = [
    (b"PK\x03\x04", 0, "ZIP (Word, Excel, APK, JAR da olabilir)", "7z", "7zip"),
    (b"Rar!", 0, "RAR", "unrar", "unrar"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", "7z", "7zip"),
    (b"\x1f\x8b", 0, "gzip (.gz)", "7z", "7zip"),
    (b"BZh", 0, "bzip2 (.bz2)", "7z", "7zip"),
    (b"\xfd7zXZ", 0, "xz (.xz)", "7z", "7zip"),
    (b"\x28\xb5\x2f\xfd", 0, "Zstandard (.zst)", "zstd", "zstd"),
    (b"\x04\x22\x4d\x18", 0, "LZ4 (.lz4)", "lz4", "lz4"),
    (b"LZIP", 0, "lzip (.lz)", "lzip", "lzip"),
    (b"\x89LZO", 0, "lzop (.lzo)", "lzop", "lzop"),
    (b"\x1f\x9d", 0, "compress (.Z)", "7z", "7zip"),
    (b"MSCF", 0, "Windows CAB", "7z", "7zip"),
    (b"\x60\xea", 0, "ARJ", "7z", "7zip"),
    (b"-lh", 2, "LHA / LZH", "lha", "lhasa"),
    (b"MSWIM", 0, "Windows WIM", "7z", "7zip"),
    (b"ustar", 257, "tar", "7z", "7zip"),
    (b"!<arch>\n", 0, "ar / Debian paketi (.deb)", "7z", "7zip"),
    (b"07070", 0, "cpio", "7z", "7zip"),
    (b"\xc7\x71", 0, "cpio", "7z", "7zip"),
    (b"hsqs", 0, "SquashFS (cihaz yazılımı)", "7z", "7zip"),
    (b"CD001", 32769, "ISO disk görüntüsü", "7z", "7zip"),
    (b"\x5d\x00\x00", 0, "LZMA (.lzma)", "7z", "7zip"),
]

if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
    sys.exit("Kullanım: python3 01_tani_ve_ac.py challenge [parola]")
dosya = sys.argv[1]
parola = sys.argv[2] if len(sys.argv) > 2 else ""
with open(dosya, "rb") as f:
    bas = f.read(33000)

for imza, yer, ad, arac, paket in TURLER:
    if bas[yer:yer + len(imza)] == imza:
        break
else:
    if dosya.endswith(".br"):
        ad, arac, paket = "Brotli (.br)", "brotli", "brotli"
    else:
        print("Tür tanınmadı. İlk baytlar:", bas[:16].hex(" "))
        sys.exit("Başlığı bozuk olabilir, dene: python3 03_bozuk_arsiv_onar.py " + dosya)

print("Tür :", ad)
if not shutil.which(arac):
    sys.exit(f"Önce kur: sudo apt install {paket}")

klasor, n = "acilan", 1
while os.path.exists(klasor):
    n += 1
    klasor = f"acilan_{n}"
os.makedirs(klasor)
tam = os.path.abspath(dosya)

if arac in ("zstd", "lz4", "lzip", "lzop", "brotli"):
    hedef = os.path.join(klasor, os.path.splitext(os.path.basename(dosya))[0])
    print(f"Komut: {arac} -dc < {dosya} > {hedef}")
    with open(dosya, "rb") as g, open(hedef, "wb") as c:
        r = subprocess.run([arac, "-dc"], stdin=g, stdout=c, stderr=subprocess.PIPE)
else:
    komut = {"unrar": ["unrar", "x", "-y", "-p" + (parola or "-"), tam],
             "lha": ["lha", "x", tam],
             }.get(arac, ["7z", "x", "-y", "-p" + parola, tam])
    print("Komut:", " ".join(komut))
    r = subprocess.run(komut, cwd=klasor, stdin=subprocess.DEVNULL, capture_output=True)

if r.returncode > 1:
    cikti = (r.stdout or b"") + (r.stderr or b"")
    if b"assword" in cikti:
        print("\nPAROLA İSTİYOR" + (" veya parola yanlış" if parola else "") + ".")
        print("Parolasız deneme: python3 04_sahte_sifre.py", dosya, " (yalnızca ZIP)")
        print("Parola arama    : python3 02_parola_bul.py", dosya)
    else:
        print("\nAÇILAMADI. Bozuk olabilir: python3 03_bozuk_arsiv_onar.py", dosya)
        print(cikti.decode("utf-8", "replace").strip()[-300:])
    sys.exit(1)

print(f"\nAçıldı → {klasor} klasörü:")
for k, _, ds in os.walk(klasor):
    for d in sorted(ds)[:30]:
        print("  ", os.path.join(k, d))
