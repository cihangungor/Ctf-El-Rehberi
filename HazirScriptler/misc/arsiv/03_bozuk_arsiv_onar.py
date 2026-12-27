#!/usr/bin/env python3
"""
AÇILMAYAN (BOZULMUŞ) ARŞİVİ ONAR
CTF'lerde arşivin ilk baytları bilerek bozulur. Bu script sırayla dener:
  ilk baytları düzeltme, silinmiş başlığı ekleme, baştaki fazlalığı atma,
  ters çevrilmiş dosyayı düzeltme, yazı halindeki (Hex, Base64) arşivi çözme.

Kullanım:  python3 03_bozuk_arsiv_onar.py challenge.rar
Kurulum:   sudo apt install 7zip unrar
"""
import base64, os, re, shutil, subprocess, sys, tempfile, zlib

BASLIKLAR = {                       # her türün olması gereken ilk baytları
    "zip": b"PK\x03\x04",
    "rar": b"Rar!\x1a\x07\x01\x00",     # RAR 5 (yeni)
    "rar ": b"Rar!\x1a\x07\x00",        # RAR 4 (eski)
    "7z": b"7z\xbc\xaf\x27\x1c",
    "gz": b"\x1f\x8b\x08",
    "bz2": b"BZh9",
    "xz": b"\xfd7zXZ\x00",
}

if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
    sys.exit("Kullanım: python3 03_bozuk_arsiv_onar.py challenge.rar")
for arac, paket in (("7z", "7zip"), ("unrar", "unrar")):
    if not shutil.which(arac):
        sys.exit("Önce kur: sudo apt install " + paket)
veri = open(sys.argv[1], "rb").read()
gecici = os.path.join(tempfile.mkdtemp(), "deneme")

def saglam_mi(icerik, tur):
    """Arşivi açmadan test eder. Yalnızca parola istiyorsa da sağlam sayılır."""
    if tur == "7z" and zlib.crc32(icerik[12:32]) != int.from_bytes(icerik[8:12], "little"):
        return False                                # 7z başlığının kendi kontrol değeri tutmuyor
    with open(gecici, "wb") as f:
        f.write(icerik)
    if tur.strip() == "rar":
        komut = ["unrar", "t", "-p-", gecici]
    else:
        komut = ["7z", "t", "-p", "-t" + {"gz": "gzip", "bz2": "bzip2"}.get(tur, tur), gecici]
    r = subprocess.run(komut, capture_output=True, stdin=subprocess.DEVNULL)
    if re.search(rb"\nOffset = [1-9]", r.stdout):             # başında fazlalık var, aşağıda atılacak
        return False
    return r.returncode == 0 or b"assword" in r.stdout.split(b"Path =")[-1] + r.stderr

def bitir(icerik, tur, aciklama):
    hedef = "onarilan." + tur.strip()
    with open(hedef, "wb") as f:
        f.write(icerik)
    print("BULUNDU:", aciklama)
    print("Kaydedildi:", hedef)
    print("Aç:", ("unrar x " if tur.strip() == "rar" else "7z x ") + hedef)
    sys.exit()

def dene(icerik, on_aciklama=""):
    for tur, imza in BASLIKLAR.items():             # olduğu gibi sağlam mı?
        if icerik.startswith(imza[:3]) and saglam_mi(icerik, tur):
            bitir(icerik, tur, on_aciklama or "dosya zaten sağlam, yalnızca uzantısı yanlış olabilir")
    for tur, imza in BASLIKLAR.items():             # başlığı yanlış veya silinmiş mi?
        n = len(imza)
        if saglam_mi(imza + icerik[n:], tur):
            bitir(imza + icerik[n:], tur, on_aciklama + f"ilk {n} bayt düzeltildi ({tur.strip()})")
        for eksik in range(n, 0, -1):
            if icerik.startswith(imza[eksik:]) and saglam_mi(imza[:eksik] + icerik, tur):
                bitir(imza[:eksik] + icerik, tur, on_aciklama + f"silinmiş {eksik} bayt eklendi ({tur.strip()})")
    for tur, imza in BASLIKLAR.items():             # başına fazladan bir şey mi eklenmiş?
        if len(imza) < 4:
            continue
        yer = icerik.find(imza, 1)
        if yer > 0 and saglam_mi(icerik[yer:], tur):
            bitir(icerik[yer:], tur, on_aciklama + f"baştaki {yer} fazla bayt atıldı ({tur.strip()})")

dene(veri)
dene(veri[::-1], "dosya ters çevrilmişti; ")
yazi = b"".join(veri.split())
hexli = re.sub(rb"\\x|0x|,", b"", yazi)
if re.fullmatch(rb"[0-9a-fA-F]+", hexli) and len(hexli) % 2 == 0:
    dene(bytes.fromhex(hexli.decode()), "Hex yazısından arşive çevrildi; ")
elif re.fullmatch(rb"[A-Za-z0-9+/]+=*", yazi):
    dene(base64.b64decode(yazi + b"=" * (-len(yazi) % 4)), "Base64 yazısından arşive çevrildi; ")

print("Onarılamadı. İlk baytlar:", veri[:16].hex(" "))
print("Elle bakmak için: hexedit " + sys.argv[1])
print("RAR ise WinRAR'ın onarımını dene: rar r " + sys.argv[1])
