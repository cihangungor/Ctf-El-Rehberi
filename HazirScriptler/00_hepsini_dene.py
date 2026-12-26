#!/usr/bin/env python3
"""
HEPSİNİ DENE — İLK BUNU ÇALIŞTIR
İç içe arşivleri açar. Parola gerekirse sırayla şunlara bakar:
  yandaki yazı dosyası, dosya adı, ZIP notu, resmin EXIF bilgisi, QR kod,
  bunların Base64/Hex çözülmüş hali, hash, 4 haneli PIN, kelime listesi.
Resmin sonuna gizlenmiş ZIP'leri de bulur.

Kullanım:  python3 00_hepsini_dene.py challenge.zip
İlk ZIP'in parolasını biliyorsan sonuna ekle:  python3 00_hepsini_dene.py challenge.zip parola
Kurulum:   sudo apt install p7zip-full john libimage-exiftool-perl zbar-tools wordlists
"""
import os, re, shutil, subprocess, sys, tempfile
import base64, codecs, hashlib, zipfile

# Soruda gördüğün kelimeleri de buraya ekleyebilirsin
SIK_PAROLALAR = ["infected", "password", "parola", "sifre", "flag", "ctf", "admin", "1234", "123456"]

def dosya_adlari(arsiv):
    """Parola, dosyanın kendi adı veya içindeki dosyanın adı olabilir."""
    adlar = [os.path.basename(arsiv)]
    r = subprocess.run(["7z", "l", "-slt", "-ba", "-p", arsiv], capture_output=True, text=True,
                       errors="ignore", stdin=subprocess.DEVNULL)
    adlar += [os.path.basename(s[7:]) for s in r.stdout.splitlines() if s.startswith("Path = ")]
    sonuclar = []
    for ad in adlar:
        sonuclar += [ad, ad.split(".")[0], os.path.splitext(ad)[0]]
    return [a for a in dict.fromkeys(sonuclar) if a]

def coz(yazi):
    """Yazıyı bilinen kodlamalarla çözmeyi dener."""
    sonuclar = []
    sade = "".join(yazi.split())
    dolgu = lambda s, n: s + "=" * (-len(s) % n)
    denemeler = [
        lambda: base64.b64decode(dolgu(sade, 4), validate=True),
        lambda: base64.urlsafe_b64decode(dolgu(sade, 4)),
        lambda: base64.b32decode(dolgu(sade.upper(), 8)),
        lambda: bytes.fromhex(sade.removeprefix("0x")),
        lambda: base64.b85decode(sade),
        lambda: base64.a85decode(sade),
        lambda: bytes(int(b, 2) for b in yazi.split()),           # 01100101 ...
        lambda: bytes(int(b) for b in yazi.split()),              # 101 108 ...
        lambda: codecs.decode(yazi, "rot13").encode(),
        lambda: yazi[::-1].encode(),                              # tersten
    ]
    for dene in denemeler:
        try:
            s = dene().decode("utf-8").strip()
        except Exception:
            continue
        if s and s.isprintable() and s != yazi:
            sonuclar.append(s)
    return sonuclar

def coz_hepsi(parcalar, kat=3):
    """Üst üste kodlanmış olabilir: çıkan sonucu tekrar çözer."""
    hepsi, simdiki = [], parcalar[:300]
    for _ in range(kat):
        simdiki = list(dict.fromkeys(s for p in simdiki for s in coz(p)))[:300]
        hepsi += simdiki
    return list(dict.fromkeys(hepsi))

RESIM = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".pdf", ".mp3", ".wav", ".mp4")

def exif_bilgileri(arsiv):
    """Yandaki resimlerin Comment, Author, Description gibi bilgilerini okur."""
    sonuclar = []
    for yol in komsular(arsiv):
        if not yol.lower().endswith(RESIM):
            continue
        r = subprocess.run(["exiftool", "-s", "-s", "-s", "-Comment", "-UserComment", "-Description",
                            "-ImageDescription", "-Artist", "-Author", "-Creator", "-Title", "-Subject",
                            "-Copyright", "-Keywords", "-Software", "-Make", "-Model", "-XPComment",
                            "-all", yol], capture_output=True, text=True, errors="ignore")
        for satir in r.stdout.splitlines():
            satir = satir.strip()
            sonuclar.append(satir)
            sonuclar += [p.strip() for p in re.split(r"[:=]", satir, maxsplit=1)[1:]]
            sonuclar += satir.split()
    return [s for s in dict.fromkeys(sonuclar) if s]

def qr_oku(arsiv):
    """Yandaki resimlerdeki QR kod ve barkodları okur."""
    sonuclar = []
    for yol in komsular(arsiv):
        if yol.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".gif")):
            r = subprocess.run(["zbarimg", "-q", "--raw", yol], capture_output=True, text=True, errors="ignore")
            for satir in r.stdout.splitlines():
                satir = satir.strip()
                sonuclar += [satir] + [p.strip() for p in re.split(r"[:=]", satir, maxsplit=1)[1:]]
    return [s for s in dict.fromkeys(sonuclar) if s]

def zip_yorumu(arsiv):
    """ZIP dosyalarına not eklenebilir. Bu not parolasız okunur."""
    try:
        with zipfile.ZipFile(arsiv) as z:
            notlar = [z.comment] + [i.comment for i in z.infolist()]
    except zipfile.BadZipFile:
        return []
    sonuclar = []
    for n in notlar:
        yazi = n.decode("utf-8", "ignore").strip()
        sonuclar += [yazi] + [p.strip() for p in re.split(r"[:=]", yazi, maxsplit=1)[1:]] + yazi.split()
    return [s for s in dict.fromkeys(sonuclar) if s]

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

def gizli_arsiv_cikar(klasor):
    """Resim, ses veya PDF'in sonuna eklenmiş arşivi ayrı dosyaya yazar."""
    for yol in dosyalar(klasor):
        if arsiv_mi(yol) or yol.endswith(".gizli.zip"):
            continue
        veri = open(yol, "rb").read()
        yer = veri.find(b"PK\x03\x04")
        if yer > 0:
            open(yol + ".gizli.zip", "wb").write(veri[yer:])
            print(f"    {os.path.basename(yol)} içinde gizli ZIP bulundu")

def adaylar(arsiv):
    """Hızlıdan yavaşa bütün yolları dener."""
    yield from SIK_PAROLALAR
    yazilar = metinler(arsiv)
    yield from yazilar
    yield from dosya_adlari(arsiv)
    ipuclari = zip_yorumu(arsiv)
    if shutil.which("exiftool"):
        ipuclari += exif_bilgileri(arsiv)
    if shutil.which("zbarimg"):
        ipuclari += qr_oku(arsiv)
    yield from ipuclari
    yield from coz_hepsi(yazilar + ipuclari)
    yield from hash_kir(arsiv)
    if shutil.which("john") and shutil.which("zip2john"):
        print("    ipucu bulunamadı, 4 haneli sayılar deneniyor...")
        with open(PIN_LISTESI, "w") as f:
            f.writelines(f"{i:04d}\n" for i in range(10000))
        yield from john_kir(arsiv, PIN_LISTESI)
        if os.path.isfile(LISTE):
            print("    kelime listesi deneniyor...")
            yield from john_kir(arsiv, LISTE)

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
    ilk = sys.argv[1]
    if not arsiv_mi(ilk):                   # verilen dosyanın kendisi resim olabilir
        os.makedirs(CIKTI + "/0000")
        shutil.copy(ilk, CIKTI + "/0000/")
        gizli_arsiv_cikar(CIKTI + "/0000")
        sira = [y for y in dosyalar(CIKTI) if arsiv_mi(y)]
    else:
        sira = [ilk]
    no = 0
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
        gizli_arsiv_cikar(klasor)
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
