#!/usr/bin/env python3
"""
SİHİRBAZ: SORULARI CEVAPLA, SENİN YERİNE AÇSIN
Türlerin sırasını (örnek: ZIP → RAR → gz → baştan) ve parolanın yerini sorar, ona göre açar.
Bir katmanda takılırsa durup sana sorar.

Kullanım:  python3 15_sihirbaz.py challenge.zip
Kurulum:   sudo apt install 7zip unrar john libimage-exiftool-perl zbar-tools wordlists
"""
import os, re, shutil, subprocess, sys, tempfile
import base64, codecs, hashlib, itertools, zipfile, zlib

def dosya_adlari(arsiv):
    """Parola, dosyanın kendi adı veya içindeki dosyanın adı olabilir."""
    adlar = [os.path.basename(arsiv)]
    r = subprocess.run(["7z", "l", "-slt", "-ba", "-p", arsiv], capture_output=True, text=True,
                       errors="ignore", stdin=subprocess.DEVNULL)
    adlar += [os.path.basename(s[7:]) for s in r.stdout.splitlines() if s.startswith("Path = ")]
    if shutil.which("unrar"):
        r = subprocess.run(["unrar", "lb", "-p-", arsiv], capture_output=True, text=True,
                           errors="ignore", stdin=subprocess.DEVNULL)
        adlar += [os.path.basename(s) for s in r.stdout.splitlines()]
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

def arsiv_notu(arsiv):
    """ZIP ve RAR dosyalarına not eklenebilir. Bu not çoğunlukla parolasız okunur."""
    notlar = []
    if zipfile.is_zipfile(arsiv):
        with zipfile.ZipFile(arsiv) as z:
            notlar = [n.decode("utf-8", "ignore") for n in [z.comment] + [i.comment for i in z.infolist()]]
    elif bas_oku(arsiv).startswith(b"Rar!") and shutil.which("unrar"):
        r = subprocess.run(["unrar", "l", "-p-", arsiv], capture_output=True, text=True,
                           errors="ignore", stdin=subprocess.DEVNULL)
        notlar = re.findall(r"Archive comment:\n(.*?)\n\s*Archive:", r.stdout, re.S)
    sonuclar = []
    for n in notlar:
        for yazi in [n.strip()] + n.strip().splitlines():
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
    """zip2john / rar2john / 7z2john + john ile parolayı arar."""
    bas = bas_oku(arsiv)[:4]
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

# ---------- Türler ----------

# menüdeki adı, açıklaması
MENU_TURLER = [("ZIP", ""), ("RAR", ""), ("7z", ""), ("tar", ""), ("gz", "tar.gz ve tgz de bu"), ("bz2", "tar.bz2 de bu"),
          ("xz", "tar.xz de bu"), ("zst", ""), ("lz4", ""), ("lzma", ""), ("lzip", ""), ("lzop", ""), ("Z", "compress"),
          ("br", "Brotli"), ("diğer", "cab, arj, iso, cpio, wim..."),
          ("Base64", "yazı olarak kodlanmış"), ("Hex", "yazı olarak kodlanmış"), ("ters", "dosya tersten yazılmış")]
BASLIK = {"ZIP": [b"PK\x03\x04"], "RAR": [b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00"], "7z": [b"7z\xbc\xaf\x27\x1c"],
          "gz": [b"\x1f\x8b\x08"], "bz2": [b"BZh9"], "xz": [b"\xfd7zXZ\x00"], "zst": [b"\x28\xb5\x2f\xfd"],
          "lz4": [b"\x04\x22\x4d\x18"], "lzip": [b"LZIP"], "lzop": [b"\x89LZO"], "Z": [b"\x1f\x9d"]}
PAROLALI = ("ZIP", "RAR", "7z")

def tur_bul(yol):
    """Dosyanın gerçek türü. Arşiv değilse None."""
    if not arsiv_mi(yol):
        return None
    bas = bas_oku(yol)
    for tur, imzalar in BASLIK.items():
        if any(bas.startswith(i[:4]) for i in imzalar):
            return tur
    if bas[257:262] == b"ustar":
        return "tar"
    if bas[:3] == b"\x5d\0\0":
        return "lzma"
    return "br" if yol.endswith(".br") else "diğer"

GECICI2 = tempfile.mkdtemp()

def gecici_yaz(veri, ad="deneme"):
    yol = os.path.join(GECICI2, ad)
    with open(yol, "wb") as f:
        f.write(veri)
    return yol

def saglam_mi(veri, tur):
    """Başlığı düzeltilmiş dosya gerçekten arşiv mi? (Parola istiyorsa da olur.)"""
    if tur == "7z" and zlib.crc32(veri[12:32]) != int.from_bytes(veri[8:12], "little"):
        return False
    yol = gecici_yaz(veri)
    if tur in PAROLALI:
        komut = ["unrar", "t", "-p-", yol] if tur == "RAR" else ["7z", "t", "-p", "-t" + tur.lower(), yol]
        if not shutil.which(komut[0]):
            return False
        r = subprocess.run(komut, capture_output=True, stdin=subprocess.DEVNULL)
        return r.returncode == 0 or b"assword" in r.stdout.split(b"Path =")[-1] + r.stderr
    klasor = os.path.join(GECICI2, "acik")
    sonuc = ac(yol, klasor, "")
    shutil.rmtree(klasor, ignore_errors=True)
    return sonuc

def cevir(veri, tur):
    """Base64, Hex ve ters katmanlarını çözer."""
    sade = b"".join(veri.split())
    try:
        if tur == "Base64" and re.fullmatch(rb"[A-Za-z0-9+/_-]{8,}=*", sade):
            sade = sade.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
            return base64.b64decode(sade + b"=" * (-len(sade) % 4))
        if tur == "Hex":
            sade = re.sub(rb"\\x|0x|,", b"", sade)
            if re.fullmatch(rb"[0-9a-fA-F]{8,}", sade):
                return bytes.fromhex(sade.decode())
        if tur == "ters":
            return veri[::-1]
    except ValueError:
        pass
    return None

def yazi_mi(veri):
    try:
        yazi = veri.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(h.isprintable() or h in "\r\n\t" for h in yazi)

def donustur(yol, beklenen, sonraki):
    """Arşiv gibi görünmeyen dosyayı çözmeyi dener. (tür, yeni veri) veya None döner."""
    if os.path.getsize(yol) > 200_000_000:
        return None
    veri = open(yol, "rb").read()
    if FLAG.search(veri) and yazi_mi(veri):
        return None
    if beklenen in ("Base64", "Hex", "ters"):
        yeni = cevir(veri, beklenen)
        if yeni and (arsiv_mi(gecici_yaz(yeni)) or sonraki in ("br", "ters") or FLAG.search(yeni)
                     or (beklenen != "ters" and yazi_mi(yeni))
                     or (beklenen == "ters" and sonraki in ("Base64", "Hex") and cevir(yeni, sonraki))):
            return beklenen, yeni
    if beklenen == "br" and shutil.which("brotli"):
        r = subprocess.run(["brotli", "-dc"], input=veri, capture_output=True)
        if r.returncode == 0 and r.stdout:
            return "br", r.stdout
    for tur in ("Hex", "Base64", "ters"):           # sırada yoksa bile arşiv çıkıyorsa al
        yeni = cevir(veri, tur)
        if yeni and arsiv_mi(gecici_yaz(yeni)):
            return tur, yeni
    for imza in BASLIK.get(beklenen, []):           # sıra "RAR" diyor ama başlığı bozuk olabilir
        yeni = imza + veri[len(imza):]
        if saglam_mi(yeni, beklenen):
            return "bozuk başlık", yeni
    return None

# ---------- Parola yerleri ----------

def yazidan(arsiv):
    yazilar = metinler(arsiv)
    return yazilar + coz_hepsi(yazilar)

def exiften(arsiv):
    arac_lazim2("exiftool", "libimage-exiftool-perl")
    bilgiler = exif_bilgileri(arsiv)
    return bilgiler + coz_hepsi(bilgiler, kat=2)

def qrdan(arsiv):
    arac_lazim2("zbarimg", "zbar-tools")
    okunan = qr_oku(arsiv)
    return okunan + coz_hepsi(okunan, kat=2)

def nottan(arsiv):
    notlar = arsiv_notu(arsiv)
    return notlar + coz_hepsi(notlar, kat=2)

def arac_lazim2(arac, paket):
    if not shutil.which(arac):
        sys.exit(f"Bunun için önce kur: sudo apt install {paket}")

def pinden(arsiv):
    for hane in ([AYAR["hane"]] if AYAR["hane"] else [4, 3, 2, 1, 5, 6]):
        print(f"      {hane} haneli sayılar deneniyor...")
        with open(PIN_LISTESI, "w") as f:
            f.writelines(f"{i:0{hane}d}\n" for i in range(10 ** hane))
        yield from john_kir(arsiv, PIN_LISTESI)

def listeden(arsiv):
    print("      kelime listesi deneniyor, uzun sürebilir...")
    return john_kir(arsiv, LISTE)

def kaliptan(arsiv):
    """parola# -> parola1, parola2 ... Son tutan sayının çevresinden başlar."""
    son = AYAR["son_sayi"]
    for i in sorted(range(1001), key=lambda i: abs(i - son)):
        for yazim in dict.fromkeys((str(i), f"{i:02d}", f"{i:03d}")):
            AYAR["denenen_sayi"] = i
            yield AYAR["kalip"].replace("#", yazim)

# menüdeki adı, fonksiyon, üst klasörlere de bakılsın mı
YERLER = [
    ("Parolayı biliyorum, kendim yazacağım (birden çok olabilir)", lambda a: AYAR["parolalar"], False),
    ("Yandaki yazı dosyasında (Base64, Hex gibi kodlanmışsa da çözer)", yazidan, True),
    ("Dosyanın adında", dosya_adlari, True),
    ("Yandaki resmin EXIF bilgisinde", exiften, True),
    ("Yandaki QR kodda", qrdan, True),
    ("Arşivin notunda (comment)", nottan, True),
    ("Yandaki dosyada hash olarak (MD5, SHA...)", hash_kir, True),
    ("Kalıplı: parola1, parola2, parola3 ...", kaliptan, False),
    ("Sayı (PIN)", pinden, False),
    ("Kelime listesinde (rockyou veya kendi listem)", listeden, False),
    ("Bu katmanda parola yok", lambda a: [], False),
    ("Bilmiyorum, hepsini dene", None, False),
]
HEPSI = [2, 3, 6, 4, 5, 7, 9]            # "bilmiyorum" denince bu sırayla
AYAR = {"parolalar": [], "kalip": "", "hane": 0, "son_sayi": 0, "denenen_sayi": 0}
ATA = {}                                 # dosya -> hangi dosyanın içinden çıktı

def parola_adaylari(arsiv, yerler):
    """Önce arşivin yanına, sonra daha önce açılan klasörlere bakar."""
    denendi = set()
    for no in yerler:
        for y in (HEPSI if no == 12 else [no]):
            _, bul, yukari = YERLER[y - 1]
            if no == 12 and ((y == 4 and not shutil.which("exiftool")) or (y == 5 and not shutil.which("zbarimg"))
                             or (y == 9 and not shutil.which("john"))):
                continue
            simdiki = arsiv
            while simdiki:
                for p in bul(simdiki):
                    if p and p not in denendi and "\0" not in p and len(p) < 500:
                        denendi.add(p)
                        yield p
                simdiki = ATA.get(simdiki) if yukari else None

# ---------- Sorular ----------

def sor(metin):
    try:
        return input(metin).strip()
    except EOFError:
        sys.exit("\nCevap gelmedi, çıkılıyor.")

def evet_mi(metin, bilmiyorum=False):
    while True:
        c = sor(f"{metin} ({'E/H/B' if bilmiyorum else 'E/H'}): ").lower().replace("i̇", "i")
        if c[:1] in ("e", "y"):
            return True
        if c[:1] in ("h", "n"):
            return False
        if bilmiyorum and c[:1] == "b":
            return None
        print("  E (evet) veya H (hayır) yaz." + (" Bilmiyorsan B yaz." if bilmiyorum else ""))

def numara_sor(metin, enfazla, bos=False):
    while True:
        c = sor(metin)
        if bos and c in ("", "0"):
            return 0
        if c.isdigit() and 1 <= int(c) <= enfazla:
            return int(c)
        print(f"  1 ile {enfazla} arasında bir sayı yaz.")

def menu(baslik, satirlar):
    print("\n" + baslik)
    for i, s in enumerate(satirlar, 1):
        print(f"  {i:2}) {s}")

def dizi_sor(ad, enfazla, adlar):
    """1., 2., 3. ... diye sorar. 0 veya Enter bitirir."""
    print("  Sırayla seç. Bitince 0 yaz. Dizi sonuna gelince baştan tekrarlanır.")
    secilen = []
    while True:
        n = numara_sor(f"  {len(secilen) + 1}. {ad} (0 = bitti): ", enfazla, bos=True)
        if n == 0:
            if secilen:
                return secilen
            print("  En az bir tane seç.")
            continue
        secilen.append(n)
        print("     → " + " → ".join(adlar[i - 1] for i in secilen))

def yer_ayari(yer):
    """Seçilen parola yerinin ek sorusu varsa sorar."""
    global LISTE
    if yer == 1:
        c = sor("  Parola nedir? (Birden çoksa aralarına virgül koy veya liste dosyasının adını yaz): ")
        if os.path.isfile(c):
            AYAR["parolalar"] += open(c, encoding="utf-8", errors="ignore").read().split("\n")
        else:
            AYAR["parolalar"] += [c] + [p.strip() for p in c.split(",")]
        AYAR["parolalar"] = [p.rstrip("\r") for p in AYAR["parolalar"] if p.strip()]
    elif yer == 8:
        while "#" not in AYAR["kalip"]:
            AYAR["kalip"] = sor("  Kalıbı yaz, sayının yerine # koy (örnek: parola#): ")
    elif yer == 9:
        AYAR["hane"] = numara_sor("  Kaç haneli? (bilmiyorsan Enter): ", 7, bos=True)
    elif yer == 10:
        c = sor(f"  Liste dosyası (Enter = {LISTE}): ")
        LISTE = c or LISTE
        if not os.path.isfile(LISTE):
            print("  Bu dosya yok:", LISTE)
            print("  rockyou kapalıysa: sudo gunzip /usr/share/wordlists/rockyou.txt.gz")
    if yer in (9, 10):
        arac_lazim2("john", "john")

def dosya_sor():
    if len(sys.argv) > 1 and os.path.isfile(sys.argv[1]):
        return sys.argv[1]
    dosyalar_ = [d for d in sorted(os.listdir(".")) if os.path.isfile(d) and not d.endswith((".py", ".md"))]
    if not dosyalar_:
        sys.exit("Bu klasörde dosya yok. Kullanım: python3 15_sihirbaz.py challenge.zip")
    menu("Soru dosyası hangisi?", dosyalar_)
    return dosyalar_[numara_sor("Numara: ", len(dosyalar_)) - 1]

def sorular(dosya):
    adlar = [t for t, _ in MENU_TURLER]
    print("\nDosya      :", dosya)
    print("İlk katman :", tur_bul(dosya) or "arşiv gibi görünmüyor (kodlanmış veya bozuk olabilir)")

    c = evet_mi("\n1) Sıkıştırma türü hep aynı mı? Bilmiyorsan B, script kendisi tanır.", bilmiyorum=True)
    turler = []
    if c is not None:
        menu("Türler:", [t + (f"  ({a})" if a else "") for t, a in MENU_TURLER])
        if c:
            turler = [adlar[numara_sor("  Hangisi? Numara: ", len(adlar)) - 1]]
        else:
            turler = [adlar[i - 1] for i in dizi_sor("tür", len(adlar), adlar)]

    yerler = []
    if evet_mi("\n2) Parola var mı?"):
        yer_adlari = [y[0] for y in YERLER]
        menu("Parola nerede?", yer_adlari)
        if evet_mi("  Parolanın yeri her katmanda aynı mı?"):
            yerler = [numara_sor("  Nerede? Numara: ", len(YERLER))]
        else:
            yerler = dizi_sor("parola yeri", len(YERLER), [a.split(" (")[0] for a in yer_adlari])
        for y in dict.fromkeys(yerler):
            yer_ayari(y)

    bicim = sor("\n3) Flag formatı? Örnek: stmctf  (bilmiyorsan Enter): ").rstrip("{} .")

    print("\n--- Özet ---")
    print("Sıra   :", " → ".join(turler) + (" → (baştan)" if len(turler) > 1 else "") if turler else "otomatik tanınacak")
    print("Parola :", " → ".join(YERLER[y - 1][0].split(" (")[0] for y in yerler) if yerler else "yok")
    print("Flag   :", bicim + "{...}" if bicim else "xxx{...} şeklindeki her şey")
    return turler, yerler, bicim

# ---------- Açma ----------

GENEL = re.compile(rb"[A-Za-z0-9_]{2,20}\{[^{}\r\n\0]{3,150}\}")
FLAG = GENEL
BULUNAN = []

def flag_bak(yollar):
    for y in yollar:
        if arsiv_mi(y):
            continue
        for f in FLAG.findall(open(y, "rb").read()):
            yazi = f.decode("utf-8", "replace")
            if yazi.isprintable() and (yazi, y) not in BULUNAN:
                BULUNAN.append((yazi, y))
                print("      *** FLAG OLABİLİR:", yazi)

def takildi(arsiv, klasor):
    """Parola bulunamadı: kullanıcıya sorar. Açılırsa parolayı, vazgeçilirse None döner."""
    while True:
        print(f"\n  TAKILDI: {arsiv} parola istiyor, söylediğin yerde bulunamadı.")
        yanindaki = komsular(arsiv)
        if yanindaki:
            print("  Yanındaki dosyalar:", ", ".join(os.path.basename(y) for y in yanindaki[:10]))
        print("   1) Parolayı kendim yazacağım\n   2) Başka bir yere baksın\n   3) Hepsini denesin\n   4) Dur")
        c = numara_sor("  Seçimin: ", 4)
        if c == 4:
            return None
        if c == 1:
            adaylar = [sor("  Parola: ")]
        elif c == 2:
            menu("Parola nerede?", [y[0] for y in YERLER])
            y = numara_sor("  Numara: ", len(YERLER))
            yer_ayari(y)
            adaylar = parola_adaylari(arsiv, [y])
        else:
            adaylar = parola_adaylari(arsiv, [12])
        for p in adaylar:
            if ac(arsiv, klasor, p):
                return p

def coz_katmanlar(dosya, turler, yerler):
    sira, no, bilinen = [(dosya, 0)], 0, []
    while sira:
        if no >= 5000:
            print("5000 katman açıldı, sonsuz döngü olabilir. Duruldu.")
            break
        yol, adim = sira.pop(0)
        beklenen = turler[adim % len(turler)] if turler else None
        sonraki = turler[(adim + 1) % len(turler)] if turler else None
        klasor = os.path.join(CIKTI, f"{no + 1:04d}")
        tur, parola = tur_bul(yol), ""
        if tur is None:
            cikan = donustur(yol, beklenen, sonraki)
            if not cikan:
                continue                            # son dosya veya ipucu, geç
            tur, veri = cikan
            os.makedirs(klasor)
            with open(os.path.join(klasor, os.path.splitext(os.path.basename(yol))[0] + ".cozuldu"), "wb") as f:
                f.write(veri)
        elif not ac(yol, klasor, ""):
            if tur not in PAROLALI:
                print(f"[{no + 1}] AÇILAMADI: {yol} ({tur}) bozuk olabilir.")
                print("      Dene: misc/arsiv klasöründeki 03_bozuk_arsiv_onar.py")
                continue
            kac = no % len(yerler) if yerler else 0
            siradaki = yerler[kac:] + yerler[:kac]
            for parola in itertools.chain(bilinen, parola_adaylari(yol, siradaki)):
                if ac(yol, klasor, parola):
                    AYAR["son_sayi"] = AYAR["denenen_sayi"]
                    break
            else:
                parola = takildi(yol, klasor)
                if parola is None:
                    break
            bilinen = [parola] + [b for b in bilinen if b != parola][:20]
        no += 1
        fark = ""
        if turler and tur != "bozuk başlık":
            if tur == beklenen:
                adim += 1
            elif tur in turler:                     # sıra kaymış: dizide bir sonraki aynı türe atla
                fark = f"   (sırada {beklenen} vardı)"
                while turler[adim % len(turler)] != tur:
                    adim += 1
                adim += 1
            elif tur != "tar":                      # tar.gz içinden çıkan tar normaldir
                fark = f"   (sırada {beklenen} vardı)"
        print(f"[{no}] {tur}: {os.path.basename(yol)}" + (f"   parola: {parola}" if parola else "") + fark)
        cikanlar = dosyalar(klasor)
        flag_bak(cikanlar)
        for y in cikanlar:
            ATA[y] = yol
        arsivler = [y for y in cikanlar if arsiv_mi(y) and not re.search(r"\.part0*([2-9]|\d\d+)\.rar$", y)]
        sira += [(y, adim) for y in arsivler or cikanlar]
    return no

def basla():
    global FLAG
    print("=== İÇ İÇE ARŞİV SİHİRBAZI ===   (çıkmak için Ctrl+C)")
    arac_lazim2("7z", "7zip")
    dosya = dosya_sor()
    sys.argv[1:] = [dosya]                          # diğer fonksiyonlar buradan okuyor
    while True:
        AYAR.update(parolalar=[], kalip="", hane=0)
        turler, yerler, bicim = sorular(dosya)
        if evet_mi("Böyle başlayayım mı?"):
            break
    if bicim:
        FLAG = re.compile(re.escape(bicim).encode() + rb"\s*\{[^{}\0]{1,200}\}", re.I)
    print()
    flag_bak([dosya])
    no = coz_katmanlar(dosya, turler, yerler)

    print(f"\n--- Bitti: {no} katman açıldı ---")
    if BULUNAN:
        for yazi, y in BULUNAN:
            print("FLAG:", yazi, "  <-", y)
        return
    print("Flag görülmedi. Son dosyalar:")
    for y in [y for y in dosyalar(CIKTI) if not arsiv_mi(y)][-10:]:
        print("  ", y)
        if bicim:
            for f in GENEL.findall(open(y, "rb").read())[:3]:
                print("      buna benziyor:", f.decode("utf-8", "replace"))
    print("Bu dosyalara elle bak: file, strings. Resimse Stego rehberine geç.")

if __name__ == "__main__":
    try:
        basla()
    except KeyboardInterrupt:
        print("\nDurduruldu. Açılanlar:", CIKTI)
