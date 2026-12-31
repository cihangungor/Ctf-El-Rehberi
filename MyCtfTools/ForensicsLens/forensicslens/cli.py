"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "forensicslens_sonuc"
SURE = {"quick": 300, "deep": 2400}
RAM_SURE = {"quick": 900, "deep": 3600}
SEMBOL = "/usr/local/share/forensicslens/semboller"
YARDIM = f"""ForensicsLens {__version__}: disk imajında, RAM imajında ve adli dosyalarda (kayıt defteri, evtx, tarayıcı geçmişi...) flag arar.

  forensicslens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  forensicslens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  forensicslens identify DOSYA           Bu dosya ne? (disk mi, RAM mi, içinde ne var)

DOSYA yerine klasör de verebilirsin.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt dosyasına, inceleme raporu (kullanıcılar, silinen dosyalar, USB, geçmiş, komutlar...) {SONUC}/inceleme.txt dosyasına, çıkan dosyalar {SONUC}/cikan_dosyalar/ klasörüne yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def tara(mod, arg):
    try:
        from .adcrypt import sifreli_mi
        from .motor import Motor
        from .rapor import DOSYA, NOT
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil")
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: forensicslens {mod} challenge.img stmctf")
    for h in hedef:
        if not os.path.exists(h):
            sys.exit(f"Dosya bulunamadı: {h}\nBulunduğun klasördeki dosyalar için: ls")
    if not bicim and sys.stdin.isatty():
        try:
            c = input("Yarışmanın flag formatı? Örnek: stmctf  (bilmiyorsan Enter): ").strip()
        except EOFError:
            c = ""
        bicim = [c] if c else []
    b = Bicim(bicim)
    ad = ", ".join(x + "{...}" if x in b.parantezli else x + "..." for x in b.adlar) if b.verildi else "verilmedi (flag{...}, ctf{...} ve benzerleri)"
    klasor = klasor_sec()
    m = Motor(b, mod == "deep", SURE[mod], klasor)
    print(f"ForensicsLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    kilitli = [y for y, _, _ in m.imajlar if sifreli_mi(y)]
    if kilitli and sys.stdin.isatty():
        try:
            m.imaj_parolasi = input(f"{kilitli[0]} parolalı. Parolası (bilmiyorsan Enter, yaygın parolaları denerim): ").strip()
        except EOFError:
            pass
    n = len(m.dosyalar) + len(m.imajlar)
    if not n:
        sys.exit("İncelenecek dosya yok.")
    if any(t == "ram" for _, t, _ in m.imajlar):
        m.sure = RAM_SURE[mod]
    print(f"{n} dosya inceleniyor, en fazla {m.sure // 60} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    ozet = m.r.yaz(m.t, NOT)
    m.t.bilgi = [("İNCELEME", [f"Kullanıcılar, dosyalar, komutlar, USB, geçmiş: {klasor}/{DOSYA}"])] if ozet else []
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        c = []
        if ozet:
            c = ["\n" + "=" * 60, "İNCELEME RAPORU", NOT, ""] + ["  " + s[:170] for s in ozet[:45]] + ["", f"Hepsi: {klasor}/{DOSYA}"]
            if m.r.olaylar:
                c.append(f"Zaman çizelgesi: {klasor}/zaman_cizelgesi.csv")
        return c

    def durum():
        from flaglens.sonraki import YOK, YOL, Durum, sec, toplayicidan
        c = toplayicidan(m.t)
        if ozet:
            c.append(Durum(YOL + 0.5, "Delili inceledim: kullanıcılar, dosyalar, komutlar, saatler raporda", "Flag biçiminde bir yazı çıkmadı. Soru bir bilgi istiyor olabilir", f"Soru kullanıcı, program, saat, adres gibi bir bilgi soruyorsa cevabı buradan bul: `{klasor}/{DOSYA}`", f"Çıkan dosyalara gözünle bak: {klasor}/cikan_dosyalar/", "Forensics.md, 'Soru ne soruyor?' tablosu"))
        c.append(Durum(YOK, "Dosyanın türüne, içindekilere ve yazılarına baktım", "İşe yarar bir iz çıkmadı", f"Çıkan dosya varsa gözünle bak: {klasor}/cikan_dosyalar/", "Forensics.md, 'Takıldım' bölümü"))
        return sec(c, m.t.eksik, f"forensicslens deep {tek}" if mod == "quick" else "", m.b.verildi)
    m.t.kapat("ForensicsLens", __version__, mod, f"{n} dosya", ad, devam, durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    from . import imaj
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: forensicslens identify challenge.img")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        t, b = imaj.tur(y)
        print(f"\n{y}\n  Boy      : {os.path.getsize(y):,} bayt".replace(",", "."))
        if t == "disk":
            with open(y, "rb") as f:
                kilitli = f.read(8) == b"ADCRYPT\0"
            print(f"  Tür      : {'FTK Imager ile parolalanmış imaj' if kilitli else f'disk imajı ({b})'}")
            if b == "ham imaj" or b.startswith("ham"):
                with open(y, "rb") as f:
                    p, notlar = imaj.bolumler(f, os.path.getsize(y))
                for n, x in enumerate(p, 1):
                    print(f"  Bölüm {n}  : {x.fs or 'tanınmadı'}, {x.boy >> 20} MB, başlangıç sektörü {x.bas // 512}   ({x.ad})")
                for x in notlar:
                    print(f"  Not      : {x}")
        elif t == "ram":
            print(f"  Tür      : RAM imajı ({b})")
        else:
            with open(y, "rb") as f:
                v = f.read(20)
            ne = {b"regf": "Windows kayıt defteri (registry)", b"ElfF": "Windows olay kaydı (evtx)", b"SQLi": "SQLite veritabanı (tarayıcı geçmişi, telefon mesajı olabilir)", b"FILE": "NTFS dosya tablosu ($MFT)", b"MAM\x04": "Windows Prefetch (çalışan program kaydı)", b"L\0\0\0": "Windows kısayolu (lnk)"}.get(v[:4])
            print(f"  Tür      : {ne or 'disk veya RAM imajı değil. Resim, ses, belge ise: stegolens; ağ kaydı ise: networklens; yazı ise: flaglens'}")
            if not ne:
                continue
        print(f"  Yap      : forensicslens quick {y} stmctf")


def main():
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("forensicslens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        from stegolens.araclar import ARACLAR, var

        from . import motor
        assert motor
        for a, (paket, ne) in ARACLAR.items():
            print(f"  {'var ' if var(a) else 'YOK '} {a:12} {ne}" + ("" if var(a) else f"   → {paket if paket.startswith('pipx') else 'sudo ' + paket if paket.startswith('gem') else 'sudo apt install -y ' + paket}"))
        print(f"  {'var ' if os.path.isdir(SEMBOL) and os.listdir(SEMBOL) else 'YOK '} RAM sembolleri ({SEMBOL})")
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
