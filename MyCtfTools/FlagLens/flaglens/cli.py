"""Komut satırı: quick, deep, identify."""
import os
import re
import sys

from . import __version__
from . import rapor
from .bicim import Bicim
from .motor import SONUC_ADI, Motor

YARDIM = f"""FlagLens {__version__}: çıktıların ve dosyaların içinde flag arar.

  flaglens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  flaglens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  flaglens identify 'yazı'          Bu hangi şifreleme?

DOSYA yerine klasör veya tırnak içinde yazı da verebilirsin.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Sonuçlar {SONUC_ADI}/rapor.txt dosyasına yazılır."""

SURE = {"quick": 60, "deep": 900}


def klasor_sec():
    n, k = 1, SONUC_ADI
    while os.path.exists(k):
        n += 1
        k = f"{SONUC_ADI}_{n}"
    return k


def ayir(arg):
    """(hedefler, formatlar). Dosya olarak bulunmayan son kelime formattır."""
    hedef, bicim, i = [], [], 0
    while i < len(arg):
        a = arg[i]
        if a in ("-f", "--format") and i + 1 < len(arg):
            bicim.append(arg[i + 1])
            i += 2
            continue
        if a in ("-w", "--wordlist", "-p", "--profile", "--depth", "--min-score"):     # eski sürümün seçenekleri, artık gerekmiyor
            i += 2
            continue
        if a.startswith("--format="):
            bicim.append(a.split("=", 1)[1])
        elif a.startswith("--") or (a.startswith("-") and len(a) == 2 and a[1].isalpha()):
            print(f"Bilinmeyen seçenek geçildi: {a}")
        else:
            hedef.append(a)
        i += 1
    while len(hedef) > 1 and not os.path.exists(hedef[-1]) and re.fullmatch(r"[\w.\-]{2,30}[-:]?(?:\{\}?|\{\.\.\.\})?", hedef[-1]):
        bicim.append(hedef.pop())
    return hedef, bicim


def tara(mod, arg):
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: flaglens {mod} challenge.txt stmctf")
    if not bicim and sys.stdin.isatty():
        try:
            c = input("Yarışmanın flag formatı? Örnek: stmctf  (bilmiyorsan Enter): ").strip()
        except EOFError:
            c = ""
        bicim = [c] if c else []
    b = Bicim(bicim)
    ad = ", ".join(x + "{...}" if x in b.parantezli else x + "..." for x in b.adlar) if b.verildi else "verilmedi (flag{...}, ctf{...} ve benzerleri)"
    klasor = klasor_sec()
    m = Motor(b, derin=mod == "deep", sure=SURE[mod], klasor=klasor, haber=rapor.canli)
    print(f"FlagLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        if h == "-":
            m.metin_ekle(sys.stdin.buffer.read(), "ekrandan gelen yazı")
        elif os.path.exists(h):
            m.yol_ekle(h)
        elif re.fullmatch(r"[\w./\\-]+\.\w{1,5}", h) or h.startswith(("/", "./", "~")):
            sys.exit(f"Dosya bulunamadı: {h}\nBulunduğun klasördeki dosyalar için: ls")
        else:
            if len(h) < 40:
                print(f"'{h}' adında dosya yok, yazının kendisi inceleniyor.")
            m.metin_ekle(h.encode("utf-8", "surrogateescape"), "yazdığın metin")
    if not m.dosyalar:
        sys.exit("İncelenecek dosya yok.")
    print(f"{len(m.dosyalar)} dosya, {m.boyut / 1e6:.1f} MB inceleniyor... (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    try:
        m.calis()
    except KeyboardInterrupt:
        import time
        m.ele()
        m.sure_gecen = time.time() - m.bas
        m.notlar.append("Taramayı sen durdurdun, bitmedi.")
        print("\nDurduruldu.")
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)
    rapor.yaz(m, klasor, mod, ad, tek)
    rapor.ozet(m, klasor, mod, tek)


def identify(arg):
    from .tanima import tani
    if not arg:
        sys.exit("Yazıyı tırnak içinde ver. Örnek: flaglens identify 'SYNT{EBG13}'")
    a = " ".join(arg)
    if a == "-":
        a = sys.stdin.read()
    elif os.path.isfile(a):
        with open(a, encoding="utf-8", errors="replace") as f:
            a = f.read(200_000)
        print("(Dosyanın içeriğine bakılıyor)")
    s = tani(a)
    print(f"Yazı: {a.strip()[:80]}{'...' if len(a.strip()) > 80 else ''}\n")
    if not s:
        print("Tür belirlenemedi. dCode'daki Cipher Identifier sayfasını dene.")
        return
    for n, (p, tur, neden, yap) in enumerate(s, 1):
        duzey = "büyük ihtimalle" if p >= 85 else "olabilir" if p >= 55 else "zayıf ihtimal"
        print(rapor.boya("1;36" if n == 1 else "1", f"{n}. {tur}") + f"  ({duzey})")
        print(f"   Neden: {neden}")
        print(f"   Yap  : {yap}\n")


def main():
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("flaglens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{arg[0]}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
