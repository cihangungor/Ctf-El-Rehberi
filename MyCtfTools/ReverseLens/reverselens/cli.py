"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "reverselens_sonuc"
SURE = {"quick": 180, "deep": 1800}
YARDIM = f"""ReverseLens {__version__}: programların (EXE, ELF, .NET, Python, Java, betik) içinde flag arar.

  reverselens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  reverselens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  reverselens identify DOSYA           Bu program ne? (dil, derleyici, paketleyici)

Program bilgisayarında ÇALIŞTIRILMAZ, sanal bir işlemcide taklit edilir.
DOSYA yerine klasör de verebilirsin. APK (Android) dosyası için: mobillens
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt dosyasına, inceleme raporu (fonksiyonlar, karşılaştırılan değerler, kayıt defteri...) {SONUC}/inceleme.txt dosyasına yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def tara(mod, arg):
    try:
        from .motor import Motor
        from .rapor import DOSYA, NOT
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil python3-unicorn python3-capstone")
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: reverselens {mod} challenge.exe stmctf")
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
    print(f"ReverseLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    n = len(m.dosyalar)
    if not n:
        sys.exit("İncelenecek dosya yok.")
    print(f"{n} dosya inceleniyor, en fazla {m.sure // 60} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    m.son()
    ozet = m.r.yaz(m.t)
    m.t.bilgi = m.t.bilgi + ([("İNCELEME", [f"Program ne yapıyor, neyle karşılaştırıyor: {klasor}/{DOSYA}"])] if ozet else [])
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        c = []
        if m.kabul:
            c = ["\n" + "=" * 60, "DOĞRU PAROLA BULUNDU"] + [f"  {g}   ({ad}, program şunu yazıyor: {y})" for ad, g, y in dict.fromkeys(m.kabul)] + ([] if k else ["  Program içinde flag yok. Soruda 'bulduğun parolayı flag{...} içine yaz' deniyorsa cevap bu paroladır.", "  Yarışmanın formatına kendin yaz."])
        if ozet:
            c += ["\n" + "=" * 60, "İNCELEME RAPORU", NOT, ""] + ["  " + s[:170] for s in ozet[:45]] + ["", f"Hepsi: {klasor}/{DOSYA}"]
        if not k and m.apk:
            c.append(f"\nBu bir Android uygulaması. Şimdi: mobillens quick {tek}")
        elif not k and mod == "quick":
            c.append(f"\nŞimdi: {klasor}/{DOSYA} dosyasını oku. Yetmezse: reverselens deep {tek}")
        elif not k:
            c.append(f"\nŞimdi: {klasor}/{DOSYA} dosyasındaki 'ELLE DEVAM ET' bölümünü yap.")
        return c
    m.t.kapat("ReverseLens", __version__, mod, f"{n} dosya", ad, devam)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    from .kimlik import tani
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: reverselens identify challenge.exe")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        with open(y, "rb") as f:
            v = f.read(300_000_000)
        print(f"\n{y}\n  Boy      : {len(v):,} bayt".replace(",", "."))
        for ad, s in tani(v, y):
            print(f"  {ad:9}: {s}")


def main():
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("reverselens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        import importlib.util
        for a, p, ne in (("unicorn", "python3-unicorn", "sanal işlemci (en önemlisi)"), ("capstone", "python3-capstone", "makine kodunu okuma"), ("numpy", "python3-numpy", "resimler"), ("PIL", "python3-pil", "resimler")):
            v = importlib.util.find_spec(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v else f"   → sudo apt install -y {p}"))
        for a, p, ne in (("upx", "upx-ucl", "UPX paketini açma"), ("7z", "7zip", "arşivler"), ("ghidra", "ghidra", "elle inceleme"), ("jadx", "jadx", "JAR kaynak kodu"), ("ilspycmd", "", ".NET kaynak kodu (yoksa ReverseLens kendi okur)")):
            v = shutil.which(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v or not p else f"   → sudo apt install -y {p}"))
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
