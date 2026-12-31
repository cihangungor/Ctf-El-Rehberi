"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "stegolens_sonuc"
SURE = {"quick": 150, "deep": 1200}
YARDIM = f"""StegoLens {__version__}: resim, ses, video, PDF ve belgelere gizlenmiş flag'i arar.

  stegolens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  stegolens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  stegolens identify DOSYA           Bu dosya aslında ne? İçinde, sonunda bir şey var mı?

DOSYA yerine klasör de verebilirsin.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Sonuçlar {SONUC}/rapor.txt dosyasına, bakman gereken resimler {SONUC}/gozle_bak/ klasörüne yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def tara(mod, arg):
    try:
        from .motor import Motor
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil")
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: stegolens {mod} challenge.png stmctf")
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
    print(f"StegoLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    if not m.dosyalar:
        sys.exit("İncelenecek dosya yok.")
    print(f"{len(m.dosyalar)} dosya inceleniyor, en fazla {SURE[mod] // 60 if SURE[mod] % 60 == 0 else SURE[mod] / 60:g} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def durum():
        from flaglens.sonraki import YOK, Durum, sec, toplayicidan

        from . import yapi
        t = {yapi.tur(v[:4096]) or "" for _, v in m.dosyalar}
        gz = [x[1] for x in sorted(m.t.gozle, key=lambda x: -x[0])]
        if t & yapi.SES or any("spektrogram" in x[2] for x in m.t.gozle):
            d = Durum(YOK, "Sesin spektrogramını çıkardım, Mors, telefon tuşu, telsiz ve alt bitleri denedim", "Hiçbirinde okunur bir yazı çıkmadı", f"Spektrogram resmine gözünle bak: {gz[0]}" if gz else "", "Sesi kulakla dinle: ritim, bip, ters konuşma var mı?", "Stego.md, 9. bölüm (Ses analizi)")
        elif gz or t & yapi.RESIM:
            d = Durum(YOK, "Alt bitlere, renk kanallarına, dosyanın sonuna ve bilgilerine baktım", "Hiçbirinde okunur bir yazı çıkmadı", f"En şüpheli resme gözünle bak: `{gz[0]}`" if gz else "Resmi aç ve büyüterek bak: köşelerde küçük veya soluk yazı var mı?", f"Sonra diğerlerine: {klasor}/gozle_bak/" if gz else "", "Soruda geçen kelimeleri steghide parolası olarak dene: Stego.md, 4. bölüm")
        else:
            d = Durum(YOK, "Dosyanın türüne, içine gömülü dosyalara ve bütün yazılarına baktım", "Flag'e benzeyen bir şey çıkmadı", "Aşağıdaki İŞE YARAYABİLİR ve Not satırlarını oku", "Stego.md, 'Ne görüyorsun?' tablosundan devam et")
        return sec(toplayicidan(m.t) + [d], m.t.eksik, f"stegolens deep {tek}" if mod == "quick" else "", m.b.verildi)
    m.t.kapat("StegoLens", __version__, mod, f"{len(m.dosyalar)} dosya", ad, lambda k: [], durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    from . import yapi
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: stegolens identify challenge.png")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        with open(y, "rb") as f:
            v = f.read()
        t = yapi.tur(v)
        son = os.path.splitext(y)[1].lower().lstrip(".")
        from .araclar import calistir
        print(f"\n{y}")
        print(f"  Türü     : {t.upper() if t else 'bilinmiyor'}   ({calistir(['file', '-b', y], 10)[0].decode('utf-8', 'replace').strip()[:110]})")
        if t and son and son != t and (son, t) not in {("jpeg", "jpg"), ("tif", "tiff"), ("mov", "mp4"), ("webm", "mkv"), ("doc", "ole"), ("xls", "ole"), ("ppt", "ole"), ("docm", "docx"), ("jfif", "jpg"), ("jar", "zip")}:
            print(f"  Dikkat   : uzantısı .{son} ama aslında {t.upper()}. Adını .{t} yap.")
        if not t:
            for ad, d in yapi.onar(v):
                print(f"  Onarılır : {ad} → {yapi.tur(d).upper()}")
        if t == "png":
            for ad, _ in yapi.png_incele(v)[0]:
                print(f"  Bozuk    : {ad}")
        b = yapi.bitis(v, t) if t else None
        if b and v[b:].strip(b"\0\r\n "):
            print(f"  Sonunda  : fazladan {len(v) - b} bayt var (bayt {b})" + (f", {yapi.tur(v[b:].lstrip())} dosyası" if yapi.tur(v[b:].lstrip()) else ""))
        if t not in ("zip", "docx", "xlsx", "pptx"):
            for k, x, d in yapi.gomulu(v, t)[:8]:
                print(f"  İçinde   : {x.upper()} dosyası (bayt {k}, {len(d)} bayt)")
        oneri = "stegolens" if t in yapi.RESIM | yapi.SES | yapi.VIDEO | yapi.ARSIV | {"pdf", "ole"} or not t else "networklens" if t in ("pcap", "pcapng") else ""
        if oneri:
            print(f"  Yap      : {oneri} quick {y} stmctf")
        elif t in ("elf", "exe"):
            print("  Yap      : program dosyası, Reverse rehberine bak")


def main():
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("stegolens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        from .araclar import ARACLAR, var
        for a, (paket, ne) in ARACLAR.items():
            print(f"  {'var ' if var(a) else 'YOK '} {a:12} {ne}" + ("" if var(a) else f"   → sudo {paket if paket.startswith('gem') else 'apt install -y ' + paket}"))
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
