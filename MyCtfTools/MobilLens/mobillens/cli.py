"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "mobillens_sonuc"
SURE = {"quick": 180, "deep": 1800}
YARDIM = f"""MobilLens {__version__}: Android uygulamalarında (APK) flag arar.

  mobillens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  mobillens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  mobillens identify DOSYA           Paket adı, izinler, ekranlar, sürüm

Uygulama telefonunda veya bilgisayarında ÇALIŞTIRILMAZ, sanal makinede taklit edilir.
DOSYA: .apk, .xapk, .apks, .dex veya klasör.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt dosyasına, uygulama raporu (izinler, ekranlar, adresler, anahtarlar) {SONUC}/uygulama_raporu.txt dosyasına,
sunucuya attığı istekler ve hazır curl komutları {SONUC}/api_istekleri.txt dosyasına yazılır."""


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
        sys.exit(f"Dosya yazmadın. Örnek: mobillens {mod} challenge.apk stmctf")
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
    print(f"MobilLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    n = len(m.dosyalar)
    if not n:
        sys.exit("İncelenecek dosya yok.")
    print(f"{n} dosya inceleniyor, en fazla {m.sure // 60} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    if not m.uyg_say and not m.r.b:
        m.not_al("Android uygulaması bulunamadı. Diğer programlar için: reverselens quick DOSYA stmctf")
    api = m.api_yaz()
    ozet = m.r.yaz(m.t)
    if api:
        from .istek_rapor import DOSYA as API
        m.t.bilgi = m.t.bilgi + [("API İSTEKLERİ", [f"Uygulamanın sunucuya attığı {len(api)} istek ve hazır curl komutları: {klasor}/{API}"])]
    m.t.bilgi = m.t.bilgi + ([("UYGULAMA RAPORU", [f"İzinler, ekranlar, adresler, anahtarlar: {klasor}/{DOSYA}"])] if ozet else [])
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        c = []
        if m.kabul:
            c = ["\n" + "=" * 60, "DOĞRU PAROLA BULUNDU"] + [f"  {g}   ({ad}, uygulama şunu yazıyor: {y})" for ad, g, y in dict.fromkeys(m.kabul)] + ([] if k else ["  Uygulamanın içinde flag yok. Soruda 'bulduğun parolayı flag{...} içine yaz' deniyorsa cevap bu paroladır.", "  Yarışmanın formatına kendin yaz."])
        if api:
            c += ["\n" + "=" * 60, "API İSTEKLERİ: uygulama sunucuya şu istekleri atıyor, curl ile sen de dene"]
            for x, k in api[:6]:
                c += ["", "  " + x, "    " + k.replace("\n", "\n    ")]
            c += [""] + ([f"  ... {len(api) - 6} istek daha"] if len(api) > 6 else []) + [f"Açıklamalar ve hepsi: {klasor}/{API}"]
        if ozet:
            c += ["\n" + "=" * 60, "UYGULAMA RAPORU", NOT, ""] + ["  " + s[:170] for s in ozet[:45]] + ["", f"Hepsi: {klasor}/{DOSYA}"]
        return c

    def durum():
        from flaglens.sonraki import SON, YOK, YOL, Durum, sec, toplayicidan
        r, c = f"{klasor}/{DOSYA}", toplayicidan(m.t)
        kabul = list(dict.fromkeys(g for _, g, _ in m.kabul))
        if kabul:
            c.append(Durum(SON, f"Uygulamanın kabul ettiği parolayı buldum: {kabul[0]}", "Uygulama doğru parolada flag göstermiyor", "Soruda 'bulduğun parolayı flag{...} içine yaz' deniyorsa cevap bu parola. Yarışmanın formatına kendin yaz", "Denmiyorsa uygulamayı emülatörde aç, bu parolayı yaz: Mobil.md, 5. bölüm"))
        from reverselens.takildi import sifre_durumu
        c.append(sifre_durumu(m, list(m.r.b.get("UYGULAMANIN YAPTIKLARI", {})) + list(m.r.b.get("PROGRAMIN YAPTIKLARI", {}))))
        if any(not x.startswith("kodda") for x, _ in api):
            c.append(Durum(YOL + 0.05, "Uygulamanın sunucuya attığı istekleri çıkardım", "Flag büyük olasılıkla sunucuda, araç sunucuya bağlanmaz", f"Hazır curl komutlarını sırayla dene: `{klasor}/{API}`", "Mobil.md, 8. bölüm (API)", f"Soru flag değil bir bilgi (paket adı, izin, adres) istiyorsa rapordan bul: {r}"))
        if ozet:
            c.append(Durum(YOL + 0.5, "Uygulamayı inceledim: ekranlar, izinler, adresler, anahtarlar raporda", "İçinde flag biçiminde bir yazı çıkmadı", f"Soru paket adı, izin, adres gibi bir bilgi istiyorsa cevabı buradan bul: `{r}`", "Kodu JADX ile oku: Mobil.md, 1. ve 2. bölüm", "Gizli ekran veya düğme için uygulamayı emülatörde aç: Mobil.md, 5. bölüm"))
        c.append(Durum(YOK, "Dosyanın yazılarına baktım", "İçinde bir Android uygulaması bulamadım", f"Dosyanın türüne bak: `file '{hedef[0]}'`", "Program ise: `reverselens quick " + tek + "`"))
        return sec(c, m.t.eksik, f"mobillens deep {tek}" if mod == "quick" else "", m.b.verildi)
    m.t.kapat("MobilLens", __version__, mod, f"{n} dosya", ad, devam, durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    import tempfile

    from .motor import Motor
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: mobillens identify challenge.apk")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        from .apk import Apk
        with open(y, "rb") as f:
            v = f.read(1_000_000_000)
        print(f"\n{y}")
        try:
            import io
            import zipfile
            z = zipfile.ZipFile(io.BytesIO(v))
            ic = [x for x in z.namelist() if x.endswith(".apk")]
            if "AndroidManifest.xml" not in z.namelist() and ic:        # .xapk, .apks
                v = z.read(max(ic, key=lambda x: ("base" in x, z.getinfo(x).file_size)))
            p = Apk(v)
        except Exception:
            print("  Android uygulaması değil. Dene: reverselens identify " + y)
            continue
        m = Motor(Bicim([]), False, 60, tempfile.mkdtemp())
        from stegolens.motor import Is
        m.kimlik(Is(v, y, (), 0, os.path.basename(y)), p)
        for ad in ("UYGULAMA", "İZİNLER", "EKRANLAR", "SERVİSLER VE ALICILAR", "GÜVENLİK AYARLARI", "ADRESLER VE ANAHTARLAR"):
            if m.r.b.get(ad):
                print(f"\n  {ad}")
                for s in m.r.b[ad]:
                    print(f"    {s}")


def main():
    from reverselens import koru
    koru.basla()
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("mobillens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        import importlib.util
        for a, p, ne in (("unicorn", "python3-unicorn", "sanal işlemci (en önemlisi)"), ("capstone", "python3-capstone", "makine kodunu okuma"), ("numpy", "python3-numpy", "resimler"), ("PIL", "python3-pil", "resimler")):
            v = importlib.util.find_spec(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v else f"   → sudo apt install -y {p}"))
        for a, p, ne in (("jadx", "jadx", "APK kaynak kodunu elle okuma"), ("adb", "adb", "emülatöre uygulama kurma"), ("ghidra", "ghidra", ".so dosyalarını elle inceleme")):
            v = shutil.which(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v or not p else f"   → sudo apt install -y {p}"))
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
