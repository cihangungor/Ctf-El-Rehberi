"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "zararlilens_sonuc"
SURE = {"quick": 300, "deep": 2400}
YARDIM = f"""ZararliLens {__version__}: zararlı yazılım sorularını çalıştırmadan inceler, şifrelenmiş dosyayı geri açar.

  zararlilens quick ZARARLI stmctf                   Zararlıyı incele (önce bunu dene)
  zararlilens quick ZARARLI SIFRELI_DOSYA stmctf     Fidye yazılımı: şifrelediği dosyayı geri aç
  zararlilens deep  ZARARLI SIFRELI_DOSYA stmctf     Quick bulamazsa: daha uzun arama
  zararlilens identify ZARARLI                       Hash'leri, türü, VirusTotal sayfası

Zararlı bilgisayarında ÇALIŞTIRILMAZ, sahte dosyalarla sanal bir işlemcide taklit edilir.
Birden çok dosya varsa hepsini bir klasöre koy, klasörü ver.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt, inceleme (C2, port, indirilen dosyalar...) {SONUC}/zararli_raporu.txt,
geri açılan dosyalar {SONUC}/kurtarilan_dosyalar/ içine yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def sor(soru):
    if not sys.stdin.isatty():
        return ""
    try:
        return input(soru).strip().strip("'\"")
    except EOFError:
        return ""


def tara(mod, arg):
    try:
        from .motor import PROGRAM, Motor
        from .zrapor import DOSYA, NOT
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil python3-unicorn python3-capstone")
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: zararlilens {mod} zararli.exe stmctf")
    for h in hedef:
        if not os.path.exists(h):
            sys.exit(f"Dosya bulunamadı: {h}\nBulunduğun klasördeki dosyalar için: ls")
    if not bicim:
        c = sor("Yarışmanın flag formatı? Örnek: stmctf  (bilmiyorsan Enter): ")
        bicim = [c] if c else []
    b = Bicim(bicim)
    ad = ", ".join(x + "{...}" if x in b.parantezli else x + "..." for x in b.adlar) if b.verildi else "verilmedi (flag{...}, ctf{...} ve benzerleri)"
    klasor = klasor_sec()
    m = Motor(b, mod == "deep", SURE[mod], klasor)
    print(f"ZararliLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    n = len(m.dosyalar)
    if not n:
        sys.exit("İncelenecek dosya yok.")
    if len(hedef) > 1:                              # açıkça ikinci dosya verilmiş: şifrelenmiş dosyadır
        for h in hedef[1:]:
            if os.path.isfile(h) and not PROGRAM.search(h) and all(os.path.basename(x.yer) != os.path.basename(h) for x in m.sifreli) and not h.lower().endswith((".zip", ".pcap", ".pcapng", ".txt", ".key", ".pem", ".7z", ".rar")):
                m.sifreli_ekle(h)
    print(f"{n} dosya inceleniyor, en fazla {m.sure // 60} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    if not m.sifreli and m.programlar:
        m.yazi = b"\n".join(m.toplanan).decode("utf-8", "replace")
        if m.fidye_mi():
            print("\n  Bu program dosya şifreliyor gibi görünüyor (fidye yazılımı).")
            c = sor("  Şifrelenmiş dosyanın adını yaz (yoksa Enter): ")
            if c and os.path.isfile(c):
                m.sifreli_ekle(c)
            elif c:
                print(f"  Dosya bulunamadı: {c}")
            else:
                m.zr.ekle("ELLE DEVAM ET", f"Program dosya şifreliyor gibi. Soruda şifrelenmiş dosya da verildiyse: zararlilens {mod} {arg[0]} SIFRELI_DOSYA {' '.join(bicim)}".rstrip())
    m.son()
    m.r.yaz(m.t)
    m.virustotal()
    if m.r.b:
        m.zr.ekle("ELLE DEVAM ET", f"Kodun ayrıntısı (fonksiyonlar, karşılaştırmalar): {klasor}/inceleme.txt")
    ozet = m.zr.yaz(m.t)
    m.t.bilgi = m.t.bilgi + ([("ZARARLI İNCELEMESİ", [f"C2, port, indirilen dosyalar, hash'ler: {klasor}/{DOSYA}"])] if ozet else [])
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        c = []
        if m.acilan:
            c += ["\n" + "=" * 60, f"{len(m.acilan)} DOSYA GERİ AÇILDI"] + [f"  {h}  →  {y}\n     Yöntem: {yo}" + "".join(f"\n     {a}" for a in ay) for h, y, yo, ay in m.acilan] + ["  Açılan dosyaya kendin de bak: içinde yazı veya resim olarak flag olabilir."]
        elif m.sifreli:
            c += ["\n" + "=" * 60, "ŞİFRELİ DOSYA AÇILAMADI"] + [f"  {s}" for s in dict.fromkeys(m.kilit_not)]
        if ozet:
            c += ["\n" + "=" * 60, "ZARARLI İNCELEMESİ", NOT, ""] + ["  " + s[:180] for s in ozet[:60]] + (["  ..."] if len(ozet) > 60 else []) + ["", f"Hepsi: {klasor}/{DOSYA}"]
        return c

    def durum():
        from flaglens.sonraki import RESIM, SON, YOK, YOL, Durum, sec, toplayicidan
        from reverselens.takildi import adaylar
        c = toplayicidan(m.t) + [x for x in adaylar(m, f"{klasor}/inceleme.txt") if "ZararliLens ile incele" not in "".join(x.simdi)]
        if m.acilan:
            h, y, yo, _ = next((x for x in m.acilan if RESIM.search(x[1])), m.acilan[0])
            ad = os.path.basename(h)
            if RESIM.search(y):
                c.append(Durum(SON - 0.1, f"{ad} dosyasının şifresini çözdüm, içinden resim çıktı", "Resimdeki yazıyı kesin okuyamadım", f"Resmi aç, flag'i gözünle oku ve kendin yaz: `{y}`", f"Yazı net değilse aynı resmin diğer hallerine bak: {klasor}/gozle_bak/"))
            else:
                c.append(Durum(SON - 0.1, f"{ad} dosyasının şifresini çözdüm", "Açılan dosyada flag biçiminde bir yazı çıkmadı", f"Dosyayı aç ve oku: `{y}`", f"Açılan dosyaların hepsi: {klasor}/kurtarilan_dosyalar/"))
        elif m.sifreli:
            n = [x for x in dict.fromkeys(m.kilit_not) if "nomoreransom" in x]
            c.append(Durum(YOL if n else YOL + 0.3, "Şifreli dosyayı " + ("ve şifreleyen programı inceledim" if m.programlar else "inceledim, bilinen fidye yazılımı anahtarlarını denedim"), "Dosyayı açamadım" + ("" if m.programlar else ", şifreleyen program elimde yok"), n[0] if n else "", "" if m.programlar else "Şifreleyen program soruda verildiyse onu da aynı klasöre koy, klasörü ver", f"FİDYE YAZILIMI bölümünü oku: {klasor}/{DOSYA}"))
        if ozet:
            c.append(Durum(YOL + 0.5, "Zararlıyı inceledim: C2 adresi, indirdikleri, çalıştırdığı komutlar raporda", "İçinde flag biçiminde bir yazı yok. Bu sorularda çoğu zaman bir bilgi sorulur", f"Soru adres, port, dosya adı, hash gibi bir bilgi istiyorsa cevabı buradan bul: `{klasor}/{DOSYA}`", "Raporda bir bağlantı varsa sorunun devamı orada olabilir. Bağlantıyı yalnızca sanal makinede aç"))
        c.append(Durum(YOK, "Dosyanın yazılarına ve davranışına baktım", "Zararlı bir iz bulamadım", "Program ise: `reverselens quick " + tek + "`", "Belge veya resim ise StegoLens ile dene"))
        return sec(c, m.t.eksik, f"zararlilens deep {tek}" if mod == "quick" and not m.acilan else "", m.b.verildi)
    m.t.kapat("ZararliLens", __version__, mod, f"{n} dosya", ad, devam, durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    import hashlib

    from reverselens.kimlik import tani

    from . import tur, vt
    from .motor import imphash
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: zararlilens identify zararli.exe")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        with open(y, "rb") as f:
            v = f.read()
        print(y)
        for ad, s in tani(v, y):
            if ad != "Yap":
                print(f"  {ad:9}: {s}")
        for a in ("md5", "sha1", "sha256"):
            print(f"  {a.upper():9}: {hashlib.new(a, v).hexdigest()}")
        if v[:2] == b"MZ" and imphash(v):
            print(f"  IMPHASH  : {imphash(v)}")
        a = tur.aile([v])
        if a:
            print(f"  Benzediği aile: {', '.join(a)}")
        h = hashlib.sha256(v).hexdigest()
        for s in vt.sor(h)[0]:
            print(f"  {s}")
        print(f"  VirusTotal: https://www.virustotal.com/gui/file/{h}")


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
        print("zararlilens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        import importlib.util
        for a, p, ne in (("unicorn", "python3-unicorn", "sanal işlemci (en önemlisi)"), ("capstone", "python3-capstone", "makine kodunu okuma"), ("cryptography", "python3-cryptography", "büyük dosyaları hızlı açma"), ("numpy", "python3-numpy", "resimler"), ("PIL", "python3-pil", "resimler")):
            v = importlib.util.find_spec(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v else f"   → sudo apt install -y {p}"))
        for a, p, ne in (("upx", "upx-ucl", "UPX paketini açma"), ("7z", "7zip", "arşivler")):
            v = shutil.which(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v or not p else f"   → sudo apt install -y {p}"))
        from . import vt
        print("  VirusTotal anahtarı: " + ("var" if vt.anahtar() else "yok (isteğe bağlı, README'ye bak)"))
    elif os.path.exists(arg[0]):
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
