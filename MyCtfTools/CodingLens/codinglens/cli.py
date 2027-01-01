"""Komut satırı: quick, deep, identify."""
import ast
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "codinglens_sonuc"
SURE = {"quick": 300, "deep": 2400}
YARDIM = f"""CodingLens {__version__}: kaynak kodu verilen soruları çözer (Python, C, C++, C#, Java, Assembly).

  codinglens quick KOD stmctf                 Hatasını düzelt, yürüt, şifrelemeyi tersine çevir (önce bunu dene)
  codinglens quick KOD CIKTI stmctf           Kod ve onun ürettiği şifreli çıktı (output.txt)
  codinglens quick KOD 'asm1(0x2e0)'          Fonksiyon bu değerle ne döndürür?
  codinglens deep  KOD CIKTI stmctf           Quick bulamazsa: daha uzun arama
  codinglens identify KOD                     Bu kod hangi dilde?

Kod bilgisayarında ÇALIŞTIRILMAZ, sanal makinede yürütülür.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt, düzeltilen hatalar ve program çıktısı {SONUC}/kod_raporu.txt dosyasına yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def cagri(x):
    """'asm1(0x2e0, 5)' → (ad, [değerler])"""
    m = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*\((.*)\)\s*", x)
    if not m or os.path.exists(x):
        return None
    try:
        a = ast.literal_eval("[" + m.group(2) + "]")
    except (ValueError, SyntaxError):
        a = [int(y, 0) if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", y) else y for y in re.split(r"\s*,\s*", m.group(2)) if y]
    return m.group(1), a


def tara(mod, arg):
    try:
        from .motor import Motor
        from .rapor import DOSYA, NOT
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil python3-unicorn python3-capstone")
    ca = [c for c in map(cagri, arg) if c]
    arg = [x for x in arg if not cagri(x)]
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: codinglens {mod} challenge.py output.txt stmctf")
    for h in hedef:
        if not os.path.exists(h):
            sys.exit(f"Dosya bulunamadı: {h}\nBulunduğun klasördeki dosyalar için: ls")
    if not bicim and not ca and sys.stdin.isatty():
        try:
            c = input("Yarışmanın flag formatı? Örnek: stmctf  (bilmiyorsan Enter): ").strip()
        except EOFError:
            c = ""
        bicim = [c] if c else []
    b = Bicim(bicim)
    ad = ", ".join(x + "{...}" if x in b.parantezli else x + "..." for x in b.adlar) if b.verildi else "verilmedi (flag{...}, ctf{...} ve benzerleri)"
    klasor = klasor_sec()
    m = Motor(b, mod == "deep", SURE[mod], klasor)
    m.cagri = ca
    print(f"CodingLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    n = len(m.dosyalar)
    if not n:
        sys.exit("İncelenecek dosya yok.")
    print(f"{n} dosya inceleniyor, en fazla {m.sure // 60} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    if not m.kaynaklar:
        m.not_al("Kaynak kodu bulunamadı. Derlenmiş program (.exe, ELF, .pyc, .jar) için: reverselens quick DOSYA stmctf")
    try:
        m.isle()
    except KeyboardInterrupt:
        print("\nDurduruldu.")
    m.son()
    m.r.yaz(m.t)
    ozet = m.kr.yaz(m.t)
    m.t.bilgi = m.t.bilgi + ([("KOD", [f"Düzeltilen hatalar, program çıktısı: {klasor}/{DOSYA}"])] if ozet else [])
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        c = []
        if ozet:
            c += ["\n" + "=" * 60, "KOD RAPORU", NOT, ""] + ["  " + s[:170] for s in ozet[:45]] + (["  ..."] if len(ozet) > 45 else []) + ["", f"Hepsi: {klasor}/{DOSYA}"]
        return c

    def durum():
        from flaglens.sonraki import SON, YOK, YOL, Durum, sec, toplayicidan
        from reverselens.takildi import adaylar
        b, r = m.kr.b, f"{klasor}/{DOSYA}"
        c = toplayicidan(m.t) + [x for x in adaylar(m, f"{klasor}/inceleme.txt") if x.sira < YOL + 0.6]
        son, cik, elle = (list(b.get(x, {})) for x in ("FONKSİYONUN SONUCU", "PROGRAMIN ÇIKTISI", "ELLE DEVAM ET"))
        sifre = "Kodun ürettiği şifreli çıktı ayrı bir dosyada verildiyse kodla aynı klasöre koy, klasörü ver"
        kod = "\n".join(x.v[:200_000].decode("utf-8", "replace") for x, _ in m.kaynaklar)
        if re.search(r"\b(?:EllipticCurve|PolynomialRing|GF|Zmod|Integers|matrix)\s*\(", kod) or any((x.ad or x.yer).endswith(".sage") for x, _ in m.kaynaklar):
            c.append(Durum(YOL + 0.2, "Kodun SageMath ile yazıldığını gördüm (eliptik eğri, cebir)", "Araç SageMath çalıştırmaz, bu sorular matematik zayıflığı bulmayı ister", "Kodu ve sayıları internet varsa sagecell.sagemath.org sayfasında dene", "Kodda sabit yazılmış veya eksik verilmiş değerlere bak: eğrinin noktaları biliniyorsa p ve b hesaplanabilir", "Yazdırılmadan önce değiştirilen değer var mı (n += ... gibi)? Önce onu geri al" if re.search(r"(?m)^\s*\w+\s*[-+^*]=", kod) else "", uzun=False))
        if ca and son and "çağrılamadı" not in son[0]:
            c.append(Durum(SON - 0.5, "Fonksiyonu verdiğin değerle çalıştırdım: " + son[0], "Soru flag değil bir sonuç istiyor", "Bu sonucu yarışmanın istediği biçimde kendin yaz"))
        if any(x.startswith("Kod derlenmedi") for x in elle):
            c.append(Durum(YOL + 0.2, "Kodu derlemeyi ve hatalarını düzeltmeyi denedim", "Kod hâlâ derlenmiyor", f"Derleyicinin hata iletisi ELLE DEVAM ET bölümünde: {r}", "İletide yazan satırdan başlayarak kodu elle düzelt, sonra aracı yeniden çalıştır"))
        elif any("Program bitmiyor" in x for x in cik):
            c.append(Durum(YOL + 0.3, "Kodu sanal ortamda çalıştırdım", "Program bitmiyor: sonsuz döngü var, düzeltmesini bulamadım", "Döngünün sayacına bak: artırılıyor mu, bitiş koşulu doğru mu?", "Kodu düzeltip aracı yeniden çalıştır"))
        elif cik and all(x.startswith(("Program hatayla durdu", "TypeError", "NameError", "ModuleNotFound", "ImportError", "AttributeError", "ValueError", "SyntaxError")) for x in cik):
            c.append(Durum(YOL + 0.5, "Kodu okudum ve çalıştırmayı denedim", "Kod eksik bir dosya veya değer yüzünden duruyor (secret gibi). Şifrelemeyi de kendim geri çeviremedim", sifre, f"Kodun ne yaptığını oku, kullandığı şifreleme adını Crypto.md'de ara. Rapor: {r}"))
        elif cik:
            c.append(Durum(YOL + 0.5, "Kodu sanal ortamda çalıştırdım, çıktısını rapora yazdım", "Çıktıda flag biçiminde bir yazı yok", f"Soru programın çıktısını istiyorsa cevap PROGRAMIN ÇIKTISI bölümünde: {r}", sifre))
        elif m.kaynaklar and not elle:
            c.append(Durum(YOK, "Kodu derledim ve sanal ortamda çalıştırdım", "Program ekrana hiçbir şey yazmıyor, sonucu yalnızca bellekte hesaplıyor olabilir", "Kodu satır satır oku: sonuç hangi değişkende veya kutucukta (eax, edx) kalıyor? Oraya bir yazdırma satırı ekle ve çalıştır", sifre))
        if not m.kaynaklar and not m.t.cikan:
            c.append(Durum(YOL + 0.7, "Dosyaya baktım", "İçinde kaynak kodu yok", "Derlenmiş program (.exe, ELF, .pyc, .jar) ise: `reverselens quick " + tek + "`", "Yalnızca yazı ise: `flaglens quick " + tek + "`"))
        c.append(Durum(YOK, "Kodu çalıştırdım, küçük hataları ve şifrelemeyi geri çevirmeyi denedim", "Flag çıkmadı", f"Raporu oku: {r}", sifre))
        return sec(c, m.t.eksik, f"codinglens deep {tek}" if mod == "quick" and not ca else "", m.b.verildi or bool(ca))
    m.t.kapat("CodingLens", __version__, mod, f"{n} dosya", ad, devam, durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    from .kaynak import AD, dil
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: codinglens identify challenge.py")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        with open(y, "rb") as f:
            v = f.read(2_000_000)
        t = dil(v, os.path.basename(y)) if b"\0" not in v[:4000] else ""
        print(f"{y}\n  Dil: {AD.get(t, 'kaynak koduna benzemiyor')}" + (f", {v.count(10) + 1} satır" if t else "") + (f"\n  Yap: codinglens quick {y} stmctf" if t else f"\n  Yap: reverselens quick {y} stmctf"))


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
        print("codinglens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        import importlib.util
        for a, p, ne in (("unicorn", "python3-unicorn", "sanal işlemci (C, C++, assembly)"), ("capstone", "python3-capstone", "makine kodunu okuma"), ("numpy", "python3-numpy", "resimler"), ("PIL", "python3-pil", "resimler")):
            v = importlib.util.find_spec(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v else f"   → sudo apt install -y {p}"))
        for a, p, ne in (("gcc", "gcc", "C kodu"), ("g++", "g++", "C++ kodu"), ("nasm", "nasm", "assembly kodu"), ("javac", "default-jdk-headless", "Java kodu"), ("mcs", "mono-mcs", "C# kodu")):
            v = shutil.which(a)
            print(f"  {'var ' if v else 'YOK '} {a:12} {ne}" + ("" if v else f"   → sudo apt install -y {p}"))
        import subprocess
        import tempfile
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.c"), "w") as f:
            f.write("#include <stdio.h>\nint main(){return 0;}\n")
        try:
            v = subprocess.run(["gcc", "-m32", "a.c", "-o", "a"], cwd=d, capture_output=True).returncode == 0
        except OSError:
            v = False
        print(f"  {'var ' if v else 'YOK '} {'gcc -m32':12} 32 bit assembly kodu" + ("" if v else "   → sudo apt install -y gcc-multilib"))
        shutil.rmtree(d, ignore_errors=True)
    elif os.path.exists(arg[0]):
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
