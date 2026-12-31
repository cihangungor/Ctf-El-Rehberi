"""Komut satırı: quick, deep, identify."""
import os
import re
import shutil
import sys

from flaglens.bicim import Bicim
from flaglens.cli import ayir

from . import __version__

SONUC = "networklens_sonuc"
SURE = {"quick": 150, "deep": 1200}
YARDIM = f"""NetworkLens {__version__}: ağ kaydında (pcap, pcapng) ve sunucu loglarında flag arar.

  networklens quick DOSYA stmctf       Hızlı arama (önce bunu dene)
  networklens deep  DOSYA stmctf       Quick bulamazsa: daha uzun, daha derin arama
  networklens identify DOSYA           Bu kayıtta ne var? (hızlı özet)

DOSYA yerine klasör de verebilirsin. sslkeys.log gibi bir anahtar dosyan varsa kayıtla aynı klasöre koy.
stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan yazma.
Bulunan flag'ler {SONUC}/rapor.txt dosyasına, ağ analizi (IP, port, MAC, link, dosya, hash) {SONUC}/ag_analizi.txt dosyasına, trafikten çıkan dosyalar {SONUC}/cikan_dosyalar/ klasörüne yazılır."""


def klasor_sec():
    n, k = 1, SONUC
    while os.path.exists(k):
        n += 1
        k = f"{SONUC}_{n}"
    return k


def tara(mod, arg):
    try:
        from .analiz import NOT
        from .motor import Motor
    except ImportError as h:
        sys.exit(f"Eksik kütüphane: {h.name}\nKurmak için: sudo apt install -y python3-numpy python3-pil")
    hedef, bicim = ayir(arg)
    if not hedef:
        sys.exit(f"Dosya yazmadın. Örnek: networklens {mod} challenge.pcap stmctf")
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
    print(f"NetworkLens {__version__}  |  {mod}  |  format: {ad}")
    for h in hedef:
        m.yol_ekle(h)
    if not m.dosyalar:
        sys.exit("İncelenecek dosya yok.")
    print(f"{len(m.dosyalar)} dosya inceleniyor, en fazla {SURE[mod] // 60 if SURE[mod] % 60 == 0 else SURE[mod] / 60:g} dakika (durdurmak için Ctrl+C, bulunanlar kaybolmaz)", flush=True)
    m.calis()
    analiz = m.an.yaz(m.t)
    tek = " ".join([f"'{h}'" if " " in h else h for h in hedef] + bicim)

    def devam(k):
        if not analiz:
            return []
        c = ["\n" + "=" * 60, "AĞ ANALİZİ", NOT, ""] + ["  " + s[:170] for s in analiz[:18]] + ["", f"Hepsi (IP, port, MAC, link, dosya adı, hash, saat): {klasor}/ag_analizi.txt"]
        return c

    def durum():
        from flaglens.sonraki import YOK, YOL, Durum, sec, toplayicidan
        c = toplayicidan(m.t)
        if analiz:
            c.append(Durum(YOL + 0.5, "Ağ kaydını inceledim: konuşmalar, aktarılan dosyalar, saldırı izleri raporda", "Kaydın içinde flag biçiminde bir yazı çıkmadı. Soru bir bilgi istiyor olabilir", f"Soru IP, port, saat, dosya adı, parola gibi bir bilgi soruyorsa cevabı buradan bul: `{klasor}/ag_analizi.txt`", "Gizli bir flag varsa kaydı Wireshark ile aç, rapordaki şüpheli konuşmaya sağ tıkla: Follow > TCP Stream", "Network.md, 'Ne görüyorsun?' tablosu"))
        c.append(Durum(YOK, "Dosyadaki yazılara ve paketlere baktım", "Kayıttan işe yarar bir şey çıkmadı, bozuk veya boş olabilir", "Aşağıdaki Not satırlarını oku", "Dosyayı Wireshark ile açmayı dene: Network.md, 3. bölüm"))
        return sec(c, m.t.eksik, f"networklens deep {tek}" if mod == "quick" else "", m.b.verildi)
    m.t.kapat("NetworkLens", __version__, mod, f"{len(m.dosyalar)} dosya", ad, devam, durum)
    shutil.rmtree(os.path.join(klasor, ".flaglens"), ignore_errors=True)


def identify(arg):
    from . import paket
    from .ag import PORT
    if not arg:
        sys.exit("Dosya yazmadın. Örnek: networklens identify challenge.pcap")
    for y in arg:
        if not os.path.isfile(y):
            print(f"Dosya bulunamadı: {y}")
            continue
        with open(y, "rb") as f:
            v = f.read()
        print(f"\n{y}")
        if v[:4] not in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            print("  Ağ kaydı (pcap) değil. Log dosyasıysa: networklens quick " + y + " stmctf")
            continue
        k = paket.oku(v)
        p = paket.coz(k)
        c = {}
        for x in p:
            q = min((z for z in (x.sport, x.dport) if z in PORT), default=None) if x.proto in ("tcp", "udp") else None
            a = PORT[q] if q is not None else x.proto.upper() + (f" port {min(x.sport, x.dport)}" if x.proto in ("tcp", "udp") else "")
            c[a] = c.get(a, 0) + 1
        z = [x.zaman for x in p]
        print(f"  Paket    : {len(k.ham)}" + (f", {max(z) - min(z):.0f} saniyelik kayıt" if z else "") + (" (kayıt bozuk veya yarım)" if k.bozuk else ""))
        for a, n in sorted(c.items(), key=lambda x: -x[1])[:12]:
            print(f"  {a:24} {n} paket")
        for _, x in k.yorumlar[:5]:
            print(f"  Yorum    : {x.decode('utf-8', 'replace')}")
        print(f"  Yap      : networklens quick {y} stmctf")


def main():
    arg = sys.argv[1:]
    for akis in (sys.stdout, sys.stderr):
        if hasattr(akis, "reconfigure"):
            akis.reconfigure(errors="replace")
    if not arg or arg[0] in ("-h", "--help", "help", "yardim"):
        print(YARDIM)
    elif arg[0] in ("-V", "--version"):
        print("networklens", __version__)
    elif arg[0] in SURE:
        tara(arg[0], arg[1:])
    elif arg[0] == "identify":
        identify(arg[1:])
    elif arg[0] == "check":
        from stegolens.araclar import ARACLAR, var

        from . import motor  # araç listesine tshark ve aircrack-ng ekler
        assert motor
        for a, (paket, ne) in ARACLAR.items():
            print(f"  {'var ' if var(a) else 'YOK '} {a:12} {ne}" + ("" if var(a) else f"   → sudo {paket if paket.startswith('gem') else 'apt install -y ' + paket}"))
    elif os.path.exists(arg[0]):                    # komut yazmayı unuttu: quick say
        tara("quick", arg)
    else:
        print(f"'{re.sub(chr(39), '', arg[0])}' diye bir komut veya dosya yok.\n\n{YARDIM}")
        sys.exit(1)
