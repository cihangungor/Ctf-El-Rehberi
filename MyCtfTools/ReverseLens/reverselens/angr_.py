"""ReverseLens'in çözemediği programlar için öğrenciye hazır Ghidra adımı ve angr dosyası."""
import re

from .cozum import OLUMLU, OLUMSUZ

ANGR = '''# ReverseLens hazırladı. angr doğru girdiyi matematikle arar. Program bilgisayarında çalışmaz.
# Bir kez kur (internet gerekir):  sudo apt install -y python3-venv && python3 -m venv ~/angr && ~/angr/bin/pip install angr
# Çalıştır:                        ~/angr/bin/python {ad}
import logging

import angr

try:
    import claripy
except ImportError:                                 # yeni angr sürümlerinde angr'ın içinde
    from angr import claripy
logging.getLogger("angr").setLevel("ERROR")
logging.getLogger("cle").setLevel("ERROR")

p = angr.Project({yol!r}, auto_load_libs=False)
IYI = {iyi!r}      # doğru girdide ekrana gelen yazı
KOTU = {kotu!r}    # yanlış girdide ekrana gelen yazı
for n in {uzunluk}:                                 # denenecek girdi uzunlukları
    g = [claripy.BVS(f"g{{i}}", 8) for i in range(n)]
    x = claripy.Concat(*g)
    s = {durum}
    for c in g:
        s.solver.add(c >= 0x20, c <= 0x7e)
    m = p.factory.simulation_manager(s)
    m.explore(find=lambda s: any(y in s.posix.dumps(1) for y in IYI), avoid=lambda s: any(y in s.posix.dumps(1) for y in KOTU))
    if m.found:
        print("Girdi:", m.found[0].solver.eval(x, cast_to=bytes))
        print("Program yazıyor:", m.found[0].posix.dumps(1))
        break
    print(n, "karakter: bulunamadı")
'''


def hazirla(m, ad, yol, st, c):
    r = m.r
    ana = f" (adresi 0x{st.main:x})" if st is not None and st.main else ""
    r.ekle("ELLE DEVAM ET", f"Ghidra ile aç: ghidra → New Project → {yol} dosyasını sürükle → çift tıkla → Analyze. Sol taraftan main fonksiyonunu{ana} bul, sağdaki C kodunu oku")
    if c is None or st is None or not (c.okur or c.argli):
        return
    yazi = {y[2] for f in st.kullanici()[:200] for y in f.yazi if len(y[2]) >= 3}
    iyi = [y.strip()[:40].encode() for y in yazi if OLUMLU.search(y.encode()) and not OLUMSUZ.search(y.encode())]
    kotu = [y.strip()[:40].encode() for y in yazi if OLUMSUZ.search(y.encode())]
    if not kotu:
        kotu = [x for x in re.findall(rb"[^\r\n]{3,40}", bytes(c.cikti0))[-1:]]
    if not iyi:
        iyi = [y.strip()[:40].encode() for y in sorted(yazi, key=len, reverse=True) if y.encode() not in bytes(c.cikti0) and not OLUMSUZ.search(y.encode()) and "%" not in y][:3]
    if not iyi:
        return
    uz = getattr(c, "uzlar", None) or list(range(4, 41))
    d = "p.factory.full_init_state(args=[p.filename, x])" if c.argli and not c.okur else 'p.factory.full_init_state(args=[p.filename], stdin=angr.SimFileStream(name="stdin", content=claripy.Concat(x, claripy.BVV(b"\\n")), has_end=True))'
    dosya = m.t.yol("arac_ciktilari", "angr_coz.py")
    with open(dosya, "w", encoding="utf-8") as f:
        f.write(ANGR.format(ad=dosya, yol=yol, iyi=iyi, kotu=kotu, uzunluk=uz[:40], durum=d))
    r.ekle("ELLE DEVAM ET", f"Hazır angr dosyası: {dosya}   (doğru girdiyi matematikle arar; kurulumu ve komutu dosyanın başında)")
