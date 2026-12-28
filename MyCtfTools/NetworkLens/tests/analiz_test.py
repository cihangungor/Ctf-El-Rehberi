"""Ağ analizi raporunun testi: python3 tests/analiz_test.py"""
import contextlib
import io
import os
import re
import sys
import tempfile

K = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [K, os.path.join(K, "..", "StegoLens"), os.path.join(K, "..", "FlagLens"), os.path.dirname(os.path.abspath(__file__))]
import saldiri_ornekleri as S  # noqa: E402
from flaglens.bicim import Bicim  # noqa: E402
from networklens.motor import Motor  # noqa: E402

kotu = toplam = 0
for yol, b in S.yaz(tempfile.mkdtemp()).items():
    d = tempfile.mkdtemp()
    m = Motor(Bicim(["stmctf"]), False, 60, os.path.join(d, "s"))
    with contextlib.redirect_stdout(io.StringIO()):
        m.yol_ekle(yol)
        m.calis()
        m.an.yaz(m.t)
    with open(os.path.join(d, "s", "ag_analizi.txt"), encoding="utf-8") as f:
        r = f.read()
    eksik = [x for x in b["var"] if x not in r]
    rol = {ip: Motor and m.an.kayit[0].rol(a, k) for ip, a, k, _ in m.an.kayit[0].roller()} if m.an.kayit else {}
    yanlis = [(ip, rol.get(ip)) for ip, x in b["roller"].items() if not rol.get(ip, "").startswith(x)]
    flag = re.findall(r"(?i)(?:stmctf|flag|ctf)\{", r)
    hata = [n for n in m.t.notlar if "tamamlanamadı" in n or "hata verdi" in n]
    toplam += len(b["var"]) + len(b["roller"])
    kotu += len(eksik) + len(yanlis) + len(flag) + len(hata)
    print("TAMAM" if not eksik and not yanlis and not flag and not hata else "SORUN", os.path.basename(yol), "eksik:", eksik, "rol:", yanlis, "flag önerisi:", flag, hata)
    if len(sys.argv) > 1 and sys.argv[1] in yol:
        print(r)
print(f"{toplam - kotu} / {toplam} bilgi doğru")
sys.exit(kotu > 0)
