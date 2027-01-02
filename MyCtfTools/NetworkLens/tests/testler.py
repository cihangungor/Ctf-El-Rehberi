"""NetworkLens testleri: python3 tests/testler.py [quick|deep] [ada göre süz]"""
import difflib
import os
import re
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor

K = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [K, os.path.join(K, "..", "StegoLens"), os.path.join(K, "..", "FlagLens"), os.path.dirname(os.path.abspath(__file__))]
BEKLE = {"telnet_silme": "telnet_silme"}


def bir(x):
    ad, yol, mod = x
    import contextlib
    import io
    from flaglens.bicim import Bicim
    from networklens.cli import SURE
    from networklens.motor import Motor
    os.chdir(tempfile.mkdtemp())
    t, y = time.time(), io.StringIO()
    with contextlib.redirect_stdout(y):
        m = Motor(Bicim(["stmctf"]), mod == "deep", SURE[mod], "networklens_sonuc")
        m.yol_ekle(yol)
        m.calis()
        m.t.kapat("NetworkLens", "test", mod, "", "", lambda k: [])
    f = "STMCTF{" + BEKLE.get(ad, ad) + "}"
    d = {k: b for k, b in m.t.flagler.items()}
    tam = next((b for k, b in d.items() if k.lower() == f.lower()), None)
    sade = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    ocr = next((b for k, b in d.items() if b.kontrol and difflib.SequenceMatcher(None, sade(k), sade(f)).ratio() > 0.85), None)
    sahte = [k for k, b in d.items() if b.guven == "kesin" and not b.kontrol and k.lower() != f.lower()]
    hata = [n for n in m.t.notlar if "hata verdi" in n]
    return ad, tam.guven if tam else "ocr" if ocr else "", (tam or ocr).zincir if tam or ocr else (), sahte, round(time.time() - t, 1), hata, [g[2] for g in sorted(m.t.gozle, key=lambda g: -g[0])][:3]


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    suz = sys.argv[2] if len(sys.argv) > 2 else ""
    import ornekler
    D = "/tmp/nlo_yeni"
    yol = ornekler.yaz(D)
    isler = [(a, y, mod) for a, y in yol.items() if re.search(suz, a)]
    ok = top = kotu = 0
    sure = []
    with ProcessPoolExecutor(2) as p:
        for ad, g, z, sahte, t, hata, goz in p.map(bir, isler):
            sure.append((t, ad))
            temiz = ad.startswith("temiz")
            top += not temiz
            ok += bool(g) and not temiz
            if temiz and sahte or not temiz and not g or sahte or hata or suz:
                kotu += bool(temiz and sahte or not temiz and not g or sahte or hata)
                print("SAHTE" if sahte else "TAMAM" if g or temiz else "KACTI", ad, g, " → ".join(z), sahte, t, *hata, goz if not g else "", flush=True)
    print(f"\n{mod}: {ok} / {top} bulundu. Ortalama {sum(t for t, _ in sure) / len(sure):.0f} sn, en yavaş {sorted(sure)[-4:]}")
    sys.exit(kotu > 0)
