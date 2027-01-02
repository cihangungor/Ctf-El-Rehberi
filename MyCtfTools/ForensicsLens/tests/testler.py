"""python3 tests/testler.py quick|deep [ad]   (örnekler: ../examples veya ORNEK ortam değişkeni)"""
import contextlib
import io
import os
import re
import sys
import tempfile
import time
import traceback
from concurrent.futures import ProcessPoolExecutor

B = os.path.dirname(os.path.abspath(__file__))
K = os.path.join(B, "..")
sys.path[:0] = [K] + [os.path.join(K, "..", a) for a in ("NetworkLens", "StegoLens", "FlagLens")] + [B]
OZEL = {"uc_parca": "uc_parca_birlesti"}


def dene(is_):
    y, mod = is_
    from flaglens.bicim import Bicim
    from forensicslens.motor import Motor
    from forensicslens.rapor import NOT
    ad = os.path.basename(y).split(".")[0]
    d, t, h = tempfile.mkdtemp(), time.time(), ""
    m = Motor(Bicim(["stmctf"]), mod == "deep", 300 if mod == "quick" else 900, os.path.join(d, "s"))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            m.yol_ekle(y)
            m.calis()
            m.r.yaz(m.t, NOT)
    except Exception:
        h = traceback.format_exc()[-600:]
    r = ""
    if os.path.exists(os.path.join(d, "s", "inceleme.txt")):
        with open(os.path.join(d, "s", "inceleme.txt"), encoding="utf-8") as f:
            r = f.read()
    k = {a: (b.yer, b.zincir) for a, b in m.t.flagler.items() if b.guven == "kesin"}
    return ad, round(time.time() - t, 1), k, h + "".join(n for n in m.t.notlar if "hata verdi" in n or "okunamadı" in n), r


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    kl = os.environ.get("ORNEK") or os.path.join(K, "examples")
    ds = [os.path.join(kl, a) for a in sorted(os.listdir(kl)) if not a.endswith((".md", ".002", ".003")) and (len(sys.argv) < 3 or re.search(sys.argv[2], a))]
    ok = top = 0
    from sorular import SORULAR
    with ProcessPoolExecutor(2) as p:
        for ad, sn, k, h, r in p.map(dene, [(y, mod) for y in ds]):
            if ad.startswith("vaka_"):
                eksik = [f"{s}: {c}" for s, c in SORULAR.get(ad, ()) if c not in r]
                top += len(SORULAR.get(ad, ()))
                ok += len(SORULAR.get(ad, ())) - len(eksik)
                print("TAMAM" if not eksik and not k and not h else "SORUN", ad, sn, "eksik:", eksik, "flag:", list(k), h)
                if re.search(r"(?i)stmctf\{|flag\{", r):
                    print("SORUN raporda flag önerisi")
                continue
            f = "STMCTF{" + OZEL.get(ad, ad) + "}"
            iyi = f.lower() in {x.lower() for x in k}
            top += 1
            ok += iyi
            fazla = [x for x in k if x.lower() != f.lower()]
            print("TAMAM" if iyi and not h and not fazla else "SORUN", ad, sn, *(next((v for x, v in k.items() if x.lower() == f.lower()), ("", ""))), "FAZLA: " + str(fazla) if fazla else "", h)
    print(f"\n{mod}: {ok} / {top}")
    sys.exit(ok != top)
