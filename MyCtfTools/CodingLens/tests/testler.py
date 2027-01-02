"""python3 tests/testler.py quick|deep [ad]   (örnekler: ../examples)"""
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
sys.path[:0] = [K] + [os.path.join(K, "..", a) for a in ("ZararliLens", "ReverseLens", "ForensicsLens", "StegoLens", "FlagLens")]


def dene(is_):
    y, mod, bek = is_
    from codinglens.motor import Motor
    from flaglens.bicim import Bicim
    d, t, h, r = tempfile.mkdtemp(), time.time(), "", ""
    m = Motor(Bicim(["stmctf"]), mod == "deep", 200 if mod == "quick" else 900, os.path.join(d, "s"))
    if "fonksiyon" in y:
        m.cagri = [("asm1", [0x2E0])]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            m.yol_ekle(y)
            m.calis()
            m.isle()
            m.son()
            r = "\n".join(m.kr.yaz(m.t))
    except Exception:
        h = traceback.format_exc()[-600:]
    k = [a for a, b in m.t.flagler.items() if b.guven == "kesin"]
    return os.path.basename(y), round(time.time() - t, 1), k, h, (k == [bek] if "{" in bek else bek in r and not k)


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    kl = os.path.join(K, "examples")
    c = re.findall(r"examples/(\w+)[^|]*\| `([^`]+)`", open(os.path.join(kl, "CEVAPLAR.md"), encoding="utf-8").read())
    c = [(os.path.join(kl, a), mod, f) for a, f in c if len(sys.argv) < 3 or re.search(sys.argv[2], a)]
    ok = 0
    with ProcessPoolExecutor(2) as p:
        for ad, sn, k, h, iyi in p.map(dene, c):
            ok += iyi and not h
            print("TAMAM" if iyi and not h else "SORUN", ad, sn, "sn", "" if iyi else (k, h), flush=True)
    print(ok, "/", len(c))
    sys.exit(ok != len(c))
