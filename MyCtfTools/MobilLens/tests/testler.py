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
sys.path[:0] = [K] + [os.path.join(K, "..", a) for a in ("ReverseLens", "StegoLens", "FlagLens")]
RAPOR = {"firebase_sorusu": ["curl -i 'https://kedi-skor-default-rtdb.firebaseio.com/ayarlar/duyuru.json'", "-X PUT 'https://kedi-skor-default-rtdb.firebaseio.com/skorlar/kedi.json'", "curl -s 'https://kedi-skor-default-rtdb.firebaseio.com/.json'"],
         "bilgi_sorusu": ["com.casus.uygulama", "http://toplama.example:8443/gonder.php", "Kd9-anahtar-77", "AIzaSyA1234567890abcdefghijklmnopqrstuv", "android.permission.READ_SMS"],
         "api_sorusu": ["curl -i 'http://10.0.2.2:5000/api/giris'", "X-Uygulama-Anahtari: kedi-mobil-2026", '{"kullanici":"<kullanici>","parola":"<parola>"}', "/api/notlar/<not_no>", "Authorization: Bearer <token>"]}


def dene(is_):
    y, mod = is_
    from flaglens.bicim import Bicim
    from mobillens.motor import Motor
    d, t, h, r = tempfile.mkdtemp(), time.time(), "", ""
    m = Motor(Bicim(["stmctf"]), mod == "deep", 180 if mod == "quick" else 900, os.path.join(d, "s"))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            m.yol_ekle(y)
            m.calis()
            m.son()
            m.api_yaz()
            m.r.yaz(m.t)
        with open(os.path.join(d, "s", "uygulama_raporu.txt"), encoding="utf-8") as f:
            r = f.read()
        if os.path.exists(os.path.join(d, "s", "api_istekleri.txt")):
            with open(os.path.join(d, "s", "api_istekleri.txt"), encoding="utf-8") as f:
                r += f.read()
    except Exception:
        h = traceback.format_exc()[-600:]
    k = [a for a, b in m.t.flagler.items() if b.guven == "kesin"]
    ad = os.path.basename(y).split(".")[0]
    iyi = not k and all(x in r for x in RAPOR[ad]) if ad in RAPOR else k == [{"godot_oyunu": "stmctf{eeafbf4d9b3957b139da7b7f2e7f2d4a}"}.get(ad, "STMCTF{" + ad + "}")]
    return ad, round(time.time() - t, 1), k, h, iyi


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    kl = os.path.join(K, "examples")
    c = [(os.path.join(kl, a), mod) for a in sorted(os.listdir(kl)) if a.endswith(".apk") and (len(sys.argv) < 3 or re.search(sys.argv[2], a))]
    ok = 0
    with ProcessPoolExecutor(2) as p:
        for ad, sn, k, h, iyi in p.map(dene, c):
            ok += iyi and not h
            print("TAMAM" if iyi and not h else "SORUN", ad, sn, "sn", "" if iyi and not h else (k, h), flush=True)
    print(ok, "/", len(c))
    sys.exit(ok != len(c))
