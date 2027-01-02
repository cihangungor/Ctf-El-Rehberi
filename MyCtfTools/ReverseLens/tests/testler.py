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
sys.path[:0] = [K] + [os.path.join(K, "..", a) for a in ("StegoLens", "FlagLens")]
SORULAR = {"english_password": ["r3v3rs1ng_1s_fun"], "soru_wasm_kontrol": ["lisans_kontrol", "2719, 1881", "Lisans gecerli"], "soru_kayit_mutex": ["Global\\KEDI_2024", "Software\\KEDI\\Ayarlar", "mama_kabi.txt", "MEBI-1923-CTF", "IsDebuggerPresent"],
          "soru_pwn_ret2win": ["dönüş adresine: 40 bayt", "ÇAĞRILMAYAN FONKSİYON: kazandin", "ret2win: çağrılmayan", "PIE: KAPALI"],
          "soru_pwn_degisken": ["Kutudan 44 bayt sonra", "0x41424344 ile", "komşu değişkeni değiştirme"]}

OZEL = {"english_license": "flag{n0_m0re_tr1als}", "yan_dosya": "STMCTF{ea8f07fccd2f196d826811288c0ddd8c}", "hex_anahtar": "STMCTF{6865785f696c655f79617a696c616e21}", "go_parola": "stmctf{go_da_yuruyor}", "parcali_programlar": "stmctf{her_biri_bir_parca}"}                 # flag dosya adı değil


def dene(is_):
    y, mod = is_
    from flaglens.bicim import Bicim
    from reverselens.motor import Motor
    d, t, h = tempfile.mkdtemp(), time.time(), ""
    m = Motor(Bicim(["flag" if os.sep + "yabanci" + os.sep in y else "stmctf"]), mod == "deep", 120 if mod == "quick" else 600, os.path.join(d, "s"))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            m.yol_ekle(y)
            m.calis()
            m.son()
            m.r.yaz(m.t)
    except Exception:
        h = traceback.format_exc()[-600:]
    r = ""
    if os.path.exists(os.path.join(d, "s", "inceleme.txt")):
        with open(os.path.join(d, "s", "inceleme.txt"), encoding="utf-8") as f:
            r = f.read()
    k = {a: b.zincir for a, b in m.t.flagler.items() if b.guven == "kesin"}
    return os.path.basename(y).split(".")[0], round(time.time() - t, 1), k, h + "".join(n for n in m.t.notlar if "hata verdi" in n), r


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    kl = os.environ.get("ORNEK") or os.path.join(K, "examples")
    hep = os.listdir(kl) + ["yabanci/" + a for a in (os.listdir(os.path.join(kl, "yabanci")) if os.path.isdir(os.path.join(kl, "yabanci")) else ())]
    ds = [os.path.join(kl, *a.split("/")) for a in sorted(hep) if a != "yabanci" and not a.endswith(".md") and (len(sys.argv) < 3 or re.search(sys.argv[2], a))]
    ok = 0
    with ProcessPoolExecutor(2) as p:
        for ad, sn, k, h, r in p.map(dene, [(y, mod) for y in ds]):
            if ad in SORULAR:
                eksik = [c for c in SORULAR[ad] if c not in r]
                iyi = not eksik and not k and not h
            else:
                eksik, iyi = "", list(k) == [OZEL.get(ad, "STMCTF{" + ad + "}")] and not h
            ok += iyi
            print("TAMAM" if iyi else "SORUN", ad, sn, "sn", "" if iyi else (list(k), eksik, h))
    print(ok, "/", len(ds))
    sys.exit(ok != len(ds))
