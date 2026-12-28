"""Hiç görülmemiş rastgele zincirler. python3 tests/rastgele.py ADET TOHUM [quick|deep]"""
import base64 as b
import gzip
import os
import random
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testler import C, S, b45, b91, cit, dene, sar, sezar, sutun, taban, vig, xr, xxd  # noqa: E402

KEL = "gizli bayrak kirmizi elma deniz ankara izmir okul kalem defter hidden secret packet matrix shadow dragon coffee winter flag easy the and you found".split()
FMT = ["stmctf", "STMCTF", "bayraksende", "FLAG", "mebrobot", "isuctf", "picoCTF", "SiberVatan", "THM"]
LEET = str.maketrans("aeiost", "431057")
KOD = {"b64": b.b64encode, "b32": b.b32encode, "hex": lambda x: x.hex().encode(), "HEX": lambda x: x.hex().upper().encode(), "b85": b.b85encode, "a85": b.a85encode, "url64": b.urlsafe_b64encode,
       "b58": lambda x: taban(x, C.A58).encode(), "ters": lambda x: x[::-1], "ondalik": lambda x: " ".join(map(str, x)).encode(), "binary": lambda x: " ".join(f"{c:08b}" for c in x).encode(),
       "url": lambda x: "".join("%%%02x" % c for c in x).encode(), "gzip64": lambda x: b.b64encode(gzip.compress(x)), "zlib64": lambda x: b.b64encode(zlib.compress(x)), "hexbosluk": lambda x: x.hex(" ").encode(),
       "xxd": lambda x: xxd(x).encode(), "b45": lambda x: b45(x).encode(), "b91": lambda x: b91(x).encode(), "satirli": lambda x: sar(b.b64encode(x).decode(), 40).encode(), "0x": lambda x: ",".join("0x%02x" % c for c in x).encode()}


def sifrele(f, r):
    t = r.choice(["yok", "sezar", "vig", "vig_ipucu", "rail", "sutun", "atbash", "rot47", "ters", "xor1", "xork", "xor_ipucu", "tr", "yok"])
    e, on = f.encode(), b""
    if t == "sezar": e = sezar(f, r.randint(1, 25)).encode()
    if t in ("vig", "vig_ipucu"):
        k = r.choice(["kale", "bahce", "ada", "umut"]) if t == "vig" else r.choice(["istanbul", "karanfil", "sancaktepe", "matruska"])
        e = vig(f, k).encode()
        on = f"anahtar: {k}\n".encode() if t == "vig_ipucu" else b""
    if t == "rail": e = cit(f, r.randint(2, 6)).encode()
    if t == "sutun": e = sutun(f, r.choice(["312", "2413", "52413"])).encode()
    if t == "atbash": e = f.translate(S.HARF_T[25][1].decode("latin-1")).encode()
    if t == "rot47": e = "".join(chr(33 + (ord(c) + 14) % 94) if 33 <= ord(c) < 127 else c for c in f).encode()
    if t == "ters": e = e[::-1]
    if t == "xor1": e = xr(e, bytes([r.randint(1, 255)]))
    if t in ("xork", "xor_ipucu"):
        k = r.choice(["ab1", "key", "Su9"]) if t == "xork" else r.choice(["istanbulbogazi", "GizliAnahtar99", "karadeniz"])
        e = xr(e, k.encode())
        on = f"ipucu, anahtar = {k}\n".encode() if t == "xor_ipucu" else b""
    if t == "tr": e = S._tr_cevir(f, lambda i, n=r.randint(1, 28): i + n).encode()
    return t, e, on


def uret(r):
    ad = r.choice(FMT)
    g = r.choice(["_", "_", "-", ""]).join(r.sample(KEL, r.randint(2, 4)))
    g = g.translate(LEET) if r.random() < .4 else g
    g = g + r.choice(["", "", "!", "_" + str(r.randint(1, 9999))])
    f = f"{ad}{{{g}}}"
    t, e, on = sifrele(f, r)
    n = r.choice([0, 1, 1, 2, 2, 3, 4, 6])
    if t.startswith("xor") and n == 0:
        n = 1
    zincir = [t]
    for i in range(n):
        a = r.choice(list(KOD))
        if i == 0 and t.startswith("xor"):
            a = r.choice(["b64", "hex", "b32", "0x", "hexbosluk", "gzip64"])
        if len(e) > 20000:
            break
        e = KOD[a](e)
        zincir.append(a)
    if r.random() < .5:
        cop = lambda: "\n".join(" ".join(r.sample(["Lorem", "sunucu", "10.0.2.15", "GET", "/index.php", "200", "kullanici", "2026-12-01", "hata:", "id=42", "ok"], 6)) for _ in range(30)).encode()
        e = on + cop() + b"\n" + e + b"\n" + cop()
    else:
        e = on + e + b"\n"
    return f, ad, zincir, e


if __name__ == "__main__":
    adet, tohum = int(sys.argv[1]), int(sys.argv[2])
    mod = sys.argv[3] if len(sys.argv) > 3 else "quick"
    r = random.Random(tohum)
    ok, uz, sahte = 0, 0, 0
    for i in range(adet):
        f, ad, z, e = uret(r)
        t = time.time()
        m, iyi = dene(e, f, mod == "deep", ad)
        uz = max(uz, time.time() - t)
        ok += iyi
        yanlis = [x for x, y in m.flagler.items() if y.guven == "kesin" and x.lower() != f.lower()]
        sahte += bool(yanlis)
        if not iyi:
            print("KACTI", i, f, z, [(k, v.zincir[-2:]) for k, v in m.flagler.items()][:2], flush=True)
        elif yanlis and "-v" in sys.argv:
            print("  sahte", f, z, [(x, m.flagler[x].zincir) for x in yanlis][:2])
    print(f"{mod}: {ok} / {adet} bulundu, yanında sahte 'kesin' çıkan: {sahte}, en uzun {uz:.1f} sn")
