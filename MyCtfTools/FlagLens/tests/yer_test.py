"""Dosya adı, satır numarası ve parçalı flag testleri. Çalıştır: python3 tests/yer_test.py"""
import base64 as b
import codecs
import os
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import testler as T  # noqa: E402
from flaglens.bicim import Bicim  # noqa: E402
from flaglens import rapor  # noqa: E402
from flaglens.motor import Motor  # noqa: E402

F = T.F
b64 = lambda s: b.b64encode(s.encode()).decode()
rot = lambda s: codecs.encode(s, "rot13")


def tara(dosyalar, once=None):
    d = tempfile.mkdtemp()
    for ad, v in dosyalar.items():
        os.makedirs(os.path.dirname(os.path.join(d, ad)) or d, exist_ok=True)
        with open(os.path.join(d, ad), "wb") as f:
            f.write(v if isinstance(v, bytes) else v.encode())
    if once:
        subprocess.run(once, shell=True, cwd=d, check=True)
    m = Motor(Bicim(["stmctf"]), False, 60, os.path.join(d, "flaglens_sonuc"))
    m.yol_ekle(d)
    m.calis()
    return m, d


def yerler(m, d, flag=F):
    x = next((x for y, x in m.flagler.items() if y.lower() == flag.lower()), None)
    if not x:
        return None
    m.konumla(x)
    kisa = lambda s: str(s).replace(d + "/", "")
    return x.guven, kisa(x.yer_adi or x.dosya), x.satir, [(kisa(p[0]), p[1]) for p in x.parcalar]


# ---- 1) satır numarası: her örnek 3 dosyalık bir klasörde, gürültünün 41. satırında
random.seed(11)
satir = ["".join(random.choice("abcdefghijklmnoprstuvyz ") for _ in range(random.randint(20, 60))) for _ in range(90)]
ok, kacan, toplam = 0, 0, 0
for ad, v in T.T.items():
    v, bek = v if isinstance(v, tuple) else (v, F)
    if not isinstance(v, str) or bek is None or "\n" in v.strip("\n") or "satir" in ad or len(v) > 3000 or v.strip() != v or "her n" in ad:
        continue
    toplam += 1
    m, d = tara({"rapor/a.txt": "\n".join(satir[:30]), "rapor/arac/b.log": "\n".join(satir[:40] + [v] + satir[40:]), "c.txt": "\n".join(satir[50:])})
    y = yerler(m, d, bek)
    if y is None:
        kacan += 1
    elif y[1] == "rapor/arac/b.log" and y[2] in (41, (41, 41)) or "41. satır" in y[1]:
        ok += 1
    else:
        print("YER YANLIS", ad, y)
print(f"Satır numarası doğru: {ok} / {toplam - kacan} (gürültü içinde bulunamayan: {kacan})")

# ---- 2) dağıtılmış parçalar: (dosyalar, beklenen dosya veya parça sayısı)
g = lambda i, s: "\n".join(satir[i:i + 9] + [s] + satir[i + 9:i + 15])
P = {
    "numaralı dosyalar": {"parca1.txt": F[:8], "parca2.txt": F[8:15], "parca3.txt": F[15:]},
    "numaralı dosyalar, 10 parça": {f"p{i + 1}.txt": F[i * 2:i * 2 + 2 if i < 9 else None] for i in range(10)},
    "ayrı klasörlerde numaralı": {"a/parca2.txt": F[8:15], "b/parca1.txt": F[:8], "c/parca3.txt": F[15:]},
    "numaralı dosyalar, her biri base64": {"part_1.txt": b64(F[:8]), "part_2.txt": b64(F[8:15]), "part_3.txt": b64(F[15:])},
    "ayrı raporlarda etiketli": {"stego/exif.txt": g(0, "Comment : parca 1: " + F[:8]), "net/http.txt": g(20, "X-Data: parca 2: " + F[8:15]), "rev/strings.txt": g(40, "parca 3: " + F[15:])},
    "ayrı raporlarda etiketli, base64": {"stego/exif.txt": g(0, "part1=" + b64(F[:8])), "net/http.txt": g(20, "part2=" + b64(F[8:15])), "rev/strings.txt": g(40, "part3=" + b64(F[15:]))},
    "etiketli, karışık kodlama": {"a.txt": g(0, "Flag part 1/3: " + F[:8]), "b.txt": g(20, "Flag part 2/3: " + b64(F[8:15])), "c.txt": g(40, "Flag part 3/3: " + F[15:].encode().hex())},
    "json içinde etiketli": {"a.json": '{\n "x": 1,\n "part1": "' + F[:8] + '"\n}', "b.json": '{\n "part2": "' + F[8:] + '"\n}'},
    "baş ve son ayrı raporda": {"stego/exif.txt": g(0, "Artist : " + F[:13]), "net/dns.txt": g(20, "txt = " + F[13:])},
    "baş ve son, ikisi de ROT13": {"stego/exif.txt": g(0, "Artist : " + rot(F[:13])), "net/dns.txt": g(20, "txt = " + rot(F[13:]))},
    "baş ve son, ikisi de base64": {"stego/exif.txt": g(0, "Artist : " + b64(F[:13])), "net/dns.txt": g(20, "txt = " + b64(F[13:]))},
    "sırasız küçük dosyalar": {"kedi.txt": F[8:15], "zebra.txt": F[:8], "at.txt": F[15:]},
    "koda bölünmüş": {"a.py": g(0, 'x = "' + F[:8] + '"\ny = "' + F[8:15] + '"\nz = "' + F[15:] + '"')},
    "satırlara bölünmüş": {"a.txt": F[:8] + "\n" + F[8:15] + "\n" + F[15:]},
    "satır başları": {"a.txt": "\n".join(h + "." + s for h, s in zip(F, satir))},
}
iyi = 0
for ad, dosyalar in P.items():
    m, d = tara(dosyalar)
    y = yerler(m, d)
    iyi += y is not None and (len(y[3]) > 1)
    print(("TAMAM " if y and len(y[3]) > 1 else "KACTI ") + ad, y if len(sys.argv) > 1 or not y or len(y[3]) < 2 else "")
    if y is None:
        print("   ", rapor.parca_listesi(m, []), list(m.flagler))
import io, zipfile  # noqa: E402,E401
z = io.BytesIO()
with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
    f.writestr("gizli.txt", "bir\niki\n" + F + "\n")
m, d = tara({"flag.zip": z.getvalue()}, "split -b 40 flag.zip && rm flag.zip")
y = yerler(m, d)
print("TAMAM" if y else "KACTI", "split ile bölünmüş zip", y)
iyi += y is not None
print(f"Parçalı: {iyi} / {len(P) + 1}")
sys.exit(ok != toplam - kacan or iyi != len(P) + 1)
