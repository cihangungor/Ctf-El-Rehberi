"""Parçalara bölünmüş dosyalar: quartet.z01 .z02 ... .zip, gizli.7z.001 .002, resim.part1.rar, xaa xab, parca1 parca2"""
import os
import re
import struct

from . import yapi


def _zip_duzelt(p):
    """Çok parçalı ZIP'in dizinindeki adresler parçaya göredir. Birleşik dosyaya göre yeniden yaz."""
    v = bytearray(b"".join(p))
    bas, n = [], 0
    for x in p:
        bas.append(n)
        n += len(x)
    e = v.rfind(b"PK\5\6")
    if e < 0 or e + 22 > len(v):
        return bytes(v)
    dd, say, boy, yer = struct.unpack_from("<H", v, e + 6)[0], struct.unpack_from("<H", v, e + 10)[0], struct.unpack_from("<I", v, e + 12)[0], struct.unpack_from("<I", v, e + 16)[0]
    m = (bas[dd] if dd < len(bas) else 0) + yer
    if v[m:m + 4] != b"PK\1\2":
        m = e - boy if 0 <= e - boy and v[e - boy:e - boy + 4] == b"PK\1\2" else v.find(b"PK\1\2")
    if m < 0:
        return bytes(v)
    k = m
    for _ in range(say):
        if v[k:k + 4] != b"PK\1\2":
            break
        a, b, c = struct.unpack_from("<HHH", v, k + 28)
        d, o = struct.unpack_from("<H", v, k + 34)[0], struct.unpack_from("<I", v, k + 42)[0]
        o += bas[d] if d < len(bas) else 0
        if v[o:o + 4] == b"PK\3\4":
            struct.pack_into("<H", v, k + 34, 0)
            struct.pack_into("<I", v, k + 42, o)
        k += 46 + a + b + c
    struct.pack_into("<HHHHII", v, e + 4, 0, 0, say, say, k - m, m)
    return bytes(v)


def _sayi(x):
    return int(x) if x.isdigit() else sum((ord(h) - 96) * 26 ** i for i, h in enumerate(reversed(x.lower())))


def olabilir(yollar):
    """İçerikleri okumadan önce: adlar parça parça dosyaya benziyor mu?"""
    a = [os.path.basename(y) for y in yollar]
    return 2 <= len(a) <= 3000 and sum(bool(re.search(r"(?i)\.z?\d{2,4}$|part\d+\.rar$|\d{1,4}(?:\.(?:bin|dat|part|parca|parça|chunk|txt))?$|[a-z]a[a-d]$", x)) for x in a) >= 2


def bul(dosyalar):
    """[(yol, içerik)] → [(yeni ad, içerik, açıklama, parçaların yolları)]"""
    if not 2 <= len(dosyalar) <= 3000:
        return []
    grup = {}
    for y, v in dosyalar:
        k, a = os.path.split(y)
        for tur, d in (("z", r"(.+)\.z(\d\d+)$"), ("z", r"(.+)\.zip()$"), ("n", r"(.+)\.(\d{2,4})$"), ("r", r"(.+)\.part(\d+)\.rar$"), ("s", r"(.*?)[._ -]?(?:part|parca|parça|bolum|chunk|piece)?[._ -]?(\d{1,4})(?:\.(?:bin|dat|part|parca|parça|chunk|txt))?$"), ("s", r"(.*?)([a-z]{2})$")):
            m = re.match(d, a, re.I)
            if m:
                grup.setdefault((k, tur, m.group(1).lower()), []).append((_sayi(m.group(2)) if m.group(2) else 10 ** 6, y, v, m.group(1)))
                if tur != "s":
                    break
    c, kul = [], set()
    for (k, tur, _), g in grup.items():
        g.sort(key=lambda x: x[0])
        no = [x[0] for x in g if x[0] != 10 ** 6]
        if len(g) < 2 or not no or any(b - a != 1 for a, b in zip(no, no[1:])) or any(x[1] in kul for x in g):
            continue
        v = [x[2] for x in g]
        if tur == "s" and (yapi.tur(v[0]) is None or any(yapi.tur(x) for x in v[1:])):
            continue                                    # baştaki tanınan dosya, devamı tanınmayan veri olmalı
        if tur == "n" and (no[0] not in (0, 1) or any(yapi.tur(x) for x in v[1:])):
            continue
        if tur == "z" and (no[0] != 1 or v[0][:2] != b"PK"):
            continue
        t = b"".join(v) if tur != "z" else _zip_duzelt(v)
        ad = g[0][3] or "birlesik"
        u = yapi.tur(t) or yapi.tur(t[4:])
        if tur == "z":
            u = "zip"
        if "." not in ad[-6:] and u:
            ad += "." + yapi.UZANTI.get(u, u)
        kul.update(x[1] for x in g)
        ilk = os.path.basename(g[0][1])
        c.append((ad, t, f"{len(g)} parçayı birleştir ({ilk} ... {os.path.basename(g[-1][1])})", [x[1] for x in g]))
    return c
