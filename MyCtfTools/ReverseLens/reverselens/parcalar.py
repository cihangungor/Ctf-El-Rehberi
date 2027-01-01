"""Her biri flag'in bir parçasını yazan birden çok program: çıktıları doğru sıraya dizip birleştir."""
import hashlib
import os
import re


def _dogal(s):
    return [int(x) if x.isdigit() else x.lower() for x in re.split(r"(\d+)", s)]


def siralar(m, p):
    """p: [(iş, yazı, derlenme zamanı)] → [(açıklama, sıralı yazılar)]"""
    def ozet(f):
        n = [int(f(i.v).hexdigest()[-4:], 16) for i, _, _ in p]
        b = [int(f(i.v).hexdigest()[:4], 16) for i, _, _ in p]
        for x in (n, b):
            if sorted(x) in (list(range(len(p))), list(range(1, len(p) + 1))):
                return x
        return None
    ad = [os.path.basename(i.ad or i.yer) for i, _, _ in p]
    saat = []
    for (i, _, _), a in zip(p, ad):
        s = m.saatler.get(a)
        if s is None and i.yol and os.path.exists(i.yol) and not i.zincir:
            s = os.path.getmtime(i.yol)
        saat.append(s)
    aday = [("dosya adı", [_dogal(x) for x in ad] if all(re.search(r"\d", x) for x in ad) else None), ("değiştirilme tarihi", saat), ("SHA-256 özetinin sonundaki sıra numarası", ozet(hashlib.sha256)), ("MD5 özetinin sonundaki sıra numarası", ozet(hashlib.md5)),
            ("derlenme tarihi", [z for _, _, z in p]), ("dosya boyu", [len(i.v) for i, _, _ in p]), ("dosya adı", [_dogal(x) for x in ad])]
    for ne, x in aday:
        if x is None or any(y is None for y in x):
            continue
        try:
            o = sorted(range(len(p)), key=lambda k: x[k])
        except TypeError:
            continue
        if len({repr(y) for y in x}) < len(p):          # aynı değerden iki tane: sıra belirsiz
            continue
        yield ne, [p[k] for k in o]


def dene(m):
    p = [x for x in m.parca if 1 <= len(x[1]) <= 60 and "\n" not in x[1]]
    if not 3 <= len(p) <= 200 or any(b.guven == "kesin" for b in m.t.flagler.values()):
        return
    for ne, s in siralar(m, p):
        y = "".join(x[1] for x in s)
        for z in (y, y[::-1]):
            g = m.b.desen.search(z.encode())
            if g and len(g.group(0)) >= len(z.encode()) * 0.7:
                adlar = ", ".join(os.path.basename(i.ad or i.yer) for i, _, _ in s)
                m.t.flag(g.group(0).decode(), "kesin", f"{len(s)} programın yazdıkları", (f"{len(s)} programı sanal işlemcide yürüt", f"yazdıklarını {ne} sırasıyla birleştir ({adlar[:300]})") + (("tersten oku",) if z != y else ()))
                return
    t = "".join(x[1] for x in p)
    if "{" in t and "}" in t or len({len(x[1]) for x in p}) <= 2:
        m.yapboz = [(os.path.basename(i.ad or i.yer), y) for i, y, _ in p]
