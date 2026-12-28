"""Kör SQL injection kaydı: saldırganın harf harf sızdırdığı veriyi isteklerden geri kurar."""
import re
from collections import Counter
from urllib.parse import unquote_plus

KALIP = re.compile(r"(?is)(?:ascii|ord|unicode|hex)?\s*\(*\s*(?:substr|substring|mid)\s*\((.*?)[,\s]+(?:from\s+)?(\d+)\s*(?:,|for)\s*1\s*\)+\s*(>=|<=|!=|<>|=|>|<|like|not\s+between\s+0\s+and)\s*(?:(\d+)|(?:binary\s*)?['\"](.)['\"]|0x([0-9a-f]{2})\b|char\((\d+)\))")
UYKU = re.compile(r"(?i)sleep\s*\(|waitfor\s+delay|pg_sleep|benchmark\s*\(")


def kor_coz(istekler):
    """istekler: [(adres veya gövde bayt, durum kodu, cevap boyu, zaman)] → çözülen yazılar"""
    grup = {}
    for a, kod, boy, z in istekler:
        t = unquote_plus(unquote_plus(a.decode("utf-8", "replace")))
        m = KALIP.search(t)
        if not m:
            continue
        ic, yer, isl, s, h, x, c = m.groups()
        d = int(s) if s else ord(h) if h else int(x, 16) if x else int(c)
        grup.setdefault((re.sub(r"\s+", " ", ic)[-120:], bool(UYKU.search(t))), []).append((int(yer), isl.lower(), d, (kod, boy)))
    c = []
    for g in grup.values():
        if len(g) < 6:
            continue
        say = Counter(r for *_, r in g)
        en = []
        boylar = [r for r, _ in say.most_common(6)]
        for dogru in boylar:                            # hangi cevap "doğru" demek? Hepsini dene, en okunur olanı al
            for ters in (False, True):
                y = _kur(g, lambda r: (r == dogru) != ters)
                if y:
                    en.append((sum(32 <= ord(h) < 127 for h in y) / len(y) + min(len(set(y)), 10) * 0.02 - y.count("?") * 0.1 / len(y), y))
        if en:
            p, y = max(en)
            if p > 0.9 and len(y) >= 2 and y not in c:
                c.append(y)
    return c


def _kur(g, dogru):
    yer = {}
    for n, isl, d, r in g:
        a = yer.setdefault(n, [0, 255, None])
        t = dogru(r)
        if isl in ("=", "like"):
            if t:
                if a[2] not in (None, d):
                    return ""                           # aynı yerde iki farklı harf doğru olamaz
                a[2] = d
        elif isl in ("!=", "<>"):
            if not t:
                a[2] = d
        elif isl == ">" or isl.startswith("not"):
            if t:
                a[0] = max(a[0], d + 1)
            else:
                a[1] = min(a[1], d)
        elif isl == ">=":
            if t:
                a[0] = max(a[0], d)
            else:
                a[1] = min(a[1], d - 1)
        elif isl == "<":
            if t:
                a[1] = min(a[1], d - 1)
            else:
                a[0] = max(a[0], d)
        elif isl == "<=":
            if t:
                a[1] = min(a[1], d)
            else:
                a[0] = max(a[0], d + 1)
    s = ""
    for n in sorted(yer):
        a, b, k = yer[n]
        if k is None:
            if a > b:
                return ""
            k = a if b - a <= 1 else None
        if k == 0:
            break
        s += chr(k) if k else "?"
    return s if s.strip("?") else ""
