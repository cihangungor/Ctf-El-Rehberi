"""En kısa yol soruları: komşuluk matrisi veya yol listesi verilmiş harita; yolun durakları ASCII kodu olabilir."""
import heapq
import json
import re
from collections import Counter


def _matris(m):
    n = len(m)
    if not (n >= 8 and all(isinstance(s, list) and len(s) == n for s in m) and all(isinstance(x, (int, float)) for s in m for x in s)):
        return None
    say = Counter(x for s in m for x in s)
    enb = max(say)
    yok = {enb} if enb > 0 and say[enb] > n * n * 0.3 and len(say) > 2 else set()      # 9999999: yol yok
    return {i: {j: x for j, x in enumerate(s) if x > 0 and x not in yok and i != j} for i, s in enumerate(m)}


def _liste(k):
    """[(u, v, uzunluk)], iki yönlü"""
    g = {}
    for x in k:
        u, v, w = x[0], x[1], x[2] if len(x) > 2 else 1
        if w < 0:
            return None
        for a, b in ((u, v), (v, u)):
            if w < g.setdefault(a, {}).get(b, float("inf")):
                g[a][b] = w
    return g


def oku(yazi):
    """[graf] : {durak: {komşu: uzunluk}}"""
    c = []
    kok = []
    if yazi.lstrip()[:1] in ("{", "["):
        try:
            kok = [json.loads(yazi)]
        except (ValueError, RecursionError):
            pass
    if not kok:
        for m in re.finditer(r"\[\s*\[[\d\s,.\[\]\-]{200,}\]\s*\]", yazi):
            try:
                kok.append(json.loads(m.group(0)))
            except ValueError:
                pass
    while kok and len(c) < 5:
        x = kok.pop()
        if isinstance(x, list):
            if len(x) >= 8 and all(isinstance(s, list) for s in x):
                g = _matris(x)
                if g is None and len(x) >= 10 and all(len(s) in (2, 3) and all(isinstance(q, (int, float)) for q in s) for s in x) and len({len(s) for s in x}) == 1:
                    g = _liste(x)
                if g:
                    c.append(g)
        elif isinstance(x, dict):
            if len(x) >= 5 and all(isinstance(s, dict) and all(isinstance(q, (int, float)) for q in s.values()) for s in x.values()) and sum(map(len, x.values())) >= len(x):
                c.append({str(a): {str(b): w for b, w in s.items() if w >= 0} for a, s in x.items()})
            else:
                kok += list(x.values())[:50]
    if not c:
        s = [z for z in yazi.split("\n") if z.strip()]
        r = [re.fullmatch(r"\s*\(?(\d{1,6})\s*(?:[\s,;:]|->|--?)\s*(\d{1,6})\s*[\s,;:=]\s*(\d{1,9})\)?,?\s*", z) for z in s[:200_000]]
        if len(s) >= 12 and sum(q is not None for q in r) >= len(s) * 0.9:
            g = _liste([tuple(map(int, q.groups())) for q in r if q])
            if g and len(g) < sum(q is not None for q in r) * 1.2:
                c.append(g)
    return c


def yollar(g, bas):
    """bas durağından her durağa: (uzaklık, önceki)"""
    u, on, k = {bas: 0}, {}, [(0, 0, bas)]
    no = 0
    while k:
        d, _, a = heapq.heappop(k)
        if d > u[a]:
            continue
        for b, w in g.get(a, {}).items():
            if d + w < u.get(b, float("inf")):
                u[b], on[b] = d + w, a
                no += 1
                heapq.heappush(k, (d + w, no, b))
    return u, on


def yol(on, bas, son):
    c = [son]
    while c[-1] != bas:
        c.append(on[c[-1]])
    return c[::-1]


def coz(yazi, desen, sayilar=()):
    """('flag', açıklama, bayt) veya ('yol', açıklama, None) üretir"""
    for g in oku(yazi):
        if len(g) > 5000:
            continue
        d = list(g)
        say = all(isinstance(x, (int, float)) for x in d)
        ozel = [x for x in sayilar if x in g] if say else []
        baslar = list(dict.fromkeys(ozel + d[:2] + d[-1:] + ([x for x in range(33, 127) if x in g] if say else d[:60])))
        for bas in baslar[:120]:
            u, on = yollar(g, bas)
            for y in sorted((yol(on, bas, son) for son in u if son != bas), key=len):
                son = y[-1]
                if len(y) < 6:
                    continue
                t = bytes(x for x in y if isinstance(x, int) and 32 <= x < 127) if say else "".join(map(str, y)).encode()
                if desen.search(t):
                    yield "flag", f"Haritada {bas} durağından {son} durağına en kısa yol ({len(y)} durak), duraklar ASCII kodu", t
                    return
        a, b = (ozel + [d[0], d[-1]])[:2] if len(ozel) >= 2 else (d[0], d[-1])
        u, on = yollar(g, a)
        if b in u and a != b:
            y = yol(on, a, b)
            yield "yol", f"harita (duraklar ve aralarındaki uzaklıklar) buldum. {a} durağından {b} durağına en kısa yol: {' → '.join(map(str, y[:80]))} (toplam uzaklık {u[b]})", None
