"""RSA kodunda yazdırılan ek değerler (p+q, p*q, C*n + 2*k...): koddaki denklemlerden asal sayıları veya e'yi çıkarır, sonra çözer."""
import ast
import math
import re
from fractions import Fraction

SAYI = re.compile(r"(?m)^\s*(.{1,120}?)\s*(?:=|:)\s*(-?0x[0-9a-fA-F]+|-?\d+)\s*$")


def duzle(s):
    """İfadenin tek biçimli yazımı"""
    try:
        return ast.unparse(ast.parse(s.strip(), mode="eval"))
    except (SyntaxError, ValueError, RecursionError):
        return None


# ------------------------------------------------------------ çok bilinmeyenli çokterim: {((ad, üs), ...): katsayı}

def _topla(a, b, k=1):
    c = dict(a)
    for m, x in b.items():
        c[m] = c.get(m, 0) + k * x
    return {m: x for m, x in c.items() if x}


def _carp(a, b):
    c = {}
    for m, x in a.items():
        for n, y in b.items():
            d = dict(m)
            for ad, u in n:
                d[ad] = d.get(ad, 0) + u
            t = tuple(sorted(d.items()))
            c[t] = c.get(t, 0) + x * y
    return {m: x for m, x in c.items() if x}


def cokterim(e, deger, tanim, der=0):
    """AST → çokterim. deger: bilinen sayılar, tanim: ad → ifade. Desteklenmeyen işlem: None"""
    if der > 25:
        return None
    f = lambda x: cokterim(x, deger, tanim, der + 1)
    y = duzle(ast.unparse(e))
    if y in deger and not isinstance(e, ast.Constant):
        return {(): deger[y]} if deger[y] else {}
    if isinstance(e, ast.Constant) and isinstance(e.value, int):
        return {(): e.value} if e.value else {}
    if isinstance(e, ast.Name):
        t = tanim.get(e.id)
        if isinstance(t, (ast.BinOp, ast.UnaryOp, ast.Constant, ast.Name)):
            r = f(t)
            if r is not None:
                return r
        return {((e.id, 1),): 1}
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub):
        r = f(e.operand)
        return None if r is None else {m: -x for m, x in r.items()}
    if isinstance(e, ast.BinOp):
        a = f(e.left)
        if a is None:
            return None
        if isinstance(e.op, ast.Pow):
            b = f(e.right)
            if b is None or set(b) - {()} or not 0 <= b.get((), 0) <= 12:
                return None
            r = {(): 1}
            for _ in range(b.get((), 0)):
                r = _carp(r, a)
            return r
        b = f(e.right)
        if b is None or not isinstance(e.op, (ast.Add, ast.Sub, ast.Mult)):
            return None
        return _carp(a, b) if isinstance(e.op, ast.Mult) else _topla(a, b, 1 if isinstance(e.op, ast.Add) else -1)
    return None


def adlar(p):
    return {ad for m in p for ad, _ in m}


def hesap(p, d):
    t = Fraction(0)
    for m, k in p.items():
        x = Fraction(k)
        for ad, u in m:
            x *= Fraction(d[ad]) ** u
        t += x
    return t


# ------------------------------------------------------------ asal çarpanlar

def _kok(n, k):
    a = 1 << -(-n.bit_length() // k)
    while True:
        b = ((k - 1) * a + n // a ** (k - 1)) // k
        if b >= a:
            return a
        a = b


def ikiye_bol(n, g, bas=1):
    """n = p*q ve g(p, q) = 0: g tek yönlü değişiyorsa ikiye bölerek p'yi bul"""
    kok = math.isqrt(n)
    for a, b in ((max(bas, 2), kok), (kok, n // max(bas, 2))):
        f = lambda p: g(Fraction(p), Fraction(n, p))
        x, y = f(a), f(b)
        if x == 0 or y == 0:
            p = a if x == 0 else b
            if n % p == 0:
                return p
        if (x > 0) == (y > 0):
            continue
        while b - a > 1:
            o = (a + b) // 2
            z = f(o)
            if z == 0:
                a = b = o
                break
            if (z > 0) == (x > 0):
                a = o
            else:
                b = o
        for p in range(max(2, a - 3), b + 4):
            if n % p == 0:
                return p
    return None


def bitten(n, v, op):
    """p ^ q, p & q veya p | q biliniyor: en küçük bitten başlayarak p ve q'yu kur"""
    c = [(1, 1)] if n & 1 else []
    if not c or op(1, 1) != v & 1:
        return None
    for i in range(1, n.bit_length()):
        m = (1 << i + 1) - 1
        y = []
        for p, q in c:
            for a in (0, 1):
                for b in (0, 1):
                    if op(a, b) == v >> i & 1:
                        P, Q = p | a << i, q | b << i
                        if P * Q == n:
                            return P
                        if (P * Q ^ n) & m == 0:
                            y.append((P, Q))
        c = list(dict.fromkeys(y))
        if not c or len(c) > 60_000:
            return None
    return None


OP = {ast.BitXor: lambda a, b: a ^ b, ast.BitAnd: lambda a, b: a & b, ast.BitOr: lambda a, b: a | b}


def ipucundan(n, yazi):
    """Kod verilmemiş: yalnızca 'p+q = ...', 'p^q = ...' gibi satırlar → (p, açıklama) veya None"""
    for m in SAYI.finditer(yazi):
        y = duzle(m.group(1))
        if not y or not re.search(r"\bp\b", y) or y in ("p", "q"):
            continue
        e, v = ast.parse(y, mode="eval").body, int(m.group(2), 0)
        if isinstance(e, ast.BinOp) and type(e.op) in OP and {duzle(ast.unparse(e.left)), duzle(ast.unparse(e.right))} == {"p", "q"}:
            P = bitten(n, v, OP[type(e.op)])
        else:
            t = cokterim(e, {}, {})
            if not t or not adlar(t) <= {"p", "q"} or v == n:
                continue
            P = ikiye_bol(n, lambda a, b: hesap(t, {"p": a, "q": b}) - v)
        if P and 1 < P < n and n % P == 0:
            return P, f"verilen {y} değerinden p ve q bulundu"
    return None


def coz(kod, cikti):
    """kod: Python kaynağı, cikti: 'ad = sayı' satırları → [(değişkenin adı, düz mesaj, açıklama)]"""
    from . import rsa
    try:
        ag = ast.parse(kod)
    except (SyntaxError, ValueError, RecursionError):
        return []
    deger = {}
    for m in SAYI.finditer(cikti):
        y = duzle(m.group(1))
        if y and y not in deger:
            deger[y] = int(m.group(2), 0)
    if not deger:
        return []
    tanim, sifre = {}, []
    govde = [x for x in ast.walk(ag) if isinstance(x, ast.Assign)]
    for a in govde:
        for h in a.targets:
            if isinstance(h, ast.Name):
                tanim[h.id] = a.value
            elif isinstance(h, ast.Tuple) and isinstance(a.value, ast.Tuple) and len(h.elts) == len(a.value.elts):
                tanim.update({x.id: y for x, y in zip(h.elts, a.value.elts) if isinstance(x, ast.Name)})
        v = a.value
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "pow" and len(v.args) == 3 and isinstance(a.targets[0], ast.Name):
            sifre.append((a.targets[0].id, *v.args))
        elif isinstance(v, ast.BinOp) and isinstance(v.op, ast.Mod) and isinstance(v.left, ast.BinOp) and isinstance(v.left.op, ast.Pow) and isinstance(a.targets[0], ast.Name):
            sifre.append((a.targets[0].id, v.left.left, v.left.right, v.right))
    # adı farklı yazılmış çıktı: yalnızca tek harfli ve küçük/büyük harfli eşleşme
    bul = lambda ad: deger.get(ad)
    for a in list(tanim):                               # n = ... kodda sabit olarak yazılmış
        if isinstance(tanim[a], ast.Constant) and isinstance(tanim[a].value, int):
            deger.setdefault(a, tanim[a].value)
    ifade = []                                          # (çokterim, değer, AST)
    for y, v in deger.items():
        e = ast.parse(y, mode="eval").body
        if isinstance(e, ast.Name):
            e = tanim.get(e.id)
            if e is None or isinstance(e, ast.Constant):
                continue
        ifade.append((y, e, v))
    c = []
    for ad, M, E, N in sifre:
        s, n = bul(ad), deger.get(duzle(ast.unparse(N)))
        if s is None or not n:
            continue
        nt = tanim.get(N.id) if isinstance(N, ast.Name) else N
        np_ = cokterim(nt, {k: v for k, v in deger.items() if v != n}, tanim) if nt is not None else None
        nedenler = []
        # e: biliniyorsa sayı, bilinmiyorsa n'e göre kalandan
        ep = cokterim(E, deger, tanim)
        es = [ep.get((), 0)] if ep is not None and not adlar(ep) else []
        if not es and ep is not None and len(ep) == 1 and list(ep.values()) == [1] and len(next(iter(ep))) == 1:
            en = next(iter(ep))[0][0]
            for y, e, v in ifade:
                p = cokterim(e, {k: x for k, x in deger.items() if k != y}, tanim)
                if p is None:
                    continue
                k = {m: x % n for m, x in p.items() if x % n}
                if adlar(k) == {en} and set(k) <= {(), ((en, 1),)}:
                    kat = k[((en, 1),)]
                    kat = kat - n if kat > n // 2 else kat
                    r = (v - k.get((), 0)) % n
                    g = math.gcd(abs(kat), n)
                    if g == 1:
                        es.append(r // kat if kat > 0 and r % kat == 0 else r * pow(kat, -1, n) % n)
                        nedenler.append(f"{en} = ({y}) mod {ast.unparse(N)}" + (f" / {kat}" if kat != 1 else ""))
        if not es:
            continue
        # phi: tam kuvvet, ya da p ile q arasında bilinen bir denklem
        phi, ne = None, ""
        if np_ is not None and len(np_) == 1 and len(next(iter(np_))) == 1 and next(iter(np_))[0][1] >= 2 and list(np_.values()) == [1]:
            u = next(iter(np_))[0][1]
            z = _kok(n, u)
            if z ** u == n:
                phi, ne = z ** (u - 1) * (z - 1), f"{ast.unparse(N)} bir sayının {u}. kuvveti, kökünü al"
        elif np_ is not None and len(np_) == 1 and len(next(iter(np_))) == 2 and all(u == 1 for _, u in next(iter(np_))) and list(np_.values()) == [1]:
            (p, _), (q, _) = next(iter(np_))
            for y, e, v in ifade:
                if v == n:
                    continue
                P = None
                if isinstance(e, ast.BinOp) and type(e.op) in OP and {duzle(ast.unparse(e.left)), duzle(ast.unparse(e.right))} == {p, q}:
                    P = bitten(n, v, OP[type(e.op)])
                else:
                    t = cokterim(e, {k: x for k, x in deger.items() if k != y}, tanim)
                    if t is None or not adlar(t) or not adlar(t) <= {p, q}:
                        continue
                    g = lambda a, b, t=t, v=v: hesap(t, {p: a, q: b}) - v
                    P = ikiye_bol(n, g)
                if P and 1 < P < n and n % P == 0:
                    Q = n // P
                    phi, ne = (P - 1) * (Q - 1) if P != Q else P * (P - 1), f"verilen {y} değerinden {p} ve {q} bulundu"
                    break
        if not phi:                                     # kolay yollar (Fermat, küçük çarpan...)
            for a, m in rsa.coz(f"n = {n}\ne = {es[0]}\nc = {s}\n"):
                if m and len(m) > 3 and sum(32 <= z < 127 for z in m) > len(m) * 0.95:
                    c.append((ast.unparse(M), m, a))
                    break
            continue
        for e in es:
            try:
                m = pow(s, pow(e, -1, phi), n)
            except ValueError:
                continue
            m = rsa.bayt(m)
            if m and sum(32 <= z < 127 for z in m) > len(m) * 0.95:
                c.append((ast.unparse(M), m, "RSA: " + ", ".join(nedenler + [ne])))
                break
    return c
