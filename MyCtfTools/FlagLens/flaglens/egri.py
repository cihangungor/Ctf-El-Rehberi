"""Eliptik eğri soruları: yazıdaki eğriyi ve noktaları okur, gizli sayıyı (Q = k * G) zayıf eğrilerde bulur."""
import hashlib
import math
import os
import random
import re
import time

from . import aes
from .rsa import _asal, bayt, carpanlar

SAYI = r"(?:0x[0-9a-fA-F]+|\d+)"
NOKTA = re.compile(r"([A-Za-z_][\w ]{0,30}?)\s*[=:]\s*(?:[A-Za-z_]\w*)?\s*\(?\s*\(\s*(" + SAYI + r")\s*[,:]\s*(" + SAYI + r")\s*(?:[,:]\s*(?:1|\w+))?\s*\)")
DENKLEM = re.compile(r"y\s*(?:\^|\*\*)?\s*[2²]\s*(?:=|≡)\s*x\s*(?:\^|\*\*)?\s*[3³]((?:\s*[-+]\s*[^\n,;]*?)?)\s*(?=\(?\s*(?:mod|%|over|\bin\b)|[,;\n]|$)", re.I)
TABAN = re.compile(r"(?i)^(?:g|p|b|gen\w*|base\w*|taban\w*|[uü]rete\w*|g_?\w?)$")


def _s(x):
    return int(x, 0) if x[:2].lower() == "0x" else int(x)


def _ata(yazi, ad):
    m = re.search(r"(?<![\w.])" + ad + r"\s*[=:]\s*(-?\s*" + SAYI + r")(?![\w.]*\s*[-+*/^])", yazi)
    return _s(m.group(1).replace("-", "").strip()) * (-1 if "-" in m.group(1) else 1) if m else None


def oku(yazi):
    """{'p','a','b','n','nokta': [(ad, x, y)]} veya None. Eksik p, a, b noktalardan hesaplanır."""
    d = DENKLEM.search(yazi)
    e = re.search(r"EllipticCurve\s*\([^\[\n]*\[([^\]\n]+)\]", yazi)
    if not d and not e and not re.search(r"(?i)elli[pb]ti[ck]|ECDH|ECDLP", yazi):
        return None
    a = b = p = None
    g = lambda x: _ata(yazi, x) if re.fullmatch(r"[A-Za-z]\w*", x) else _s(x.replace(" ", "")) if re.fullmatch(SAYI, x.replace(" ", "")) else -_s(x.replace(" ", "")[1:]) if re.fullmatch("-" + SAYI, x.replace(" ", "")) else None
    if e:
        k = [x.strip() for x in e.group(1).split(",")]
        if len(k) in (2, 5) and (len(k) == 2 or k[:3] == ["0"] * 3):
            a, b = g(k[-2]), g(k[-1])
    elif d:
        a = b = 0
        for isaret, t in re.findall(r"([-+])\s*([^-+]+)", d.group(1)):
            t = t.strip(" .()`$")
            x = re.fullmatch(r"(?:(\w+)\s*\*?\s*)?[xX]", t)
            v = (1 if not x.group(1) else g(x.group(1))) if x else g(t)
            v = None if v is None else -v if isaret == "-" else v
            if x:
                a = v
            else:
                b = v
    else:
        a, b = _ata(yazi, "a"), _ata(yazi, "b")
    m = re.search(r"(?i)\bmod(?:ulo)?\s*\(?\s*(" + SAYI + r")", yazi) or re.search(r"\bGF\s*\(\s*(" + SAYI + r")", yazi) or re.search(r"(?<![\w.])[pP]\s*[=:]\s*(" + SAYI + r")(?![\w.])", yazi)
    p = _s(m.group(1)) if m else None
    nk = []
    for ad, x, y in NOKTA.findall(yazi):
        if (ad, _s(x), _s(y)) not in nk:
            nk.append((ad.strip(), _s(x), _s(y)))
    if not p and nk:                                    # generatePrime(1024, 3) gibi çağrılar nokta değil
        ust = max(max(x, y) for _, x, y in nk).bit_length()
        nk = [n for n in nk if min(n[1:]).bit_length() > ust * 0.7]
    if len(nk) < 2:
        return None
    hesap = []
    if not p and len(nk) >= 3:                          # p verilmemiş: noktalar aynı eğride, farklar p'nin katı
        q = 0
        if a is not None:
            f = [y * y - x ** 3 - a * x for _, x, y in nk]
            for u in f[1:]:
                q = math.gcd(q, u - f[0])
        elif len(nk) >= 5:
            f = [(x, y * y - x ** 3) for _, x, y in nk]
            for i in range(2, len(f)):
                q = math.gcd(q, (f[i][1] - f[0][1]) * (f[1][0] - f[0][0]) - (f[1][1] - f[0][1]) * (f[i][0] - f[0][0]))
        ust = max(max(x, y) for _, x, y in nk)
        for k in (2, 3, 5, 7, 11, 13):
            while q and q % k == 0 and q // k > ust:
                q //= k
        if q > ust and _asal(q):
            p = q
            hesap.append("p")
    if not p or p < 5 or not _asal(p):
        return None
    if a is None:
        u, v = next(((u, v) for u in nk for v in nk if (u[1] - v[1]) % p), (None, None))
        if u is None:
            return None
        a = (u[2] ** 2 - u[1] ** 3 - v[2] ** 2 + v[1] ** 3) * pow(u[1] - v[1], -1, p) % p
        hesap.append("a")
    b2 = (nk[0][2] ** 2 - nk[0][1] ** 3 - a * nk[0][1]) % p
    if b is None:
        b = b2
        hesap.append("b")
    a, b = a % p, b % p
    nk = [n for n in nk if (n[2] ** 2 - n[1] ** 3 - a * n[1] - b) % p == 0]
    if len(nk) < 2:
        return None
    n = next((x for x in (_ata(yazi, k) for k in ("n", "order", "q", "N")) if x and x > 1), None)
    return {"p": p, "a": a, "b": b, "n": n, "nokta": nk, "hesap": hesap}


# ==================== nokta hesabı ====================

def topla(P, Q, a, p):
    if P is None or Q is None:
        return P or Q
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % p == 0:
            return None
        m = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p
    else:
        m = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (m * m - P[0] - Q[0]) % p
    return x, (m * (P[0] - x) - P[1]) % p


def carp(k, P, a, p):
    if k < 0:
        k, P = -k, P and (P[0], -P[1] % p)
    R = None
    while k:
        if k & 1:
            R = topla(R, P, a, p)
        P = topla(P, P, a, p)
        k >>= 1
    return R


def eksi(P, p):
    return P and (P[0], -P[1] % p)


def dev_cocuk(G, Q, n, a, p, son):
    """k < n için k*G = Q (bebek adımı, dev adımı); ± hilesiyle tablo yarıya iner"""
    m = math.isqrt(n // 2) + 1
    t, R = {}, None
    for j in range(m + 1):
        if R is not None:
            t.setdefault(R[0], j)
        elif j:
            break
        R = topla(R, G, a, p)
        if j % 4096 == 0 and time.time() > son:
            return None
    adim = eksi(carp(2 * m, G, a, p), p)
    R = Q
    for i in range(n // (2 * m) + 2):
        if R is None:
            return 2 * m * i % n
        j = t.get(R[0])
        if j is not None:
            for k in ((2 * m * i + j) % n, (2 * m * i - j) % n):
                if carp(k, G, a, p) == Q:
                    return k
        R = topla(R, adim, a, p)
        if i % 4096 == 0 and time.time() > son:
            return None


def _yuru(G, Q, n, a, p, son):
    """k < n için k*G = Q, n asal (Pollard rho). Binlerce yürüyüş numpy ile aynı anda yürür; p en çok 56 bit"""
    try:
        import numpy as np
    except ImportError:
        return None
    r = random.Random(11)
    W, J, MASKE = 8192, 64, 255
    pt = 1.0 / p

    def mul(x, y):
        c = x * y - (x.astype(np.float64) * y * pt).astype(np.int64) * p     # taşma iki tarafta da aynı, fark doğru kalır
        return c % p

    def ters(v):
        """Hepsinin tersi tek bir bölmeyle (çarpım ağacı)"""
        kat = [v]
        while len(kat[-1]) > 1:
            kat.append(mul(kat[-1][::2], kat[-1][1::2]))
        t = np.array([pow(int(kat[-1][0]), -1, p)], np.int64)
        for k in kat[-2::-1]:
            y = np.empty(len(k), np.int64)
            y[::2], y[1::2] = mul(t, k[1::2]), mul(t, k[::2])
            t = y
        return t

    def rast():
        while True:
            u, v = r.randrange(n), r.randrange(1, n)
            P = topla(carp(u, G, a, p), carp(v, Q, a, p), a, p)
            if P:
                return P[0], P[1], u, v
    Mx, My, Mu, Mv = (np.array(z, np.int64) for z in zip(*(rast() for _ in range(J))))
    x0, y0, u0, v0 = rast()
    ilk, P = [], (x0, y0)
    D = rast()
    for _ in range(W):                                  # başlangıçlar: art arda D eklenir, tek tek çarpmaktan hızlı
        ilk.append((P[0], P[1], u0, v0))
        P, u0, v0 = topla(P, D[:2], a, p) or (x0, y0), (u0 + D[2]) % n, (v0 + D[3]) % n
    x, y, u, v = (np.array(z, np.int64) for z in zip(*ilk))
    izler, tur = {}, 0
    with np.errstate(over="ignore"):
        while True:
            tur += 1
            j = (x >> 9) % J
            mx = Mx[j]
            dx = mx - x
            bozuk = np.flatnonzero(dx == 0)
            dx[bozuk] = 1
            m = mul(My[j] - y, ters(dx % p))
            x2 = (mul(m, m) - x - mx) % p
            y = (mul(m, x - x2) - y) % p
            x = x2
            u = u + Mu[j]
            u -= n * (u >= n)
            v = v + Mv[j]
            v -= n * (v >= n)
            for q in bozuk:
                x[q], y[q], u[q], v[q] = rast()
            for q in np.flatnonzero((x & MASKE) == 0):
                t = (int(y[q]), int(u[q]), int(v[q]))
                e = izler.setdefault(int(x[q]), t)
                if e is t:
                    continue
                for isaret in (1, -1):
                    pay, payda = (t[1] - isaret * e[1]) % n, (isaret * e[2] - t[2]) % n
                    if payda:
                        k = pay * pow(payda, -1, n) % n
                        if carp(k, G, a, p) == Q:
                            return k
                x[q], y[q], u[q], v[q] = rast()
            if tur % 64 == 0 and time.time() > son:
                return None


def mertebe(G, a, b, p, n, son):
    """G noktasının mertebesi (kaç kez toplanınca sıfır olur) veya None"""
    kat = None
    for m in [n] * bool(n) + [p, p + 1, p - 1]:
        if m and carp(m, G, a, p) is None:
            kat = m
            break
    if kat is None and p.bit_length() <= 84:
        # Hasse: p + 1 - 2√p ile p + 1 + 2√p arasında bir katı var
        s = 2 * math.isqrt(p) + 2
        w = math.isqrt(2 * s) + 1
        t, R = {}, None
        for j in range(w + 1):
            if R is not None:
                t.setdefault(R[0], j)
            elif j:
                kat = j
                break
            R = topla(R, G, a, p)
            if j % 4096 == 0 and time.time() > son:
                return None
        if kat is None:
            R, adim = carp(p + 1 - s, G, a, p), carp(w, G, a, p)
            for i in range(2 * s // w + 3):
                k = p + 1 - s + i * w
                j = 0 if R is None else t.get(R[0])
                if j is not None:
                    kat = next((x for x in (k - j, k + j) if x > 0 and carp(x, G, a, p) is None), None)
                    if kat:
                        break
                R = topla(R, adim, a, p)
                if i % 4096 == 0 and time.time() > son:
                    return None
    if not kat:
        return None
    f = carpanlar(kat, min(son, time.time() + 6))
    for q in f:
        if kat % q == 0 and carp(kat // q, G, a, p) is None:
            kat //= q
    return kat, f


def karekok(x, p):
    """Tonelli-Shanks"""
    x %= p
    if x == 0:
        return 0
    if pow(x, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(x, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q, s = q // 2, s + 1
    z = next(z for z in range(2, 1000) if pow(z, (p - 1) // 2, p) == p - 1)
    m, c, t, r = s, pow(z, q, p), pow(x, q, p), pow(x, (q + 1) // 2, p)
    while t != 1:
        i, u = 0, t
        while u != 1:
            u, i = u * u % p, i + 1
        b = pow(c, 1 << m - i - 1, p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


def _uslu(g, h, p, son):
    """g^k = h (mod p); p - 1'in çarpanları küçükse"""
    f = carpanlar(p - 1, min(son, time.time() + 6))
    if max(f) > 1 << 42 or not all(map(_asal, f)):
        return None
    n = p - 1
    for q in f:
        if n % q == 0 and pow(g, n // q, p) == 1:
            n //= q
    if pow(h, n, p) != 1:
        return None
    k, M = 0, 1
    for q in sorted(set(f)):
        u = 0
        while n % q ** (u + 1) == 0:
            u += 1
        g0, x = pow(g, n // q, p), 0
        for i in range(u):
            y = pow(h * pow(g, -x, p) % p, n // q ** (i + 1), p)
            m = math.isqrt(q) + 1
            t, r = {}, 1
            for j in range(m):
                t.setdefault(r, j)
                r = r * g0 % p
            d, r = pow(g0, -m, p), y
            for j in range(m + 1):
                if r in t:
                    x += (j * m + t[r]) % q * q ** i
                    break
                r = r * d % p
            else:
                return None
            if time.time() > son:
                return None
        if u:
            k += M * ((x - k) * pow(M, -1, q ** u) % q ** u)
            M *= q ** u
    return k if pow(g, k, p) == h else None


def _tekil(G, Q, a, b, p, son):
    """Tekil eğri (4a³ + 27b² = 0): toplama ya da çarpma grubuna iner"""
    x0 = 0 if a == 0 else -3 * b * pow(2 * a, -1, p) % p
    if (3 * x0 * x0 + a) % p:
        x0 = karekok(-a * pow(3, -1, p), p)
        if x0 is None or (x0 ** 3 + a * x0 + b) % p:
            x0 = None if x0 is None else -x0 % p
    if x0 is None or (x0 ** 3 + a * x0 + b) % p:
        return None
    c = 3 * x0 % p                                      # y² = x²(x + c)
    (gx, gy), (qx, qy) = (((P[0] - x0) % p, P[1]) for P in (G, Q))
    if c == 0:
        return gy and (qx * pow(qy, -1, p) * gy * pow(gx, -1, p)) % p, "eğri tekil (keskin uçlu), bölme işlemine iner"
    r = karekok(c, p)
    if r is None:
        return None
    f = lambda x, y: (y + r * x) * pow(y - r * x, -1, p) % p
    k = _uslu(f(gx, gy), f(qx, qy), p, son)
    return None if k is None else (k, "eğri tekil (düğümlü), kuvvet sorusuna iner")


def _smart(G, Q, a, p):
    """Mertebe = p olan eğri (Smart saldırısı)"""
    r = random.Random(5)
    for _ in range(6):
        M = p * p
        A, B = a + p * r.randrange(p), None
        # aynı eğriye iki noktayı da kaldır: x sabit, y Hensel ile
        B = (G[1] ** 2 - G[0] ** 3 - A * G[0]) % M
        t = (Q[0] ** 3 + A * Q[0] + B - Q[1] ** 2) % M
        q = (Q[0], (Q[1] + t * pow(2 * Q[1], -1, M)) % M)
        try:
            c = []
            for P in (G, q):
                R = None
                k, S = p - 1, P
                while k:
                    if k & 1:
                        R = topla(R, S, A, M)
                    S = topla(S, S, A, M) if k > 1 else S
                    k >>= 1
                c.append((R[0] - P[0]) % M // p * pow(R[1] - P[1], -1, p) % p)
            if c[0]:
                return c[1] * pow(c[0], -1, p) % p
        except (ValueError, TypeError):
            continue
    return None


def _kisa(G, Q, a, p, son):
    """Eğri büyük ama gizli sayı 36 bitten kısa olabilir"""
    k = dev_cocuk(G, Q, 1 << 36, a, p, min(son, time.time() + 15))
    return None if k is None else (k, "gizli sayı küçük seçilmiş (bebek adımı, dev adımı)")


def ayrik(G, Q, d, son):
    """(k, yöntem) veya (None, neden)"""
    a, b, p = d["a"], d["b"], d["p"]
    if (4 * a ** 3 + 27 * b * b) % p == 0:
        r = _tekil(G, Q, a, b, p, son)
        return r if r else (None, "eğri tekil ama kalan soru büyük")
    for k in range(1, 3000):                            # çok küçük gizli sayı
        if k == 1:
            R = G
        if R == Q:
            return k, "gizli sayı çok küçük, sırayla denendi"
        R = topla(R, G, a, p)
    if carp(p, G, a, p) is None:
        k = _smart(G, Q, a, p)
        if k is not None and carp(k, G, a, p) == Q:
            return k, "eğrideki nokta sayısı p'ye eşit (Smart saldırısı)"
    m = d.get("mertebe") or mertebe(G, a, b, p, d["n"], son)
    d["mertebe"] = m
    if not m:
        return _kisa(G, Q, a, p, son) or (None, "eğri büyük, nokta sayısı hesaplanamadı")
    n, f = m
    f = {q: 0 for q in f if n % q == 0}
    x = n
    for q in f:
        while x % q == 0:
            f[q], x = f[q] + 1, x // q
    if x > 1 or not all(map(_asal, f)) or max(f) > (1 << 46 if p.bit_length() > 56 else 1 << 56):
        return _kisa(G, Q, a, p, son) or (None, "nokta sayısının çok büyük bir asal çarpanı var")
    k, M = 0, 1
    for q in sorted(f):                                 # Pohlig-Hellman
        u, x = f[q], 0
        G0 = carp(n // q, G, a, p)
        for i in range(u):
            R = carp(n // q ** (i + 1), topla(Q, eksi(carp(x, G, a, p), p), a, p), a, p)
            y = _yuru(G0, R, q, a, p, son) if q > 1 << 40 and R and p.bit_length() <= 56 else None
            y = dev_cocuk(G0, R, q, a, p, son) if y is None and q <= 1 << 46 else y
            if y is None:
                return None, "süre yetmedi"
            x += y * q ** i
        k += M * ((x - k) * pow(M, -1, q ** u) % q ** u)
        M *= q ** u
    if carp(k, G, a, p) != Q:
        return None, "sonuç tutmadı"
    return k, "nokta sayısı küçük asal çarpanlardan oluşuyor (Pohlig-Hellman)" if len(f) > 1 else "eğri küçük, tek tek arandı"


# ==================== soru ====================

def _sifreli(yazi):
    """(iv, şifreli) hex çiftleri: paylaşılan sayıyla AES kullanılmış olabilir"""
    iv = re.search(r"(?i)\biv['\"]?\s*[=:]\s*(?:b?['\"]|0x)?([0-9a-f]{32})\b", yazi)
    c = re.findall(r"(?i)(?:enc\w*|cipher\w*|ct|c|flag|sifreli\w*|şifreli\w*)['\"]?\s*[=:]\s*(?:b?['\"]|0x)?((?:[0-9a-f]{32})+)\b", yazi)
    return bytes.fromhex(iv.group(1)) if iv else None, [bytes.fromhex(x) for x in c if not iv or x != iv.group(1)]


def anahtarlar(x):
    s, b = str(x).encode(), bayt(x)
    for ad, v in (("sayının yazısı", s), ("sayının baytları", b)):
        for h in ("sha1", "sha256", "md5"):
            o = hashlib.new(h, v).digest()
            yield f"{h}({ad})", o[:16]
            if len(o) == 32:
                yield f"{h}({ad}), 32 bayt", o
    if 8 <= len(b) <= 32:
        yield "sayının baytları", b.rjust(16 if len(b) <= 16 else 32, b"\0")


def coz(yazi, derin=False):
    """{'bilinen': [satır], 'sonuc': [(ad, sayı)], 'yontem', 'neden', 'acik': [(açıklama, bayt)]} veya None"""
    d = oku(yazi)
    if not d:
        return None
    a, p = d["a"], d["p"]
    nk = d["nokta"]
    G = next((n for n in nk if n[0].upper() == "G"), None) or next((n for n in nk if TABAN.match(n[0])), nk[0])
    diger = [n for n in nk if n[1:] != G[1:]][:6]
    r = {"d": d, "G": G, "sonuc": [], "yontem": None, "neden": None, "acik": [], "bilinen": [f"y² = x³ + {a}*x + {d['b']} (mod {p}), p {p.bit_length()} bit"]}
    if d["hesap"]:
        r["bilinen"].append(f"{' ve '.join(d['hesap'])} soruda yazmıyordu, noktalardan hesaplandı")
    son = time.time() + (240 if derin else 70)
    k = {}
    for ad, x, y in diger:
        s, neden = ayrik(G[1:], (x, y), d, son)
        if s is None:
            r["neden"] = r["neden"] or neden
            if len(k) == 0 and time.time() > son:
                break
            continue
        k[ad], r["yontem"] = s, neden
        r["sonuc"].append((f"{ad} = k * {G[0]} için k", s))
        r["acik"].append((f"Eliptik eğri: {ad} noktasının gizli sayısı ({neden})", bayt(s)))
    ortak = {}
    for ad, s in k.items():
        for ad2, x, y in diger:
            if ad2 != ad:
                R = carp(s, (x, y), a, p)
                if R and frozenset((ad, ad2)) not in ortak:
                    ortak[frozenset((ad, ad2))] = R[0]
                    r["sonuc"].append((f"Ortak anahtar (ECDH, {ad} ile {ad2}): paylaşılan noktanın x değeri", R[0]))
                    r["sonuc"].append(("Aynı noktanın y değeri", R[1]))
                    r["acik"].append((f"Eliptik eğri: ortak anahtar (ECDH, {ad} ile {ad2})", bayt(R[0])))
    if k:
        iv, c = _sifreli(yazi)
        for x in list(ortak.values()) + list(k.values()):
            for v in c[:4]:
                for ad, anh in anahtarlar(x):
                    y = aes.coz(anh, v, iv, "cbc" if iv else "ecb")
                    if y:
                        r["acik"].append((f"Eliptik eğri: gizli sayıdan AES anahtarı ({ad})", y))
    return r


def sage(r):
    """Hazır SageMath betiği (aracın gücü yetmezse)"""
    d = r["d"]
    c = [f"p = {d['p']}", f"E = EllipticCurve(GF(p), [{d['a']}, {d['b']}])"]
    ad = {}
    for no, (a, x, y) in enumerate(d["nokta"]):
        t = re.sub(r"\W", "_", a)
        ad[a] = t = t if t.isascii() and t not in ("p", "E") else f"P{no}"
        c.append(f"{t} = E({x}, {y})")
    g = ad[r["G"][0]]
    return "\n".join(c + ["print('nokta sayisi:', factor(E.order()))"] + [f"print('{t}: k =', {t}.log({g}))" for t in ad.values() if t != g]) + "\n"


BASLIK = "ELİPTİK EĞRİ SORUSU"


def anlat(r, klasor):
    """Rapor satırları; çözülemediyse SageMath betiğini hazırlar"""
    c = list(r["bilinen"])
    if r["sonuc"]:
        c.append(f"Neden kırıldı: {r['yontem']}")
        c += [f"{ad}: {x}" for ad, x in r["sonuc"]]
    if r["neden"]:
        os.makedirs(klasor, exist_ok=True)
        y = os.path.join(klasor, "egri.sage")
        with open(y, "w", encoding="utf-8") as f:
            f.write(sage(r))
        c.append(f"{'Bazı noktalar çözülemedi' if r['sonuc'] else 'Çözülemedi'}: {r['neden']}")
        c.append(f"Hazır SageMath betiği: {y}")
    return c


def durum(r, klasor):
    from .sonraki import SON, YOL, Durum
    y = os.path.join(klasor, "egri.sage")
    if r["sonuc"]:
        ad, x = next((s for s in r["sonuc"] if s[0].startswith("Ortak")), r["sonuc"][0])
        return Durum(SON + 0.05, f"Eliptik eğri sorusunu çözdüm. {ad}: {x}", "Cevap bir sayı. Sorunun hangi sayıyı, hangi biçimde istediğini ancak sen okuyabilirsin", f"Aşağıdaki {BASLIK} bölümündeki sayılara bak: gizli sayı (k) mı, ortak anahtar mı isteniyor?", "İstenen sayıyı sorudaki flag biçimine kendin yaz", uzun=False)
    return Durum(YOL + (0.15 if r["d"]["hesap"] else 0.24), "Bunun bir eliptik eğri sorusu olduğunu buldum, bilinen zayıflıkları denedim" + (". Eksik değerleri hesapladım: " + ", ".join(f"{h} = {r['d'][h]}" for h in r["d"]["hesap"]) if r["d"]["hesap"] else ""), r["neden"] or "Süre yetmedi", f"SageMath varsa hazır betiği çalıştır: `sage {y}`", "Yoksa betiğin içini kopyalayıp sagecell.sagemath.org sayfasına yapıştır (internet gerekir)", "Sorunun kodunda başka bir hata ara: aynı sayı iki kez kullanılmış, gizli sayı kısa seçilmiş veya flag başka bir yolla şifrelenmiş olabilir")
