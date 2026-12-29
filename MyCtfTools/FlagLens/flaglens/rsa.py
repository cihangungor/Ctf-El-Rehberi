"""RSA: dosyada n, e, c gibi sayılar varsa bilinen kolay yolları dener."""
import base64
import itertools
import math
import re
import time

DEGER = re.compile(r"(?i)(?<![A-Za-z0-9_])(n|e|c|p|q|d|m|phi|dp|dq|modulus|exponent|(?:encrypted|enc|cipher|[sş]ifreli)[_ ]?(?:flag|text|message|msg|mesaj|metin|bayrak)?|(?:flag|msg|message)[_ ]?enc(?:rypted)?|ct)[_ ]?(\d{0,2})\s*(?:=|:|->)\s*(0x[0-9a-f]+|\d+)(?![0-9a-z.])")
ADLAR = {"modulus": "n", "exponent": "e", "cipher": "c", "ciphertext": "c", "ct": "c"}


def oku(yazi):
    """{'n': [...], 'e': [...], 'c': [...]} (sıra ve numara korunur)"""
    d = {}
    for ad, no, x in DEGER.findall(yazi):
        ad = ADLAR.get(ad.lower(), ad.lower())
        ad = ad if len(ad) < 4 or ad == "phi" else "c"  # "Encrypted Flag: 123..."
        x = int(x, 16) if x[:2].lower() == "0x" else int(x) if len(x) < 20_000 else None
        if x is not None:
            y = d.setdefault(ad, [])
            if (no, x) not in y:
                y.append((no, x))
    return {k: [x for _, x in v] for k, v in d.items()}


def acik_anahtar(v):
    """RSA açık anahtarı mı? (eliptik eğri anahtarları değil)"""
    m = re.search(rb"-----BEGIN (RSA )?PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END", v)
    if not m:
        return False
    try:
        return bool(m.group(1)) or bytes.fromhex("2a864886f70d010101") in base64.b64decode(m.group(2))
    except ValueError:
        return False


def ozet(yazi):
    """Çözülemezse RsaCtfTool'a verilecek sayılar: ((n, ...), (e, ...), (c, ...)) veya None"""
    d = oku(yazi)
    n = tuple(dict.fromkeys(x for x in d.get("n", []) if x.bit_length() >= 48))[:20]
    e, c = (tuple(dict.fromkeys(x for x in d.get(k, []) if x > 1))[:20] for k in "ec")
    return (n, e, c) if n and (e or c) else None


def kok(x, k):
    """Tam sayı k. dereceden kök"""
    if x < 2:
        return x
    a = 1 << -(-x.bit_length() // k)
    while True:
        b = ((k - 1) * a + x // a ** (k - 1)) // k
        if b >= a:
            return a
        a = b


def bayt(m):
    return m.to_bytes((m.bit_length() + 7) // 8, "big") if m > 0 else b""


def _ters(a, n):
    try:
        return pow(a, -1, n)
    except ValueError:
        return None


def _kucuk_e(c, e, n, son):
    for k in range(3000):
        r = kok(c + k * n, e)
        if r ** e == c + k * n:
            return r, k
        if k % 16 == 0 and time.time() > son:
            return None


def _fermat(n, son):
    a = math.isqrt(n)
    a += a * a < n
    k = 0
    while True:
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b
        a += 1
        k += 1
        if k % 256 == 0 and time.time() > son:
            return None


def _kucuk_carpan(n, son):
    for p in itertools.chain((2, 3, 5), range(7, 2_000_000, 2)):
        if n % p == 0:
            return p
        if p % 4095 == 0 and time.time() > son:
            return None


def _p_eksi_1(n, son):
    a = 2
    for k in range(2, 200_000):
        a = pow(a, k, n)
        if k % 64 == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g
            if g == n or time.time() > son:
                return None


def _rho(n, son):
    for c in (1, 3, 5):
        x = y = 2
        while time.time() < son:
            q, xs, ys = 1, x, y
            for _ in range(256):
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                q = q * (x - y) % n
            g = math.gcd(q, n)
            if g == n:                                  # adım adım geri dön
                x, y, g = xs, ys, 1
                while g == 1:
                    x = (x * x + c) % n
                    y = (y * y + c) % n
                    y = (y * y + c) % n
                    g = math.gcd(x - y, n)
            if g == n:
                break
            if g > 1:
                return g


def _wiener(e, n):
    a, b, k0, k1, d0, d1 = e, n, 0, 1, 1, 0
    while b:
        q = a // b
        a, b = b, a % b
        k0, k1, d0, d1 = k1, q * k1 + k0, d1, q * d1 + d0
        if k1 and (e * d1 - 1) % k1 == 0:
            f = (e * d1 - 1) // k1
            s = n - f + 1
            t = s * s - 4 * n
            if t >= 0 and math.isqrt(t) ** 2 == t:
                return d1


def _asal(n):
    return n > 3 and n % 2 == 1 and all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11))


def coz(yazi, derin=False):
    """(açıklama, açık mesaj baytları) üretir"""
    d = oku(yazi)
    if "c" not in d or not ("n" in d or "p" in d and "q" in d):
        return
    N, C = list(dict.fromkeys(x for x in d.get("n", []) if x > 3)), list(dict.fromkeys(x for x in d["c"] if x > 1))
    E = list(dict.fromkeys(x for x in d.get("e", []) if x > 1))
    P, Q = d.get("p", []), d.get("q", [])
    if len(C) > 200 or len(N) > 60:
        return
    if not N:
        N = [P[0] * Q[0]]
    pay = 60 if derin else 8                            # n başına çarpanlara ayırma süresi (sn)
    denenen = E or [3, 65537, 5, 17]
    # 1) birden çok şifreli mesaj arasındaki ilişkiler
    if len(N) == 1 and len(E) >= 2 and len(C) >= 2:
        for (e1, c1), (e2, c2) in itertools.combinations(list(zip(E, C))[:8], 2):
            if math.gcd(e1, e2) == 1:
                a = pow(e1, -1, e2)
                b = (a * e1 - 1) // e2
                t = _ters(c2, N[0])
                if t:
                    yield "RSA: aynı n, iki ayrı e (common modulus)", bayt(pow(c1, a, N[0]) * pow(t, b, N[0]) % N[0])
    if len(N) >= 2:
        for a, b in itertools.combinations(N, 2):
            g = math.gcd(a, b)
            if 1 < g < min(a, b):
                P = P + [g]
        # aynı mesaj sırayla birden çok n ile şifrelenmiş olabilir: c = ((m^e mod n1)^e mod n2)...
        ort, D = {}, {}
        for n in N:
            p = next((x for x in P + Q if 1 < x < n and n % x == 0), None)
            if p and _asal(p) and _asal(n // p):
                for e in denenen:
                    x = _ters(e, (p - 1) * (n // p - 1))
                    if x:
                        D.setdefault(e, {})[n] = x
        for e, w in D.items():
            for k in range(2, min(len(w), 4) + 1):
                for s in itertools.permutations(w, k):
                    for c in C[:5]:
                        x = c
                        for n in s:
                            x = ort[x, n] if (x, n) in ort else ort.setdefault((x, n), pow(x, w[n], n))
                        y = bayt(x)
                        if len(y) >= 4 and sum(32 <= z < 127 for z in y) > len(y) * 0.97:
                            yield f"RSA: n sayılarının ortak çarpanı var (gcd), {k} kez üst üste şifrelenmiş, sırayla geri çöz", y
        for e in [x for x in denenen if x <= 17]:
            if len(N) >= e and len(C) >= e:
                try:
                    M = math.prod(N[:e])
                    x = sum(c * (M // n) * pow(M // n, -1, n) for c, n in zip(C[:e], N[:e])) % M
                except ValueError:
                    continue
                r = kok(x, e)
                if r ** e == x:
                    yield f"RSA: aynı mesaj {e} ayrı n ile şifrelenmiş (Hastad)", bayt(r)
    if d.get("m"):
        n = N[0]
        for a, b in itertools.combinations(range(min(len(C), len(d["m"]))), 2):
            if C[a] * C[b] % n in C:
                yield "RSA: şifreli mesajların çarpımı, mesajların çarpımıdır", bayt(d["m"][a] * d["m"][b] % n)
    # 2) anahtarın parçaları verilmiş veya n zayıf
    for n in N:
        bas = time.time()
        for x in d.get("d", []):
            for c in C:
                yield "RSA: verilen d ile çöz (c^d mod n)", bayt(pow(c, x, n))
        for e in denenen:
            if e <= 257:
                for c in C:
                    r = _kucuk_e(c, e, n, bas + pay / 4 * (1 if e < 20 else 0.2))
                    if r:
                        yield f"RSA: e küçük (e={e}), {e}. dereceden kökünü al" + (f" (c + {r[1]}·n)" if r[1] else ""), bayt(r[0])
        phi, nasil = next(iter(d.get("phi", [])), None), "verilen phi ile çöz"
        if not phi:
            p = next((x for x in P + Q if 1 < x < n and n % x == 0), None)
            nasil = "p ve q ile çöz" if p else ""
            if not p and _asal(n):
                phi, nasil = n - 1, "n asal sayı, phi = n - 1"
            elif not p:
                k = math.isqrt(n)
                if k * k == n:
                    phi, nasil = k * (k - 1), "n bir sayının karesi"
            if not p and not phi:
                for ad, f in (("n küçük bir çarpana bölünüyor", _kucuk_carpan), ("p ve q birbirine çok yakın (Fermat)", _fermat), ("p-1 küçük çarpanlardan oluşuyor (Pollard p-1)", _p_eksi_1), ("n küçük, çarpanlarına ayrıldı", _rho)):
                    if f is _rho and n.bit_length() > (110 if derin else 90):
                        continue
                    p = f(n, time.time() + pay / 4 * (2 if f is _rho else 1))
                    if p and 1 < p < n:
                        nasil = ad
                        break
                    p = None
            if p:
                carpan, x = [], n
                for y in (p, n // p):
                    while y > 1 and x % y == 0:
                        carpan.append(y)
                        x //= y
                if x == 1 and all(map(_asal, set(carpan) - {2, 3})):
                    phi = math.prod(y ** (carpan.count(y) - 1) * (y - 1) for y in set(carpan))
                elif x == 1:                            # üçten çok çarpan: küçükleri ayır
                    y, h = n, []
                    while y > 1 and not _asal(y):
                        z = _kucuk_carpan(y, time.time() + pay / 4) or _rho(y, time.time() + pay / 4)
                        if not z or z == y:
                            break
                        while y % z == 0:
                            h.append(z)
                            y //= z
                    if y == 1 or _asal(y):
                        h += [y] if y > 1 else []
                        if all(map(_asal, set(h) - {2, 3})):
                            phi = math.prod(z ** (h.count(z) - 1) * (z - 1) for z in set(h))
        for e in denenen:
            x = _ters(e, phi) if phi else _wiener(e, n) if e.bit_length() > n.bit_length() / 2 else None
            if x:
                for c in C:
                    yield f"RSA: {nasil if phi else 'd küçük (Wiener)'}", bayt(pow(c, x, n))
