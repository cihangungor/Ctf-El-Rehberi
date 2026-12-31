"""RSA: dosyada n, e, c gibi sayılar varsa bilinen kolay yolları dener."""
import base64
import itertools
import math
import os
import re
import time

DEGER = re.compile(r"(?i)(?<![A-Za-z0-9_])(n|e|c|p|q|d|m|phi|dp|dq|modulus|exponent|(?:encrypted|enc|cipher|[sş]ifreli)[_ ]?(?:flag|text|message|msg|mesaj|metin|bayrak)?|(?:flag|msg|message)[_ ]?enc(?:rypted)?|ct)[_ ]?(\d{0,2})\s*(?:=|:|->)\s*(0x[0-9a-f]+(?![0-9a-z.])|\d+(?![0-9a-z.])|b?[\"'][0-9a-f]{16,}[\"']|(?=[0-9]*[a-f])[0-9a-f]{32,}(?![0-9a-z.]))")
ADLAR = {"modulus": "n", "exponent": "e", "cipher": "c", "ciphertext": "c", "ct": "c"}


def oku(yazi):
    """{'n': [...], 'e': [...], 'c': [...]} (sıra ve numara korunur)"""
    d = {}
    for ad, no, x in DEGER.findall(yazi):
        ad = ADLAR.get(ad.lower(), ad.lower())
        ad = ad if len(ad) < 4 or ad == "phi" else "c"  # "Encrypted Flag: 123..."
        t = re.sub(r"^b?[\"']|[\"']$", "", x)
        x = int(x, 16) if x[:2].lower() == "0x" else None if len(t) >= 20_000 else int(t) if t.isdigit() else int(t, 16)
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


def _ecm_tur(n, son, b1=2000, tur=400, tohum=7):
    """Eliptik eğri yöntemi (Montgomery), tek çekirdek"""
    from math import gcd, isqrt
    import random
    g0 = random.Random(tohum)
    asal = [True] * (b1 * 50 + 1)
    for i in range(2, isqrt(len(asal)) + 1):
        if asal[i]:
            asal[i * i::i] = [False] * len(asal[i * i::i])
    kucuk = [p for p in range(2, b1 + 1) if asal[p]]
    k = 1
    for p in kucuk:
        q = p
        while q * p <= b1:
            q *= p
        k *= q
    for _ in range(tur):
        if time.time() > son:
            return None
        s = g0.randrange(6, 1 << 30)
        u, v = (s * s - 5) % n, 4 * s % n
        x, z = pow(u, 3, n), pow(v, 3, n)
        t = 4 * x * v % n
        g = gcd(t, n)
        if g > 1:
            if g < n:
                return g
            continue
        a24 = (pow(v - u, 3, n) * (3 * u + v) * pow(t, -1, n) - 2 + 2) * pow(4, -1, n) % n if n & 1 else 0

        def iki(x, z):
            a, b = (x + z) ** 2 % n, (x - z) ** 2 % n
            c = a - b
            return a * b % n, c * (b + a24 * c) % n

        def topla(x1, z1, x2, z2, x0, z0):
            a, b = (x1 - z1) * (x2 + z2) % n, (x1 + z1) * (x2 - z2) % n
            return z0 * (a + b) ** 2 % n, x0 * (a - b) ** 2 % n

        def carp(m, x, z):
            x0, z0, x1, z1 = x, z, *iki(x, z)
            for b in bin(m)[3:]:
                if b == "1":
                    x0, z0, (x1, z1) = *topla(x0, z0, x1, z1, x, z), iki(x1, z1)
                else:
                    x1, z1, (x0, z0) = *topla(x0, z0, x1, z1, x, z), iki(x0, z0)
            return x0, z0
        x, z = carp(k, x, z)
        g = gcd(z, n)
        if 1 < g < n:
            return g
        if g == n:
            continue
        # ikinci aşama: b1 ile 50*b1 arasında tek bir asal çarpan daha
        d = 210
        kk = {}
        for j in range(1, d // 2, 2):
            if gcd(j, d) == 1:
                kk[j] = carp(j, x, z)
        w = b1 // d * d
        Q = carp(d, x, z)
        R, R0 = carp(w, x, z) if w else (0, 0), carp(w - d, x, z)
        top = 1
        while w < b1 * 50 - d:
            for j, (xj, zj) in kk.items():
                if asal[w + j] or w > j and asal[w - j]:
                    top = top * (R[0] * zj - R[1] * xj) % n
            R, R0 = topla(*R, *Q, *R0), R
            w += d
        g = gcd(top, n)
        if 1 < g < n:
            return g
    return None


def _ecm_is(x):
    return _ecm_tur(*x)


def _ecm(n, son):
    """25 basamağa kadar olan asal çarpanları bulur. Sınır yavaş yavaş büyür; uzarsa bütün çekirdekler çalışır."""
    tohum = 7
    g = _ecm_tur(n, min(son, time.time() + 0.5), 1000, 40, tohum)
    if g or time.time() > son:
        return g

    def isler():
        t = tohum
        for b1, kac in ((3000, 16), (8000, 40), (30000, 100_000)):
            for _ in range(kac):
                t += 1
                yield n, son, b1, 4 if b1 < 30000 else 2, t
    cekirdek = min(4, os.cpu_count() or 1)
    if cekirdek > 1 and son - time.time() > 2:
        try:
            import multiprocessing
            with multiprocessing.get_context("fork").Pool(cekirdek) as havuz:
                bekleyen, kaynak = [], isler()
                while time.time() < son:
                    while len(bekleyen) < cekirdek + 1:
                        bekleyen.append(havuz.apply_async(_ecm_is, (next(kaynak),)))
                    for b in [b for b in bekleyen if b.ready()]:
                        bekleyen.remove(b)
                        if b.get():
                            return b.get()
                    time.sleep(0.02)
                return None
        except (OSError, ValueError, ImportError):
            pass
    for x in isler():
        g = _ecm_tur(*x)
        if g or time.time() > son:
            return g


def carpanlar(n, son):
    """Asal çarpanlar (bulunabildiği kadar; kalan parça asal olmayabilir)"""
    c, kuyruk = [], [n]
    while kuyruk:
        x = kuyruk.pop()
        if x == 1:
            continue
        if _asal(x) or time.time() > son:
            c.append(x)
            continue
        p = _kucuk_carpan(x, min(son, time.time() + 1)) if x == n or x < 1 << 64 else None
        p = p or (_rho(x, min(son, time.time() + 2)) if x.bit_length() <= 90 else None) or _ecm(x, son)
        p = p if isinstance(p, int) else p[0] if p else None
        if not p or p in (1, x):
            c.append(x)
            continue
        kuyruk += [p, x // p]
    return sorted(c)


def carpilmis_flag(N, desen, onekler, son):
    """Flag ikiye bölünmüş, iki parça sayıya çevrilip çarpılmış: çarpanları doğru gruplayınca iki parça da okunur."""
    c = carpanlar(N, son)
    if not 2 <= len(c) <= 18:
        return None
    oku_ = lambda x: bayt(x)
    iyi = lambda b: b and all(32 <= z < 127 for z in b)
    gor = set()
    for m in range(1, 1 << len(c)):
        d = 1
        for i, p in enumerate(c):
            if m >> i & 1:
                d *= p
        if d in gor:
            continue
        gor.add(d)
        a = oku_(d)
        if iyi(a) and any(a.lower().startswith(o.lower()[:len(a)]) and len(a) >= 3 for o in onekler):
            b = oku_(N // d)
            if iyi(b) and desen.fullmatch(a + b):
                return (a + b), d, N // d
    return None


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
    return n in (2, 3, 5, 7, 11) or n > 3 and n % 2 == 1 and all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11))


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
                for u in range(3, 12):                  # n = p^3 gibi
                    k = kok(n, u)
                    if k > 3 and k ** u == n:
                        phi, nasil = k ** (u - 1) * (k - 1), f"n bir sayının {u}. kuvveti"
                        break
            if not p and not phi and re.search(r"\bp\b[^\n=:]*[-+^&|*][^\n=:]*\bq\b", yazi):
                from .denklem import ipucundan
                r = ipucundan(n, yazi)
                if r:
                    p, nasil = r
            if not p and not phi:
                for ad, f in (("n küçük bir çarpana bölünüyor", _kucuk_carpan), ("p ve q birbirine çok yakın (Fermat)", _fermat), ("p-1 küçük çarpanlardan oluşuyor (Pollard p-1)", _p_eksi_1), ("n küçük, çarpanlarına ayrıldı", _rho), ("n'nin kısa bir asal çarpanı var (ECM)", _ecm)):
                    if f is _rho and n.bit_length() > (110 if derin else 90):
                        continue
                    p = f(n, time.time() + pay / 4 * (2 if f is _rho else 5 if f is _ecm and n.bit_length() <= 1100 else 1))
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
                    h, y, sinir = [], [n], time.time() + pay * 9
                    while y and time.time() < sinir:
                        z = y.pop()
                        if not _asal(z):
                            k = p if z == n else _kucuk_carpan(z, time.time() + 0.3) or (_rho(z, time.time() + 2) if z.bit_length() < 100 else None) or _ecm(z, sinir)
                            if not k or k == z:
                                y.append(z)
                                break
                            y = sorted(y + [k, z // k], reverse=True)       # küçük parça önce
                            continue
                        h.append(z)
                        ara = math.prod(set(h))
                        if len(h) >= 2 and y:           # mesaj kısaysa çarpanların bir kısmı yeter
                            for e in denenen:
                                x = _ters(e, math.prod(q - 1 for q in set(h)))
                                for c in C if x else ():
                                    m = bayt(pow(c, x, ara))
                                    if len(m) >= 6 and all(32 <= q < 127 for q in m):
                                        yield f"RSA: n çok sayıda küçük asal çarpandan oluşuyor, {len(h)} çarpanı mesajı çözmeye yetti (ECM)", m
                                        return
                    if not y and all(map(_asal, h)):
                        phi = math.prod(z ** (h.count(z) - 1) * (z - 1) for z in set(h))
                        nasil = f"n {len(h)} asal çarpandan oluşuyor (ECM)" if len(h) > 2 else nasil
        for e in denenen:
            x = _ters(e, phi) if phi else _wiener(e, n) if e.bit_length() > n.bit_length() / 2 else None
            if x:
                for c in C:
                    yield f"RSA: {nasil if phi else 'd küçük (Wiener)'}", bayt(pow(c, x, n))


# ==================== anahtar dosyası + şifreli dosya ====================

def _der(v, i=0):
    """DER öğeleri: [(etiket, içerik)]"""
    c = []
    while i + 2 <= len(v):
        t, n = v[i], v[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            if not 1 <= k <= 4 or i + k > len(v):
                break
            n = int.from_bytes(v[i:i + k], "big")
            i += k
        if i + n > len(v):
            break
        c.append((t, v[i:i + n]))
        i += n
    return c


def _der_anahtar(v, der=0):
    """DER ağacında RSA anahtarı ara → (n, e, d veya None)"""
    if der > 8:
        return None
    y = _der(v)
    s = [int.from_bytes(x, "big") for t, x in y if t == 2]
    if y and all(t == 2 for t, _ in y):
        if len(s) == 2 and s[0].bit_length() >= 48 and s[1] < s[0] and s[0] & 1:
            return s[0], s[1], None
        if len(s) >= 6 and s[0] == 0 and s[1].bit_length() >= 48 and s[4] * s[5] == s[1]:
            return s[1], s[2], s[3]
    for t, x in y:
        if t in (0x30, 0xA0, 0xA3) or t == 4 and x[:1] == b"\x30":
            r = _der_anahtar(x, der + 1)
        elif t == 3 and x[:2] == b"\0\x30":
            r = _der_anahtar(x[1:], der + 1)
        else:
            continue
        if r:
            return r
    return None


def anahtar_dosyasi(v):
    """PEM / DER açık anahtar, sertifika veya şifresiz özel anahtar → [(tür, n, e, d)]"""
    c = []
    for m in re.finditer(rb"-----BEGIN ((?:RSA )?PUBLIC KEY|(?:X509 |TRUSTED )?CERTIFICATE|CERTIFICATE REQUEST|(?:RSA )?PRIVATE KEY)-----([A-Za-z0-9+/=\s]+)-----END", v):
        try:
            r = _der_anahtar(base64.b64decode(m.group(2)))
        except ValueError:
            continue
        if r:
            c.append(("sertifika" if b"CERT" in m.group(1) else "özel anahtar" if r[2] else "açık anahtar", *r))
    if not c and v[:2] in (b"\x30\x82", b"\x30\x81") and len(v) < 20_000:
        r = _der_anahtar(v)
        if r:
            c.append(("sertifika" if len(_der(v)) == 1 and bytes.fromhex("0603550403") in v else "anahtar", *r))
    return c


def dolgu_ac(x, n):
    """c^d mod n → dolgusuz mesaj adayları (düz, PKCS#1 v1.5, OAEP)"""
    import hashlib
    k = (n.bit_length() + 7) // 8
    y = [bayt(x)]
    b = x.to_bytes(k, "big")
    if b[:2] == b"\0\2" and 0 in b[10:]:
        y.insert(0, b[b.index(0, 10) + 1:])
    if b[0] == 0:
        for h in ("sha1", "sha256"):
            u = hashlib.new(h).digest_size
            if k < 2 * u + 2:
                continue

            def mgf(s, L):
                return b"".join(hashlib.new(h, s + i.to_bytes(4, "big")).digest() for i in range(-(-L // u)))[:L]
            db = b[1 + u:]
            t = bytes(p ^ q for p, q in zip(b[1:1 + u], mgf(db, u)))
            db = bytes(p ^ q for p, q in zip(db, mgf(t, len(db))))
            if db[:u] == hashlib.new(h, b"").digest() and 1 in db[u:]:
                y.insert(0, db[db.index(1, u) + 1:])
    return y


def sifreli_mi(v, n):
    """Dosyanın içeriği bu n ile şifrelenmiş olabilir mi? → [sayı, ...]"""
    k = (n.bit_length() + 7) // 8
    c = []
    if len(v) and len(v) % k == 0 and len(v) <= 64 * k:
        c += [[int.from_bytes(v[i:i + k], "big") for i in range(0, len(v), k)]]
    if len(v) < 200_000:
        s = re.sub(rb"\s+", b"", v)
        for f, kos in ((lambda: base64.b64decode(s, validate=True), rb"[A-Za-z0-9+/]+={0,2}"), (lambda: bytes.fromhex(s.decode()), rb"[0-9a-fA-F]+")):
            if re.fullmatch(kos, s):
                try:
                    b = f()
                except ValueError:
                    continue
                if b and len(b) % k == 0 and len(b) <= 64 * k:
                    c.append([int.from_bytes(b[i:i + k], "big") for i in range(0, len(b), k)])
        if not c and k >= 32:                            # "mesaj: <Base64>": yazının içinde, boyu tam n kadar
            for x in re.findall(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])", v)[:300]:
                if len(x) == -(-k // 3) * 4:
                    c.append([int.from_bytes(base64.b64decode(x), "big")])
                elif len(x) == 2 * k and re.fullmatch(rb"[0-9a-fA-F]+", x):
                    c.append([int(x, 16)])
        alt = max(12, n.bit_length() * 3 // 20)          # n'nin en az yarı boyunda ondalık / hex sayı
        for x in re.findall(rb"(?<![\w.])(?:0x[0-9a-fA-F]+|\d+)(?![\w.])", v)[:200]:
            if len(x) >= alt and len(x) < 6000:
                c.append([int(x, 0) if x[:2] == b"0x" else int(x)])
    return [x for x in c if all(1 < y < n for y in x)][:20]


def dosyadan_coz(anahtarlar, dosyalar, derin=False):
    """anahtarlar: [(ad, tür, n, e, d)], dosyalar: [(ad, bayt)] → (açıklama, şifreli dosyanın adı, mesaj)"""
    pay = 60 if derin else 10
    ort = {}
    for i, (a, *_, n, e, d) in enumerate(anahtarlar):    # iki anahtarın ortak çarpanı
        for b, *_, n2, e2, d2 in anahtarlar[:i]:
            g = math.gcd(n, n2)
            if 1 < g < n:
                ort[n], ort[n2] = g, g
    for a, tur, n, e, d in anahtarlar:
        is_ = [(ad, x) for ad, v in dosyalar if ad != a for x in sifreli_mi(v, n)]
        if not is_:
            continue
        nasil = f"{tur} dosyasındaki d ile çöz"
        if not d:
            p, bas = ort.get(n), time.time()
            nasil = "iki anahtarın n sayılarının ortak çarpanı var (gcd)"
            if not p:
                k = math.isqrt(n)
                for nasil, f in (("n bir sayının karesi", lambda n, s: k if k * k == n else None), ("p ve q birbirine çok yakın (Fermat)", _fermat), ("n küçük bir çarpana bölünüyor", _kucuk_carpan), ("p-1 küçük çarpanlardan oluşuyor (Pollard p-1)", _p_eksi_1), ("n küçük, çarpanlarına ayrıldı", _rho), ("n'nin kısa bir asal çarpanı var (ECM)", _ecm)):
                    if f is _rho and n.bit_length() > (110 if derin else 90):
                        continue
                    p = f(n, time.time() + pay / 5)
                    if p and 1 < p < n:
                        break
                    p = None
            if p:
                q = n // p
                phi = p * (p - 1) if p == q else (p - 1) * (q - 1) if _asal(p) and _asal(q) else None
                d = phi and _ters(e, phi)
            if not d and e.bit_length() > n.bit_length() / 2:
                d, nasil = _wiener(e, n), "d küçük (Wiener)"
        for ad, x in is_:
            if d:
                y = [dolgu_ac(pow(c, d, n), n) for c in x]
                yield f"RSA: {a} içindeki {tur}, {nasil}" if tur != "özel anahtar" else f"RSA: {a} özel anahtarıyla çöz", ad, b"".join(z[0] for z in y)
            elif e <= 17:
                r = [_kucuk_e(c, e, n, time.time() + pay / 10) for c in x]
                if all(r):
                    yield f"RSA: {a} içindeki {tur}, e küçük (e={e}), {e}. dereceden kökünü al", ad, b"".join(bayt(z[0]) for z in r)
