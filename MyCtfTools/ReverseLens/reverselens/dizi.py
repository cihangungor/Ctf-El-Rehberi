"""Programın içindeki sayı dizilerini, flag biçiminin bilinen başından yararlanarak çözer (XOR, toplama, bit döndürme, sıraya bağlı anahtar)."""
import re

from flaglens.bicim import govde_puani

TEMIZ = re.compile(rb"[\w!?@.,\-+=$*#&' \x80-\xff]{4,}")
MAKUL = re.compile(rb"[\w!?@.\-+ \x80-\xff]+")
GOSTER = set(range(32, 127)) | set(range(0xC3, 0xC6)) | set(range(0x80, 0xC0))


def _rol(n):
    return bytes((x << n | x >> 8 - n) & 255 for x in range(256))


DON = [("", None)] + [(f"bitleri {n} döndür", _rol(n)) for n in range(1, 8)]

# (ad, f(d, i, k)): dizinin i. baytını k anahtarıyla çözer
SIRALI = [
    ("XOR (anahtar + sıra)", lambda d, i, k: d ^ (k + i & 255)),
    ("XOR anahtar, XOR sıra", lambda d, i, k: d ^ k ^ i & 255),
    ("sırayı çıkar, XOR", lambda d, i, k: (d - i & 255) ^ k),
    ("sırayı ekle, XOR", lambda d, i, k: (d + i & 255) ^ k),
    ("XOR, sırayı çıkar", lambda d, i, k: (d ^ k) - i & 255),
    ("XOR, sırayı ekle", lambda d, i, k: (d ^ k) + i & 255),
    ("XOR sıra, anahtarı çıkar", lambda d, i, k: (d ^ i & 255) - k & 255),
    ("çıkar (anahtar + sıra)", lambda d, i, k: d - k - i & 255),
    ("ekle (sıra − anahtar)", lambda d, i, k: d - k + i & 255),
    ("XOR (anahtar − sıra)", lambda d, i, k: d ^ (k - i & 255)),
]


def _al(c):
    """Çözülen baytlardan } işaretine kadar olan yazdırılabilir kısım"""
    y = bytearray()
    for x in c:
        if x not in GOSTER:
            return b""
        y.append(x)
        if x == 125:
            return bytes(y)
        if len(y) > 200:
            return b""
    return b""


def _fark(v):
    n = len(v) - 1
    return (int.from_bytes(v[:n], "little") ^ int.from_bytes(v[1:], "little")).to_bytes(n, "little") if n > 0 else b""


def _sayi_mi(v, kay, adim):
    """Bu hizada art arda en az 6 küçük sayı var mı?"""
    if kay:
        v = v[kay:]
    n = say = 0
    ust = v[1::adim]
    son = v[adim - 1::adim]
    for a, b in zip(ust, son):
        say = say + 1 if a == b and a in (0, 255) else 0
        n = max(n, say)
        if n >= 6:
            return True
    return False


def _hepsi(v, p):
    y = v.find(p)
    while y >= 0:
        yield y
        y = v.find(p, y + 1)


def coz(v, onekler, derin=False):
    """v içindeki dizilerden çözülen [(flag, açıklama)]"""
    c, gor = [], set()

    def ekle(y, ad, basit=False):
        g = y[y.find(b"{") + 1:-1]
        if not basit and not TEMIZ.fullmatch(g) or len(g) < 3:
            return
        if len(y) - len(g) < 8 and (len(g) < 5 or not basit and (len(g) < 6 or govde_puani(g.decode("utf-8", "replace")) < 0.45) or not MAKUL.fullmatch(g) or govde_puani(g.decode("utf-8", "replace")) < 0.35):
            return                                  # kısa başlıkta (ctf{, flag{) rastgele benzerlik çok olur
        if y and y not in gor and any(y.startswith(p) for p in onekler):
            gor.add(y)
            c.append((y, ad))
    onekler = [p for p in onekler if len(p) >= 4]
    if not onekler or len(v) < 6:
        return c
    for adim, aad in ((1, ""), (4, "32 bitlik sayılar, "), (2, "16 bitlik sayılar, "), (8, "64 bitlik sayılar, ")):
        for kay in range(adim):
            w = v[kay::adim]
            if adim > 1 and not _sayi_mi(v, kay, adim):     # gerçek sayı dizisi: üst baytlar hep 0 (veya eksi sayıda 255)
                continue
            if len(w) < 6:
                continue
            for ters in ("", "tersten oku, "):
                u = w[::-1] if ters else w
                for dad, tab in DON:                        # sabit anahtarlı XOR (gerekirse bit döndürerek)
                    z = u.translate(tab) if tab else u
                    f = _fark(z)
                    for p in onekler:
                        for y in _hepsi(f, _fark(p)):
                            k = z[y] ^ p[0]
                            if k or dad:
                                ekle(_al(x ^ k for x in z[y:y + 201]), f"{aad}{ters}{dad + ', ' if dad else ''}XOR 0x{k:02x}", not dad)
                if len(u) > (1 << 18 if derin else 1 << 14):
                    continue
                for p in onekler:                           # anahtarı sabit adımla artan toplama ve XOR, çarpma
                    p0, p1, p2, p3 = p[:4]
                    for y in range(len(u) - len(p)):
                        a, b, e, g = u[y:y + 4]
                        k0, k1 = a - p0 & 255, b - p1 & 255
                        s = k1 - k0 & 255
                        if e - p2 - k1 & 255 == s and g - p3 - k1 - s & 255 == s and all(u[y + i] - p[i] - k0 - i * s & 255 == 0 for i in range(4, len(p))) and (k0 or s):
                            ekle(_al(x - k0 - i * s & 255 for i, x in enumerate(u[y:y + 201])), f"{aad}{ters}her bayttan {k0}" + (f" + sıra × {s if s < 128 else s - 256}" if s else "") + " çıkar")
                        k0, k1 = a ^ p0, b ^ p1
                        s = k1 - k0 & 255
                        if s and (e ^ p2) - k1 & 255 == s and (g ^ p3) - k1 - s & 255 == s and all(u[y + i] ^ p[i] == k0 + i * s & 255 for i in range(4, len(p))):
                            ekle(_al(x ^ (k0 + i * s & 255) for i, x in enumerate(u[y:y + 201])), f"{aad}{ters}XOR ({k0} + sıra × {s if s < 128 else s - 256})")
                if len(u) <= (1 << 18 if derin else 1 << 14):
                    for p in [p for p in onekler if len(p) >= 5]:
                        for m, tm in CARP:                  # d = f × m + b
                            q = bytes(tm[p[i + 1]] - tm[p[i]] & 255 for i in range(len(p) - 1))
                            for y in _hepsi(_dfark(u), q):
                                b = u[y] - tm[p[0]] & 255
                                ekle(_al(TERS[m][x - b & 255] for x in u[y:y + 201]), f"{aad}{ters}{b} çıkar, {m} çarpmasını geri al")
                if len(u) <= (1 << 16 if derin else 1 << 13):
                    for ad, g in SIRALI:
                        for p in onekler:
                            for y in range(len(u) - len(p)):
                                if u[y] == u[y + 1] == u[y + 2] == u[y + 3]:
                                    continue                # boşluk, dolgu
                                for bas in (0, 1):
                                    k = _anahtar(g, u[y], bas, p[0])
                                    if k is not None and g(u[y + 1], bas + 1, k) == p[1] and all(g(u[y + i], bas + i, k) == p[i] for i in range(2, len(p))):
                                        ekle(_al(g(x, bas + i, k) for i, x in enumerate(u[y:y + 201])), f"{aad}{ters}{ad}, anahtar 0x{k:02x}, sıra {bas}'dan başlar")
    return c


def _anahtar(g, d, i, p):
    """g(d, i, k) == p yapan k (işlemlerin hepsi k için tersinir)"""
    for k in (d ^ p, (d ^ p) - i & 255, (d ^ p) + i & 255, d ^ p ^ i, (d - i & 255) ^ p, (d + i & 255) ^ p, d ^ (p + i & 255), d ^ (p - i & 255), (d ^ i) - p & 255, d - p - i & 255, d - p + i & 255):
        if g(d, i, k) == p:
            return k
    return None


_son = [None, None]


def _dfark(u):
    if _son[0] is not u:
        _son[0], _son[1] = u, bytes(b - a & 255 for a, b in zip(u, u[1:]))
    return _son[1]


CARP = [(m, [x * m & 255 for x in range(256)]) for m in range(3, 256, 2)]
TERS = {}
for _m, _t in CARP:
    TERS[_m] = [0] * 256
    for _x, _y in enumerate(_t):
        TERS[_m][_y] = _x
