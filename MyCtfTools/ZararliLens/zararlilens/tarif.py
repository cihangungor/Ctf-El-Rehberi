"""Anahtarı saatten üreten Python programları: rastgele sayı tarifini bir kez öğren, bütün saniyeleri programı yürütmeden dene."""
import random
import struct
import time


class KayitRnd(random.Random):
    """Programın yaptığı random çağrılarını sırayla kaydeder"""
    kayit = None
    _ic = 0

    def seed(self, *a, **k):
        super().seed(*a, **k)
        if self.kayit is not None and a and not self._ic:
            self.kayit.append(("seed", a, None))



def _sar(ad):
    asil = getattr(random.Random, ad)

    def f(self, *a, **k):
        self._ic += 1
        try:
            y = asil(self, *a, **k)
        finally:
            self._ic -= 1
        if not self._ic and self.kayit is not None and not k and len(self.kayit) < 5000:
            self.kayit.append((ad, a, y))
        return y
    return f


for _ad in ("randint", "choice", "choices", "randrange", "getrandbits", "randbytes", "sample", "uniform"):
    setattr(KayitRnd, _ad, _sar(_ad))


def _tohum(x, t, bicim):
    """Tohum saatten nasıl çıkıyor? → f(t) veya None"""
    if isinstance(x, (str, bytes)):
        s = x if isinstance(x, str) else x.decode("latin-1")
        for b, y in bicim:
            if s == y or s == str(y):
                return (lambda q, b=b: time.strftime(b, time.gmtime(q))) if isinstance(x, str) else (lambda q, b=b: time.strftime(b, time.gmtime(q)).encode())
        if s == str(t):
            return (lambda q: str(q)) if isinstance(x, str) else (lambda q: str(q).encode())
    elif isinstance(x, (int, float)):
        if x == t:
            return type(x)
        for b, y in bicim:
            if y.isdigit() and int(y) == x:
                return lambda q, b=b: int(time.strftime(b, time.gmtime(q)))
    return None


def ogren(kayit, bicim, t, anahtar):
    """→ f(saniye) = anahtar veya None"""
    n = next((i for i in range(len(kayit) - 1, -1, -1) if kayit[i][0] == "seed" and _tohum(kayit[i][1][0], t, bicim)), None)
    if n is None:
        return None
    h, ops = _tohum(kayit[n][1][0], t, bicim), []
    for ad, a, y in kayit[n + 1:]:                      # art arda gelen aynı çağrıları grupla
        if ops and ops[-1][0] == ad and ops[-1][1] == a:
            ops[-1][2].append(y)
        else:
            ops.append([ad, a, [y]])
    bag = {}                                            # "randint(5, 10) harf seç": sayı önceki sonuca bağlı
    for i in range(1, len(ops)):
        o = ops[i - 1]
        if o[0] in ("randint", "randrange") and len(o[2]) == 1 and o[2][0] == len(ops[i][2]):
            bag[i] = True

    def yurut(q, r=random.Random()):
        r.seed(h(q))
        c, son = [], 0
        for i, (ad, a, y) in enumerate(ops):
            f = getattr(r, ad)
            z = [f(*a) for _ in range(son if i in bag else len(y))]
            son = z[0] if z and isinstance(z[0], int) else 0
            c.append(z)
        return c

    def yazi(c):
        return "".join(x if isinstance(x, str) else "".join(x) for z in c for x in z if isinstance(x, str) or isinstance(x, list) and x and isinstance(x[0], str)).encode()

    def bayt(c):
        return b"".join(x if isinstance(x, bytes) else bytes([x & 255]) for i, z in enumerate(c) if i + 1 not in bag for x in z if isinstance(x, (int, bytes)))
    import hashlib
    boy = len(anahtar)
    yap = [lambda c, g=g, s=s: (g(c) * (boy if s == "tekrar" else 1))[:boy].ljust(boy, b"\0") for g in (yazi, bayt) for s in ("", "tekrar")]
    yap += [lambda c, g=g, o=o: hashlib.new(o, g(c)).digest()[:boy] for g in (yazi, bayt) for o in ("md5", "sha256", "sha1")]
    c = yurut(t)
    for f in yap:
        if f(c) == anahtar:
            return lambda q, f=f: f(yurut(q))
    return None


def derlenme(v):
    """EXE'nin derlendiği saat"""
    try:
        if v[:2] == b"MZ":
            z = struct.unpack_from("<I", v, struct.unpack_from("<I", v, 0x3C)[0] + 8)[0]
            return z if 946684800 < z < time.time() else 0
    except struct.error:
        pass
    return 0


def tara(anah, merkez, hv, j, kip, gun, son, basi):
    """merkez (saat listesi) çevresindeki günleri içten dışa dene. j: şifreli verinin dosyadaki yeri. basi(açık ilk bloklar) → iyi mi"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = hv[j:]
    AES, ECB = algorithms.AES, modes.ECB()
    if len(c) % 16 or len(c) < 16:
        return None
    once, sonb = c[-32:-16] if len(c) > 16 else hv[max(0, j - 16):j], c[-16:]
    sira = [(x, 0) for x in merkez]                     # her tarihin önce kendi günü, sonra komşu günler
    for g in range(1, gun):
        sira += [(x, y) for x in merkez for y in (-g, g)]
    for x, m in sira:
        for q0 in range(m * 86400, (m + 1) * 86400, 300):
            if time.time() > son:
                return None
            for q in range(x + q0, x + q0 + 300):
                k = anah(q)
                z = Cipher(AES(k), ECB).decryptor().update(sonb)
                p = z[-1] ^ (once[-1] if kip == "CBC" and once else 0)
                if 1 <= p <= 16:
                    z = bytes(a ^ b for a, b in zip(z, once)) if kip == "CBC" and once else z
                    if z[-p:] == bytes([p]) * p and basi(k):
                        return q
    return None
