"""Girdiyi şifreleyip elindeki sonuçla karşılaştıran programlar: karşılaştırmalar tutmuş gibi yürütülür,
her karşılaştırma bir denklem olur, denklemler geriye doğru çözülür (blok şifreli parola denetimleri)."""
import itertools
import random
import time

from .cizge import ZORLA, Yay
from .izle import izle

HARF = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def hiz():
    """Bilgisayar ne kadar yavaş? 1 = hızlı, 3 = üç kat yavaş (sanal makine, dolu işlemci). Süre sınırları buna göre uzar"""
    t, d = time.perf_counter(), {}
    for i in range(300_000):
        d[i & 1023] = d.get(i & 1023, 0) + i
    return min(3.0, max(1.0, (time.perf_counter() - t) / 0.026))


def yurut(kos, p, zorla=True):
    """→ (Kayit, kısıtlar)"""
    with izle(p) as (y, pi, _):
        ZORLA[0] = zorla
        try:
            kos(pi)
        finally:
            ZORLA[0] = False
        k = []
        for a, b in dict.fromkeys(y.kiyas):
            if isinstance(a, tuple) and isinstance(b, tuple):
                if a == b:
                    continue
                x = y.ek("-", a, b, y.d[a[0]] - y.d[b[0]])
                k.append((getattr(x, "n", 0), -1, 0))
            elif isinstance(a, tuple):
                k.append((a[0], -1, b))
            elif isinstance(b, tuple):
                k.append((b[0], -1, a))
    return y, k


def boylar(kos, on, son, en=72):
    """Hangi girdi boyunda denetim yapılıyor? Denklem sayısı en çok olan boylar önde"""
    g = random.Random(9)
    c, bos, bas = [], 0, time.time()
    for L in range(max(4, len(on) + 1), en):
        if time.time() > son:
            break
        p = on + bytes(g.choice(HARF) for _ in range(L - len(on)))
        y, k = yurut(kos, p)
        c.append((len(k), L))
        if len(k) and len(c) > 3 and sum(bool(n) for n, _ in c) == 1:    # denklemler yalnızca bu boyda çıktı: hemen dene
            yield L
        bos = bos + 1 if len(y.op) <= L else 0
        if bos > 9 and not max(c)[0] and time.time() - bas > 5:            # girdi hiçbir işleme girmiyor
            break
    if not c or not max(c)[0]:
        return
    # boy denetimi olan programda denklem sayısı yalnızca doğru boyda sıçrar; yoksa ilk en yüksek değer
    say = {}
    for n, _ in c:
        say[n] = say.get(n, 0) + 1
    yield from [L for n, L in sorted(c, key=lambda x: (-x[0], x[1]))][:6] + [L for n, L in sorted(c, key=lambda x: (say[x[0]], -x[0], x[1])) if n][:4]


def coz(kos, onekler, son, puan=None, en=3, bicim=b"", ipucu=(), yavas=1.0):
    """kos(girdi) → programı yürütür. bicim: denetlenmeyen harflere yazılacak flag başı.
    ipucu: beklenen girdi boyları biliniyorsa önce onlar.
    Dönüş: aday girdiler (doğrulanmamış)"""
    for on in onekler:
        gor = set()
        for L in itertools.chain([x for x in ipucu if len(on) + 1 < x < 200][:4], boylar(kos, on, min(son, time.time() + 20 * yavas))):
            if time.time() > son:
                return
            if L in gor:
                continue
            gor.add(L)
            g = random.Random(L)
            p = on + bytes(g.choice(HARF) for _ in range(L - len(on)))
            y, k = yurut(kos, p)
            if not k:
                continue
            bas = {i: c for i, c in enumerate(on)}
            ter = {**dict(enumerate(bicim)), L - 1: 125} if bicim and L > len(bicim) + 1 else {}
            s = Yay(y, min(son, time.time() + 15 * yavas), lambda i: (bas[i],) if i in bas else range(32, 127), ter)
            try:
                c = s.coz(k, en)
            except (TimeoutError, RecursionError, MemoryError):
                c = getattr(s, "cev", [])
            c = [bytes(d.get(i, 63) for i in range(L)) for d in c]
            for x in sorted(set(c), key=lambda x: (not (bicim and x.startswith(bicim) and x.endswith(b"}")), -(puan(x) if puan else 0))):
                yield x, len(set(c)) == 1
