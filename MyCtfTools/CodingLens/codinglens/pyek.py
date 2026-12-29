"""Python kodu için ek: bulunmayan 'secret' gibi modüller ve tohumsuz rastgele sayılar"""
from reverselens import pymodul
from reverselens.pykod import Modul
from zararlilens import pyortam
from zararlilens.pyortam import disk

from reverselens.cizge import bayttan as _bayttan

_eski = pyortam.modul


def bayttan(l):
    y = _bayttan(l)
    return y if any(x is not None for x in y.r) else bytes(y)


class Rnd:
    """random: değerleri dışarıdan verilen sayılar (bilinmeyen anahtar aranırken)"""
    def __init__(self, x):
        self.x, self.i, self.istek = x, 0, []

    def al(self, a, b):
        self.istek.append((a, b))
        y = self.x[self.i] if self.i < len(self.x) else 0
        self.i += 1
        return a + y % (b - a + 1)


def _rnd(vm, r):
    """Aynı yürütmedeki random, os.urandom ve secrets aynı değer sırasını kullanır"""
    q = getattr(vm, "rnd_ek", None)
    if q is None or vm.rnd_yur is not vm.s:
        q = vm.rnd_ek = Rnd(r)
        vm.rnd_yur = vm.s
    return q


def modul(vm, ad):
    e = getattr(vm, "ek_modul", None) or {}
    if ad in e:
        return Modul(ad, dict(e[ad]))
    m = _eski(vm, ad)
    r = getattr(vm, "rasgele", None)
    if ad == "random" and r is not None:
        q = _rnd(vm, r)
        tohum = m.d["seed"]

        def seed(*a, **k):                          # tohum verilmişse gerçek üreteç kullanılır
            for x in ("randint", "randrange", "choice", "getrandbits", "randbytes"):
                m.d[x] = asil[x]
            return tohum(*a, **k)
        asil = {x: m.d[x] for x in ("randint", "randrange", "choice", "getrandbits", "randbytes")}
        m.d.update(seed=seed, randint=lambda a, b: q.al(a, b), randrange=lambda a, b=None, *c: q.al(0, a - 1) if b is None else q.al(a, b - 1), choice=lambda x: list(x)[q.al(0, len(x) - 1)], getrandbits=lambda n: q.al(0, (1 << n) - 1), randbytes=lambda n: bayttan(q.al(0, 255) for _ in range(n)))
    if ad == "secrets" and r is not None:
        q = _rnd(vm, r)
        m.d.update(token_bytes=lambda n=32: bayttan(q.al(0, 255) for _ in range(n)), randbelow=lambda n: q.al(0, n - 1), randbits=lambda n: q.al(0, (1 << n) - 1), choice=lambda x: list(x)[q.al(0, len(x) - 1)], token_hex=lambda n=32: bayttan(q.al(0, 255) for _ in range(n)).hex())
    if ad == "os" and r is not None:
        q = _rnd(vm, r)
        m.d["urandom"] = lambda n: bayttan(q.al(0, 255) for _ in range(n))
    return m


pymodul.modul = modul
__all__ = ["disk", "modul"]
