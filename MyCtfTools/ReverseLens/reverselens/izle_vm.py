"""Java ve .NET sanal makinelerinde işlem çizgesi"""
import builtins

from . import jbcl, jvm, netbcl, netvm, sanal

from .cizge import AKTIF, ZORLA, Dg, Yb, Yz, birles, sayi, tablo
from .izle_py import isaret, izli


class Dg8(Dg, netvm.I8):
    """İzlenen 64 bitlik sayı"""


def _uzun(x):
    if isinstance(x, Dg):
        y = Dg8(int(x))
        y.n = x.n
        return y
    return netvm.I8(x)


_w32, _w64, _daralt, _kis = netvm.w32, netvm.w64, netvm.daralt, jvm.kis


def _isaretli(x, b):
    """İşaret kararı dallanmasız: çizge her girdide aynı kalsın"""
    return (x + (1 << b - 1) & (1 << b) - 1) - (1 << b - 1)


def w32(x):
    return _isaretli(x, 32) if isinstance(x, Dg) else _w32(x)


def w64(x):
    return _uzun(_isaretli(x, 64)) if isinstance(x, Dg) else _w64(x)


def daralt(x, t):
    if not isinstance(x, Dg) or t not in netvm.SARMA:
        return _daralt(x, t)
    b, i = netvm.SARMA[t]
    y = _isaretli(x, b) if i else x & (1 << b) - 1
    return _uzun(y) if b == 64 else y


def kis(x, t):
    if isinstance(x, Dg) and t in ("B", "S"):
        return _isaretli(x, 8 if t == "B" else 16)
    return _kis(x, t)


def ord_(x):
    if AKTIF[0] is not None and isinstance(x, Yz) and len(x) == 1 and x.r[0] is not None:
        return x.r[0]
    return builtins.ord(x)


def chr_(x):
    return Yz.yap(builtins.chr(x), [x]) if isinstance(x, Dg) else builtins.chr(x)


def sirala(x, q):
    if ZORLA[0] and (isinstance(x, Dg) or isinstance(q, Dg)):
        return 0 if x == q else (int(x) > int(q)) - (int(x) < int(q))
    return (x > q) - (x < q)


jvm.sirala = sirala
for m in (netvm, jvm, jbcl, netbcl):
    for ad, f in (("w32", w32), ("w64", w64), ("daralt", daralt), ("kis", kis), ("ord", ord_), ("chr", chr_)):
        if hasattr(m, ad) or ad in ("ord", "chr"):
            setattr(m, ad, f)


def _sayidan(y, c):
    """Bayt dizisinden sayı (BitConverter.ToUInt32, ByteBuffer.getInt) ve sayıdan bayt dizisi"""
    if isinstance(y, list) and len(y) in (2, 4, 8) and all(type(z) is int for z in y):
        for x in c:
            x = getattr(x, "x", x)
            if isinstance(x, Dg):
                r = [(x >> 8 * i) & 255 for i in range(len(y))]
                for q in (r, r[::-1]):
                    if [int(z) for z in q] == [z & 255 for z in y]:
                        t = getattr(y, "tip", "")
                        y[:] = [kis(z, "B") if t == "B" else z for z in q]
                        return y
        return y
    if type(y) not in (int, netvm.I8):
        return y
    for x in c:
        if isinstance(x, list) and any(isinstance(z, Dg) for z in x):
            for i in [int(z) for z in c if isinstance(z, int) and 0 <= z < len(x)][:2] or [0]:
                for n in (2, 4, 8):
                    q = [z & 255 for z in x[i:i + n]]
                    if len(q) == n:
                        for son in ("little", "big"):
                            v = int.from_bytes(bytes(int(z) for z in q), son)
                            if v > 255 and int(y) in (v, v - (1 << 8 * n)):
                                z = sayi(Yb.yap(bytes(int(z) for z in q), [z if isinstance(z, Dg) else None for z in q]), son)
                                z = _isaretli(z, 8 * n) if int(y) < 0 or n == 8 or n == 4 else z
                                return _uzun(z) if isinstance(y, netvm.I8) else z
    return y


def _yeniden(y, c):
    """Harf/bayt dizisinden kurulan yazıya düğümlerini geri tak"""
    if isinstance(y, (int, list)):
        return _sayidan(y, c)
    if type(y) not in (str, bytes) or not y or len(y) > 100_000:
        return y
    for x in c:
        for d in ("yb",):
            x = getattr(x, "d", {}).get(d, x) if hasattr(x, "d") and isinstance(getattr(x, "d"), dict) else x
        if isinstance(x, (Yz, Yb)) and izli(x) and str(x) == str(y):
            return x
        if isinstance(x, list) and len(x) == len(y):
            if any(isinstance(z, Dg) for z in x) and all(isinstance(z, int) for z in x):
                v = [int(z) & 0xFFFF for z in x]
                if (y if type(y) is bytes else [builtins.ord(z) for z in y]) == (bytes(z & 255 for z in v) if type(y) is bytes else v):
                    return (Yz if type(y) is str else Yb).yap(y, [z if isinstance(z, Dg) else None for z in x])
            if any(isinstance(z, Yz) for z in x) and all(isinstance(z, str) for z in x):
                return birles("", x)
    return isaret(y)


def _izsiz(f):
    """Biçimlendirme (%08x, ToString("X2")): sonucu yalnızca ekrana gider, çizgeyi büyütmesin"""
    def g(*a, **k):
        y, AKTIF[0] = AKTIF[0], None
        try:
            return f(*a, **k)
        finally:
            AKTIF[0] = y
    return g


jbcl.bicim, netbcl.bicim = _izsiz(jbcl.bicim), _izsiz(netbcl.bicim)
_jc, _nc = jbcl.cagir, netbcl.cagir


def jcagir(vm, c, u, o, a, q, dn):
    y = _jc(vm, c, u, o, a, q, dn)
    return y if AKTIF[0] is None else _yeniden(y, (o, *a))


def ncagir(vm, tip, ad, o, a, p, donus):
    y = _nc(vm, tip, ad, o, a, p, donus)
    return y if AKTIF[0] is None else _yeniden(y, (o, *a))


jbcl.cagir, netbcl.cagir = jcagir, ncagir
_satir = sanal.Vm.satir


def satir(vm):
    y = _satir(vm)
    return y if AKTIF[0] is None or y is None else isaret(y)


sanal.Vm.satir = satir


def _oge(eski):
    def f(vm, o, x):
        y = eski(vm, o, x)
        if AKTIF[0] is not None and isinstance(x, Dg) and type(y) in (int, netvm.I8) and isinstance(o, list) and 1 < len(o) <= 70_000:
            z = tablo({i: int(v) for i, v in enumerate(o) if isinstance(v, int)}, x, int(y))
            return _uzun(z) if isinstance(y, netvm.I8) else z
        return y
    return f


jvm.JavaVm.oge, netvm.NetVm.oge = _oge(jvm.JavaVm.oge), _oge(netvm.NetVm.oge)
