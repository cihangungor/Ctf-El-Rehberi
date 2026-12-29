"""Python sanal makinesinde büyük sayıların geçirdiği işlemleri izleme"""
import contextlib

from reverselens import pykod

from .ters import Izli

_kay, _p, _acik = {}, [b""], [False]
_tur, _guvenli = pykod.PyVm.guvenli_tur, pykod.PyVm.guvenli
_islem = pykod.PyVm.islem
_cagir = pykod.PyVm.cagir


def _bas(y):
    """Flag'den üretilen sayı mı? İzlemeye başla"""
    if _acik[0] and type(y) is int and y.bit_length() > 40:
        for son in ("big", "little"):
            if y == int.from_bytes(_p[0], son):
                return Izli.yap(y, (("+", 0, False, y),))
    return y


def _yaz(y):
    if _acik[0] and isinstance(y, Izli) and y.iz:
        _kay[int(y)] = y.iz
    return y


def guvenli_tur(vm, f, p, k):
    return _yaz(_bas(_tur(vm, f, p, k)))


def guvenli(vm, f, ad, a, k, o=None):
    return _yaz(_bas(_guvenli(vm, f, ad, a, k, o)))


def islem(vm, o, x, b, yer):
    return _yaz(_islem(vm, o, x, b, yer))


def cagir(vm, f, p, k):
    return _yaz(_bas(_cagir(vm, f, p, k)))


pykod.PyVm.guvenli_tur, pykod.PyVm.guvenli, pykod.PyVm.islem, pykod.PyVm.cagir = guvenli_tur, guvenli, islem, cagir


@contextlib.contextmanager
def izle(p):
    _kay.clear()
    _p[0], _acik[0] = p, True
    try:
        yield _kay
    finally:
        _acik[0] = False
