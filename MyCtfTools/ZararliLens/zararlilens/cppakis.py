"""C++ dosya ve yazı akışları (ifstream, ofstream, fstream, stringstream): 64 bit GCC / MinGW nesne düzeni."""
import re
import struct

from reverselens import kitaplik as K

from .api import _fopen, disk

ESKI = K.cpp
F, s64 = K.F, K.s64
# tür → (gcount yeri, ostream vptr, akış tamponu, ios)
DUZEN = {"14basic_ifstream": (8, 0, 16, 256), "14basic_ofstream": (0, 0, 8, 248), "13basic_fstream": (8, 16, 24, 264), "18basic_stringstream": (8, 16, 24, 128), "19basic_ostringstream": (0, 0, 8, 112), "19basic_istringstream": (8, 0, 16, 120)}
EOF_, KALDI, KOTU = 2, 4, 1


class Akis:
    __slots__ = ("a", "gc", "sb", "ios", "x", "buf", "boy", "yaz", "ek")

    def __init__(self, a, gc, sb, ios):
        self.a, self.gc, self.sb, self.ios, self.x, self.buf, self.boy, self.yaz, self.ek = a, gc, a + sb, a + ios, None, 0, 0, False, False


def hepsi(t):
    return t.kutu.setdefault("akis", {})


def kur(t, a, tur):
    gc, ov, sb, ios = DUZEN[tur]
    o = Akis(a, gc, sb, ios)
    t.koy(a, b"\0" * (ios + 264))
    vt = t.ayir(0x300)
    bos, eof = t.sahte("_bos"), t.sahte("_zl_eof")
    t.koy(vt, struct.pack("<96Q", *[bos] * 96))
    t.koy_say(vt + 0x40 - 0x18, ios)
    t.koy_say(a, vt + 0x40)
    if ov:
        t.koy_say(vt + 0x140 - 0x18, ios - ov)
        t.koy_say(a + ov, vt + 0x140)
        hepsi(t)[a + ov] = o
    s = vt + 0x200
    t.koy(s, struct.pack("<16Q", bos, bos, bos, bos, eof, eof, bos, eof, t.sahte("_zl_sgetn"), eof, eof, eof, t.sahte("_zl_sputn"), t.sahte("_zl_sputc"), bos, bos))
    t.koy_say(o.sb, s)
    t.koy_say(o.ios, vt + 0x40)
    t.koy_say(o.ios + 0xE8, o.sb)
    t.koy_say(o.ios + 0xF0, K.AKIS_CT)
    t.koy(o.ios + 0xE0, b" \1")
    t.koy_say(o.ios + 8, 6)
    hepsi(t)[a] = o
    if "string" in tur:
        o.buf, o.yaz = -1, tur != "19basic_istringstream"
        t.koy_say(o.sb + 72, o.sb + 88)
        yazili(t, o, b"")
    return o


def yazili(t, o, v):
    """stringbuf'ın içeriğini belleğe koy"""
    p = t.ayir(len(v) + 64)
    t.koy(p, v)
    okunan = t.say(o.sb + 16) - t.say(o.sb + 8) if t.say(o.sb + 8) else 0
    t.koy(o.sb + 8, struct.pack("<6Q", p, p + okunan, p + len(v), p if o.yaz else 0, p + len(v) if o.yaz else 0, p + len(v) + 64 if o.yaz else 0))
    o.x = bytearray(v)


def icerik(t, o):
    b, e = t.say(o.sb + 32), t.say(o.sb + 40)
    if not o.yaz or not b:
        b, e = t.say(o.sb + 8), t.say(o.sb + 24)
    return t.bellek(b, max(0, min(e - b, 48 << 20)))


def durum(t, o, d=None):
    if d is not None:
        t.koy_say(o.ios + 32, d, 4)
    return t.say(o.ios + 32, 4)


def ac(t, o, ad, kip, oku, yaz):
    k = "a" if kip & 1 else ("w+" if oku else "w") if kip & 32 or yaz and not kip & 8 and not kip & 1 else "r+" if yaz else "r"
    x = _fopen(t, ad, k + "b")
    if x is None:
        durum(t, o, durum(t, o) | KALDI)
        return False
    o.x, o.yaz = x, yaz
    durum(t, o, 0)
    if oku:
        v = bytes(x[0].v)
        o.buf, o.boy = t.ayir(len(v) + 16), len(v)
        t.koy(o.buf, v)
        t.koy(o.sb + 8, struct.pack("<3Q", o.buf, o.buf + (len(v) if kip & 2 else 0), o.buf + len(v)))
    return True


def yer(t, o):
    return t.say(o.sb + 16)


def al(t, o, n):
    a, e = t.say(o.sb + 16), t.say(o.sb + 24)
    n = max(0, min(n, e - a))
    t.koy_say(o.sb + 16, a + n)
    return t.bellek(a, n) if n else b""


def ver(t, o, v):
    if o.x is None:
        return
    if isinstance(o.x, bytearray):
        yazili(t, o, icerik(t, o) + v)
    else:
        disk(t).yazma(o.x[0], o.x[1], v)
        o.x[1] += len(v)


def _sb(t, a):
    return next((o for o in hepsi(t).values() if o.sb == a), None)


def _sputn(t):
    o, v = _sb(t, t.arg(0)), t.bellek(t.arg(1), min(t.arg(2), 48 << 20))
    if o:
        ver(t, o, v)
    else:
        t.yazdir(v)
    return t.arg(2)


def _sgetn(t):
    o = _sb(t, t.arg(0))
    v = al(t, o, min(t.arg(2), 48 << 20)) if o else b""
    t.koy(t.arg(1), v)
    return len(v)


F["_zl_eof"] = lambda t: 0xFFFFFFFFFFFFFFFF
F["_zl_sputn"], F["_zl_sgetn"] = _sputn, _sgetn
F["_zl_sputc"] = lambda t: ((lambda o: ver(t, o, bytes([t.arg(1) & 255])) if o else t.yazdir(bytes([t.arg(1) & 255])))(_sb(t, t.arg(0))), t.arg(1) & 255)[1]


def _dizi(t, a):
    return K._sy(t, a).decode("utf-8", "replace")


def cpp(ad, x64=True):
    if not x64:
        return ESKI(ad, x64)
    m = re.match(r"_ZNSt(?:7__cxx11)?(\d+basic_\w*?stream)I\w+?EE(C[12]|D[012]|open|4open|5close|7is_open)(.*)$", ad) or re.match(r"_ZNSt(?:7__cxx11)?(\d+basic_\w*?stream)IcSt11char_traitsIcE(?:SaIcE)?E(C[12]|D[012]|4open|5close|7is_open)(.*)$", ad)
    if m and m.group(1) in DUZEN:
        tur, ne, son = m.groups()
        oku, yaz = "ofstream" not in tur, "ifstream" not in tur
        if ne[0] == "D":
            return lambda t: 0
        if ne == "5close":
            return lambda t: 0
        if ne[0] == "C":
            def g(t):
                o = kur(t, t.arg(0), tur)
                if "string" in tur:
                    if "RK" in son or "OS" in son:
                        yazili(t, o, K._sy(t, t.arg(1)))
                elif son[1:2] != "v" and son != "Ev":
                    kip = t.arg(2) & 0x3F
                    ac(t, o, _dizi(t, t.arg(1)) if "basic_string" in son or "NS" in son else t.cyazi(t.arg(1)).decode("utf-8", "replace"), kip, oku, yaz)
                return t.arg(0)
            return g
        if ne == "4open":
            def g(t):
                o = hepsi(t).get(t.arg(0)) or kur(t, t.arg(0), tur)
                ac(t, o, _dizi(t, t.arg(1)) if "basic_string" in son or "NS" in son else t.cyazi(t.arg(1)).decode("utf-8", "replace"), t.arg(2) & 0x3F, oku, yaz)
                return 0
            return g
    if "is_openEv" in ad:
        return lambda t: int(any(o.a <= t.arg(0) < o.ios and o.x is not None for o in hepsi(t).values()))
    if ad.startswith("_ZNSt13basic_filebufI") and "4openEPKc" in ad:
        def g(t):
            o = _sb(t, t.arg(0))
            if o is None:
                return 0
            kip = t.arg(2) & 0x3F
            return t.arg(0) if ac(t, o, t.cyazi(t.arg(1)).decode("utf-8", "replace"), kip, bool(kip & 8), bool(kip & 16)) else 0
        return g
    if ad.startswith("_ZNSt13basic_filebufI") and "5close" in ad:
        return lambda t: t.arg(0)
    if re.match(r"_ZNKSt7__cxx11(?:18basic_string|19basic_o?i?string)stream", ad) and "3strEv" in ad or "basic_stringbuf" in ad and "3strEv" in ad:
        def g(t):
            o = hepsi(t).get(t.arg(1)) or _sb(t, t.arg(1))
            return K._syeni(t, t.arg(0), icerik(t, o) if o else b"")
        return g
    if "basic_string" in ad and "stream" in ad and "3strER" in ad:
        def g(t):
            o = hepsi(t).get(t.arg(0))
            if o:
                yazili(t, o, K._sy(t, t.arg(1)))
            return 0
        return g
    e = ESKI(ad, x64)

    def oku_(fn):
        """İlk argüman bizim akışımızsa fn(t, akış)"""
        return lambda t: (lambda o: fn(t, o) if o is not None else e(t) if e else 0)(hepsi(t).get(t.arg(0)) if t.kutu.get("akis") else None)
    if re.match(r"_ZNSi4readEPc[lxi]", ad):
        def g(t, o):
            n = t.arg(2)
            v = al(t, o, n)
            t.koy(t.arg(1), v)
            t.koy_say(o.a + 8, len(v))
            if len(v) < n:
                durum(t, o, durum(t, o) | EOF_ | KALDI)
            return t.arg(0)
        return oku_(g)
    if ad in ("_ZNSi3getERc", "_ZNSi3getEv", "_ZNSi4peekEv"):
        def g(t, o):
            if durum(t, o) & 5:
                v = b""
            else:
                v = al(t, o, 1)
            if ad == "_ZNSi4peekEv":
                t.koy_say(o.sb + 16, t.say(o.sb + 16) - len(v))
                if not v:
                    durum(t, o, durum(t, o) | EOF_)
                return v[0] if v else 0xFFFFFFFF
            t.koy_say(o.a + 8, len(v))
            if not v:
                durum(t, o, durum(t, o) | EOF_ | KALDI)
            if ad.endswith("Ev"):
                return v[0] if v else 0xFFFFFFFF
            if v:
                t.koy(t.arg(1), v)
            return t.arg(0)
        return oku_(g)
    if ad == "_ZNSi5tellgEv":
        return oku_(lambda t, o: t.say(o.sb + 16) - t.say(o.sb + 8) if not durum(t, o) & 5 else 0xFFFFFFFFFFFFFFFF)
    if ad == "_ZNSo5tellpEv":
        return oku_(lambda t, o: o.x[1] if isinstance(o.x, list) else len(o.x or b""))
    if ad.startswith("_ZNSi5seekgE"):
        def g(t, o):
            b, c, s = t.say(o.sb + 8), t.say(o.sb + 16), t.say(o.sb + 24)
            n = s64(t.arg(1))
            k = t.arg(2) & 3 if "Seekdir" in ad else 0
            durum(t, o, durum(t, o) & ~EOF_)
            t.koy_say(o.sb + 16, max(b, min(s, [b, c, s, b][k] + n)))
            return t.arg(0)
        return oku_(g)
    if ad.startswith("_ZNSo5seekpE"):
        def g(t, o):
            if isinstance(o.x, list):
                k = t.arg(2) & 3 if "Seekdir" in ad else 0
                o.x[1] = max(0, [0, o.x[1], len(o.x[0].v), 0][k] + s64(t.arg(1)))
            return t.arg(0)
        return oku_(g)
    if ad.startswith("_ZNSt9basic_iosI") and "5clearE" in ad:
        def g(t):
            o = next((o for o in hepsi(t).values() if o.ios == t.arg(0)), None)
            if o:
                durum(t, o, t.arg(1) & 7)
            return 0
        return g
    if ad.startswith("_ZSt7getlineI"):
        def g(t, o):
            son = bytes([t.arg(2) & 255]) if ad.endswith("S4_") or "_S4_" in ad[-6:] else b"\n"
            a, n = t.say(o.sb + 16), t.say(o.sb + 24)
            v = t.bellek(a, n - a) if n > a else b""
            k = v.find(son)
            s = v[:k] if k >= 0 else v
            al(t, o, len(s) + (k >= 0))
            K._syaz(t, t.arg(1), s)
            if not v:
                durum(t, o, durum(t, o) | EOF_ | KALDI)
            elif k < 0:
                durum(t, o, durum(t, o) | EOF_)
            return t.arg(0)
        return oku_(g)
    if ad.startswith("_ZStrsI"):
        def g(t, o):
            yz = "basic_string" in ad or "ESaIcE" in ad
            bosluk = t.say(o.ios + 24, 4) & 0x1000 or not t.say(o.ios + 24, 4)
            a, n = t.say(o.sb + 16), t.say(o.sb + 24)
            v = t.bellek(a, min(n - a, 1 << 20)) if n > a else b""
            w = v.lstrip() if bosluk or yz else v
            k = re.match(rb"\S*", w).group(0) if yz else w[:1]
            al(t, o, len(v) - len(w) + len(k))
            if not k:
                durum(t, o, durum(t, o) | EOF_ | KALDI)
                return t.arg(0)
            if yz:
                K._syaz(t, t.arg(1), k)
            else:
                t.koy(t.arg(1), k)
            return t.arg(0)
        return oku_(g)
    if ad.startswith("_ZNSolsEPSt15basic_streambufI"):
        def g(t):
            sb = _sb(t, t.arg(1))
            v = al(t, sb, 48 << 20) if sb else b""
            o = hepsi(t).get(t.arg(0))
            if o:
                ver(t, o, v)
            else:
                t.yazdir(v)
            return t.arg(0)
        return g
    if e is not None and (ad.startswith(("_ZNSo", "_ZStlsI", "_ZSt16__ostream_insert", "_ZSt4endl", "_ZSt4ends"))):
        def g(t):                                   # çıktı işlevleri: ekrana mı, akışa mı?
            o = hepsi(t).get(t.arg(0)) if t.kutu.get("akis") else None
            if o is None:
                return e(t)
            t.kutu["yon"] = o
            try:
                return e(t)
            finally:
                t.kutu.pop("yon", None)
        return g
    if ad == "_ZNSo5flushEv" or ad.startswith(("_ZNSt8ios_baseD", "_ZNSt6localeD", "_ZNSt12__basic_fileIcED", "_ZNSt8ios_baseC", "_ZNSt6localeC")):
        return e or (lambda t: 0)
    return e


K.cpp = cpp
