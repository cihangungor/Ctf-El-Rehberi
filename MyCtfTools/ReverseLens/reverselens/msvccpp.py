"""Visual C++ ile yazılmış programların cin / cout kitaplığı (MSVCP140.dll): programın istediği nesneler ve fonksiyonlar."""
import re
import struct

from . import kitaplik as K

YER = 0x71010000                                    # nesneler burada (her yürütmeden önce ilk haline döner)
NESNE = {"cin": 0x000, "cout": 0x100, "cerr": 0x200, "clog": 0x300, "wcin": 0x400, "wcout": 0x500, "wcerr": 0x600, "wclog": 0x700}
VBT, TAMPON, LOC, LOCP, FACET, VEC, KIMLIK, VTB = 0x800, 0x900, 0xC00, 0xC40, 0xC80, 0xCC0, 0xD00, 0xE00
IOS = 0x20                                          # nesnenin içinde ios_base'in yeri
SKIPWS, UPPER, SHOWBASE, SHOWPOINT, SHOWPOS, LEFT, INTERNAL, OCT, HEX, SCI, FIXED, BOOLA = 1, 4, 8, 0x10, 0x20, 0x40, 0x100, 0x400, 0x800, 0x1000, 0x2000, 0x4000
VIRTUAL = ("_ms_yik", "_ms_bos", "_ms_bos", "_ms_overflow", "_ms_eof1", "_ms_sifir", "?sgetc@", "?sbumpc@", "?sgetn@", "?sputn@", "_ms_bos", "_ms_bos", "_ms_bos", "_ms_sifir", "_ms_bos")


def _y(t, ad):
    """ios_base alanlarının uzaklığı"""
    i = {"durum": (0xC, 0x10), "istisna": (0x10, 0x14), "bicim": (0x14, 0x18), "kesin": (0x18, 0x20), "en": (0x20, 0x28), "loc": (0x30, 0x40), "sb": (0x38, 0x48), "bag": (0x3C, 0x50), "dolgu": (0x40, 0x58)}[ad]
    return i[t.x64]


def kur(t):
    """cin, cout, cerr nesnelerini belleğe yerleştir"""
    w = lambda a, x, n=None: t.koy_say(YER + a, x, n)
    bos = t.sahte("_ms_bos")
    w(VBT, 0, 4)
    w(VBT + 4, IOS, 4)
    for ad, a in NESNE.items():
        o = a + IOS
        s = TAMPON + 0x60 * list(NESNE).index(ad)
        w(a, YER + VBT)
        w(o, YER + VTB)
        w(o + _y(t, "bicim"), 0x201, 4)
        w(o + _y(t, "kesin"), 6, 8)
        w(o + _y(t, "loc"), YER + LOC)
        w(o + _y(t, "sb"), YER + s)
        w(o + _y(t, "dolgu"), 32, 2)
        w(s, YER + VTB + 0x100)
        for j in (3, 4, 7, 8):                      # get / put alanlarını gösteren işaretçiler: hepsi boş hücreye gider
            w(s + j * t.n, YER + KIMLIK + 0x80)
        for j in ((0x2C, 0x30) if not t.x64 else (0x50, 0x58)):
            w(s + j, YER + KIMLIK + 0x80)
    w(LOC + t.n, YER + LOCP)
    w(LOCP, YER + VTB)
    w(LOCP + t.n, 1, 4)
    w(LOCP + 2 * t.n, YER + VEC)
    w(LOCP + 3 * t.n, 6)
    for i in range(1, 6):
        w(VEC + i * t.n, YER + FACET)
    w(FACET, YER + VTB)
    w(FACET + t.n, 1, 4)
    w(FACET + (0xC if not t.x64 else 0x18), K.PCTYPE_YER + 2)
    for i in range(24):
        w(VTB + i * t.n, bos)
    w(VTB, t.sahte("_ms_yik"))                      # yıkıcı (1 parametre), _Incref, _Decref (0: silme)
    w(VTB + 2 * t.n, t.sahte("_ms_sifir"))
    for i, ad in enumerate(VIRTUAL):
        w(VTB + 0x100 + i * t.n, t.sahte(ad))


def nesne(t, ad):
    """Veri olarak alınan adlar: ?cout@std@@3V... → nesnenin adresi (değilse 0)"""
    m = re.match(r"\?(w?c(?:in|out|err|log))@std@@3V", ad)
    if m or ad.startswith("?id@?$") and "locale@2@" in ad:
        if not getattr(t, "msvc_nesne", False):
            t.msvc_nesne = True
            kur(t)
        return YER + (NESNE[m.group(1)] if m else KIMLIK + 16 * (sum(ad.encode()) & 7))
    return 0


# ------------------------------------------------------------ akış durumu

def _ios(t, a):
    v = t.say(a)
    return a + t.say(v + 4, 4) if v else a + IOS


def _al(t, i, ad, n=4):
    return t.say(i + _y(t, ad), n)


def _koy(t, i, ad, x, n=4):
    t.koy_say(i + _y(t, ad), x, n)


def _ekle(t, i, x):
    _koy(t, i, "durum", _al(t, i, "durum") | x)


def _genis(t, a):
    """Akış veya tampon geniş karakterli (wcout) mi?"""
    o = a - YER
    return 0x400 <= o < 0x800 or TAMPON + 4 * 0x60 <= o < LOC


def _bas(t, a, v):
    """cout'a biçimli yaz: genişlik ve doldurma harfi"""
    i = _ios(t, a)
    n, f = _al(t, i, "en"), _al(t, i, "bicim")
    if 0 < n < 4096 and len(v) < n:
        d = bytes([_al(t, i, "dolgu", 1) or 32])
        ic = (1 if v[:1] in (b"-", b"+") else 2 if v[:2] in (b"0x", b"0X") else 0) if f & INTERNAL else 0
        v = v.ljust(n, d) if f & LEFT else v[:ic] + d * (n - len(v)) + v[ic:]
    _koy(t, i, "en", 0, 8)
    t.yazdir(v)
    return a


def _tam(t, boy, isaretli):
    def g(t):
        x = t.arg(1)
        if boy == 8 and not t.x64:
            x |= t.arg(2) << 32
        x &= (1 << 8 * boy) - 1
        i = _ios(t, t.arg(0))
        f = _al(t, i, "bicim")
        if f & (HEX | OCT):
            b = b"%x" % x if f & HEX else b"%o" % x
            b = (b"0x" if f & HEX else b"0") + b if f & SHOWBASE and x else b
            b = b.upper() if f & UPPER else b
        else:
            if isaretli and x >> 8 * boy - 1:
                x -= 1 << 8 * boy
            b = (b"+" if f & SHOWPOS and x >= 0 else b"") + b"%d" % x
        return _bas(t, t.arg(0), b)
    return g


def _kesirli(t, tek):
    def g(t):
        if t.x64:
            from unicorn import x86_const as X
            b = int(t.uc.reg_read(X.UC_X86_REG_XMM1)) & 0xFFFFFFFFFFFFFFFF
        else:
            b = t.arg(1) | t.arg(2) << 32 if not tek else t.arg(1)
        x = struct.unpack("<f", struct.pack("<I", b & 0xFFFFFFFF))[0] if tek else struct.unpack("<d", struct.pack("<Q", b))[0]
        i = _ios(t, t.arg(0))
        f, p = _al(t, i, "bicim"), _al(t, i, "kesin")
        p = p if p < 100 else 6
        k = "f" if f & FIXED and not f & SCI else "e" if f & SCI else "g"
        y = ("%#" if f & SHOWPOINT else "%") + f".{p}{k}"
        return _bas(t, t.arg(0), (("+" if f & SHOWPOS and x >= 0 else "") + y % x).encode())
    return g


# ------------------------------------------------------------ klavyeden okuma

def _oku(t, n=1, bak=False):
    v = b""
    while len(v) < n:
        c = K._satir_al(t, 1)
        if not c:
            break
        v += c
    if bak and v:
        t.kutu["artik"] = v + t.kutu.get("artik", b"")
    return v


def _bosluk_gec(t, i):
    """cin >> öncesi: baştaki boşlukları atla. Girdi bittiyse False"""
    if _al(t, i, "durum"):
        _ekle(t, i, 2)
        return False
    while _al(t, i, "bicim") & SKIPWS:
        c = _oku(t, 1, True)
        if not c:
            _ekle(t, i, 3)
            return False
        if not c.isspace():
            break
        _oku(t)
    return True


def _sayi_oku(boy, isaretli, tur="i"):
    def g(t):
        i, a = _ios(t, t.arg(0)), t.arg(1)
        if not _bosluk_gec(t, i):
            return t.arg(0)
        f = _al(t, i, "bicim")
        kume = b"+-0123456789abcdefABCDEFxX" if f & HEX else b"+-0123456789.eE" if tur == "f" else b"+-0123456789"
        v = b""
        while True:
            c = _oku(t, 1, True)
            if not c:
                _ekle(t, i, 1)
                break
            if c not in kume or c in b"+-" and v and v[-1:] not in b"eE":
                break
            v += _oku(t)
        try:
            x = float(v) if tur == "f" else int(v, 16 if f & HEX else 8 if f & OCT else 10)
        except ValueError:
            x = 0
            _ekle(t, i, 2)
        if tur == "f":
            t.koy(a, struct.pack("<f" if boy == 4 else "<d", x))
        elif tur == "b":
            t.koy(a, bytes([bool(x)]))
        else:
            alt, ust = (-(1 << 8 * boy - 1), (1 << 8 * boy - 1) - 1) if isaretli else (-(1 << 8 * boy) + 1, (1 << 8 * boy) - 1)
            if not alt <= x <= ust:
                x = alt if x < 0 and isaretli else ust
                _ekle(t, i, 2)
            t.koy_say(a, x & (1 << 8 * boy) - 1, boy)
        return t.arg(0)
    return g


def _satir_oku(t, a, n, son, tut):
    """cin.get(dizi, n) / cin.getline(dizi, n)"""
    i = _ios(t, t.arg(0))
    v, ne = b"", 0
    while n > 1:
        c = _oku(t, 1, True)
        if not c:
            _ekle(t, i, 1 if v else 3)
            break
        if c[0] == son:
            ne = 1
            if not tut:
                _oku(t)
            break
        if len(v) >= n - 1:
            if not tut:
                _ekle(t, i, 2)
            break
        v += _oku(t)
    if n > 0:
        t.koy(a, v + b"\0")
    t.koy_say(t.arg(0) + 8, len(v) + (ne and not tut), 4)
    if not v and tut:
        _ekle(t, i, 2)
    return t.arg(0)


def _s(x):
    return x & 0xFFFFFFFF


def _snextc(t):
    _oku(t)
    v = _oku(t, 1, True)
    return v[0] if v else 0xFFFFFFFF


def _sputn(t):
    n = t.arg(2) & 0xFFFFFF
    if _genis(t, t.arg(0)):
        t.yazdir(t.bellek(t.arg(1), 2 * n).decode("utf-16-le", "replace").encode("utf-8", "replace"))
    else:
        t.yazdir(t.bellek(t.arg(1), n))
    return n


def _put(t):
    c = t.arg(1)
    t.yazdir(chr(c & 0xFFFF).encode("utf-8", "replace") if _genis(t, t.arg(0)) else bytes([c & 255]))
    return c


def _ignore(t):
    n, son = t.arg(1), t.arg(2 if t.x64 else 3) & 0xFFFFFFFF
    k = 0
    while k < min(n, 100_000):
        c = _oku(t)
        if not c:
            _ekle(t, _ios(t, t.arg(0)), 1)
            break
        k += 1
        if c[0] == son:
            break
    return t.arg(0)


def _get(t):
    v = _oku(t)
    i = _ios(t, t.arg(0))
    t.koy_say(t.arg(0) + 8, len(v), 4)
    if not v:
        _ekle(t, i, 3)
    return v


def _bak(t):
    v = _oku(t, 1, True)
    if not v:
        _ekle(t, _ios(t, t.arg(0)), 1)
    return v[0] if v else 0xFFFFFFFF


def _read(t):
    v = _oku(t, t.arg(2) & 0xFFFFFF)
    t.koy(t.arg(1), v)
    t.koy_say(t.arg(0) + 8, len(v), 4)
    if len(v) < t.arg(2) & 0xFFFFFF:
        _ekle(t, _ios(t, t.arg(0)), 3)
    return t.arg(0)


def _alan(ad, n=8):
    """width(), precision() gibi: eskisini döndür, parametre varsa yenisini yaz"""
    def g(t, yeni):
        x = _al(t, t.arg(0), ad, n)
        if yeni:
            _koy(t, t.arg(0), ad, t.arg(1) & (1 << 8 * n) - 1 if n == 4 else _s(t.arg(1)), n)
        if n == 8 and not t.x64:
            t.w("d", 0)
        return x
    return g


def _setf(t, maske):
    f = _al(t, t.arg(0), "bicim")
    _koy(t, t.arg(0), "bicim", f & ~t.arg(2) | t.arg(1) & t.arg(2) if maske else f | t.arg(1))
    return f


def _getloc(t):
    t.koy_say(t.arg(1), YER + LOC)
    t.koy_say(t.arg(1) + t.n, YER + LOCP)
    return t.arg(1)


def _bitir(t):
    return K.F["abort"](t)


# (ad deseni, 32 bitte parametrelerin kapladığı 4 baytlık yer, işlev)
D = lambda f: lambda t: f(t, _al(t, t.arg(0), "durum"))
TABLO = [
    (r"_ms_bos", 0, lambda t: t.arg(0)), (r"_ms_sifir", 0, lambda t: 0), (r"_ms_yik", 1, lambda t: t.arg(0)), (r"_ms_eof1", 1, lambda t: 0xFFFFFFFF), (r"_ms_overflow|\?sputc@", 1, _put),
    (r"\?sputn@", 3, _sputn), (r"\?sgetc@|\?_?[Uu]nderflow@", 0, lambda t: (lambda v: v[0] if v else 0xFFFFFFFF)(_oku(t, 1, True))), (r"\?sbumpc@|\?uflow@", 0, lambda t: (lambda v: v[0] if v else 0xFFFFFFFF)(_oku(t))),
    (r"\?snextc@", 0, _snextc), (r"\?sgetn@", 3, lambda t: (lambda v: (t.koy(t.arg(1), v), len(v))[1])(_oku(t, t.arg(2) & 0xFFFFFF))),
    (r"\?in_avail@", 0, lambda t: len(t.kutu.get("artik", b""))),
    # ios
    (r"\?setstate@.*H_N@Z", 2, lambda t: _ekle(t, t.arg(0), t.arg(1) & 7) or 0), (r"\?setstate@", 1, lambda t: _ekle(t, t.arg(0), t.arg(1) & 7) or 0),
    (r"\?clear@.*H_N@Z", 2, lambda t: _koy(t, t.arg(0), "durum", t.arg(1) & 7) or 0), (r"\?clear@", 1, lambda t: _koy(t, t.arg(0), "durum", t.arg(1) & 7) or 0),
    (r"\?rdstate@", 0, D(lambda t, d: d)), (r"\?good@", 0, D(lambda t, d: int(d == 0))), (r"\?eof@", 0, D(lambda t, d: d & 1)), (r"\?bad@", 0, D(lambda t, d: int(bool(d & 4)))), (r"\?fail@|\?\?7ios_base@", 0, D(lambda t, d: int(bool(d & 6)))),
    (r"\?\?Bios_base@", 0, D(lambda t, d: int(not d & 6))),
    (r"\?width@.*XZ$", 0, lambda t: _alan("en")(t, False)), (r"\?width@", 2, lambda t: _alan("en")(t, True)), (r"\?precision@.*XZ$", 0, lambda t: _alan("kesin")(t, False)), (r"\?precision@", 2, lambda t: _alan("kesin")(t, True)),
    (r"\?flags@.*XZ$", 0, lambda t: _alan("bicim", 4)(t, False)), (r"\?flags@", 1, lambda t: _alan("bicim", 4)(t, True)), (r"\?setf@.*HHH@Z", 2, lambda t: _setf(t, True)), (r"\?setf@", 1, lambda t: _setf(t, False)),
    (r"\?unsetf@", 1, lambda t: _koy(t, t.arg(0), "bicim", _al(t, t.arg(0), "bicim") & ~t.arg(1)) or 0),
    (r"\?fill@.*XZ$", 0, lambda t: _alan("dolgu", 1)(t, False)), (r"\?fill@", 1, lambda t: (_al(t, t.arg(0), "dolgu", 1), _koy(t, t.arg(0), "dolgu", t.arg(1) & 255, 1))[0]),
    (r"\?rdbuf@\?\$basic_ios@.*XZ$", 0, lambda t: _al(t, t.arg(0), "sb", t.n)), (r"\?tie@.*XZ$", 0, lambda t: 0), (r"\?tie@", 1, lambda t: 0),
    (r"\?widen@", 1, lambda t: t.arg(1) & 255), (r"\?narrow@", 2, lambda t: t.arg(1) & 255), (r"\?getloc@", 1, _getloc), (r"\?sync_with_stdio@", 0, lambda t: 1),
    # ostream
    (r"\?flush@", 0, lambda t: t.arg(0)), (r"\?_Osfx@|\?osfx@", 0, lambda t: 0), (r"\?opfx@", 0, lambda t: 1), (r"\?put@\?\$basic_ostream@", 1, lambda t: (_put(t), t.arg(0))[1]), (r"\?write@\?\$basic_ostream@", 3, lambda t: (_sputn(t), t.arg(0))[1]),
    # istream
    (r"\?_Ipfx@|\?ipfx@", 1, lambda t: int(_bosluk_gec(t, _ios(t, t.arg(0))) if not t.arg(1) & 255 else not _al(t, _ios(t, t.arg(0)), "durum"))), (r"\?isfx@", 0, lambda t: 0), (r"\?gcount@", 0, lambda t: t.say(t.arg(0) + 8, 4)),
    (r"\?get@.*HXZ$", 0, lambda t: (lambda v: v[0] if v else 0xFFFFFFFF)(_get(t))), (r"\?get@.*A[AE]*D@Z$", 1, lambda t: (lambda v: (t.koy(t.arg(1), v) if v else 0, t.arg(0))[1])(_get(t))),
    (r"\?get@.*_JD@Z$", 4, lambda t: _satir_oku(t, t.arg(1), t.arg(2), t.arg(3 if t.x64 else 4) & 255, True)), (r"\?get@.*_J@Z$", 3, lambda t: _satir_oku(t, t.arg(1), t.arg(2), 10, True)),
    (r"\?getline@.*_JD@Z$", 4, lambda t: _satir_oku(t, t.arg(1), t.arg(2), t.arg(3 if t.x64 else 4) & 255, False)), (r"\?getline@.*_J@Z$", 3, lambda t: _satir_oku(t, t.arg(1), t.arg(2), 10, False)),
    (r"\?read@", 3, _read), (r"\?peek@", 0, _bak), (r"\?ignore@", 3, _ignore), (r"\?putback@", 1, lambda t: (t.kutu.__setitem__("artik", bytes([t.arg(1) & 255]) + t.kutu.get("artik", b"")), t.arg(0))[1]), (r"\?unget@|\?sync@", 0, lambda t: t.arg(0)),
    # locale, ctype
    (r"\?\?0_Lockit@.*H@Z$", 1, lambda t: t.arg(0)), (r"\?\?0_Lockit@|\?\?1_Lockit@", 0, lambda t: t.arg(0)), (r"\?\?Bid@locale@", 0, lambda t: 1),
    (r"\?_Getgloballocale@|\?_Init@locale@", 0, lambda t: YER + LOCP), (r"\?_Getcat@", 0, lambda t: (t.koy_say(t.arg(0), YER + FACET) if t.arg(0) else 0, 1)[1]),
    (r"\?is@\?\$ctype@D.*FD@Z$", 2, lambda t: int(bool(struct.unpack_from("<H", K.PCTYPE, 2 * ((t.arg(2) & 255) + 1))[0] & t.arg(1)))),
    (r"\?tolower@\?\$ctype@D.*DD@Z$", 1, lambda t: bytes([t.arg(1) & 255]).lower()[0]), (r"\?toupper@\?\$ctype@D.*DD@Z$", 1, lambda t: bytes([t.arg(1) & 255]).upper()[0]),
    (r"\?uncaught_exceptions?@", 0, lambda t: 0), (r"\?_X(?:length_error|out_of_range|bad_alloc|invalid_argument|bad_function_call|runtime_error)@|\?_Throw_\w+@", 0, _bitir),
]
TABLO = [(re.compile(d), n, f) for d, n, f in TABLO]
TAM = {"H": (4, 1), "I": (4, 0), "J": (4, 1), "K": (4, 0), "F": (2, 1), "G": (2, 0), "_J": (8, 1), "_K": (8, 0)}


def bul(ad, x64):
    """→ (işlev, 32 bitte temizlenecek parametre sayısı veya hazır makine kodu)"""
    uye = lambda f: f if x64 else (lambda t: K._uye(t, f))
    m = re.match(r"\?\?([56])\?\$basic_[io]stream@.*?@std@@Q\w*?(?:AAV|AEAV)01@(.+)@Z$", ad)
    if m:
        yon, p = m.groups()
        if p.startswith("P6A"):                     # endl, hex, flush...: parametre olarak verilen fonksiyonu gerçekten çağır
            if "ios" in p:
                kod = bytes.fromhex("4883EC2848894C2420488B01486340044803C8FFD2488B4424204883C428C3" if x64 else "518B0103480451FF54240C5958C20400")
            else:
                kod = bytes.fromhex("4883EC2848894C2420FFD2488B4424204883C428C3" if x64 else "51FF54240858C20400")
            return (lambda t: None), kod
        if yon == "6":
            if p in TAM:
                return uye(_tam(None, *TAM[p])), 2 if TAM[p][0] == 8 else 1
            if p in "MNO":
                return uye(_kesirli(None, p == "M")), 1 if p == "M" else 2
            if p == "_N":
                return uye(lambda t: _bas(t, t.arg(0), (b"true" if t.arg(1) & 255 else b"false") if _al(t, _ios(t, t.arg(0)), "bicim") & BOOLA else b"%d" % bool(t.arg(1) & 255))), 1
            if re.fullmatch(r"P[EB]*X", p):
                return uye(lambda t: _bas(t, t.arg(0), (b"%016X" if t.x64 else b"%08X") % t.arg(1))), 1
        else:
            p = re.sub(r"^A(?:EA|A)", "", p)
            if p in TAM:
                return uye(_sayi_oku(*TAM[p])), 1
            if p in ("M", "N", "O"):
                return uye(_sayi_oku(4 if p == "M" else 8, True, "f")), 1
            if p == "_N":
                return uye(_sayi_oku(1, False, "b")), 1
        return uye(lambda t: t.arg(0)), 1
    for d, n, f in TABLO:
        if d.match(ad):
            statik = re.search(r"@@[SY]A|@@CA", ad) or ad.startswith("?_X")
            return (f if statik else uye(f)), 0 if statik else n
    return None, 0
