"""Taklit yürütmede C kitaplığının, C++ iostream'in ve Windows API'sinin yerine geçen sahte fonksiyonlar."""
import math
import os
import pkgutil
import re
import struct
import time

F = {}                                              # ad → işlev(t) → dönüş değeri (None: dönüş yazmacına dokunma)
STDCALL = None
NESNE = {"stdin": 0x71007000, "stdout": 0x71007100, "stderr": 0x71007200, "_IO_2_1_stdin_": 0x71007000, "_IO_2_1_stdout_": 0x71007100, "environ": 0x71007F00, "__environ": 0x71007F00}
CIKIS = (NESNE["stdout"], NESNE["stderr"], 1, 2)
IOB = 0x71007400                                    # Windows _iob: 3 dosya nesnesi
VERI_NESNE = {"_iob": IOB, "__iob_func": None, "_fmode": 0x71007600, "_commode": 0x71007604, "__initenv": 0x71007608, "_environ": 0x71007610, "__argc": 0x71007618, "__argv": 0x71007620, "_acmdln": 0x71007628, "_adjust_fdiv": 0x71007630, "__mb_cur_max": 0x71007638, "_pctype": 0x71007640, "_HUGE": 0x71007648, "_pgmptr": 0x71007650}


def f(*ad):
    def g(fn):
        for a in ad:
            F[a] = fn
        return fn
    return g


def nesne(ad):
    return NESNE.get(ad, 0)


AKIS = {"_ZSt3cin": 0x71010000, "_ZSt4cout": 0x71010200, "_ZSt4cerr": 0x71010400, "_ZSt4clog": 0x71010600, "_ZSt4wcin": 0x71010800, "_ZSt5wcout": 0x71010A00}
AKIS_VT, AKIS_CT = 0x71011000, 0x71012000


def akis_icerik(x64):
    """cin / cout nesnesinin içi: derleyicinin doğrudan okuduğu alanlar (vtable, ctype)"""
    v = bytearray(0x110)
    if x64:
        struct.pack_into("<Q", v, 0, AKIS_VT + 0x40)
        v[0xE0:0xE2] = b" \1"                        # doldurma harfi
        struct.pack_into("<I", v, 24, 0x1002)        # dec | skipws
        struct.pack_into("<Q", v, 0xE8, AKIS_CT + 0x400)
        struct.pack_into("<Q", v, 0xF0, AKIS_CT)
    else:
        struct.pack_into("<I", v, 0, AKIS_VT + 0x40)
        v[0x74:0x76] = b" \1"
        struct.pack_into("<I", v, 12, 0x1002)
        struct.pack_into("<I", v, 0x78, AKIS_CT + 0x400)
        struct.pack_into("<I", v, 0x7C, AKIS_CT)
    return bytes(v)


def akis_kur(uc, x64):
    for a in AKIS.values():
        uc.mem_write(a, akis_icerik(x64))
    uc.mem_write(AKIS_VT, b"\0" * 0x100)
    n = 0x38 if x64 else 0x1C                       # ctype<char>: _M_widen_ok, _M_widen tablosu
    uc.mem_write(AKIS_CT + n, b"\1" + bytes(range(256)))
    uc.mem_write(AKIS_CT + n + 257, bytes(range(256)) + b"\1")


def _tur(s, i):
    """Itanium ad kodlamasında bir türün bittiği yer"""
    while i < len(s) and s[i] in "PRKOVr":
        i += 1
    if i >= len(s):
        return i
    c = s[i]
    if c in "FNIX":
        i += 1
        while i < len(s) and s[i] != "E":
            m = re.match(r"\d+", s[i:])
            i = i + len(m.group(0)) + int(m.group(0)) if m else _tur(s, i)
        i += 1
    elif c == "S":
        if s[i + 1:i + 2] == "t":
            m = re.match(r"\d+", s[i + 2:])
            i = i + 2 + len(m.group(0)) + int(m.group(0)) if m else i + 2
        elif s[i + 1:i + 2] in tuple("aabsiod"):
            i += 2
        else:
            i = s.find("_", i) + 1 or len(s)
    elif c == "T":
        i = s.find("_", i) + 1 or len(s)
    elif c.isdigit():
        m = re.match(r"\d+", s[i:])
        i += len(m.group(0)) + int(m.group(0))
    else:
        i += 1
    return _tur(s, i) if s[i:i + 1] == "I" else i


def uye_arg(ad):
    """C++ üye fonksiyonunun (this dışındaki) argüman sayısı"""
    m = re.match(r"_ZNK?", ad)
    if not m:
        return 0
    i, n = m.end(), 0
    while i < len(ad) and ad[i] != "E":             # iç içe ad
        k = re.match(r"\d+", ad[i:])
        if k:
            i += len(k.group(0)) + int(k.group(0))
        elif ad[i] in "SIT":
            i = _tur(ad, i)
        elif ad[i] in "CD" and ad[i + 1:i + 2].isdigit():
            i += 2
        else:
            i += 2 if ad[i].islower() else 1
    i += 1
    if "10_M_replace" in ad and "St17integral" in ad:
        return 4
    while i < len(ad) and n < 12:
        if ad[i:] == "v":
            return 0
        j = _tur(ad, i)
        if j <= i:
            break
        i, n = j, n + 1
    return n


def nesne_adres(ad):
    if ad in AKIS:
        return AKIS[ad]
    if ad in VERI_NESNE and VERI_NESNE[ad]:
        return VERI_NESNE[ad]
    if ad.startswith(("_ZTV", "_ZTI", "_ZTS", "_ZSt")) and ad[4:5] in ("N", "S", "4", "3", "5") and ad.startswith(("_ZTV", "_ZSt4c", "_ZSt3c", "_ZSt5w")):
        return 0x71008000 + (hash(ad) & 0x3F) * 64
    return 0


def _pctype():
    """msvcrt'nin karakter özellik tablosu (-1 .. 255)"""
    c = [0]
    for i in range(256):
        h = chr(i) if i < 128 else "\0"
        c.append(0 if i > 127 else (1 | 0x100) * h.isupper() | (2 | 0x100) * h.islower() | 4 * h.isdigit() | 8 * (h in " \t\n\r\v\f") | 0x10 * (32 < i < 127 and not h.isalnum()) | 0x20 * (i < 32 or i == 127) | 0x40 * (h == " ") | 0x80 * (h in "0123456789abcdefABCDEF"))
    return struct.pack("<257H", *c)


PCTYPE, PCTYPE_YER = _pctype(), 0x71007710


def veri_nesneleri(t):
    """Windows programlarının doğrudan okuduğu msvcrt değişkenleri: argc, argv, komut satırı, karakter tablosu"""
    t.uc.mem_write(PCTYPE_YER, PCTYPE)
    komut = b" ".join(t.args) + b"\0"
    y = PCTYPE_YER + 0x210
    if len(komut) < 0x600:
        t.uc.mem_write(y, komut)
        t.koy_say(0x71007628, y)
    t.koy_say(0x71007638, 1, 4)
    t.koy_say(0x71007640, PCTYPE_YER + 2)
    t.koy_say(0x71007618, len(t.args), 4)
    t.koy_say(0x71007620, t.argv)
    t.koy_say(0x71007608, t.envp)
    t.koy_say(0x71007610, t.envp)
    t.koy_say(0x71007650, t.arg_yer[0])


def sade(ad):
    a = ad.split("@")[0]
    a = re.sub(r"^___+(?=\w+_chk$)", "__", a)
    a = re.sub(r"^__isoc(?:99|23)_", "", a)
    m = re.fullmatch(r"__(\w+?)_chk", a)
    return a, (m.group(1) if m else None)


def bul(ad, win, x64):
    global STDCALL
    a, chk = sade(ad)
    n = 0
    if win and ad[:1] == "?" or ad.startswith("_ms_"):
        from . import msvccpp
        return msvccpp.bul(ad, x64)
    if win:
        if not x64:
            if STDCALL is None:
                STDCALL = {}
                for s in pkgutil.get_data(__package__, "stdcall.txt").decode().split("\n"):
                    k, _, x = s.partition(" ")
                    STDCALL.update(dict.fromkeys(x.split(), int(k)))
            n = STDCALL.get(a, 0)
        if not x64 and a.startswith("_ZN"):
            g = cpp(a, False)
            return (lambda t: _uye(t, g)) if g else (lambda t: _uye(t, lambda t: bilinmeyen(t, a))), uye_arg(a)
        if a.startswith("_Z"):
            a = {"_Znwy": "_Znwm", "_Znay": "_Znam", "_ZdlPvy": "_ZdlPvm", "_ZdaPvy": "_ZdaPvm"}.get(a, a)
            return cpp(a, x64), 0
        g = W.get(a) or F.get(a) or F.get(a.lstrip("_")) or (W.get(a[:-1]) if a[-1:] in "AW" else None)
        return g, n
    if chk and chk in CHK:
        g, atla = F.get(chk), CHK[chk]
        return (lambda t: _atlat(t, g, atla)) if g else None, 0
    return F.get(a) or F.get(a.lstrip("_")) if not a.startswith("_Z") else cpp(a, x64), 0


CHK = {"printf": (0,), "fprintf": (1,), "sprintf": (1, 2), "snprintf": (2, 3), "vprintf": (0,), "memcpy": (3,), "strcpy": (2,), "strcat": (2,), "strncpy": (3,), "memset": (3,), "memmove": (3,), "fgets": (1,), "read": (3,), "strncat": (3,), "gets": (1,), "dprintf": (1,), "stpcpy": (2,), "vsnprintf": (2, 3), "vsprintf": (1, 2)}


class _Kay:
    """__printf_chk gibi, araya fazladan parametre eklenmiş çağrılar"""

    def __init__(self, t, atla):
        self.__dict__["t"], self.__dict__["atla"] = t, atla

    def __getattr__(self, a):
        return getattr(self.t, a)

    def __setattr__(self, a, x):
        setattr(self.t, a, x)

    def arg(self, i):
        for k in self.atla:
            if i >= k:
                i += 1
        return self.t.arg(i)


def _atlat(t, g, atla):
    return g(_Kay(t, atla))


def bilinmeyen(t, ad):
    return 0


def s32(x):
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x >> 31 else x


def s64(x):
    x &= (1 << 64) - 1
    return x - (1 << 64) if x >> 63 else x


def yaz(t, b):
    t.yazdir(b)


def _ios(t, a):
    """ostream → ios_base adresi"""
    v = t.say(a)
    d = t.say(v - 3 * t.n, isaret=True) if v else 0
    return a + d if -4096 < d < 4096 else a


def cbicim(t, b, sayi=True):
    """cout << hex << setw(2) << setfill('0'): genişlik ve doldurma harfi"""
    o = _ios(t, t.arg(0))
    n = t.n
    g = t.say(o + 2 * n)
    if 0 < g < 4096:
        t.koy_say(o + 2 * n, 0)
        d = t.bellek(o + (0xE0 if n == 8 else 0x74), 2)
        d = d[:1] if d[1:] == b"\1" else b" "
        sol = t.say(o + 3 * n, 4) & 0xB0 == 0x20
        ic = 0
        if sayi and t.say(o + 3 * n, 4) & 0xB0 == 0x10:                 # internal: işaretten sonra doldur
            ic = 1 if b[:1] in (b"-", b"+") else 2 if b[:2] in (b"0x", b"0X") else 0
        b = b.ljust(g, d) if sol else b[:ic] + b[ic:].rjust(g - ic, d)
    return b


def yaz_sayi(t, x, boy):
    """Tam sayı: hex / oct / dec, showbase, uppercase"""
    f = t.say(_ios(t, t.arg(0)) + 3 * t.n, 4)
    if f & 0x48:
        x &= (1 << 8 * boy) - 1
        b = b"%x" % x if f & 8 else b"%o" % x
        if f & 0x200 and x:
            b = (b"0x" if f & 8 else b"0") + b
        b = b.upper() if f & 0x4000 else b
    else:
        b = (b"+" if f & 0x800 and x >= 0 else b"") + b"%d" % x
    yaz(t, cbicim(t, b))
    return t.arg(0)


def yaz_yazi(t, b):
    yaz(t, cbicim(t, b, False))
    return t.arg(0)


def yaz_kesir(t, x):
    o = _ios(t, t.arg(0))
    f, p = t.say(o + 3 * t.n, 4), t.say(o + t.n)
    p = p if 0 < p < 100 or p == 0 and f & 0x104 else 6
    b = b"%.*f" % (p, x) if f & 4 else b"%.*e" % (p, x) if f & 0x100 else b"%.*g" % (p, x)
    yaz(t, cbicim(t, b))
    return t.arg(0)


def ios_cagir(t):
    """cout << std::hex: programın içindeki std::hex(ios_base&) çağrılır, sonra ostream& döner"""
    a, f, sp = t.arg(0), t.arg(1), t.r("sp")
    if t.x64:
        c = b"\x48\xbc" + struct.pack("<Q", sp) + b"\x48\xb8" + struct.pack("<Q", a) + b"\xc3"
    else:
        c = b"\xbc" + struct.pack("<I", sp) + b"\xb8" + struct.pack("<I", a) + b"\xc3"
    y = t.zincir_son
    t.koy(y, c)
    t.zincir_son += len(c) + 15 & ~15
    t.cagir(f, _ios(t, a), don=y)
    return None


def _cift(t):
    """double parametre"""
    if t.x64:
        from unicorn import x86_const as X
        return struct.unpack("<d", (t.uc.reg_read(X.UC_X86_REG_XMM1 if t.win else X.UC_X86_REG_XMM0) & (1 << 64) - 1).to_bytes(8, "little"))[0]
    return struct.unpack("<d", struct.pack("<II", t.arg(1), t.arg(2)))[0]


# ==================== yazı ve bellek ====================

def _isa(a, b):
    return 0 if a == b else (-1 if a < b else 1)


def _kiyas(t, ad, a, b):
    if len(t.s.kiyas) < 5000:
        t.s.kiyas.append((ad, bytes(a[:4096]), bytes(b[:4096]), t.say(t.r("sp")) - t.kayma))


@f("strlen", "lstrlenA", "strlen_l", "__strlen_sse2")
def _(t):
    return len(t.cyazi(t.arg(0)))


@f("strnlen")
def _(t):
    return min(len(t.cyazi(t.arg(0))), t.arg(1))


@f("wcslen", "lstrlenW")
def _(t):
    return len(t.gyazi(t.arg(0)).decode("utf-8", "replace"))


def _k(ad, kucuk=False, n=False, genis=False):
    def g(t):
        oku = t.gyazi if genis else t.cyazi
        a, b = oku(t.arg(0)), oku(t.arg(1))
        if n:
            x = t.arg(2) & 0xFFFFFFFF
            a, b = a[:x], b[:x]
        _kiyas(t, ad, a, b)
        if kucuk:
            a, b = a.lower(), b.lower()
        return _isa(a, b)
    return g


for _a in ("strcmp", "strcoll", "lstrcmpA", "lstrcmp", "_mbscmp"):
    F[_a] = _k(_a)
for _a in ("strcasecmp", "stricmp", "_stricmp", "strcmpi", "_strcmpi", "lstrcmpiA", "lstrcmpi"):
    F[_a] = _k(_a, True)
F["strncmp"] = _k("strncmp", n=True)
for _a in ("strncasecmp", "strnicmp", "_strnicmp"):
    F[_a] = _k(_a, True, True)
for _a in ("wcscmp", "lstrcmpW"):
    F[_a] = _k(_a, genis=True)
for _a in ("wcscasecmp", "_wcsicmp", "lstrcmpiW", "wcsicmp"):
    F[_a] = _k(_a, True, genis=True)
F["wcsncmp"] = _k("wcsncmp", n=True, genis=True)


@f("memcmp", "bcmp", "timingsafe_bcmp", "CRYPTO_memcmp", "RtlCompareMemory")
def _(t):
    n = min(t.arg(2), 1 << 20)
    a, b = t.bellek(t.arg(0), n), t.bellek(t.arg(1), n)
    _kiyas(t, "memcmp", a, b)
    return _isa(a, b)


@f("memcpy", "memmove", "RtlMoveMemory", "RtlCopyMemory", "__memcpy_sse2", "wmemcpy")
def _(t):
    d, n = t.arg(0), min(t.arg(2), 1 << 24)
    t.koy(d, t.bellek(t.arg(1), n))
    return d


@f("mempcpy")
def _(t):
    d, n = t.arg(0), min(t.arg(2), 1 << 24)
    t.koy(d, t.bellek(t.arg(1), n))
    return d + n


@f("memset", "RtlFillMemory")
def _(t):
    d = t.arg(0)
    t.koy(d, bytes([t.arg(1) & 255]) * min(t.arg(2), 1 << 24))
    return d


@f("bzero", "RtlZeroMemory", "explicit_bzero", "RtlSecureZeroMemory")
def _(t):
    t.koy(t.arg(0), b"\0" * min(t.arg(1), 1 << 24))
    return t.arg(0)


@f("bcopy")
def _(t):
    t.koy(t.arg(1), t.bellek(t.arg(0), min(t.arg(2), 1 << 24)))


@f("strcpy", "lstrcpyA", "lstrcpy", "_mbscpy")
def _(t):
    d = t.arg(0)
    t.koy(d, t.cyazi(t.arg(1)) + b"\0")
    return d


@f("strcpy_s")
def _(t):
    t.koy(t.arg(0), t.cyazi(t.arg(2)) + b"\0")
    return 0


@f("strcat_s")
def _(t):
    d = t.arg(0)
    t.koy(d + len(t.cyazi(d)), t.cyazi(t.arg(2)) + b"\0")
    return 0


@f("memcpy_s", "memmove_s")
def _(t):
    t.koy(t.arg(0), t.bellek(t.arg(2), min(t.arg(3), 1 << 24)))
    return 0


@f("stpcpy")
def _(t):
    d, s = t.arg(0), t.cyazi(t.arg(1))
    t.koy(d, s + b"\0")
    return d + len(s)


@f("strncpy", "lstrcpynA")
def _(t):
    d, n = t.arg(0), min(t.arg(2), 1 << 20)
    t.koy(d, t.cyazi(t.arg(1))[:n].ljust(n, b"\0"))
    return d


@f("strlcpy")
def _(t):
    s, n = t.cyazi(t.arg(1)), t.arg(2)
    if n:
        t.koy(t.arg(0), s[:n - 1] + b"\0")
    return len(s)


@f("strcat", "lstrcatA", "lstrcat", "_mbscat")
def _(t):
    d = t.arg(0)
    t.koy(d + len(t.cyazi(d)), t.cyazi(t.arg(1)) + b"\0")
    return d


@f("strncat")
def _(t):
    d = t.arg(0)
    t.koy(d + len(t.cyazi(d)), t.cyazi(t.arg(1))[:t.arg(2)] + b"\0")
    return d


@f("strdup", "_strdup", "__strdup")
def _(t):
    s = t.cyazi(t.arg(0))
    a = t.ayir(len(s) + 1)
    t.koy(a, s + b"\0")
    return a


@f("strndup")
def _(t):
    s = t.cyazi(t.arg(0))[:t.arg(1)]
    a = t.ayir(len(s) + 1)
    t.koy(a, s + b"\0")
    return a


@f("strchr", "index")
def _(t):
    s, c = t.cyazi(t.arg(0)), t.arg(1) & 255
    k = (s + b"\0").find(bytes([c]))
    return t.arg(0) + k if k >= 0 else 0


@f("strrchr", "rindex")
def _(t):
    k = (t.cyazi(t.arg(0)) + b"\0").rfind(bytes([t.arg(1) & 255]))
    return t.arg(0) + k if k >= 0 else 0


@f("strstr")
def _(t):
    a, b = t.cyazi(t.arg(0)), t.cyazi(t.arg(1))
    _kiyas(t, "strstr", a, b)
    k = a.find(b)
    return t.arg(0) + k if k >= 0 else 0


@f("strcasestr", "StrStrIA")
def _(t):
    a, b = t.cyazi(t.arg(0)), t.cyazi(t.arg(1))
    _kiyas(t, "strstr", a, b)
    k = a.lower().find(b.lower())
    return t.arg(0) + k if k >= 0 else 0


@f("memchr")
def _(t):
    k = t.bellek(t.arg(0), min(t.arg(2), 1 << 20)).find(bytes([t.arg(1) & 255]))
    return t.arg(0) + k if k >= 0 else 0


@f("strspn")
def _(t):
    s, k = t.cyazi(t.arg(0)), t.cyazi(t.arg(1))
    return next((i for i, c in enumerate(s) if c not in k), len(s))


@f("strcspn")
def _(t):
    s, k = t.cyazi(t.arg(0)), t.cyazi(t.arg(1))
    return next((i for i, c in enumerate(s) if c in k), len(s))


@f("strpbrk")
def _(t):
    s, k = t.cyazi(t.arg(0)), t.cyazi(t.arg(1))
    i = next((i for i, c in enumerate(s) if c in k), -1)
    return t.arg(0) + i if i >= 0 else 0


@f("strtok", "strtok_r", "strtok_s")
def _(t):
    p = t.arg(0) or t.kutu.get("strtok", 0)
    k = t.cyazi(t.arg(1))
    if not p:
        return 0
    s = t.cyazi(p)
    i = next((i for i, c in enumerate(s) if c not in k), len(s))
    if i == len(s):
        t.kutu["strtok"] = 0
        return 0
    e = next((j for j in range(i, len(s)) if s[j] in k), len(s))
    if e < len(s):
        t.koy(p + e, b"\0")
        t.kutu["strtok"] = p + e + 1
    else:
        t.kutu["strtok"] = 0
    return p + i


@f("strrev", "_strrev")
def _(t):
    t.koy(t.arg(0), t.cyazi(t.arg(0))[::-1])
    return t.arg(0)


@f("strupr", "_strupr")
def _(t):
    t.koy(t.arg(0), t.cyazi(t.arg(0)).upper())
    return t.arg(0)


@f("strlwr", "_strlwr")
def _(t):
    t.koy(t.arg(0), t.cyazi(t.arg(0)).lower())
    return t.arg(0)


# ==================== karakter ====================

for _a, _g in (("isalpha", bytes.isalpha), ("isdigit", bytes.isdigit), ("isalnum", bytes.isalnum), ("isspace", bytes.isspace), ("isupper", bytes.isupper), ("islower", bytes.islower)):
    F[_a] = lambda t, g=_g: int(t.arg(0) & 0xFFFFFFFF < 256 and g(bytes([t.arg(0) & 255])))
F["isxdigit"] = lambda t: int(chr(t.arg(0) & 255) in "0123456789abcdefABCDEF")
F["isprint"] = lambda t: int(32 <= t.arg(0) & 0xFFFFFFFF < 127)
F["isgraph"] = lambda t: int(32 < t.arg(0) & 0xFFFFFFFF < 127)
F["ispunct"] = lambda t: int(32 < t.arg(0) & 0xFFFFFFFF < 127 and not chr(t.arg(0) & 255).isalnum())
F["iscntrl"] = lambda t: int(t.arg(0) & 0xFFFFFFFF < 32 or t.arg(0) & 0xFFFFFFFF == 127)
F["toupper"] = lambda t: t.arg(0) - 32 if 97 <= t.arg(0) & 0xFFFFFFFF <= 122 else t.arg(0)
F["tolower"] = lambda t: t.arg(0) + 32 if 65 <= t.arg(0) & 0xFFFFFFFF <= 90 else t.arg(0)


def _ctype(ad):
    def g(t):
        """__ctype_b_loc: her karakterin özellik bitleri tablosu"""
        if ad not in t.kutu:
            if ad == "b":
                b = b""
                for c in range(-128, 256):
                    h = chr(c) if c >= 0 else "\0"
                    x = 0
                    if 0 <= c < 128:
                        x |= 1 if h.isupper() else 0
                        x |= 2 if h.islower() else 0
                        x |= 4 if h.isalpha() else 0
                        x |= 8 if h.isdigit() else 0
                        x |= 16 if h in "0123456789abcdefABCDEF" else 0
                        x |= 32 if h in " \t\n\r\v\f" else 0
                        x |= 64 if 32 <= c < 127 else 0
                        x |= 128 if 32 < c < 127 else 0
                        x |= 256 if h in " \t" else 0
                        x |= 512 if c < 32 or c == 127 else 0
                        x |= 1024 if 32 < c < 127 and not h.isalnum() else 0
                        x |= 2048 if h.isalnum() else 0
                        x = (x << 8 | x >> 8) & 0xFFFF
                    b += struct.pack("<H", x)
                n = 2
            else:
                b = b"".join(struct.pack("<i", (ord(chr(c).upper()) if ad == "u" else ord(chr(c).lower())) if 0 <= c < 128 else c) for c in range(-128, 256))
                n = 4
            a = t.ayir(len(b))
            t.koy(a, b)
            p = t.ayir(16)
            t.koy_say(p, a + 128 * n)
            t.kutu[ad] = p
        return t.kutu[ad]
    return g


F["__ctype_b_loc"], F["__ctype_toupper_loc"], F["__ctype_tolower_loc"] = _ctype("b"), _ctype("u"), _ctype("l")


# ==================== bellek ayırma ====================

F["malloc"] = F["_Znwm"] = F["_Znam"] = F["_Znwj"] = F["_Znaj"] = F["valloc"] = lambda t: t.ayir(t.arg(0))
F["calloc"] = lambda t: t.ayir(t.arg(0) * t.arg(1))
F["aligned_alloc"] = F["memalign"] = lambda t: t.ayir(t.arg(1) + 64) + 63 & ~63
F["free"] = F["cfree"] = lambda t: 0


@f("realloc")
def _(t):
    p, n = t.arg(0), t.arg(1)
    a = t.ayir(n)
    if p and a:
        t.koy(a, t.bellek(p, min(n, t.say(p - 8, 8) or n)))
    return a


@f("mmap", "mmap64")
def _(t):
    return t.ayir(t.arg(1) + 0x1000) + 0xFFF & ~0xFFF


# ==================== çıktı ====================

def bicimle(t, fm, i, va=0, genis=False):
    """printf biçimi. i: ilk değişken argümanın numarası, va: va_list adresi"""
    c, k = bytearray(), 0
    xm = 0
    ka = [i, va]

    def al(ondalik=False):
        nonlocal xm
        if va:
            if t.x64 and not t.win:
                gp, fp, ust, reg = t.say(va, 4), t.say(va + 4, 4), t.say(va + 8), t.say(va + 16)
                if ondalik and fp < 176:
                    t.koy_say(va + 4, fp + 16, 4)
                    return t.say(reg + fp, 8)
                if not ondalik and gp < 48:
                    t.koy_say(va, gp + 8, 4)
                    return t.say(reg + gp, 8)
                t.koy_say(va + 8, ust + 8)
                return t.say(ust, 8)
            x = t.say(ka[1], 8 if ondalik else t.n)
            ka[1] += 8 if ondalik else t.n
            return x
        if ondalik:
            if t.x64:
                from unicorn import x86_const as X
                x = t.uc.reg_read(X.UC_X86_REG_XMM0 + (xm if not t.win else ka[0]))
                xm += 1
                if t.win:
                    ka[0] += 1
                return x & (1 << 64) - 1
            x = t.arg(ka[0]) | t.arg(ka[0] + 1) << 32
            ka[0] += 2
            return x
        x = t.arg(ka[0])
        ka[0] += 1
        return x
    for m in re.finditer(rb"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+)?)?(hh|h|ll|l|I64|I32|j|z|t|L|q)?([diouxXcsSpnfFeEgGaA%])|[^%]+|%", fm):
        if m.group(5) is None:
            c += m.group(0)
            continue
        b, g, nk, uz, h = m.group(1).decode(), m.group(2), m.group(3), (m.group(4) or b"").decode(), m.group(5).decode()
        nok = b"." in m.group(0)
        if h == "%":
            c += b"%"
            continue
        if g == b"*":
            g = s32(al())
            if g < 0:
                b, g = b + "-", -g
        else:
            g = int(g or 0)
        nk = s32(al()) if nk == b"*" else int(nk or 0) if nok else None
        g = min(g, 100_000)
        if h in "di" or h in "ouxX":
            x = al()
            if uz in ("ll", "I64", "j", "q") and not t.x64:
                x = x & 0xFFFFFFFF | al() << 32
            bt = 64 if uz in ("ll", "I64", "j", "q") or uz in ("l", "z", "t") and t.x64 and not (t.win and uz == "l") else 16 if uz == "h" else 8 if uz == "hh" else 32
            x &= (1 << bt) - 1
            if h in "di":
                x -= 1 << bt if x >> bt - 1 else 0
                y = str(abs(x))
                on = "-" if x < 0 else "+" if "+" in b else " " if " " in b else ""
            else:
                y = {"o": "%o", "u": "%d", "x": "%x", "X": "%X"}[h] % x
                on = "0x" if "#" in b and h == "x" and x else "0X" if "#" in b and h == "X" and x else ""
            if nk is not None:
                y = y.zfill(nk)
            elif "0" in b and "-" not in b:
                y = y.zfill(g - len(on))
            y = (on + y).encode()
        elif h == "c":
            y = bytes([al() & 255])
        elif h in "sS":
            p = al()
            y = (t.gyazi(p) if uz == "l" or h == "S" or genis and uz != "h" else t.cyazi(p)) if p else b"(null)"
            y = y[:nk] if nk is not None else y
        elif h == "p":
            y = (b"0x%x" % al()) if not t.win else b"%0*X" % (t.n * 2, al())
        elif h == "n":
            t.koy_say(al(), len(c), 4)
            y = b""
        else:
            x = struct.unpack("<d", struct.pack("<Q", al(True)))[0]
            try:
                y = (f"%{b}{'.' + str(nk) if nk is not None else ''}{h if h in 'fFeEgG' else 'f'}" % x).encode()
            except (ValueError, OverflowError):
                y = b"nan"
        c += y.ljust(g) if "-" in b else y.rjust(g)
        if len(c) > 1_000_000:
            break
    return bytes(c)


@f("printf", "wprintf", "_printf", "printf_s", "cprintf", "_cprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(0)), 1)
    yaz(t, y)
    return len(y)


F["wprintf"] = lambda t: yaz(t, bicimle(t, t.gyazi(t.arg(0)), 1, genis=True))


@f("vprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(0)), 0, t.arg(1))
    yaz(t, y)
    return len(y)


def _dosyaya(t, d, y):
    """fprintf, fputs: ekrana mı dosyaya mı?"""
    if d in CIKIS or t.win and IOB < d < IOB + 0x100 or d not in t.kutu.get("acilan", ()):
        yaz(t, y)
    else:
        t.s.yazi.append(y)
        t.kutu.setdefault("dosya", {}).setdefault(d, bytearray()).extend(y)


@f("fprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(1)), 2)
    _dosyaya(t, t.arg(0), y)
    return len(y)


@f("vfprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(1)), 0, t.arg(2))
    _dosyaya(t, t.arg(0), y)
    return len(y)


@f("dprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(1)), 2)
    yaz(t, y)
    return len(y)


@f("sprintf", "wsprintfA", "sprintf_s_")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(1)), 2)
    t.koy(t.arg(0), y + b"\0")
    return len(y)


@f("snprintf", "_snprintf")
def _(t):
    y, n = bicimle(t, t.cyazi(t.arg(2)), 3), t.arg(1)
    if n:
        t.koy(t.arg(0), y[:n - 1] + b"\0")
    return len(y)


F["sprintf_s"] = F["snprintf"]


@f("vsprintf")
def _(t):
    y = bicimle(t, t.cyazi(t.arg(1)), 0, t.arg(2))
    t.koy(t.arg(0), y + b"\0")
    return len(y)


@f("vsnprintf", "_vsnprintf")
def _(t):
    y, n = bicimle(t, t.cyazi(t.arg(2)), 0, t.arg(3)), t.arg(1)
    if n:
        t.koy(t.arg(0), y[:n - 1] + b"\0")
    return len(y)


def _ucrt(oku):
    """ucrt: __stdio_common_v?printf(secenek 64 bit, dosya/hedef, ..., biçim, yerel, va)"""
    def g(t):
        k = 0 if t.x64 else 1                       # 64 bitlik seçenek 32 bitte iki kutu kaplar
        a = lambda i: t.arg(i + k)
        return oku(t, a)
    return g


def _uc1(t, a):
    y = bicimle(t, t.cyazi(a(2)), 0, a(4))
    _dosyaya(t, a(1), y)
    return len(y)


def _uc2(t, a):
    y, n = bicimle(t, t.cyazi(a(3)), 0, a(5)), a(2)
    if a(1) and n:
        t.koy(a(1), y[:min(n, 1 << 20) - 1] + b"\0")
    return len(y)


def _uc3(t, a):
    return tara(t, t.cyazi(a(2)), 0, None, a(4))


def _uc4(t, a):
    return tara(t, t.cyazi(a(3)), 0, t.cyazi(a(1)), a(5))


F["__stdio_common_vfprintf"] = F["__stdio_common_vfprintf_s"] = _ucrt(_uc1)
F["__stdio_common_vsprintf"] = F["__stdio_common_vsprintf_s"] = F["__stdio_common_vsnprintf_s"] = _ucrt(_uc2)
F["__stdio_common_vfscanf"] = _ucrt(_uc3)
F["__stdio_common_vsscanf"] = _ucrt(_uc4)


@f("puts")
def _(t):
    yaz(t, t.cyazi(t.arg(0)) + b"\n")
    return 1


@f("_putws")
def _(t):
    yaz(t, t.gyazi(t.arg(0)) + b"\n")
    return 1


@f("fputs", "fputs_unlocked")
def _(t):
    _dosyaya(t, t.arg(1), t.cyazi(t.arg(0)))
    return 1


@f("putchar", "putchar_unlocked", "putc", "_IO_putc", "putc_unlocked", "fputc_unlocked", "_putch", "putch", "putwchar")
def _(t):
    yaz(t, bytes([t.arg(0) & 255]))
    return t.arg(0) & 255


@f("fputc", "putc", "_IO_putc", "fputc_unlocked")
def _(t):
    _dosyaya(t, t.arg(1), bytes([t.arg(0) & 255]))
    return t.arg(0) & 255


@f("fwrite", "fwrite_unlocked")
def _(t):
    n = t.arg(1) * t.arg(2)
    _dosyaya(t, t.arg(3), t.bellek(t.arg(0), min(n, 1 << 20)))
    return t.arg(2)


@f("write", "_write")
def _(t):
    v = t.bellek(t.arg(1), min(t.arg(2), 1 << 20))
    if t.arg(0) in (1, 2):
        yaz(t, v)
    else:
        t.s.yazi.append(v)
    return len(v)


@f("send", "sendto")
def _(t):
    t.s.olay.append(("ağa gönderilen", t.bellek(t.arg(1), min(t.arg(2), 4096)).decode("latin-1")))
    return t.arg(2)


@f("perror")
def _(t):
    yaz(t, t.cyazi(t.arg(0)) + b"\n")


# ==================== girdi ====================

def satir(t):
    c = b""
    while not c.endswith(b"\n"):
        d = t.oku_girdi(65536)
        if not d:
            break
        c += d
    return c


def tara(t, fm, i, kaynak=None, va=0, dosya=None):
    """scanf ailesi"""
    say, ka = 0, [i, va]

    def al():
        if va:
            if t.x64 and not t.win:
                gp, ust, reg = t.say(va, 4), t.say(va + 8), t.say(va + 16)
                if gp < 48:
                    t.koy_say(va, gp + 8, 4)
                    return t.say(reg + gp, 8)
                t.koy_say(va + 8, ust + 8)
                return t.say(ust, 8)
            x = t.say(ka[1])
            ka[1] += t.n
            return x
        x = t.arg(ka[0])
        ka[0] += 1
        return x
    if kaynak is None:
        v = t.kutu.pop("artik", b"")
        doldur = lambda: satir(t)
    else:
        v, doldur = kaynak, lambda: b""
    v = bytearray(v)
    bitti = False
    for m in re.finditer(rb"\s+|%(\*)?(\d+)?(hh|h|ll|l|I64|j|z|L)?(\[\^?\]?[^\]]*\]|[diouxXcsSpnfFeEgGaA%])|[^%\s]", fm):
        q = m.group(4)
        if q is None:
            if m.group(0).isspace():
                while v[:1].isspace():
                    del v[:1]
            else:
                while not v and (d := doldur()):
                    v += d
                if v[:1] == m.group(0):
                    del v[:1]
                else:
                    break
            continue
        en, h = int(m.group(2) or 1 << 20), q[:1].decode()
        if h not in "c[n":
            for _ in range(20):
                while v[:1].isspace():
                    del v[:1]
                if v:
                    break
                d = doldur()
                if not d:
                    break
                v += d
        elif not v:
            v += doldur()
        if not v and h != "n":
            bitti = say == 0
            break
        x = None
        if h in "sS":
            k = re.match(rb"\S+", v)
            x = k.group(0)[:en]
            s = x + b"\0"
        elif h == "[":
            k = re.match(b"(?s)" + _sinif(q) + b"+", v)
            if not k:
                break
            x = k.group(0)[:en]
            s = x + b"\0"
        elif h == "c":
            x = s = bytes(v[:int(m.group(2) or 1)])
        elif h in "diuoxXp":
            k = re.match({"o": rb"[+-]?[0-7]+", "x": rb"[+-]?(?:0[xX])?[0-9a-fA-F]+", "X": rb"[+-]?(?:0[xX])?[0-9a-fA-F]+", "p": rb"(?:0[xX])?[0-9a-fA-F]+", "i": rb"[+-]?(?:0[xX][0-9a-fA-F]+|\d+)"}.get(h, rb"[+-]?\d+"), bytes(v[:en]))
            if not k:
                break
            x = k.group(0)
            y = int(x, 8 if h == "o" else 16 if h in "xXp" else 0 if h == "i" and not re.match(rb"[+-]?0\d", x) else 10)
            uz = (m.group(3) or b"").decode()
            n = 8 if uz in ("ll", "I64", "j") or uz in ("l", "z") and t.x64 and not t.win or h == "p" and t.x64 else 2 if uz == "h" else 1 if uz == "hh" else 4
            s = (y & (1 << 8 * n) - 1).to_bytes(n, "little")
        elif h in "fFeEgGaA":
            k = re.match(rb"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?", v)
            if not k:
                break
            x = k.group(0)
            s = struct.pack("<d", float(x)) if m.group(3) in (b"l", b"L") else struct.pack("<f", float(x))
        else:
            continue
        del v[:len(x)]
        if not m.group(1):
            p = al()
            if t.win and h in "s[c" and kaynak is None and va and False:
                al()
            t.koy(p, s)
            say += 1
    if kaynak is None:
        t.kutu["artik"] = bytes(v)
    return -1 if bitti else say


def _sinif(q):
    ic = q[1:-1]
    ters = ic[:1] == b"^"
    ic = ic[1:] if ters else ic
    return b"[" + (b"^" if ters else b"") + re.sub(rb"([\\\[\]^])", rb"\\\1", ic) + b"]"


F["scanf"] = lambda t: tara(t, t.cyazi(t.arg(0)), 1)
F["scanf_s"] = lambda t: tara(t, re.sub(rb"%(\d*)(s|c|\[)", rb"%\1\2", t.cyazi(t.arg(0))), 1)
F["fscanf"] = lambda t: tara(t, t.cyazi(t.arg(1)), 2)
F["sscanf"] = lambda t: tara(t, t.cyazi(t.arg(1)), 2, t.cyazi(t.arg(0)))
F["vscanf"] = lambda t: tara(t, t.cyazi(t.arg(0)), 0, None, t.arg(1))


def _satir_al(t, n):
    """fgets: tampondaki artık + yeni satır"""
    v = t.kutu.pop("artik", b"") or satir(t)
    k = v.find(b"\n") + 1 or len(v)
    k = min(k, n)
    if v[k:]:
        t.kutu["artik"] = v[k:]
    return v[:k]


@f("fgets", "fgets_unlocked")
def _(t):
    d = t.kutu.get("acik", {}).get(t.arg(2))
    if d is not None:
        k = d[1]
        e = (d[0].find(b"\n", k) + 1 or len(d[0]))
        v = d[0][k:min(e, k + (t.arg(1) & 0xFFFFFFFF) - 1)]
        d[1] += len(v)
        if not v:
            return 0
    else:
        v = _satir_al(t, max(1, (t.arg(1) & 0xFFFFFFFF) - 1))
    t.koy(t.arg(0), v + b"\0")
    return t.arg(0)


@f("gets", "gets_s", "_IO_gets", "_getws")
def _(t):
    t.koy(t.arg(0), _satir_al(t, 1 << 16).rstrip(b"\n") + b"\0")
    return t.arg(0)


@f("getline", "__getdelim", "getdelim")
def _(t):
    v = _satir_al(t, 1 << 16)
    a = t.ayir(max(120, len(v) + 1))
    t.koy(a, v + b"\0")
    t.koy_say(t.arg(0), a)
    t.koy_say(t.arg(1), max(120, len(v) + 1))
    return len(v)


@f("getchar", "getchar_unlocked", "fgetc", "getc", "_IO_getc", "_getch", "getch", "_getche", "getche", "getwchar")
def _(t):
    d = t.kutu.get("acik", {}).get(t.arg(0)) if t.kutu.get("acik") else None
    if d is not None:
        d[1] += 1
        return d[0][d[1] - 1] if d[1] <= len(d[0]) else -1
    v = _satir_al(t, 1)
    return v[0] if v else -1


@f("ungetc")
def _(t):
    t.kutu["artik"] = bytes([t.arg(0) & 255]) + t.kutu.get("artik", b"")
    return t.arg(0)


SANS = b"".join(bytes(((i * 197 + 89) ^ (i >> 3) * 31) & 255 for i in range(b, b + 256)) for b in range(0, 65536, 256))


@f("getrandom")
def _(t):
    t.koy(t.arg(0), SANS[:min(t.arg(1), 65536)])
    return min(t.arg(1), 65536)


@f("getentropy")
def _(t):
    t.koy(t.arg(0), SANS[:min(t.arg(1), 256)])
    return 0


@f("dlsym")
def _(t):
    ad = t.cyazi(t.arg(1), 200).decode("latin-1")
    return t.sahte(ad) if F.get(ad) else 0


@f("read", "_read", "recv")
def _(t):
    q = t.kutu.get("acik", {}).get(t.arg(0) & 0xFFFFFFFF)
    if q:
        v = q[0][q[1]:q[1] + t.arg(2)]
        q[1] += len(v)
        t.koy(t.arg(1), v)
        return len(v)
    v = t.kutu.pop("artik", b"") or t.oku_girdi(min(t.arg(2), 65536))
    n = t.arg(2)
    if v[n:]:
        t.kutu["artik"] = v[n:]
    t.koy(t.arg(1), v[:n])
    return len(v[:n])


@f("fread", "fread_unlocked")
def _(t):
    n = min(t.arg(1) * t.arg(2), 1 << 20)
    d = t.kutu.get("acik", {}).get(t.arg(3))
    if d is not None:
        v = d[0][d[1]:d[1] + n]
        d[1] += len(v)
    else:
        v = _satir_al(t, n)
    t.koy(t.arg(0), v)
    return len(v) // max(1, t.arg(1))


PROC = [(r"/status$", b"Name:\tchallenge\nUmask:\t0022\nState:\tR (running)\nTgid:\t1000\nPid:\t1000\nPPid:\t999\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n"),
        (r"/maps$", b"555555554000-555555555000 r--p 00000000 08:01 131 /home/kali/challenge\n7ffff7dc0000-7ffff7de8000 r--p 00000000 08:01 132 /usr/lib/x86_64-linux-gnu/libc.so.6\n"),
        (r"/(?:cmdline|comm)$", b"bash\n"), (r"/cpuinfo$", b"processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7\n"),
        (r"/proc/version$", b"Linux version 6.1.0-kali\n"), (r"product_name$|sys_vendor$", b"Dell Inc.\n"), (r"passwd$", b"root:x:0:0:root:/root:/bin/bash\nkali:x:1000:1000::/home/kali:/bin/bash\n")]


@f("fopen", "fopen64", "_wfopen", "freopen", "open", "open64", "_open", "openat")
def _(t):
    ad = (t.cyazi(t.arg(0)) or t.cyazi(t.arg(1))).decode("utf-8", "replace")
    t.s.olay.append(("dosya açma", ad + "  (" + t.cyazi(t.arg(1), 8).decode("latin-1") + ")"))
    d = getattr(t, "dosyalar", {}).get(os.path.basename(ad))
    if d is None and not t.win and ad.startswith(("/proc/", "/etc/", "/sys/")):       # hata ayıklayıcı ve sanal makine kontrolleri: temiz bir sistem
        d = next((v for k_, v in PROC if re.search(k_, ad)), None)
    if d is None and ad in ("/dev/urandom", "/dev/random"):
        d = SANS
    kip = t.cyazi(t.arg(1), 8)
    if d is SANS:                                       # rastgele sayı: her yürütmede aynı olsun, girdiyi yemesin
        a = t.ayir(256)
        t.kutu.setdefault("acilan", set()).add(a)
        t.kutu.setdefault("acik", {})[a] = [d, 0]
        return a
    if d is None and b"r" in kip and "flag" not in ad.lower():
        return 0
    a = t.ayir(256)
    t.kutu.setdefault("acilan", set()).add(a)
    if b"r" in kip:
        t.kutu.setdefault("acik", {})[a] = [d if d is not None else b"flag.txt iceriginiz burada olur\n", 0]
    return a


F["fclose"] = F["close"] = F["_close"] = F["fflush"] = F["setvbuf"] = F["setbuf"] = F["setlinebuf"] = F["alarm"] = lambda t: 0


@f("feof")
def _(t):
    d = t.kutu.get("acik", {}).get(t.arg(0))
    return int(d is not None and d[1] >= len(d[0]))


@f("fseek", "fseeko", "rewind")
def _(t):
    d = t.kutu.get("acik", {}).get(t.arg(0))
    if d is not None:
        d[1] = [s32(t.arg(1)), d[1] + s32(t.arg(1)), len(d[0]) + s32(t.arg(1))][t.arg(2) % 3] if t.arg(2) < 3 else 0
    return 0


@f("ftell", "ftello")
def _(t):
    d = t.kutu.get("acik", {}).get(t.arg(0))
    return d[1] if d is not None else 0


# ==================== sayı ====================

def _tamsayi(s, taban=10):
    s = s.strip()
    m = re.match(rb"[+-]?(?:0[xX][0-9a-fA-F]+|[0-9a-zA-Z]+)", s)
    if not m:
        return 0, 0
    y = m.group(0)
    isaret = -1 if y[:1] == b"-" else 1
    y = y.lstrip(b"+-").lower()
    if taban == 0:
        taban = 16 if y[:2] == b"0x" else 8 if y[:1] == b"0" and len(y) > 1 else 10
    if taban == 16 and y[:2] == b"0x":
        y = y[2:]
    k, x = 0, 0
    for c in y:
        d = int(chr(c), 36)
        if d >= taban:
            break
        x, k = x * taban + d, k + 1
    return isaret * x, k + (m.group(0)[:1] in (b"+", b"-")) + (2 if taban == 16 and s.lstrip(b"+-")[:2].lower() == b"0x" else 0)


F["atoi"] = F["atol"] = F["atoll"] = F["_atoi64"] = lambda t: _tamsayi(t.cyazi(t.arg(0)))[0]


@f("strtol", "strtoul", "strtoll", "strtoull", "__strtol_internal", "strtoimax")
def _(t):
    s = t.cyazi(t.arg(0))
    x, k = _tamsayi(s, t.arg(2) & 0xFF)
    if t.arg(1):
        t.koy_say(t.arg(1), t.arg(0) + (len(s) - len(s.lstrip()) + k if k else 0))
    return x


@f("itoa", "_itoa", "_ltoa", "_i64toa")
def _(t):
    x, b = s32(t.arg(0)), t.arg(2)
    y = "-" if x < 0 and b == 10 else ""
    x = abs(x) if b == 10 else x & 0xFFFFFFFF
    d = ""
    while x or not d:
        d = "0123456789abcdefghijklmnopqrstuvwxyz"[x % b] + d
        x //= b
    t.koy(t.arg(1), (y + d).encode() + b"\0")
    return t.arg(1)


F["abs"] = F["labs"] = lambda t: abs(s32(t.arg(0)) if not t.x64 else s32(t.arg(0)))


def _xmm(t, i=0):
    from unicorn import x86_const as X
    if t.x64:
        return struct.unpack("<d", struct.pack("<Q", t.uc.reg_read(X.UC_X86_REG_XMM0 + i) & (1 << 64) - 1))[0]
    return struct.unpack("<d", t.bellek(t.r("sp") + 4 + 8 * i, 8))[0]


def _don(t, x):
    from unicorn import x86_const as X
    if t.x64:
        t.uc.reg_write(X.UC_X86_REG_XMM0, struct.unpack("<Q", struct.pack("<d", x))[0])


for _a, _g in (("sqrt", math.sqrt), ("sin", math.sin), ("cos", math.cos), ("tan", math.tan), ("floor", math.floor), ("ceil", math.ceil), ("fabs", abs), ("log", math.log), ("exp", math.exp), ("log10", math.log10), ("log2", math.log2), ("round", round)):
    F[_a] = lambda t, g=_g: _don(t, float(g(_xmm(t))))
F["pow"] = lambda t: _don(t, float(math.pow(_xmm(t), _xmm(t, 1))))
F["fmod"] = lambda t: _don(t, math.fmod(_xmm(t), _xmm(t, 1)))
F["atof"] = lambda t: _don(t, float((re.match(rb"\s*[+-]?\d*\.?\d+", t.cyazi(t.arg(0))) or [b"0"])[0]))


# ==================== rastgele, zaman ====================

def _srand(t, x):
    x &= 0xFFFFFFFF
    if t.win:
        t.kutu["rand"] = x
        return
    r = [x or 1]
    for i in range(1, 31):
        y = s32(r[-1])
        hi, lo = int(y / 127773), y - int(y / 127773) * 127773
        y = 16807 * lo - 2836 * hi
        r.append(y + 2147483647 if y < 0 else y)
    r += r[:3]
    for i in range(34, 344):
        r.append(r[i - 31] + r[i - 3] & 0xFFFFFFFF)
    t.kutu["rand"] = r


@f("srand", "srandom")
def _(t):
    _srand(t, t.arg(0))
    return 0


@f("rand", "random")
def _(t):
    if getattr(t, "rand_sabit", None) is not None:
        t.kutu.setdefault("rand", 0)
        return t.rand_sabit
    if "rand" not in t.kutu:
        _srand(t, 1)
    r = t.kutu["rand"]
    if t.win:
        r = r * 214013 + 2531011 & 0xFFFFFFFF
        t.kutu["rand"] = r
        return r >> 16 & 0x7FFF
    r.append(r[-31] + r[-3] & 0xFFFFFFFF)
    if len(r) > 5000:
        del r[:4000]
    return r[-1] >> 1


@f("rand_r")
def _(t):
    x = t.say(t.arg(0), 4) * 1103515245 + 12345 & 0xFFFFFFFF
    t.koy_say(t.arg(0), x, 4)
    return x >> 16 & 0x7FFF


@f("clock_gettime", "gettimeofday", "timespec_get")
def _(t):
    p = t.arg(0) if t.s.cagri and t.s.cagri[-1][0] in ("gettimeofday", "timespec_get") else t.arg(1)
    if p > 0x1000:
        t.koy_say(p, (getattr(t, "saat", None) or 1_700_000_000) if t.arg(0) == 0 or p == t.arg(0) else 5000)
        t.koy_say(p + t.n, 1000 + t.cagri_say)
    return 0


@f("time", "_time64", "_time32")
def _(t):
    x = getattr(t, "saat", None) or int(time.time())
    t.s.olay.append(("saate bakıyor", "time()"))
    if t.arg(0):
        t.koy_say(t.arg(0), x)
    return x


F["clock"] = F["GetTickCount"] = lambda t: 1000 + t.cagri_say
F["sleep"] = F["usleep"] = F["nanosleep"] = F["_sleep"] = lambda t: t.s.olay.append(("bekleme", f"sleep({t.arg(0)})")) and 0 or 0
F["getpid"] = F["getppid"] = lambda t: 1000
F["getuid"] = F["geteuid"] = F["getgid"] = F["getegid"] = lambda t: 0


@f("localtime", "gmtime", "localtime_r", "_localtime64", "localtime64")
def _(t):
    x = time.gmtime(t.say(t.arg(0), 4) or time.time())
    a = t.ayir(64)
    t.koy(a, struct.pack("<9i", x.tm_sec, x.tm_min, x.tm_hour, x.tm_mday, x.tm_mon - 1, x.tm_year - 1900, (x.tm_wday + 1) % 7, x.tm_yday - 1, 0))
    return a


# ==================== sistem ====================

@f("__libc_start_main", "__libc_start_call_main", "__uClibc_main")
def _(t):
    main = t.arg(0)
    t.ana = main - t.kayma
    kur = [a + t.kayma for a in getattr(t.k, "kur", []) if a and a + t.kayma != t.arg(3)]
    t.kutu["ana"] = main
    from .taklit import SON
    kur = [a for a in kur if t.k.bolumde(a - t.kayma)][:50]
    if kur:                                         # önce kurucu fonksiyonlar (constructor), sonra main
        a = t.zincir_son
        c = b""
        if t.x64:
            for x in kur:
                c += b"\x48\x83\xec\x28\x48\xb8" + struct.pack("<Q", x) + b"\xff\xd0\x48\x83\xc4\x28"
            c += b"\xbf" + struct.pack("<I", len(t.args)) + b"\x48\xbe" + struct.pack("<Q", t.argv) + b"\x48\xba" + struct.pack("<Q", t.envp) + b"\x48\xb8" + struct.pack("<Q", main) + b"\xff\xe0"
        else:
            for x in kur:
                c += b"\xb8" + struct.pack("<I", x) + b"\xff\xd0"
            c += b"\xb8" + struct.pack("<I", main) + b"\xff\xe0"
        t.koy(a, c)
        t.zincir_son += len(c) + 31 & ~15
        main = a
    t.cagir(main, len(t.args), t.argv, t.envp, don=SON)
    return None


@f("exit", "_exit", "_Exit", "quick_exit", "ExitProcess", "_cexit", "_c_exit", "TerminateProcess", "abort", "__stack_chk_fail", "__fortify_fail")
def _(t):
    from .taklit import Bitti
    raise Bitti("çıkış")


@f("ptrace")
def _(t):
    t.s.olay.append(("hata ayıklayıcı kontrolü", "ptrace"))
    return 0


@f("signal", "__sysv_signal", "sigaction")
def _(t):
    if t.arg(0) & 0xFF == 5 and t.arg(1) > 1:
        t.tuzak = t.arg(1)
    if t.arg(0) & 0xFF == 4 and t.arg(1) > 1:
        t.kutu["ud2"] = 1
        t.s.olay.append(("geçersiz komut tuzağı", "SIGILL yakalanıyor: ud2 komutları atlanıp devam ediliyor"))
    return 0


@f("pthread_key_create", "tss_create")
def _(t):                                               # anahtar 0 olamaz: Rust'ın çalışma ortamı 0'ı "yok" sayar ve çöker
    n = t.kutu["ptk"] = t.kutu.get("ptk", 0) + 1
    t.koy_say(t.arg(0), n, 4)
    return 0


F["pthread_setspecific"] = F["tss_set"] = lambda t: (t.kutu.setdefault("ptkv", {}).__setitem__(t.arg(0) & 0xFFFFFFFF, t.arg(1)), 0)[1]
F["pthread_getspecific"] = F["tss_get"] = lambda t: t.kutu.get("ptkv", {}).get(t.arg(0) & 0xFFFFFFFF, 0)


@f("sysconf")
def _(t):                                               # Rust ve Go'nun çalışma ortamı sayfa boyunu sorar, 0 dönerse çöker
    return {30: 4096, 83: 1, 84: 1, 4: 1024, 0: 2097152, 2: 100, 85: 1 << 20, 86: 1 << 19}.get(t.arg(0) & 0xFFFFFFFF, 0)


@f("pthread_attr_getstack")
def _(t):
    from .taklit import YIGIN, YIGIN_BOY
    t.koy_say(t.arg(1), YIGIN)
    t.koy_say(t.arg(2), YIGIN_BOY)
    return 0


@f("pthread_attr_getguardsize")
def _(t):
    t.koy_say(t.arg(1), 4096)
    return 0


@f("posix_memalign")
def _(t):
    b, n = max(16, t.arg(1)), t.arg(2)
    a = t.ayir(n + b)
    t.koy_say(t.arg(0), (a + b - 1) & ~(b - 1))
    return 0


@f("writev")
def _(t):
    k, n = t.n, 0
    for i in range(min(t.arg(2) & 0xFFFF, 1024)):
        a, b = (int.from_bytes(t.bellek(t.arg(1) + (2 * i + j) * k, k), "little") for j in (0, 1))
        if a and b:
            if t.arg(0) & 0xFFFFFFFF in (1, 2):
                t.yazdir(t.bellek(a, min(b, 1 << 20)))
            n += b
    return n


@f("syscall")
def _(t):
    if t.arg(0) & 0xFFFFFFFF == 318:                    # getrandom
        t.koy(t.arg(1), SANS[:min(t.arg(2), 65536)])
        return t.arg(2)
    return 0


@f("getenv", "secure_getenv")
def _(t):
    ad = t.cyazi(t.arg(0)).decode("latin-1")
    t.s.olay.append(("ortam değişkeni", ad))
    if getattr(t, "ortam_dolu", None):
        a = t.ayir(len(t.ortam_dolu) + 1)
        t.koy(a, t.ortam_dolu)
        return a
    return 0


@f("system", "popen", "_popen", "execl", "execv", "execve", "execlp", "execvp", "WinExec")
def _(t):
    t.s.olay.append(("komut çalıştırma", t.cyazi(t.arg(0)).decode("utf-8", "replace")))
    return 0


@f("fork", "vfork")
def _(t):
    t.kutu["fork"] = 1
    return 1001 if getattr(t, "ana_surec", False) else 0


@f("waitpid", "wait")
def _(t):
    p = t.arg(1)
    if 0x1000 < p and "fork" in t.kutu:                 # çocuk hatasız bitti
        try:
            t.koy_say(p, 0, 4)
        except Exception:
            pass
    return 1001 if getattr(t, "ana_surec", False) else 1000


@f("pthread_create")
def _(t):
    t.koy_say(t.arg(0), 1)
    f_, a = t.arg(2), t.arg(3)
    don = t.say(t.r("sp"))
    c = b""
    if t.x64:                                       # iş parçacığını hemen, sırayla yürüt; sonra 0 döndür
        c = b"\x48\x83\xec\x28\x48\xbf" + struct.pack("<Q", a) + b"\x48\xb8" + struct.pack("<Q", f_) + b"\xff\xd0\x48\x83\xc4\x28\x31\xc0\xc3"
    else:
        c = b"\x68" + struct.pack("<I", a) + b"\xb8" + struct.pack("<I", f_) + b"\xff\xd0\x83\xc4\x04\x31\xc0\xc3"
    y = t.zincir_son
    t.koy(y, c)
    t.zincir_son += len(c) + 15 & ~15
    t.w("ip", y)
    return None if don else 0


F["pthread_join"] = F["pthread_mutex_lock"] = F["pthread_mutex_unlock"] = F["atexit"] = F["__cxa_atexit"] = F["__cxa_finalize"] = F["_onexit"] = F["__gmon_start__"] = F["_bos"] = F["mprotect"] = F["munmap"] = F["prctl"] = F["_ITM_registerTMCloneTable"] = lambda t: 0


@f("setlocale")
def _(t):
    t.koy(0x71013180, b"C\0")
    return 0x71013180


@f("localeconv")
def _(t):
    a = 0x71013000
    t.koy(a + 0x100, b".\0\0\0")
    for i in range(10):
        t.koy_say(a + i * t.n, a + 0x100 if i == 0 else a + 0x102)
    t.koy(a + 10 * t.n, b"\x7f" * 14)
    return a


F["___mb_cur_max_func"] = F["__ctype_get_mb_cur_max"] = lambda t: 1
F["___lc_codepage_func"] = lambda t: 0
F["__errno_location"] = F["_errno"] = lambda t: 0x71007700
F["_ifunc"] = lambda t: 0
F["isatty"] = lambda t: 1


@f("qsort")
def _(t):
    a, n, b = t.arg(0), min(t.arg(1), 100_000), t.arg(2)
    v = t.bellek(a, n * b)
    p = sorted((v[i:i + b] for i in range(0, len(v), b)), key=lambda x: int.from_bytes(x, "little", signed=b > 1))
    t.koy(a, b"".join(p))
    return 0


# ==================== C++ ====================

S = "NSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"


def _sy(t, a):
    """std::string içeriği"""
    return t.bellek(t.say(a), min(t.say(a + t.n), 1 << 20))


def _syaz(t, a, v):
    """std::string'e yaz (küçükse kendi içine, büyükse öbeğe)"""
    y = a + 2 * t.n
    if len(v) > 15:
        p = t.say(a)
        if p == y or not p or t.say(y) < len(v):
            p = t.ayir(len(v) * 2 + 16)
            t.koy_say(y, len(v) * 2)
    else:
        p = t.say(a) or y
    t.koy(p, v + b"\0")
    t.koy_say(a, p)
    t.koy_say(a + t.n, len(v))
    return a


def _skur(t, a):
    t.koy_say(a, a + 2 * t.n)
    t.koy_say(a + t.n, 0)
    t.koy(a + 2 * t.n, b"\0")


def _syeni(t, a, v):
    _skur(t, a)
    return _syaz(t, a, v)


def _uye(t, g):
    """32 bit MinGW: üye fonksiyonlarda this, ECX yazmacındadır"""
    t.this = True
    try:
        return g(t)
    finally:
        t.this = False


def _agac_ekle(t):
    """std::map / std::set düğüm ekleme (yeniden dengelemeden)"""
    sol, x, p, h, n = t.arg(0) & 255, t.arg(1), t.arg(2), t.arg(3), t.n
    t.koy_say(x + n, p)
    t.koy_say(x + 2 * n, 0)
    t.koy_say(x + 3 * n, 0)
    if sol:
        t.koy_say(p + 2 * n, x)
        if p == h:
            t.koy_say(h + n, x)
            t.koy_say(h + 3 * n, x)
        elif p == t.say(h + 2 * n):
            t.koy_say(h + 2 * n, x)
    else:
        t.koy_say(p + 3 * n, x)
        if p == t.say(h + 3 * n):
            t.koy_say(h + 3 * n, x)


def _agac_git(t, sag, sol):
    """Sıradaki (veya önceki) düğüm"""
    x, n, g = t.arg(0), t.n, lambda a, k: t.say(a + k * t.n)
    if sol == 3 and t.say(x, 4) == 0 and g(g(x, 1), 1) == x:            # end() öncesi: en büyük
        return g(x, 3)
    if g(x, sag):
        x = g(x, sag)
        for _ in range(100_000):
            if not g(x, sol):
                break
            x = g(x, sol)
        return x
    y = g(x, 1)
    for _ in range(100_000):
        if x != g(y, sag):
            break
        x, y = y, g(y, 1)
    assert n
    return y if g(x, sag) != y or sag == 2 else x


def cpp(ad, x64=True):
    """iostream ve std::string'in dışarıdan alınan işlevleri (adına bakarak)"""
    e = {"_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc": lambda t: yaz_yazi(t, t.cyazi(t.arg(1))),
         "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l": lambda t: yaz_yazi(t, t.bellek(t.arg(1), min(t.arg(2), 1 << 20))),
         "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_i": lambda t: yaz_yazi(t, t.bellek(t.arg(1), min(t.arg(2), 1 << 20))),
         "_ZSt4endlIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_": lambda t: (yaz(t, b"\n"), t.arg(0))[1],
         "_ZNSo3putEc": lambda t: (yaz(t, bytes([t.arg(1) & 255])), t.arg(0))[1], "_ZNSo5writeEPKcl": lambda t: (yaz(t, t.bellek(t.arg(1), min(t.arg(2), 1 << 20))), t.arg(0))[1],
         "_ZNSo5flushEv": lambda t: t.arg(0), "_ZNSolsEPFRSt8ios_baseS0_E": ios_cagir, "_ZNSirsEPFRSt8ios_baseS0_E": ios_cagir,
         "_ZNSolsEd": lambda t: yaz_kesir(t, _cift(t)), "_ZNSo9_M_insertIdEERSoT_": lambda t: yaz_kesir(t, _cift(t)),
         "_ZNSolsEb": lambda t: yaz_yazi(t, b"true" if t.arg(1) & 255 else b"false") if t.say(_ios(t, t.arg(0)) + 3 * t.n, 4) & 1 else yaz_sayi(t, t.arg(1) & 255, 1),
         "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_": _agac_ekle, "_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base": lambda t: _agac_git(t, 3, 2), "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base": lambda t: _agac_git(t, 3, 2),
         "_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base": lambda t: _agac_git(t, 2, 3), "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base": lambda t: _agac_git(t, 2, 3)}
    e["_ZNSo9_M_insertIbEERSoT_"] = e["_ZNSolsEb"]
    m = re.fullmatch(r"_ZNSo(?:lsE|9_M_insertI)([ijlmxyst])(?:EERSoT_)?", ad)
    if m:
        def g(t, c=m.group(1)):
            n = {"i": 4, "j": 4, "s": 2, "t": 2, "x": 8, "y": 8}.get(c, t.n)
            x = t.arg(1) | (t.arg(2) << 32 if n > t.n else 0)
            x &= (1 << 8 * n) - 1
            return yaz_sayi(t, x - (1 << 8 * n) if c in "ilxs" and x >> 8 * n - 1 else x, n)
        return g
    if re.fullmatch(r"_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_[cah]|_ZStlsIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_(?:c|S3_)", ad):
        return lambda t: yaz_yazi(t, bytes([t.arg(1) & 255]))
    if ad.endswith("St5_Setw"):
        return lambda t: (t.koy_say(_ios(t, t.arg(0)) + 2 * t.n, t.arg(1) & 0xFFFFFFFF), t.arg(0))[1]
    if "St8_Setfill" in ad:
        return lambda t: (t.koy(_ios(t, t.arg(0)) + (0xE0 if t.n == 8 else 0x74), bytes([t.arg(1) & 255, 1])), t.arg(0))[1]
    if ad.endswith("St8_Setbase"):
        return lambda t: (t.koy_say(_ios(t, t.arg(0)) + 3 * t.n, t.say(_ios(t, t.arg(0)) + 3 * t.n, 4) & ~0x4A | {16: 8, 8: 0x40}.get(t.arg(1) & 0xFFFFFFFF, 2), 4), t.arg(0))[1]
    if ad.endswith("St13_Setprecision"):
        return lambda t: (t.koy_say(_ios(t, t.arg(0)) + t.n, t.arg(1) & 0xFFFFFFFF), t.arg(0))[1]
    if ad in e:
        return e[ad]
    if ad == "_ZNSolsEPFRSoS_E":                    # cout << endl
        return lambda t: (yaz(t, b"\n"), t.arg(0))[1]
    if ad.startswith("_ZStrsI") and "basic_string" in ad or ad.startswith("_ZStrsIcSt11char_traitsIcESaIcE"):
        def g(t):
            v = t.kutu.pop("artik", b"")
            for _ in range(20):
                v = v.lstrip()
                if v:
                    break
                v = satir(t)
            k = re.match(rb"\S*", v).group(0)
            t.kutu["artik"] = v[len(k):]
            _syaz(t, t.arg(1), k)
            return t.arg(0)
        return g
    if ad.startswith("_ZStrsI"):                    # cin >> char dizisi / char
        def g(t):
            tek = ad.endswith("ERS3_") or ad.endswith("RT_") or ad.endswith("Rc")
            v = (t.kutu.pop("artik", b"") or satir(t)).lstrip() or satir(t)
            k = v[:1] if tek else re.match(rb"\S*", v).group(0)
            t.kutu["artik"] = v[len(k):]
            t.koy(t.arg(1), k + (b"" if tek else b"\0"))
            return t.arg(0)
        return g
    if ad.startswith("_ZSt7getlineI"):
        def g(t):
            _syaz(t, t.arg(1), _satir_al(t, 1 << 16).rstrip(b"\n"))
            return t.arg(0)
        return g
    m = re.fullmatch(r"_ZNSirsER([ijlmxytsd])", ad)
    if m:
        return lambda t, b={"i": b"%d", "j": b"%u", "l": b"%ld", "m": b"%lu", "x": b"%lld", "y": b"%llu", "t": b"%hu", "s": b"%hd", "d": b"%lf"}[m.group(1)]: (tara(t, b, 1), t.arg(0))[1]
    if ad.startswith("_ZNSi7getlineEPcl") or ad.startswith("_ZNSi3getEPcl"):
        return lambda t: (t.koy(t.arg(1), _satir_al(t, 1 << 16).rstrip(b"\n")[:t.arg(2)] + b"\0"), t.arg(0))[1]
    if S not in ad and "basic_string" not in ad:
        if ad.startswith(("_ZSt17__throw", "_ZSt9terminate", "__cxa_throw")):
            return F["abort"]
        if ad in ("_ZNKSt9basic_iosIcSt11char_traitsIcEEcvbEv", "_ZNKSt9basic_iosIcSt11char_traitsIcEE4goodEv"):
            return lambda t: 1
        return F.get(ad)
    son = ad.split(S[1:])[-1] if S[1:] in ad else ""
    if x64:                                         # 64 bit MinGW'de size_t: unsigned long long
        for _ in range(3):
            son = re.sub(r"(?<=[EmcPKR_])y(?![a-z])|(?<=[EmR])y(?=[mycP]|$)", "m", son)
    if not x64:                                     # 32 bitte size_t: unsigned int
        son = re.sub(r"(?<=[A-Za-z_])j", "m", son)
    i = lambda x: son.startswith(x)
    if ad.startswith("_ZNK" + S[1:]) or "_ZNK" in ad:
        if i("7compareEPKc"):
            return lambda t: (_kiyas(t, "std::string karşılaştırma", _sy(t, t.arg(0)), t.cyazi(t.arg(1))), _isa(_sy(t, t.arg(0)), t.cyazi(t.arg(1))))[1]
        if i("7compareERKS4_"):
            return lambda t: (_kiyas(t, "std::string karşılaştırma", _sy(t, t.arg(0)), _sy(t, t.arg(1))), _isa(_sy(t, t.arg(0)), _sy(t, t.arg(1))))[1]
        if i("4sizeEv") or i("6lengthEv"):
            return lambda t: t.say(t.arg(0) + t.n)
        if i("5c_strEv") or i("4dataEv"):
            return lambda t: t.say(t.arg(0))
        if i("5emptyEv"):
            return lambda t: int(t.say(t.arg(0) + t.n) == 0)
        if i("ixEm") or i("2atEm") or i("ixEj"):
            return lambda t: t.say(t.arg(0)) + t.arg(1)
        if i("6substrE"):
            def g(t):                               # sonuç ilk gizli argümanda
                v = _sy(t, t.arg(1))[t.arg(2):]
                return _syeni(t, t.arg(0), v[:t.arg(3)])
            return g
        if i("4findE"):
            def g(t):
                a, b = _sy(t, t.arg(0)), _sy(t, t.arg(1)) if "RKS4_" in son else bytes([t.arg(1) & 255]) if i("4findEc") else t.cyazi(t.arg(1))
                _kiyas(t, "std::string find", a, b)
                return a.find(b, min(t.arg(2), len(a)))
            return g
    if i("C1Ev") or i("C2Ev"):
        return lambda t: _skur(t, t.arg(0))
    if i("C1ERKS4_") or i("C2ERKS4_") or i("C1EOS4_") or i("C2EOS4_"):
        return lambda t: _syeni(t, t.arg(0), _sy(t, t.arg(1)))
    if re.match(r"C[12](?:I\w*)?EPKc[RI]?", son) and "PKcm" not in son:
        return lambda t: _syeni(t, t.arg(0), t.cyazi(t.arg(1)))
    if re.match(r"C[12]EPKcm", son):
        return lambda t: _syeni(t, t.arg(0), t.bellek(t.arg(1), t.arg(2)))
    if re.match(r"C[12]Emc", son):
        return lambda t: _syeni(t, t.arg(0), bytes([t.arg(2) & 255]) * min(t.arg(1), 1 << 20))
    if i("D1Ev") or i("D2Ev") or i("10_M_disposeEv"):
        return lambda t: 0
    if i("9push_backEc") or i("pLEc"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0)) + bytes([t.arg(1) & 255]))
    if i("pLEPKc") or i("6appendEPKc") and not i("6appendEPKcm"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0)) + t.cyazi(t.arg(1)))
    if i("6appendEPKcm") or i("9_M_appendEPKcm"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0)) + t.bellek(t.arg(1), t.arg(2)))
    if i("pLERKS4_") or i("6appendERKS4_"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0)) + _sy(t, t.arg(1)))
    if i("aSERKS4_") or i("aSEOS4_") or i("9_M_assignERKS4_") or i("6assignERKS4_"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(1)))
    if i("aSEPKc") or i("6assignEPKc"):
        return lambda t: _syaz(t, t.arg(0), t.cyazi(t.arg(1)))
    if i("7_M_dataEv") or i("13_M_local_dataEv"):
        return lambda t: t.say(t.arg(0)) if "7_M_data" in son else t.arg(0) + 2 * t.n
    if i("7_M_dataEPc"):
        return lambda t: t.koy_say(t.arg(0), t.arg(1))
    if i("11_M_capacityEm"):
        return lambda t: t.koy_say(t.arg(0) + 2 * t.n, t.arg(1))
    if i("9_M_lengthEm"):
        return lambda t: t.koy_say(t.arg(0) + t.n, t.arg(1))
    if i("13_M_set_lengthEm"):
        return lambda t: (t.koy_say(t.arg(0) + t.n, t.arg(1)), t.koy(t.say(t.arg(0)) + t.arg(1), b"\0"), None)[2]
    if i("12_Alloc_hiderC"):
        return lambda t: t.koy_say(t.arg(0), t.arg(1))
    if i("13_S_copy_chars") or i("7_S_copy"):
        return lambda t: t.koy(t.arg(0), t.bellek(t.arg(1), max(0, min(t.arg(2) if i("7_S_copy") else t.arg(2) - t.arg(1), 1 << 20))))
    if i("4backEv") or i("5frontEv"):
        return lambda t: t.say(t.arg(0)) + (max(t.say(t.arg(0) + t.n), 1) - 1 if i("4back") else 0)
    if i("8pop_backEv"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0))[:-1])
    if i("6resizeEm"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0))[:t.arg(1)].ljust(min(t.arg(1), 1 << 20), bytes([t.arg(2) & 255]) if "Emc" in son else b"\0"))
    if i("6insertEmPKc") or i("6insertEmRKS4_"):
        return lambda t: _syaz(t, t.arg(0), _sy(t, t.arg(0))[:t.arg(1)] + (t.cyazi(t.arg(2)) if "PKc" in son else _sy(t, t.arg(2))) + _sy(t, t.arg(0))[t.arg(1):])
    if i("10_M_replaceEmmPKcm"):
        def g(t):
            v, k, n = _sy(t, t.arg(0)), t.arg(1), t.arg(2)
            return _syaz(t, t.arg(0), v[:k] + t.bellek(t.arg(3), t.arg(4)) + v[k + n:])
        return g
    if i("9_M_createERmm"):
        return lambda t: t.ayir(max(t.say(t.arg(1)) + 1, 32))
    if i("9_M_mutateEmmPKcm"):
        def g(t):
            v, k, n, y = _sy(t, t.arg(0)), t.arg(1), t.arg(2), t.arg(4)
            p = t.ayir(2 * (len(v) + y) + 32)
            t.koy(p, v[:k] + (t.bellek(t.arg(3), y) if t.arg(3) else b"\0" * y) + v[k + n:] + b"\0")
            t.koy_say(t.arg(0), p)
            t.koy_say(t.arg(0) + 2 * t.n, 2 * (len(v) + y))
        return g
    if i("ixEm") or i("2atEm") or i("ixEj"):
        return lambda t: t.say(t.arg(0)) + t.arg(1)
    if i("12_M_constructEmc") or i("12_M_constructEjc"):
        def g(t):
            v = bytes([t.arg(2) & 255]) * min(t.arg(1), 1 << 20)
            p = t.arg(0) + 2 * t.n if len(v) < 16 else t.ayir(len(v) + 1)
            if len(v) > 15:
                t.koy_say(t.arg(0) + 2 * t.n, len(v))
            t.koy_say(t.arg(0), p)
            t.koy(p, v + b"\0")
            t.koy_say(t.arg(0) + t.n, len(v))
        return g
    if i("5eraseEmm") or i("8_M_eraseEmm"):
        return lambda t: (lambda v, k, n: _syaz(t, t.arg(0), v[:k] + (v[k + n:] if n < len(v) else b"")))(_sy(t, t.arg(0)), t.arg(1), t.arg(2))
    if i("6appendEmc") or i("14_M_replace_auxEmmmc"):
        def g(t):
            v = _sy(t, t.arg(0))
            if i("6append"):
                return _syaz(t, t.arg(0), v + bytes([t.arg(2) & 255]) * min(t.arg(1), 1 << 20))
            k, n = t.arg(1), t.arg(2)
            return _syaz(t, t.arg(0), v[:k] + bytes([t.arg(4) & 255]) * min(t.arg(3), 1 << 20) + v[k + n:])
        return g
    if i("7replaceEmmRKS4_") or i("7replaceEmmPKc") and not i("7replaceEmmPKcm"):
        return lambda t: (lambda v, k, n: _syaz(t, t.arg(0), v[:k] + (_sy(t, t.arg(3)) if "RKS4_" in son else t.cyazi(t.arg(3))) + v[k + n:]))(_sy(t, t.arg(0)), t.arg(1), t.arg(2))
    if i("4swapERS4_"):
        def g(t):
            a, b = _sy(t, t.arg(0)), _sy(t, t.arg(1))
            _syeni(t, t.arg(0), b)
            _syeni(t, t.arg(1), a)
        return g
    if i("5beginEv") or i("4dataEv"):
        return lambda t: t.say(t.arg(0))
    if i("3endEv"):
        return lambda t: t.say(t.arg(0)) + t.say(t.arg(0) + t.n)
    if i("5clearEv"):
        return lambda t: _syaz(t, t.arg(0), b"")
    if i("7reserveE"):
        return lambda t: 0
    if ad.startswith("_ZStlsIcSt11char_traitsIcESaIcE") or ad.startswith("_ZStlsI"):
        return lambda t: yaz_yazi(t, _sy(t, t.arg(1)))
    if ad.startswith("_ZSteqI"):
        def g(t):
            a, b = _sy(t, t.arg(0)), t.cyazi(t.arg(1)) if "PKS5_" in ad or "PKT_" in ad else _sy(t, t.arg(1))
            _kiyas(t, "std::string karşılaştırma", a, b)
            return int(a == b)
        return g
    if ad.startswith("_ZStplI"):
        def g(t):
            y = lambda a: t.cyazi(a) if t.say(t.say(a), 1) == 0 and t.say(a + t.n) > 1 << 20 else _sy(t, a)
            return _syeni(t, t.arg(0), y(t.arg(1)) + y(t.arg(2)))
        return g
    return None


# ==================== Windows ====================

W = {}


def w(*ad):
    def g(fn):
        for a in ad:
            W[a] = fn
        return fn
    return g


def _y(t, i, ad=""):
    """A veya W sürümüne göre yazı argümanı"""
    return (t.gyazi if ad.endswith("W") else t.cyazi)(t.arg(i)).decode("utf-8", "replace") if t.arg(i) > 0xFFFF else ""


def _wk(ad, isle):
    """Hem ...A hem ...W sürümünü tanımla"""
    W[ad + "A"] = lambda t: isle(t, ad + "A")
    W[ad + "W"] = lambda t: isle(t, ad + "W")


def _olay(tur, i, don=1, i2=None):
    def g(t, ad):
        s = _y(t, i, ad)
        if i2 is not None:
            s += "  |  " + _y(t, i2, ad)
        t.s.olay.append((tur, s))
        return don
    return g


_wk("MessageBox", lambda t, ad: (yaz(t, (_y(t, 1, ad) + "\n" + _y(t, 2, ad) + "\n").encode()), 1)[1])
_wk("OutputDebugString", lambda t, ad: (yaz(t, (_y(t, 0, ad) + "\n").encode()), 1)[1])
_wk("SetWindowText", lambda t, ad: (yaz(t, (_y(t, 1, ad) + "\n").encode()), 1)[1])
_wk("SetDlgItemText", lambda t, ad: (yaz(t, (_y(t, 2, ad) + "\n").encode()), 1)[1])
_wk("CreateMutex", _olay("mutex", 2, 0x88))
_wk("OpenMutex", _olay("mutex", 2, 0))
_wk("CreateFile", _olay("dosya açma", 0, 0x44))
_wk("DeleteFile", _olay("dosya silme", 0))
_wk("CopyFile", _olay("dosya kopyalama", 0, 1, 1))
_wk("MoveFile", _olay("dosya taşıma", 0, 1, 1))
_wk("LoadLibrary", _olay("kitaplık yükleme", 0, 0x10000000))
_wk("ShellExecute", _olay("komut çalıştırma", 2, 42, 3))
_wk("CreateProcess", _olay("komut çalıştırma", 0, 1, 1))
_wk("InternetOpenUrl", _olay("ağ adresi", 1, 1))
_wk("InternetConnect", _olay("ağ adresi", 1, 1))
_wk("HttpOpenRequest", _olay("ağ adresi", 2, 1))
_wk("URLDownloadToFile", _olay("dosya indirme", 1, 0, 2))
_wk("FindWindow", lambda t, ad: (t.s.olay.append(("pencere arama", _y(t, 0, ad) + "  |  " + _y(t, 1, ad))), 0)[1])
KIMLIK = {"seri": 0x9F3C7D5B, "kullanici": b"kalitesr", "bilgisayar": b"MASUTRENYX"}      # harfleri birbirinden farklı: karşılaştırmada hangi harf olduğu anlaşılır


def kimlik(t, ad):
    if not hasattr(t, "kimlik"):
        t.kimlik = dict(KIMLIK)
    t.kimlik_izi = getattr(t, "kimlik_izi", set()) | {ad}
    return t.kimlik[ad]


def _ad_yaz(t, ad, hangi):
    x = kimlik(t, hangi)
    t.koy(t.arg(0), (x + b"\0").decode("latin-1").encode("utf-16-le" if ad[-1] == "W" else "latin-1"))
    t.koy_say(t.arg(1), len(x) + (hangi == "kullanici"), 4)
    return 1


_wk("GetUserName", lambda t, ad: _ad_yaz(t, ad, "kullanici"))
_wk("GetComputerName", lambda t, ad: _ad_yaz(t, ad, "bilgisayar"))


def _birim(t, ad):
    """GetVolumeInformation: disk seri numarası"""
    if t.arg(3):
        t.koy_say(t.arg(3), kimlik(t, "seri"), 4)
        t.s.olay.append(("disk seri numarasını okuma", "GetVolumeInformation"))
    for n, v in ((4, 255), (5, 0x3E72EFF)):
        if t.arg(n):
            t.koy_say(t.arg(n), v, 4)
    for n in (1, 6):
        if t.arg(n):
            t.koy(t.arg(n), ("" if n == 1 else "NTFS").encode("utf-16-le" if ad[-1] == "W" else "latin-1") + b"\0\0")
    return 1


_wk("GetVolumeInformation", _birim)
_wk("GetModuleFileName", lambda t, ad: (t.koy(t.arg(1), "C:\\challenge.exe\0".encode("utf-16-le" if ad[-1] == "W" else "latin-1")), 16)[1])


def _reg(yazar):
    def g(t, ad):
        s = _y(t, 1, ad)
        t.s.olay.append(("kayıt defteri " + ("yazma" if yazar else "okuma"), s))
        if not yazar:
            return 2
        t.kutu["reg"] = s
        for i in ((3,) if "Open" in ad or "CreateKeyA" in ad else (4, 7) if "Ex" in ad else (2,)):
            if t.arg(i):
                t.koy_say(t.arg(i), 0x100)
        return 0
    return g


_wk("RegOpenKeyEx", lambda t, ad: (t.s.olay.append(("kayıt defteri açma", _y(t, 1, ad))), t.koy_say(t.arg(4), 0x100), 0)[-1])
_wk("RegOpenKey", lambda t, ad: (t.s.olay.append(("kayıt defteri açma", _y(t, 1, ad))), t.koy_say(t.arg(2), 0x100), 0)[-1])
_wk("RegCreateKeyEx", lambda t, ad: (t.s.olay.append(("kayıt defteri anahtarı oluşturma", _y(t, 1, ad))), t.koy_say(t.arg(7), 0x100), 0)[-1])
_wk("RegCreateKey", lambda t, ad: (t.s.olay.append(("kayıt defteri anahtarı oluşturma", _y(t, 1, ad))), t.koy_say(t.arg(2), 0x100), 0)[-1])
_wk("RegSetValueEx", lambda t, ad: (t.s.olay.append(("kayıt defteri yazma", _y(t, 1, ad) + " = " + _veri(t.bellek(t.arg(4), min(t.arg(5), 4096)), ad))), 0)[1])
_wk("RegQueryValueEx", lambda t, ad: (t.s.olay.append(("kayıt defteri okuma", _y(t, 1, ad))), 2)[1])


def _veri(b, ad):
    if ad[-1] == "W":
        return b.decode("utf-16-le", "replace").rstrip("\0")
    return b.rstrip(b"\0").decode("latin-1")


@w("GetDlgItemTextA", "GetWindowTextA", "GetDlgItemTextW", "GetWindowTextW")
def _(t):
    i = 2 if "GetDlgItemTextA" in t.adlar and t.say(t.r("sp")) and t.arg(2) > 0xFFFF else 1
    v = _satir_al(t, 1 << 16).rstrip(b"\n")
    t.koy(t.arg(i), v + b"\0")
    return len(v)


@w("ReadConsoleA", "ReadConsoleW", "ReadFile")
def _(t):
    v = _satir_al(t, min(t.arg(2), 65536)).replace(b"\n", b"\r\n")[:t.arg(2)]
    t.koy(t.arg(1), v)
    if t.arg(3):
        t.koy_say(t.arg(3), len(v), 4)
    return 1


@w("WriteConsoleA", "WriteFile")
def _(t):
    v = t.bellek(t.arg(1), min(t.arg(2), 1 << 20))
    if t.arg(0) in (0x11, 0x12):
        yaz(t, v)
    else:
        t.s.yazi.append(v)
        t.s.olay.append(("dosyaya yazılan", v[:300].decode("latin-1")))
    if t.arg(3):
        t.koy_say(t.arg(3), len(v), 4)
    return 1


@w("NtWriteFile", "ZwWriteFile")
def _(t):                                               # yeni Rust programları ekrana doğrudan ntdll ile yazar
    b, v = t.n, t.bellek(t.arg(5), min(t.arg(6) & 0xFFFFFFFF, 1 << 20))
    if t.arg(0) in (0x11, 0x12):
        yaz(t, v)
    else:
        t.s.yazi.append(v)
        t.s.olay.append(("dosyaya yazılan", v[:300].decode("latin-1")))
    t.koy_say(t.arg(4), 0, b)
    t.koy_say(t.arg(4) + b, len(v), b)
    return 0


@w("NtReadFile", "ZwReadFile")
def _(t):
    b, n = t.n, min(t.arg(6) & 0xFFFFFFFF, 65536)
    v = _satir_al(t, n).replace(b"\n", b"\r\n")[:n]
    t.koy(t.arg(5), v)
    t.koy_say(t.arg(4), 0 if v else 0xC0000011, b)
    t.koy_say(t.arg(4) + b, len(v), b)
    return 0 if v else 0xC0000011                       # STATUS_END_OF_FILE


W["RtlNtStatusToDosError"] = lambda t: {0xC0000011: 38, 0: 0}.get(t.arg(0) & 0xFFFFFFFF, 317)


@w("WriteConsoleW")
def _(t):
    yaz(t, t.bellek(t.arg(1), min(t.arg(2) * 2, 1 << 20)).decode("utf-16-le", "replace").encode())
    if t.arg(3):
        t.koy_say(t.arg(3), t.arg(2), 4)
    return 1


W["GetStdHandle"] = lambda t: {0xFFFFFFF6: 0x10, 0xFFFFFFF5: 0x11, 0xFFFFFFF4: 0x12}.get(t.arg(0) & 0xFFFFFFFF, 0x11)
for _a, _d in (("IsDebuggerPresent", 0), ("CheckRemoteDebuggerPresent", 1), ("NtQueryInformationProcess", 0), ("GetTickCount64", 5000), ("QueryPerformanceCounter", 1), ("Sleep", 0), ("SleepEx", 0), ("GetLastError", 0), ("SetLastError", 0), ("GetCurrentProcess", 0xFFFFFFFFFFFFFFFF), ("GetCurrentThread", 0xFFFFFFFFFFFFFFFE), ("GetCurrentProcessId", 1000), ("GetCurrentThreadId", 1004), ("CloseHandle", 1), ("GetProcessHeap", 0x50000), ("HeapCreate", 0x50000),
               ("InitializeCriticalSection", 1), ("InitializeCriticalSectionAndSpinCount", 1), ("InitializeCriticalSectionEx", 1), ("EnterCriticalSection", 1), ("LeaveCriticalSection", 1), ("DeleteCriticalSection", 1), ("SetUnhandledExceptionFilter", 0), ("UnhandledExceptionFilter", 0), ("AddVectoredExceptionHandler", 1), ("HeapFree", 1), ("VirtualFree", 1), ("LocalFree", 0), ("GlobalFree", 0), ("FreeLibrary", 1), ("SetConsoleOutputCP", 1), ("SetConsoleCP", 1), ("SetConsoleMode", 1), ("SetConsoleTitleA", 1), ("SetConsoleTitleW", 1), ("SetConsoleTextAttribute", 1),
               ("TlsSetValue", 1), ("FlsSetValue", 1), ("TlsFree", 1), ("IsProcessorFeaturePresent", 1), ("GetACP", 1252), ("GetOEMCP", 437), ("GetConsoleCP", 437), ("GetConsoleOutputCP", 437), ("IsValidCodePage", 1), ("GetFileType", 2), ("SetHandleCount", 32), ("GetVersion", 0x1DB10106), ("InitializeSListHead", 0), ("InterlockedFlushSList", 0), ("WaitForSingleObject", 0), ("SetFilePointer", 0), ("FlushFileBuffers", 1), ("GetSystemMetrics", 1024), ("RegCloseKey", 0), ("__p__fmode", 0x71007600), ("__p__commode", 0x71007604), ("__set_app_type", 0), ("_set_app_type", 0), ("__setusermatherr", 0), ("_controlfp", 0), ("_controlfp_s", 0), ("_configthreadlocale", 0), ("_set_new_mode", 0), ("_configure_narrow_argv", 0), ("_initialize_narrow_environment", 0), ("_crt_atexit", 0), ("_register_onexit_function", 0), ("_initialize_onexit_table", 0), ("_set_fmode", 0), ("_lock", 0), ("_unlock", 0), ("_amsg_exit", 0), ("_register_thread_local_exe_atexit_callback", 0), ("_seh_filter_exe", 0), ("_except_handler4_common", 1), ("SetErrorMode", 0), ("DecodePointer", None), ("EncodePointer", None)):
    if _d is not None:
        W[_a] = lambda t, d=_d: d
W["DecodePointer"] = W["EncodePointer"] = W["RtlDecodePointer"] = W["RtlEncodePointer"] = lambda t: t.arg(0)
for _a in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"):
    W[_a] = lambda t, a=_a: (t.s.olay.append(("hata ayıklayıcı kontrolü", a)), t.koy_say(t.arg(1), 0, 4) if a.startswith("Check") else 0, int(a.startswith("Check")))[-1]
W["Sleep"] = lambda t: (t.s.olay.append(("bekleme", f"Sleep({t.arg(0)})")), 0)[1]
W["HeapAlloc"] = W["RtlAllocateHeap"] = lambda t: t.ayir(t.arg(2))
W["HeapSize"] = lambda t: t.say(t.arg(2) - 8, 8)
W["VirtualAlloc"] = lambda t: t.ayir(t.arg(1) + 0x1000) + 0xFFF & ~0xFFF
W["VirtualAllocEx"] = lambda t: t.ayir(t.arg(2) + 0x1000) + 0xFFF & ~0xFFF
W["LocalAlloc"] = W["GlobalAlloc"] = lambda t: t.ayir(t.arg(1))
W["GlobalLock"] = lambda t: t.arg(0)


@w("HeapReAlloc")
def _(t):
    a = t.ayir(t.arg(3))
    t.koy(a, t.bellek(t.arg(2), min(t.arg(3), t.say(t.arg(2) - 8, 8))))
    return a


@w("VirtualProtect")
def _(t):
    if t.arg(3):
        t.koy_say(t.arg(3), 0x40, 4)
    return 1


@w("VirtualQuery")
def _(t):
    a = t.arg(0) & ~0xFFF
    t.koy(t.arg(1), struct.pack("<QQIIQIII", a, a, 0x40, 0, 0x100000, 0x1000, 0x40, 0x1000000) if t.x64 else struct.pack("<IIIIIII", a, a, 0x40, 0x100000, 0x1000, 0x40, 0x1000000))
    return 48 if t.x64 else 28


@w("GetModuleHandleA", "GetModuleHandleW")
def _(t):
    return t.k.taban if not t.arg(0) else 0x10000000


W["GetModuleHandleExW"] = W["GetModuleHandleExA"] = lambda t: (t.koy_say(t.arg(2), t.k.taban), 1)[1]


@w("GetProcAddress")
def _(t):
    ad = t.cyazi(t.arg(1), 200).decode("latin-1") if t.arg(1) > 0xFFFF else ""
    t.s.olay.append(("gizli API", ad))
    return t.sahte(ad) if ad and (W.get(ad) or F.get(ad)) else 0


@w("TlsAlloc", "FlsAlloc")
def _(t):
    t.kutu["tls"] = t.kutu.get("tls", 0) + 1
    return t.kutu["tls"]


W["TlsSetValue"] = W["FlsSetValue"] = lambda t: (t.kutu.setdefault("tlsv", {}).__setitem__(t.arg(0), t.arg(1)), 1)[1]
W["TlsGetValue"] = W["FlsGetValue"] = lambda t: t.kutu.get("tlsv", {}).get(t.arg(0), 0)


@w("GetStartupInfoA", "GetStartupInfoW")
def _(t):
    t.koy(t.arg(0), b"\0" * (104 if t.x64 else 68))
    return 0


@w("GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime")
def _(t):
    t.koy_say(t.arg(0), int(time.time() * 1e7) + 116444736000000000, 8)
    return 0


@w("QueryPerformanceCounter")
def _(t):
    t.koy_say(t.arg(0), 123456789 + t.cagri_say, 8)
    return 1


@w("QueryPerformanceFrequency")
def _(t):
    t.koy_say(t.arg(0), 10_000_000, 8)
    return 1


# ---- BCrypt: özet ve AES
def _bc(t, x, **d):
    h = t.kutu["bc_no"] = t.kutu.get("bc_no", 0x6B000) + 0x10
    t.kutu.setdefault("bcrypt", {})[h] = d
    t.koy_say(x, h)
    return 0


def _bk(t, i=0):
    return t.kutu.get("bcrypt", {}).get(t.arg(i), {})


@w("BCryptOpenAlgorithmProvider")
def _(t):
    return _bc(t, t.arg(0), ad=t.wyazi(t.arg(1)) if hasattr(t, "wyazi") else t.bellek(t.arg(1), 32).decode("utf-16-le", "replace").split("\0")[0], kip="CBC", hmac=t.arg(3) & 8)


@w("BCryptSetProperty")
def _(t):
    x = t.bellek(t.arg(2), 40).decode("utf-16-le", "replace").split("\0")[0]
    m = re.search(r"Mode(ECB|CBC|CFB)", x)
    if m:
        _bk(t)["kip"] = m.group(1)
    return 0


@w("BCryptGetProperty")
def _(t):
    ad = t.bellek(t.arg(1), 40).decode("utf-16-le", "replace").split("\0")[0]
    a = _bk(t).get("ad", "").lower()
    y = {"HashDigestLength": {"md5": 16, "sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}.get(a, 32), "ObjectLength": 1024, "BlockLength": 16, "HashBlockLength": 64}.get(ad, 0)
    if t.arg(2):
        t.koy_say(t.arg(2), y, 4)
    if t.arg(4):
        t.koy_say(t.arg(4), 4, 4)
    return 0


@w("BCryptCreateHash")
def _(t):
    a = _bk(t)
    return _bc(t, t.arg(1), ad=a.get("ad", "SHA256"), veri=b"", anahtar=t.bellek(t.arg(4), t.arg(5) & 0xFFFF) if t.arg(4) and t.arg(5) & 0xFFFF else None)


@w("BCryptHashData")
def _(t):
    d = _bk(t)
    if d:
        d["veri"] += t.bellek(t.arg(1), min(t.arg(2) & 0xFFFFFFFF, 1_000_000))
    return 0


@w("BCryptFinishHash")
def _(t):
    import hashlib
    import hmac
    d = _bk(t)
    try:
        ad = d["ad"].lower().replace("-", "")
        y = hmac.new(d["anahtar"], d["veri"], ad).digest() if d.get("anahtar") else hashlib.new(ad, d["veri"]).digest()
    except (KeyError, ValueError):
        return 0xC000000D
    t.koy(t.arg(1), y[:t.arg(2) & 0xFFFF])
    return 0


@w("BCryptGenerateSymmetricKey")
def _(t):
    a = _bk(t)
    return _bc(t, t.arg(1), ad=a.get("ad", "AES"), kip=a.get("kip", "CBC"), k=t.bellek(t.arg(4), t.arg(5) & 0xFFFF))


def _bsifre(t, coz):
    from . import sifre
    d = _bk(t)
    v, n = t.bellek(t.arg(1), min(t.arg(2) & 0xFFFFFFFF, 1_000_000)), t.arg(5) & 0xFFFF
    iv = t.bellek(t.arg(4), n) if t.arg(4) and n else b""
    ad = {"AES": "AES", "DES": "DES", "3DES": "3DES", "RC4": "RC4"}.get(d.get("ad", "AES").upper(), "AES")
    try:
        y = sifre.rc4(d["k"], v) if ad == "RC4" else sifre.blok(ad, d.get("kip", "CBC"), d["k"], iv, v, coz, bool(t.arg(9) & 1))
    except (KeyError, ValueError):
        return 0xC000000D
    if t.arg(8):
        t.koy_say(t.arg(8), len(y), 4)
    if t.arg(6):
        t.koy(t.arg(6), y[:t.arg(7) & 0xFFFFFFFF])
        t.uretilen[y] = 0
    return 0


W["BCryptDecrypt"] = lambda t: _bsifre(t, True)
W["BCryptEncrypt"] = lambda t: _bsifre(t, False)
W["BCryptDestroyHash"] = W["BCryptDestroyKey"] = W["BCryptCloseAlgorithmProvider"] = lambda t: 0


@w("GetLocalTime", "GetSystemTime")
def _(t):
    x = time.gmtime()
    t.koy(t.arg(0), struct.pack("<8H", x.tm_year, x.tm_mon, (x.tm_wday + 1) % 7, x.tm_mday, x.tm_hour, x.tm_min, x.tm_sec, 0))
    return 0


def _sabit(t, ad, v):
    if ad not in t.kutu:
        t.kutu[ad] = t.ayir(len(v))
        t.koy(t.kutu[ad], v)
    return t.kutu[ad]


W["GetCommandLineA"] = lambda t: _sabit(t, "cmdA", b" ".join(t.args) + b"\0")
W["GetCommandLineW"] = lambda t: _sabit(t, "cmdW", (b" ".join(t.args)).decode("latin-1").encode("utf-16-le") + b"\0\0")
W["GetEnvironmentStringsW"] = W["GetEnvironmentStrings"] = lambda t: _sabit(t, "env", "A=B\0\0".encode("utf-16-le"))
W["FreeEnvironmentStringsW"] = W["FreeEnvironmentStringsA"] = lambda t: 1


@w("CommandLineToArgvW")
def _(t):
    p = t.ayir(8 * len(t.args) + 8)
    for i, x in enumerate(t.args):
        a = t.ayir(2 * len(x) + 2)
        t.koy(a, x.decode("latin-1").encode("utf-16-le") + b"\0\0")
        t.koy_say(p + i * t.n, a)
    t.koy_say(t.arg(1), len(t.args), 4)
    return p


@w("GetCPInfo")
def _(t):
    t.koy(t.arg(1), struct.pack("<I", 1) + b"?\0" + b"\0" * 14)
    return 1


@w("MultiByteToWideChar")
def _(t):
    n = s32(t.arg(3))
    v = t.cyazi(t.arg(2)) + b"\0" if n < 0 else t.bellek(t.arg(2), n)
    y = v.decode("latin-1")
    if t.arg(5):
        t.koy(t.arg(4), y[:t.arg(5)].encode("utf-16-le"))
    return len(y)


@w("WideCharToMultiByte")
def _(t):
    n = s32(t.arg(3))
    v = t.gyazi(t.arg(2)) + b"\0" if n < 0 else t.bellek(t.arg(2), 2 * n).decode("utf-16-le", "replace").encode("latin-1", "replace")
    if t.arg(5):
        t.koy(t.arg(4), v[:t.arg(5)])
    return len(v)


@w("LCMapStringW", "LCMapStringEx")
def _(t):
    return 0


@w("GetStringTypeW")
def _(t):
    return 1


@w("__getmainargs", "__wgetmainargs")
def _(t):
    t.koy_say(t.arg(0), len(t.args), 4)
    t.koy_say(t.arg(1), t.argv)
    t.koy_say(t.arg(2), t.envp)
    return 0


@w("__p___argc")
def _(t):
    t.koy_say(0x71007618, len(t.args), 4)
    return 0x71007618


@w("__p___argv")
def _(t):
    t.koy_say(0x71007620, t.argv)
    return 0x71007620


W["_get_initial_narrow_environment"] = W["__p__environ"] = lambda t: t.envp
W["__p__acmdln"] = lambda t: (t.koy_say(0x71007628, _sabit(t, "cmdA", b" ".join(t.args) + b"\0")), 0x71007628)[1]
W["__acrt_iob_func"] = lambda t: IOB + 0x30 * (t.arg(0) & 3)
W["__iob_func"] = lambda t: IOB
W["__p__pgmptr"] = lambda t: 0x71007650
W["__p___mb_cur_max"] = lambda t: 0x71007638
W["__p__pctype"] = W["__p__pctype_func"] = lambda t: 0x71007640
W["_isctype"] = lambda t: (struct.unpack_from("<H", PCTYPE, 2 * ((t.arg(0) & 0xFF) + 1))[0]) & t.arg(1)


@w("_initterm", "_initterm_e")
def _(t):
    a, e, c = t.arg(0), t.arg(1), []
    while a < e and len(c) < 500:
        x = t.say(a)
        if x:
            c.append(x)
        a += t.n
    return t.zincir(c)


@w("CreateThread", "_beginthreadex", "_beginthread")
def _(t):
    i = 0 if t.arg(0) > 0xFFFF and t.k.bolumde(t.arg(0)) else 2
    fn, a = t.arg(i), t.arg(i + 1 if i else 2)
    y = t.zincir_son
    if t.x64:
        c = b"\x48\x83\xec\x28\x48\xb9" + struct.pack("<Q", a) + b"\x48\xb8" + struct.pack("<Q", fn) + b"\xff\xd0\x48\x83\xc4\x28\xb8\x55\0\0\0\xc3"
    else:
        c = b"\x68" + struct.pack("<I", a) + b"\xb8" + struct.pack("<I", fn) + b"\xff\xd0\xb8\x55\0\0\0\xc2\x18\0"
    t.koy(y, c)
    t.zincir_son += len(c) + 15 & ~15
    t.w("ip", y)
    return None


def sira_no(ad):
    """ws2_32 gibi numarayla alınan fonksiyonlar"""
    n, _, dll = ad[1:].partition("@")
    return {("ws2_32", "115"): "WSAStartup", ("ws2_32", "23"): "socket", ("ws2_32", "4"): "connect", ("ws2_32", "19"): "send", ("ws2_32", "16"): "recv", ("ws2_32", "3"): "closesocket", ("ws2_32", "9"): "htons", ("ws2_32", "11"): "inet_addr", ("ws2_32", "52"): "gethostbyname"}.get((dll.lower().split(".")[0], n), ad)


@f("connect")
def _(t):
    v = t.bellek(t.arg(1), 16)
    if len(v) >= 8 and v[0] == 2:
        t.s.olay.append(("ağ bağlantısı", ".".join(map(str, v[4:8])) + f":{v[2] << 8 | v[3]}"))
    return 0 if not t.win else 0


F["socket"] = lambda t: 5
F["htons"] = F["ntohs"] = lambda t: (t.arg(0) & 255) << 8 | t.arg(0) >> 8 & 255
F["htonl"] = F["ntohl"] = lambda t: int.from_bytes((t.arg(0) & 0xFFFFFFFF).to_bytes(4, "little"), "big")


@f("inet_addr")
def _(t):
    s = t.cyazi(t.arg(0)).decode("latin-1")
    t.s.olay.append(("ağ adresi", s))
    try:
        return int.from_bytes(bytes(int(x) for x in s.split(".")), "little")
    except ValueError:
        return 0xFFFFFFFF


@f("gethostbyname", "getaddrinfo")
def _(t):
    t.s.olay.append(("ağ adresi", t.cyazi(t.arg(0)).decode("latin-1")))
    return 0


STATIK = set(F) - {"index", "time", "read", "open", "close", "write", "connect", "send", "abs", "signal", "round", "log", "exp", "_ifunc", "_bos", "exit", "_exit", "abort"} | {"exit", "read", "write"}
STATIK |= {"__" + a + "_chk" for a in CHK} | {"___" + a + "_chk" for a in CHK} | {"__isoc99_" + a for a in ("scanf", "sscanf", "fscanf")} | {"__isoc23_" + a for a in ("scanf", "sscanf", "fscanf", "strtol", "strtoul", "strtoll", "strtoull")}
STATIK_WIN = {"printf", "scanf", "sprintf", "snprintf", "puts", "putchar", "strcmp", "strncmp", "memcmp", "strlen", "memcpy", "memset", "malloc", "free", "calloc", "fgets", "gets", "sscanf", "fprintf", "vprintf", "rand", "srand", "getchar", "__mingw_printf", "__mingw_scanf", "__mingw_vprintf", "__mingw_sprintf", "__mingw_sscanf", "__mingw_vsprintf", "__mingw_vfprintf", "__mingw_fprintf"}
for _a in ("printf", "scanf", "vprintf", "sprintf", "sscanf", "vsprintf", "vfprintf", "fprintf", "snprintf", "vsnprintf"):
    F["__mingw_" + _a] = F[_a] if _a in F else None

from . import openssl  # noqa: E402,F401  (F tablosuna eklenir)
