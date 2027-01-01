"""Python programları: .pyc okuma (2.7 - 3.14, sürümden bağımsız), PyInstaller paketini açma, gizlenmiş kod katmanları."""
import base64
import binascii
import bz2
import lzma
import os
import re
import struct
import zlib

SURUM = [(62000, 62220, "2.7"), (3000, 3140, "3.0"), (3140, 3160, "3.1"), (3160, 3190, "3.2"), (3190, 3240, "3.3"), (3250, 3320, "3.4"), (3320, 3360, "3.5"), (3360, 3380, "3.6"), (3390, 3400, "3.7"), (3400, 3420, "3.8"), (3420, 3430, "3.9"), (3430, 3450, "3.10"), (3450, 3500, "3.11"), (3500, 3550, "3.12"), (3550, 3600, "3.13"), (3600, 3700, "3.14"), (3700, 3800, "3.15")]


def surum(v):
    if len(v) < 4 or v[2:4] != b"\r\n":
        return None
    n = struct.unpack("<H", v[:2])[0]
    return next((tuple(map(int, s.split("."))) for a, b, s in SURUM if a <= n < b), None)


def pyc_mi(v):
    return surum(v) is not None and len(v) > 20


class Kod:
    def __init__(self):
        self.ad, self.dosya, self.kod, self.sabit, self.adlar, self.degisken, self.surum = "?", "", b"", (), (), (), (3, 8)
        self.arg, self.kw, self.bayrak, self.serbest, self.hucre, self.tur, self.tablo = 0, 0, 0, (), (), b"", b""

    def hepsi(self):
        yield self
        for x in self.sabit:
            if isinstance(x, Kod):
                yield from x.hepsi()


class Marshal:
    """Python'un marshal biçimini kod çalıştırmadan okur"""
    def __init__(self, v, s):
        self.v, self.k, self.s, self.ref, self.der, self.ic = v, 0, s, [], 0, []

    def b(self, n):
        x = self.v[self.k:self.k + n]
        if len(x) < n:
            raise ValueError("kısa veri")
        self.k += n
        return x

    def i4(self):
        return struct.unpack("<i", self.b(4))[0]

    def oku(self):
        t = self.b(1)[0]
        f, t = t & 0x80, chr(t & 0x7F)
        yer = None
        if f:
            yer = len(self.ref)
            self.ref.append(None)
        self.der += 1
        if self.der > 200:
            raise ValueError("çok derin")
        x = self._tur(t)
        self.der -= 1
        if yer is not None:
            self.ref[yer] = x
        return x

    def _dizi(self, n):
        if n < 0 or n > len(self.v):
            raise ValueError("bozuk")
        return tuple(self.oku() for _ in range(n))

    def _tur(self, t):
        if t in "N0":
            return None
        if t in "TF":
            return t == "T"
        if t == ".":
            return ...
        if t == "S":
            return StopIteration
        if t == "i":
            return self.i4()
        if t == "I":
            return struct.unpack("<q", self.b(8))[0]
        if t == "l":
            n = self.i4()
            x = 0
            for j in range(abs(n)):
                x |= struct.unpack("<H", self.b(2))[0] << 15 * j
            return -x if n < 0 else x
        if t == "f":
            return float(self.b(self.b(1)[0]))
        if t == "g":
            return struct.unpack("<d", self.b(8))[0]
        if t == "x":
            return complex(float(self.b(self.b(1)[0])), float(self.b(self.b(1)[0])))
        if t == "y":
            return complex(*struct.unpack("<dd", self.b(16)))
        if t == "s":
            return self.b(self._n())
        if t in "tu":
            x = self.b(self._n())
            y = x.decode("utf-8", "surrogatepass") if t == "u" or self.s[0] == 3 else x
            if t == "t" and self.s[0] == 2:
                self.ic.append(x)
            return y
        if t in "aA":
            return self.b(self._n()).decode("latin-1")
        if t in "zZ":
            return self.b(self.b(1)[0]).decode("latin-1")
        if t == "R":
            return self.ic[self.i4()]
        if t == "r":
            return self.ref[self.i4()]
        if t == "(" or t == "[":
            x = self._dizi(self._n())
            return list(x) if t == "[" else x
        if t == ")":
            return self._dizi(self.b(1)[0])
        if t in "<>":
            return self._dizi(self._n())
        if t == ":":
            return slice(*self._dizi(3))
        if t == "{":
            d = {}
            while True:
                if self.v[self.k:self.k + 1] in (b"0", b"\xb0"):
                    self.k += 1
                    return d
                a = self.oku()
                try:
                    d[a] = self.oku()
                except TypeError:
                    pass
        if t == "c":
            return self._kod()
        raise ValueError(f"bilinmeyen tür {t!r}")

    def _n(self):
        n = self.i4()
        if n < 0 or n > len(self.v):
            raise ValueError("bozuk")
        return n

    def _kod(self):
        s, k = self.s, Kod()
        k.surum = s
        al = lambda n: struct.unpack(f"<{n}i", self.b(4 * n))
        if s >= (3, 11):
            k.arg, _, k.kw, _, k.bayrak = al(5)
        elif s >= (3, 8):
            k.arg, _, k.kw, _, _, k.bayrak = al(6)
        elif s >= (3, 0):
            k.arg, k.kw, _, _, k.bayrak = al(5)
        else:
            k.arg, _, _, k.bayrak = al(4)
        k.kod, k.sabit, k.adlar = self.oku(), self.oku(), self.oku()
        k.degisken = self.oku()
        if s >= (3, 11):
            k.tur = self.oku()
            k.dosya, k.ad = self.oku(), self.oku()
            self.oku()
            self.b(4)
            self.oku()
            k.tablo = self.oku()
        else:
            k.serbest, k.hucre = self.oku(), self.oku()
            k.dosya, k.ad = self.oku(), self.oku()
            self.b(4)
            self.oku()
        for a in ("sabit", "adlar", "degisken"):
            if not isinstance(getattr(k, a), (tuple, list)):
                raise ValueError("kod nesnesi değil")
        gor, y = set(), []                              # adları bozulmuş değişkenler (boşluk, satır sonu, hepsi aynı ad)
        for n, x in enumerate(k.degisken):
            z = _s(x)
            y.append(x if z not in gor and (z.isidentifier() or z.startswith(".")) else f"degisken{n + 1}")
            gor.add(z)
        k.degisken = tuple(y)
        return k


def _s(x):
    return x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x)


def coz(v, s=None):
    """pyc veya çıplak marshal verisi → Kod"""
    if s is None:
        s = surum(v)
        if s is None:
            return None
        for n in (16, 12, 8) if s >= (3, 7) else (12, 8) if s >= (3, 3) else (8,):
            if v[n:n + 1] in (b"c", b"\xe3"):
                v = v[n:]
                break
        else:
            return None
    try:
        k = Marshal(v, s).oku()
        return k if isinstance(k, Kod) else None
    except (ValueError, IndexError, struct.error, UnicodeError, RecursionError, TypeError):
        return None


def her_surum(v, once=None):
    for s in ([once] if once else []) + [(3, 12), (3, 10), (3, 6), (2, 7)]:
        k = coz(v, s)
        if k:
            return k
    return None


# ==================== kod nesnesini inceleme ====================

def duzle(x, d=0):
    """Sabitlerin içindeki yazılar, baytlar ve sayı dizileri"""
    if isinstance(x, (bytes, str)):
        yield x
    elif isinstance(x, (tuple, list)) and d < 6:
        if len(x) >= 4 and all(isinstance(y, int) and not isinstance(y, bool) and 0 <= y < 256 for y in x):
            yield bytes(x)
        elif len(x) >= 4 and all(isinstance(y, int) and not isinstance(y, bool) for y in x):
            yield " ".join(map(str, x))
        elif len(x) >= 4 and all(isinstance(y, str) and len(y) == 1 for y in x):
            yield "".join(x)
        for y in x:
            if not isinstance(y, int):
                yield from duzle(y, d + 1)


def kod_dizileri(k):
    """LOAD_CONST ile tek tek yığılan sayılar: [12, 45, 78...] gibi listeler"""
    if k.surum < (3, 6) or not isinstance(k.kod, bytes):
        return
    from .pykod import komutlar
    c = []
    for ad, a in komutlar(k):
        if ad == "LOAD_CONST" and isinstance(a, int) and not isinstance(a, bool) or ad == "LOAD_SMALL_INT":
            c.append(a)
        elif ad in ("CACHE", "RESUME", "NOP", "EXTENDED_ARG", "PUSH_NULL"):
            continue
        else:
            if len(c) >= 4:
                yield c
            c = []


ACAN = [("Base64", lambda b: base64.b64decode(b, validate=True)), ("Base32", lambda b: base64.b32decode(b)), ("Hex", binascii.unhexlify), ("Base85", base64.b85decode), ("Ascii85", base64.a85decode), ("Zlib", zlib.decompress), ("Zlib (ham)", lambda b: zlib.decompress(b, -15)), ("Gzip", lambda b: zlib.decompress(b, 31)), ("LZMA", lzma.decompress), ("BZip2", bz2.decompress)]
KODLAMA = re.compile(rb"\s*#.*coding|\s*(?:import|from|def|class|exec|print|_+\s*=|[\w.]+\s*=|if |for |lambda|\(?lambda)", re.S)


def katman(v, s=None, derinlik=0):
    """Kodlanmış veri → ('kod', Kod, adımlar) veya ('yazi', bayt, adımlar): base64, zlib, marshal katmanlarını açar"""
    if derinlik > 60 or len(v) < 8:
        return None
    if v[:1] in (b"c", b"\xe3"):
        k = her_surum(v, s)
        if k:
            return "kod", k, ("marshal",)
    if derinlik and KODLAMA.match(v[:300]) and v.count(b"\0") == 0:
        return "yazi", v, ()
    for t, w in (("", v), ("ters çevir", v[::-1])):
        for ad, f in ACAN:
            if ad in ("Base32", "Hex", "Base85", "Ascii85", "Base64") and (len(w) < 16 or max(w) > 126):
                continue
            try:
                y = f(w.strip() if ad in ("Base64", "Base32", "Hex", "Base85", "Ascii85") else w)
            except Exception:
                continue
            if len(y) < 8:
                continue
            c = katman(y, s, derinlik + 1)
            if c:
                return c[0], c[1], ((t,) if t else ()) + (ad,) + c[2]
            if ad.startswith(("Zlib", "Gzip", "LZMA", "BZip2")):
                return "yazi", y, ((t,) if t else ()) + (ad,)
    return None


def kod_incele(m, i, k, *islem):
    """Kod nesnesi: sabitler, sayı dizileri, iç içe gizlenmiş kod, yorumlayarak yürütme"""
    from . import pykod
    c, gor = [], set()
    for q in k.hepsi():
        ad = _s(q.ad)
        c.append(f"\n===== {ad}  ({_s(q.dosya)})\nadlar: {', '.join(map(_s, q.adlar))}\ndeğişkenler: {', '.join(map(_s, q.degisken))}")
        c += [f"  sabit: {x!r}"[:2000] for x in q.sabit if not isinstance(x, Kod) and x is not None]
        try:
            c += pykod.liste(q)
        except (ValueError, IndexError):
            pass
        if len(q.adlar) + len(q.sabit) > 2:
            m.r.ekle("ÖNEMLİ FONKSİYONLAR", f"{ad}  (Python {'.'.join(map(str, q.surum))}, {i.ad or os.path.basename(i.yer)})  kullandıkları: " + ", ".join(map(_s, q.adlar[:12])))
        for x in q.sabit:
            for y in duzle(x):
                b = y.encode("utf-8", "surrogatepass") if isinstance(y, str) else y
                if len(b) < 3 or b in gor or ad == b.decode("latin-1"):
                    continue
                gor.add(b)
                z = katman(b, q.surum) if len(b) >= 16 else None
                if z:
                    if z[0] == "kod":
                        kod_incele(m, i, z[1], *islem, *z[2])
                    else:
                        kaynak(m, i, z[1], *islem, *z[2])
                    continue
                m.metin(b, i, *islem, f"{ad} içindeki sabit", sozcuk=len(b) < 200)
                m.diziler(b, i, f"{ad} fonksiyonunda", *islem, "sabiti al")
        try:
            for y in kod_dizileri(q):
                if all(0 <= x < 256 for x in y):
                    m.metin(bytes(y), i, *islem, f"{ad} içindeki sayı listesi", sozcuk=False)
                    m.diziler(bytes(y), i, f"{ad} fonksiyonunda", *islem, "sayı listesini al")
                m.metin(" ".join(map(str, y)), i, *islem, f"{ad} içindeki sayı listesi", sozcuk=False)
        except (ValueError, IndexError):
            pass
    y = m.t.cikti(f"{i.guvenli()}_python.txt", "\n".join(c))
    if y:
        m.r.ekle("KAYNAK KOD", f"{i.kisa()}: Python sabitleri ve komut listesi: {y}")
    pykod.yurut(m, i, k, *islem)


def kaynak(m, i, v, *islem):
    """Açılan Python kaynak kodu"""
    y = m.t.cikti(f"{i.guvenli()}_acilan_kod.py", v)
    if y:
        m.r.ekle("KAYNAK KOD", f"{i.kisa()}: gizlenmiş kodun açık hali: {y}")
    m.metin(v, i, *islem)
    from . import betik
    betik.python(m, i, v, *islem)


def pyc(m, i):
    s = surum(i.v)
    m.durum(f"{i.kisa()}: derlenmiş Python (.pyc), Python {'.'.join(map(str, s))}")
    m.r.ekle("PROGRAM", f"{i.kisa()}: derlenmiş Python dosyası (.pyc), Python {'.'.join(map(str, s))}")
    m.t.metin(i.v, i.yer, i.zincir, asil=True, sozcuk=False)
    k = coz(i.v)
    if k is None:
        m.not_al(f"{i.kisa()}: .pyc okunamadı, bozuk veya şifreli olabilir.")
        return
    kod_incele(m, i, k)


# ==================== PyInstaller ====================

HAZIR = re.compile(r"^(?:pyi_rth|pyi-|_pyi|pyimod|sitecustomize$|usercustomize$|struct$|PYZ|out00|pyiboot)|^(?:.*/)?(?:base_library\.zip|python\d*\.dll|lib(?:python|ssl|crypto|z|bz2|lzma|ffi|sqlite|tcl|tk|expat|readline|ncurses|tinfo|mpdec|gcc|stdc)|VCRUNTIME|MSVC|api-ms|ucrtbase|_\w+\.(?:pyd|cpython)|lib-dynload|.*\.(?:pyd|so(?:\.\d+)*|dll|manifest)$)", re.I)


def pyinstaller(m, i):
    v = i.v
    k = v.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e")
    if k < 0:
        return False
    try:
        for bic in ("!8sIIII64s", "!8sIIII"):
            q = v[k:k + struct.calcsize(bic)]
            if len(q) < struct.calcsize(bic):
                continue
            _, boy, tk, tb, pv = struct.unpack(bic, q)[:5]
            pk = k + struct.calcsize(bic) - boy
            if 0 <= pk < k and tk < boy and tb < boy:
                break
        else:
            return False
    except struct.error:
        return False
    s = (pv // 100, pv % 100) if pv >= 100 else (pv // 10, pv % 10)
    toc, o, c = v[pk + tk:pk + tk + tb], 0, []
    while o + 18 <= len(toc):
        n, a, sb, ub, sik, tip = struct.unpack("!IIIIBc", toc[o:o + 18])
        if n < 18:
            break
        c.append((toc[o + 18:o + n].rstrip(b"\0").decode("utf-8", "replace"), a, sb, sik, tip.decode("latin-1")))
        o += n
    m.durum(f"{i.kisa()}: PyInstaller paketi, Python {s[0]}.{s[1]}, {len(c)} dosya")
    m.r.ekle("PROGRAM", f"{i.kisa()}: PyInstaller ile yapılmış, Python {s[0]}.{s[1]}, içinde {len(c)} dosya")
    al = lambda a, b, z: zlib.decompress(v[pk + a:pk + a + b]) if z else v[pk + a:pk + a + b]
    moduller = set()
    for ad, a, b, z, tip in c:
        try:
            d = al(a, b, z)
        except zlib.error:
            continue
        if tip in "zZ":
            moduller |= pyz(m, i, d, s, ad)
            continue
        if tip == "s" or tip == "M" or tip == "m":
            if HAZIR.match(ad):
                continue
            q = coz(d, s) if d[:1] in (b"c", b"\xe3") else coz(d)
            if q:
                m.r.ekle("PROGRAM", f"  asıl program: {ad}.pyc")
                bas = {(2, 7): 62211, (3, 5): 3351, (3, 6): 3379, (3, 7): 3394, (3, 8): 3413, (3, 9): 3425, (3, 10): 3439, (3, 11): 3495, (3, 12): 3531, (3, 13): 3571, (3, 14): 3627}.get(s, 3413)
                m.t.yaz(os.path.join("cikan_dosyalar", os.path.basename(ad) + ".pyc"), struct.pack("<H", bas) + b"\r\n" + b"\0" * (12 if s >= (3, 7) else 8 if s >= (3, 3) else 4) + (d if d[:1] in (b"c", b"\xe3") else d[16:]))
                kod_incele(m, i, q, f"PyInstaller paketini aç ({ad}.pyc)")
        elif not HAZIR.match(ad) and not re.search(r"(?i)certifi|cacert\.pem|\.dist-info|[/\\]licen[sc]e", ad) and tip != "o" and len(d) < 50_000_000 and "/tcl" not in ad and "/tk" not in ad:
            m.dosya(d, i, f"PyInstaller paketini aç ({ad})", ad=ad, goster=40)
    if moduller:
        m.r.ekle("PROGRAM", "  içindeki Python kütüphaneleri: " + ", ".join(sorted(moduller)[:40]))
    return True


STD = None


def pyz(m, i, d, s, ad):
    """PYZ arşivi: kütüphaneler ve yarışmacının kendi modülleri"""
    global STD
    if STD is None:
        import sys
        STD = set(getattr(sys, "stdlib_module_names", ())) | {"imp", "sitecustomize", "usercustomize", "distutils", "asyncore", "asynchat", "smtpd", "pkg_resources", "setuptools", "encodings", "numpy", "PIL", "cryptography", "Crypto", "Cryptodome", "requests", "urllib3", "certifi", "chardet", "idna", "pygame", "win32com", "six", "charset_normalizer", "_pyi_rth_utils", "_distutils_hack", "Queue", "StringIO", "cPickle", "cStringIO", "ConfigParser", "HTMLParser", "commands", "sets", "md5", "sha", "robotparser", "urllib2", "urlparse", "httplib", "mimetools", "rfc822", "UserDict", "SocketServer", "BaseHTTPServer", "cookielib", "Cookie", "dummy_thread", "thread", "Tkinter", "repr", "new", "user", "exceptions", "markupbase", "htmllib", "sgmllib", "__future__", "dummy_threading", "_strptime", "stringprep", "popen2", "macpath", "os2emxpath", "ntpath", "posixpath", "genericpath", "macurl2path", "copy_reg", "sre", "sre_compile", "sre_constants", "sre_parse", "types", "string", "warnings", "linecache", "atexit", "anydbm", "dbhash", "dumbdbm", "whichdb", "bsddb", "xmlrpclib", "SimpleXMLRPCServer", "DocXMLRPCServer", "SimpleHTTPServer", "CGIHTTPServer", "htmlentitydefs", "multifile", "mimify", "MimeWriter", "mhlib", "statvfs", "stringold", "strop", "toaiff", "sunaudio", "fpformat", "ihooks", "imputil", "compiler", "hotshot", "Bastion", "rexec", "audiodev", "dircache", "future_builtins", "hashlib", "platform", "nturl2path", "opcode", "dis", "inspect", "token", "tokenize", "tkMessageBox", "tkFileDialog", "tkSimpleDialog", "Tix", "ScrolledText", "ttk", "pywintypes", "pythoncom", "win32api", "win32con", "win32pdh", "win32pdhutil", "xmllib", "sys", "codecs", "locale", "gettext", "optparse", "formatter", "pydoc", "pyreadline", "colorama", "termcolor", "flask", "jinja2", "werkzeug", "pyasn1", "pycparser", "cffi", "nacl", "bcrypt", "paramiko", "simplejson", "docopt", "tqdm", "psutil", "altgraph", "macholib", "pefile", "tornado", "zmq", "IPython", "matplotlib", "scipy", "pandas", "dateutil", "pytz", "yaml", "lxml", "bs4", "soupsieve", "html5lib", "socks", "sockshandler", "OpenSSL", "attr", "click", "markupsafe", "itsdangerous", "importlib_metadata", "importlib_resources", "zipp", "typing_extensions", "packaging", "wheel", "pip", "test", "unittest"}
    u = set()
    if d[:4] != b"PYZ\0":
        return u
    try:
        n = struct.unpack("!I", d[8:12])[0]
        t = Marshal(d[n:], s).oku()
        t = t.items() if isinstance(t, dict) else t
        for ad_, (tip, a, b) in t:
            ad_ = _s(ad_)
            kok = ad_.split(".")[0]
            u.add(kok)
            if kok in STD or kok.startswith(("_", "pyi")):
                continue
            w = d[a:a + b]
            try:
                w = zlib.decompress(w)
            except zlib.error:
                m.not_al(f"{i.kisa()}: PyInstaller içindeki {ad_} modülü şifreli (pyi-key ile paketlenmiş).")
                continue
            q = coz(w, s)
            if q and m.vakit():
                kod_incele(m, i, q, f"PyInstaller paketini aç (modül {ad_})")
    except (ValueError, struct.error, IndexError, TypeError, RecursionError):
        m.not_al(f"{i.kisa()}: PyInstaller'ın kütüphane arşivi ({ad}) okunamadı.")
    return {x for x in u if x not in STD and not x.startswith("_")}
