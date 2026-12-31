""".NET sanal makinesi için temel sınıf kitaplığının (System.*) karşılıkları."""
import base64
import functools
import hashlib
import hmac
import math
import re
import struct

from . import sifre
from .netvm import AD, SARMA, Dizi, I8, Kutu, NetHata, Nesne, Ref, RvaRef, Temsil, daralt, w32
from .sanal import Bitti

AD_KISA = {**AD, **{v: v for v in AD.values()}}


class Yb:
    """StringBuilder"""
    def __init__(self, s=""):
        self.s = list(s)


def bd(v):
    d = Dizi(v)
    d.tip = "byte"
    return d


def ba(x):
    return bytes(y & 255 for y in x) if x is not None else b""


def yz(vm, x, t="", b=""):
    """Nesne → yazı (ToString)"""
    if isinstance(x, Kutu):
        t, x = x.t, x.x
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    if t == "char" and isinstance(x, int):
        return chr(x)
    if t == "bool":
        return "True" if x else "False"
    if isinstance(x, int):
        if t in ("uint", "ulong"):
            x &= (1 << SARMA[t][0]) - 1
        m = re.fullmatch(r"([xXdDnN])(\d*)", b or "")
        if m:
            g = m.group(1)
            if g in "xX":
                y = format(x & ((1 << SARMA.get(t, (32,))[0]) - 1), g)
            else:
                y = str(x)
            return y.rjust(int(m.group(2) or 0), "0")
        return str(int(x))
    if isinstance(x, float):
        return repr(x)[:-2] if x == int(x) and abs(x) < 1e15 else repr(x) if x == x and abs(x) != math.inf else "NaN"
    if isinstance(x, Yb):
        return "".join(x.s)
    if isinstance(x, Dizi):
        return f"System.{x.tip.capitalize()}[]" if x.tip in SARMA else "System.Object[]"
    if isinstance(x, Nesne):
        n = vm.bul_sanal(x, "ToString", b"\x20\0", 0)
        if n:
            return vm.cagir(n, [x]) or ""
        if "mesaj" in x.d:
            return f"{x.tip}: {x.d['mesaj']}"
        if x.tip == "Tarih":
            return "01.01.2024 00:00:00"
        return x.tip
    return str(x)


def bicim(vm, f, a):
    def g(m):
        if m.group(0) == "{{":
            return "{"
        if m.group(0) == "}}":
            return "}"
        i = int(m.group(1))
        if i >= len(a):
            vm.hata("System.FormatException", "Index (zero based) must be greater than or equal to zero")
        y = yz(vm, a[i], b=(m.group(3) or "")[1:])
        n = int((m.group(2) or ",0")[1:])
        if abs(n) > 100_000:
            raise Bitti("çok büyük veri")
        return y.rjust(n) if n >= 0 else y.ljust(-n)
    return re.sub(r"\{\{|\}\}|\{(\d+)(,-?\d+)?(:[^}]*)?\}", g, f)


def ek(vm, a, p):
    """string.Format / Console.Write argümanları"""
    if len(a) == 1 and isinstance(a[0], Dizi) and p[-1:] == ["object[]"]:
        return list(a[0])
    return a


KODLAMA = {"ASCII": "ascii", "UTF8": "utf-8", "Unicode": "utf-16-le", "Default": "cp1254", "Latin1": "latin-1", "BigEndianUnicode": "utf-16-be", "UTF32": "utf-32-le", "UTF7": "utf-7"}


def hep(vm, x):
    """IEnumerable → liste"""
    if x is None:
        vm.hata("System.ArgumentNullException", "Value cannot be null.")
    if isinstance(x, str):
        return [ord(c) for c in x]
    if isinstance(x, Nesne):
        if isinstance(x.x, (list, dict, set)):
            return list(x.x) if not isinstance(x.x, dict) else [_kv(k, v) for k, v in x.x.items()]
        if x.x is not None and hasattr(x.x, "__iter__"):
            return list(x.x)
        for ad in ("GetEnumerator",):
            n = next((n for (t, a), l_ in vm.yon.items() if t == x.tip and a.endswith(ad) for n in l_), 0)
            if n:
                e, c = vm.cagir(n, [x]), []
                return _gez(vm, e, c)
        if any(a == "MoveNext" for t, a in vm.yon if t == x.tip):
            return _gez(vm, x, [])
    return list(x) if isinstance(x, (list, tuple)) else []


def _gez(vm, e, c):
    m = next((l_[0] for (t, a), l_ in vm.yon.items() if t == e.tip and a == "MoveNext"), 0)
    cu = next((l_[0] for (t, a), l_ in vm.yon.items() if t == e.tip and a.endswith("get_Current")), 0)
    while m and cu and vm.cagir(m, [e]) and len(c) < 1_000_000:
        c.append(vm.cagir(cu, [e]))
    return c


def _kv(k, v):
    o = Nesne("KeyValuePair")
    o.d = {"Key": k, "Value": v}
    return o


def yeni(vm, tip, a, p):
    k = tip.split("<")[0].split("`")[0]
    kisa = k.rsplit(".", 1)[-1].split("/")[-1]
    if tip.startswith("System.Func") or tip.startswith("System.Action") or len(a) == 2 and isinstance(a[1], tuple) and a[1][:1] == ("yontem",):
        return Temsil(a[0], a[1][1])
    if kisa == "String":
        if len(a) == 2 and isinstance(a[0], int):
            if a[1] > 5_000_000:
                raise Bitti("çok büyük veri")
            return chr(a[0]) * a[1]
        x = a[0] or []
        y = "".join(chr(c) for c in (x if len(a) < 3 else x[a[1]:a[1] + a[2]]))
        vm.uret(y, vm.s.yer)
        return y
    o = Nesne(k)
    if kisa in ("Span", "ReadOnlySpan", "Memory", "ReadOnlyMemory"):
        if a and isinstance(a[0], RvaRef):
            t = tip[tip.find("<") + 1:tip.rfind(">")] if "<" in tip else "byte"
            return _hazir_veri(vm, a[0].alan, AD_KISA.get(t, t), a[1])
        if a and isinstance(a[0], Ref):                 # tek öğeli aralık
            return _tipli([a[0].al()], "object")
        return _aralik_al(vm, *a)
    if kisa == "DefaultInterpolatedStringHandler":
        o.x = ""
        return o
    if kisa == "StringBuilder":
        return Yb(a[0] if a and isinstance(a[0], str) else "")
    if kisa in ("List", "ArrayList", "Stack", "Queue", "LinkedList", "Collection"):
        o.x = hep(vm, a[0]) if a and not isinstance(a[0], int) else []
    elif kisa in ("Dictionary", "Hashtable", "SortedDictionary", "SortedList"):
        o.x = dict(a[0].x) if a and isinstance(a[0], Nesne) and isinstance(a[0].x, dict) else {}
    elif kisa in ("HashSet", "SortedSet"):
        o.x = dict.fromkeys(hep(vm, a[0])) if a and not isinstance(a[0], int) else {}
        o.d["kume"] = True
    elif kisa == "Random":
        o.x = NetRnd(a[0] if a else 0)
    elif kisa.endswith("Exception"):
        o.tip = k
        o.d["mesaj"] = next((x for x in a if isinstance(x, str)), "")
    elif kisa in ("ValueTuple", "Tuple"):
        o.d = {f"Item{i + 1}": x for i, x in enumerate(a)}
    elif kisa in ("MemoryStream",):
        o.x = bytearray(ba(a[0]) if a and isinstance(a[0], list) else b"")
        o.d["k"] = 0
        if a and isinstance(a[0], Dizi):
            o.d["asil"] = a[0]                          # new MemoryStream(dizi): yazılanlar dizinin kendisine gider
    elif kisa in ("CryptoStream",):
        o.d.update(alt=a[0], don=a[1], kip=a[2])
        o.x = bytearray()
    elif kisa in ("GZipStream", "DeflateStream"):
        import zlib
        o.x = bytearray()
        if a[1] == 0:
            try:
                d = bytes(getattr(a[0], "x", b"") or b"")[a[0].d.get("k", 0):]
                o.x = bytearray(zlib.decompressobj(31 if kisa[0] == "G" else -15).decompress(d, 20_000_000))
                vm.uret(bytes(o.x), vm.s.yer)
            except zlib.error:
                vm.hata("System.IO.InvalidDataException")
        o.d["k"] = 0
    elif kisa in ("StreamReader", "BinaryReader", "StreamWriter", "BinaryWriter"):
        if a and isinstance(a[0], str):
            vm.s.olay.append(("dosya açma", a[0]))
            if "Reader" in kisa:
                vm.hata("System.IO.FileNotFoundException", f"Could not find file '{a[0]}'.")
        o.d["alt"] = a[0] if a and isinstance(a[0], Nesne) else None
        o.d["kodlama"] = a[1] if len(a) > 1 and isinstance(a[1], Nesne) else None
        if "Reader" in kisa and o.d["alt"] is not None:
            _bosalt(vm, o.d["alt"])
    elif kisa == "Rfc2898DeriveBytes":
        t = a[1] if len(a) > 1 else Dizi()
        o.x = hashlib.pbkdf2_hmac("sha1", _by(a[0]), _by(t), min(a[2] if len(a) > 2 else 1000, 200_000), 256)
        o.d["k"] = 0
    elif kisa in ("DateTime",):
        o.tip = "Tarih"
    elif kisa in ("BigInteger",):
        return I8(a[0]) if isinstance(a[0], int) else int.from_bytes(ba(a[0]), "little", signed=True)
    elif re.match(r"(?:Rijndael|Aes|TripleDES|DES|RC2)", kisa):
        o.d.update(tur="DES" if kisa.startswith("DES") else "3DES" if kisa.startswith("Triple") else "AES", Mode=1, Padding=2, Key=None, IV=None)
    elif re.match(r"(?:MD5|SHA1|SHA256|SHA384|SHA512|HMAC)", kisa):
        o.d["ozet"] = re.match(r"(?:HMAC)?(MD5|SHA\d+)", kisa).group(1).lower()
        if kisa.startswith("HMAC"):
            o.d["hk"] = ba(a[0]) if a else b""
    elif kisa in ("Uri", "WebClient", "TcpClient", "Mutex", "Process", "ProcessStartInfo", "FileInfo", "HttpClient") and any(isinstance(x, str) for x in a):
        vm.s.olay.append((f"{kisa} oluşturma", " ".join(str(x) for x in a if isinstance(x, (str, int)))))
    return o


def _hazir_veri(vm, alan, t, n=None):
    """Dosyadaki hazır veriden dizi (boyu alanın türünden veya verilen sayıdan)"""
    b = SARMA.get(t, (32, 1))[0] // 8 if t not in ("double", "float") else 8 if t == "double" else 4
    if n is None:
        M = vm.M
        g, _ = M.sig_tip(M.blob(M.T[4][alan - 1][2]), 1)
        n = next((x[1] for x in M.T.get(15, []) if M.tip.get(x[2]) == g), 0) // b or {"long": 8, "ulong": 8, "int": 4, "uint": 4, "short": 2, "byte": 1}.get(g, 0) // b
    v = vm.M.k.rva(vm.M.fv.get(alan, 0), n * b)
    return _tipli([struct.unpack("<d" if b == 8 else "<f", v[i:i + b])[0] if t in ("double", "float") else daralt(int.from_bytes(v[i:i + b], "little"), t) for i in range(0, len(v) - b + 1, b)], t)


def _by(x):
    return x.encode() if isinstance(x, str) else ba(x)


def _bosalt(vm, s):
    """CryptoStream'i (okuma kipi) çöz"""
    if isinstance(s, Nesne) and s.tip.endswith("CryptoStream") and not s.d.get("tamam"):
        if s.d["kip"] == 0:
            s.x = bytearray(_donustur(vm, s.d["don"], bytes(getattr(s.d["alt"], "x", b"") or b"")[s.d["alt"].d.get("k", 0):]))
        else:
            y = _donustur(vm, s.d["don"], bytes(s.x))
            s.d["alt"].x += y
        s.d["tamam"], s.d["k"] = True, 0


def _donustur(vm, d, v):
    a = d.d["alg"]
    try:
        y = sifre.blok(a.d["tur"], {1: "CBC", 2: "ECB", 4: "CFB", 3: "OFB"}.get(a.d["Mode"], "CBC"), ba(d.d["Key"]), ba(d.d["IV"]), v, d.d["coz"], a.d["Padding"] == 2, a.d.get("FeedbackSize", 8))
        if d.d["coz"] and a.d["Padding"] == 3:
            y = y.rstrip(b"\0")
    except ValueError as h:
        vm.hata("System.Security.Cryptography.CryptographicException", str(h))
    vm.uret(y, vm.s.yer)
    return y


class NetRnd:
    """System.Random (.NET Framework algoritması)"""
    def __init__(self, t):
        m, s = 2147483647, [0] * 56
        z = 161803398 - (m if t == -2147483648 else abs(int(t)))
        s[55] = z
        k = 1
        for i in range(1, 55):
            j = 21 * i % 55
            s[j] = k
            k = z - k
            if k < 0:
                k += m
            z = s[j]
        for _ in range(4):
            for i in range(1, 56):
                s[i] = w32(s[i] - s[1 + (i + 30) % 55])
                if s[i] < 0:
                    s[i] += m
        self.s, self.a, self.b = s, 0, 21

    def orn(self):
        self.a = self.a % 55 + 1
        self.b = self.b % 55 + 1
        r = self.s[self.a] - self.s[self.b]
        if r == 2147483647:
            r -= 1
        if r < 0:
            r += 2147483647
        self.s[self.a] = r
        return r

    def dbl(self):
        return self.orn() * (1.0 / 2147483647)


TAM = re.compile(r"\s*[+-]?\d+\s*")


def _parse(vm, s, t):
    if s is None:
        vm.hata("System.ArgumentNullException", "Value cannot be null.")
    if t in ("double", "float", "decimal"):
        try:
            return float(s.replace(",", "."))
        except ValueError:
            vm.hata("System.FormatException", "Input string was not in a correct format.")
    if not TAM.fullmatch(s):
        vm.hata("System.FormatException", "Input string was not in a correct format.")
    x = int(s)
    b, i = SARMA.get(t, (32, 1))
    al, us = (-(1 << b - 1), (1 << b - 1) - 1) if i and t not in ("uint", "ulong") else (0, (1 << b) - 1)
    if not al <= x <= us:
        vm.hata("System.OverflowException", "Value was either too large or too small.")
    return daralt(x, t)


def esit(vm, a, b, ad="karşılaştırma"):
    if isinstance(a, Kutu):
        a = a.x
    if isinstance(b, Kutu):
        b = b.x
    if isinstance(a, (str, int)) and isinstance(b, (str, int)) and not isinstance(a, bool):
        vm.kiyas(a, b, vm.s.yer)
        return type(a) in (int, I8) and type(b) in (int, I8) and int(a) == int(b) or a == b
    if isinstance(a, tuple) and isinstance(b, tuple):
        return a == b
    return a is b or a is None and b is None


def _tur_adi(vm, x):
    """System.Type nesnesi → tür adı"""
    from .netvm import AD
    x = x.x if isinstance(x, Nesne) else x
    if isinstance(x, tuple) and len(x) == 2:
        t = x[1] if x[0] == "tur" else vm.M.jeton_tip(x[1])
        return AD.get(t, t)
    return "object"


class Aralik(Dizi):
    """Span / Memory: başka bir dizinin bir bölümü. Yazılanlar asıl diziye de gider."""
    asil, bas = None, 0


def _aralik_al(vm, x, b=0, n=None):
    if x is None:
        return _tipli([], "object")
    if isinstance(x, str):
        return _tipli([ord(c) for c in (x[b:] if n is None else x[b:b + n])], "char")
    if isinstance(x, Nesne) and isinstance(x.x, list):
        if not isinstance(x.x, Dizi):
            x.x = Dizi(x.x)
        x = x.x
    if b == 0 and (n is None or n == len(x)):
        return x
    n = len(x) - b if n is None else n
    if b < 0 or n < 0 or b + n > len(x):
        vm.hata("System.ArgumentOutOfRangeException", "Specified argument was out of the range of valid values.")
    y = Aralik(x[b:b + n])
    y.tip = x.tip
    y.asil, y.bas = (x.asil, x.bas + b) if isinstance(x, Aralik) else (x, b)
    return y


def _tipli(v, t):
    y = Dizi(v)
    y.tip = t
    return y


def _yaz(d, i, x):
    d[i] = daralt(x, d.tip)
    if isinstance(d, Aralik):
        d.asil[d.bas + i] = d[i]


def _span(vm, kisa, ad, o, a, p, yer, tip):
    if kisa == "CollectionsMarshal":
        if ad == "SetCount":
            x = a[0].x if isinstance(a[0].x, Dizi) else Dizi(a[0].x)
            z = vm.sifir(vm.genel[0]) if vm.genel else None
            x[:] = (x + [z] * min(max(0, a[1] - len(x)), 5_000_000))[:a[1]]
            a[0].x = x
            return None
        return _aralik_al(vm, a[0])
    if kisa == "MemoryExtensions" or ad in ("op_Implicit", "op_Explicit"):
        if ad in ("AsSpan", "AsMemory", "op_Implicit", "op_Explicit"):
            return _aralik_al(vm, *a[:3])
        o, a = a[0], a[1:]
        o = _aralik_al(vm, o)
        if ad in ("SequenceEqual", "Equals", "StartsWith", "EndsWith"):
            b = _aralik_al(vm, a[0])
            if o.tip == "char":
                x, y = ("".join(map(chr, q)) for q in (o, b))
                return int(_yazi(vm, ad if ad != "SequenceEqual" else "Equals", x, [y], ["string"], yer) or 0)
            x = o[:len(b)] if ad == "StartsWith" else o[len(o) - len(b):] if ad == "EndsWith" else o
            if all(isinstance(q, int) for q in x + b):
                vm.kiyas(ba(x), ba(b), yer)
            return int(list(x) == list(b))
        if ad == "Reverse":
            for i, x in enumerate(list(o)[::-1]):
                _yaz(o, i, x)
            return None
        if ad in ("Contains", "IndexOf", "LastIndexOf"):
            x = a[0]
            i = next((i for i in (range(len(o)) if ad != "LastIndexOf" else range(len(o) - 1, -1, -1)) if (o[i] == x if not isinstance(x, list) else o[i:i + len(x)] == x)), -1)
            return int(i >= 0) if ad == "Contains" else i
        if ad in ("Trim", "TrimStart", "TrimEnd") and o.tip == "char":
            x = "".join(map(chr, o))
            return _aralik_al(vm, x.strip() if ad == "Trim" else x.lstrip() if ad == "TrimStart" else x.rstrip())
        if ad in ("ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant") and o.tip == "char":
            for i, x in enumerate(o):
                _yaz(a[0], i, ord((chr(x).upper() if "Upper" in ad else chr(x).lower())[0]))
            return len(o)
        return None
    if ad in ("get_Empty",):
        return _tipli([], "object")
    o = o if isinstance(o, list) else _aralik_al(vm, o)
    if ad in ("get_Item", "GetPinnableReference"):
        i = a[0] if a else 0
        if not 0 <= i < len(o):
            vm.hata("System.IndexOutOfRangeException", "Index was outside the bounds of the array.")
        return Ref(lambda: o[i], lambda x: _yaz(o, i, x))
    if ad in ("get_Length",):
        return len(o)
    if ad == "get_IsEmpty":
        return int(not o)
    if ad == "get_Span":
        return o
    if ad == "Slice":
        return _aralik_al(vm, o, *a)
    if ad == "ToArray":
        y = _tipli(o, o.tip)
        vm.don(y, yer)
        return y
    if ad == "ToString":
        return "".join(map(chr, o)) if o.tip == "char" else "System.Span"
    if ad in ("CopyTo", "TryCopyTo"):
        for i, x in enumerate(o):
            _yaz(a[0], i, x)
        return 1
    if ad in ("Fill", "Clear"):
        for i in range(len(o)):
            _yaz(o, i, a[0] if ad == "Fill" else vm.sifir(o.tip) if o.tip else 0)
        return None
    if ad == "GetEnumerator":
        n = Nesne("SpanGezgin")
        n.x = Gezgin(o)
        return n
    if ad in ("op_Equality", "op_Inequality"):
        return int((a[0] == a[1]) == (ad == "op_Equality"))
    return None


def cagir(vm, tip, ad, o, a, p, donus):
    s = vm.s
    k = tip.split("<")[0].split("`")[0]
    kisa = k.rsplit(".", 1)[-1].split("/")[-1]
    yer = s.yer
    if isinstance(o, Nesne) and o.tip == "SpanGezgin":
        g = o.x
        if ad == "MoveNext":
            g.k += 1
            return int(g.k < len(g.l))
        i = g.k
        return Ref(lambda: g.l[i], lambda x: _yaz(g.l, i, x)) if ad == "get_Current" else None
    if kisa in ("Span", "ReadOnlySpan", "Memory", "ReadOnlyMemory", "MemoryExtensions", "CollectionsMarshal"):
        return _span(vm, kisa, ad, o, a, p, yer, tip)
    if kisa == "DefaultInterpolatedStringHandler":      # $"... {x} ..."
        if ad == "AppendLiteral":
            o.x += a[0] or ""
        elif ad == "AppendFormatted":
            x, t = a[0], vm.genel[0] if vm.genel else p[0]
            y = "".join(map(chr, x)) if isinstance(x, Dizi) and x.tip == "char" else yz(vm, x, AD_KISA.get(t, t), next((q for q in a[1:] if isinstance(q, str)), ""))
            n = next((q for q in a[1:] if isinstance(q, int)), 0)
            o.x += y.rjust(n) if n >= 0 else y.ljust(-n)
        elif ad in ("ToStringAndClear", "ToString"):
            vm.uret(o.x, yer)
            return o.x
        return None
    # ---------------- derleme (assembly), çalışırken üretilen kod
    if ad in ("GetExecutingAssembly", "GetCallingAssembly", "GetEntryAssembly") and (kisa == "Assembly"):
        return vm.__dict__.setdefault("_derleme", Nesne("System.Reflection.Assembly"))
    if ad in ("DefineDynamicAssembly", "DefineDynamicModule", "DefineType"):
        n = Nesne("System.Reflection.Emit." + {"DefineType": "TypeBuilder"}.get(ad, "ModuleBuilder"))
        n.d["yontem"] = {}
        return n
    if ad == "DefineMethod" and isinstance(o, Nesne):
        n = Nesne("System.Reflection.Emit.MethodBuilder")
        t = lambda x: _tur_adi(vm, x)
        n.d.update(donus=t(a[2]) if len(a) > 2 else "void", prm=[t(x) for x in (a[3] or [])] if len(a) > 3 and isinstance(a[3], list) else [], kod=b"")
        o.d.setdefault("yontem", {})[a[0]] = n
        return n
    if ad == "CreateMethodBody" and isinstance(o, Nesne):
        o.d["kod"] = ba(a[0])[:a[1]]
        s.olay.append(("çalışırken kod üretme", f"IL: {o.d['kod'].hex()[:200]}"))
        return None
    if ad in ("CreateType", "CreateTypeInfo") and isinstance(o, Nesne) and "yontem" in o.d:
        return o
    if ad == "CreateInstance" and kisa == "Activator" and a and isinstance(a[0], Nesne) and "yontem" in a[0].d:
        return a[0]
    if ad in ("InvokeMember", "GetMethod") and isinstance(o, Nesne) and "yontem" in o.d:
        n = o.d["yontem"].get(a[0])
        if n is None or ad == "GetMethod":
            return n
        g = next((x for x in a[::-1] if isinstance(x, Dizi)), [])
        return vm.ham_il(n.d["kod"], n.d["prm"], n.d["donus"], [x.x if isinstance(x, Kutu) else x for x in g])
    if ad == "Invoke" and isinstance(o, Nesne) and "kod" in o.d and "prm" in o.d:
        return vm.ham_il(o.d["kod"], o.d["prm"], o.d["donus"], [x.x if isinstance(x, Kutu) else x for x in (a[-1] or [])])
    if ad == "GetElementType" and isinstance(o, Nesne):
        t = _tur_adi(vm, o)
        return Nesne("System.Type", ("tur", t[:-2] if t.endswith("[]") else t))
    if ad == "CreateInstance" and kisa == "Array":
        t = _tur_adi(vm, a[0])
        z = vm.sifir(t)
        y = Dizi([z] * min(max(a[1], 0), 5_000_000))
        y.tip = t
        return y
    # ---------------- programa gömülü kaynaklar
    K = getattr(vm, "kaynaklar", None) or {}
    if ad == "GetManifestResourceStream" and a and isinstance(a[-1], str):
        s.olay.append(("Assembly.GetManifestResourceStream", a[-1]))
        if a[-1] not in K:
            return None
        n = Nesne("System.IO.MemoryStream")
        n.x, n.d["k"] = bytearray(K[a[-1]]), 0
        return n
    if ad == "GetManifestResourceNames":
        y = Dizi(K)
        y.tip = "string"
        return y
    if kisa == "ResourceManager" and ad in ("GetObject", "GetString", "GetStream") and a and isinstance(a[0], str):
        from .dotnet import resources
        for k_, v in K.items():
            for q, w in resources(v):
                if q == a[0] and k_.endswith(".resources"):
                    if ad == "GetString":
                        return w.decode("utf-8", "replace") if isinstance(w, bytes) else w
                    return bd(w) if isinstance(w, (bytes, bytearray)) else w
        return None
    # ---------------- konsol
    if kisa == "Console":
        if ad in ("WriteLine", "Write"):
            if len(a) > 1 and p[0] == "string":
                y = bicim(vm, a[0] or "", ek(vm, a[1:], p))
            elif a and p[0] == "char[]":
                y = "".join(map(chr, a[0] or []))
            else:
                y = yz(vm, a[0], p[0]) if a else ""
            vm.yaz(y + ("\n" if ad == "WriteLine" else ""))
            return None
        if ad == "ReadLine":
            return vm.satir()
        if ad in ("Read", "ReadKey"):
            if ad == "Read":
                y = vm.satir()
                return ord(y[0]) if y else -1
            n = Nesne("ConsoleKeyInfo")
            n.d["KeyChar"] = 13
            return n
        return Nesne("Konsol") if ad.startswith("get_") and donus not in SARMA else 0
    if ad == "get_KeyChar" or ad == "get_Key" and not (isinstance(o, Nesne) and "tur" in o.d):
        return o.d.get("KeyChar", 13) if isinstance(o, Nesne) else 13
    # ---------------- yazı
    if kisa == "String":
        return _yazi(vm, ad, o, a, p, yer)
    if isinstance(o, Yb):
        return _yb(vm, o, ad, a, p, yer)
    if kisa == "Char":
        c = chr(a[0]) if a and isinstance(a[0], int) else a[0][a[1]] if len(a) > 1 else chr(o) if isinstance(o, int) else ""
        if ad == "ToString":
            return c if a else chr(o)
        if ad in ("ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant"):
            y = c.upper() if "Upper" in ad else c.lower()
            return ord(y) if len(y) == 1 else ord(c)
        if ad in ("Parse",):
            return ord(a[0])
        if ad == "GetNumericValue":
            return float(int(c)) if c.isdigit() else -1.0
        if ad == "Equals":
            return int(esit(vm, o, a[0]))
        if ad == "CompareTo":
            return o - (a[0].x if isinstance(a[0], Kutu) else a[0])
        f = {"IsDigit": str.isdigit, "IsNumber": str.isnumeric, "IsLetter": str.isalpha, "IsLetterOrDigit": str.isalnum, "IsUpper": str.isupper, "IsLower": str.islower, "IsWhiteSpace": str.isspace, "IsPunctuation": lambda x: x in "!\"#%&'()*,-./:;?@[\\]_{}", "IsControl": lambda x: ord(x) < 32, "IsSymbol": lambda x: x in "$+<=>^`|~", "IsAscii": lambda x: ord(x) < 128}.get(ad)
        return int(f(c)) if f else 0
    if k in AD and AD[k] in SARMA or kisa in ("Double", "Single", "Decimal"):
        t = AD.get(k, "double")
        if ad == "Parse":
            if len(a) > 1 and isinstance(a[1], int) and a[1] & 0x200:
                try:
                    return daralt(int(a[0], 16), t)
                except ValueError:
                    vm.hata("System.FormatException", "Input string was not in a correct format.")
            return _parse(vm, a[0], t)
        if ad == "TryParse":
            r = next(x for x in a if isinstance(x, Ref))
            try:
                r.koy(_parse(vm, a[0], t))
                return 1
            except NetHata:
                r.koy(0 if t in SARMA else 0.0)
                return 0
        if ad == "ToString":
            return yz(vm, o, t, a[0] if a and isinstance(a[0], str) else "")
        if ad == "Equals":
            return int(esit(vm, o, a[0]))
        if ad == "CompareTo":
            return (o > a[0]) - (o < a[0])
        if ad == "GetHashCode":
            return w32(int(o))
    # ---------------- dönüştürme
    if kisa == "Convert":
        return _convert(vm, ad, a, p)
    if kisa == "Encoding" or isinstance(o, Nesne) and o.tip == "Kodlama":
        if ad == "GetEncoding":
            n = Nesne("Kodlama")
            n.x = {1254: "cp1254", 65001: "utf-8", 28591: "latin-1", 437: "cp437", 1252: "cp1252", 1200: "utf-16-le"}.get(a[0], "latin-1") if isinstance(a[0], int) else a[0]
            return n
        if ad.startswith("get_") and ad[4:] in KODLAMA:
            n = Nesne("Kodlama")
            n.x = KODLAMA[ad[4:]]
            return n
        c = o.x if isinstance(o, Nesne) and o.x else {"UTF8Encoding": "utf-8", "ASCIIEncoding": "ascii", "UnicodeEncoding": "utf-16-le"}.get(o.tip.rsplit(".", 1)[-1] if isinstance(o, Nesne) else "", "utf-8")
        if ad == "GetBytes":
            x = a[0] if isinstance(a[0], str) else "".join(map(chr, a[0]))
            return bd(x.encode(c, "replace"))
        if ad in ("GetString", "GetChars"):
            b = ba(a[0])
            b = b[a[1]:a[1] + a[2]] if len(a) > 2 else b
            y = b.decode(c, "replace")
            vm.uret(y, yer)
            if ad == "GetString":
                return y
            d = Dizi(map(ord, y))
            d.tip = "char"
            return d
        if ad == "GetByteCount":
            return len(a[0].encode(c, "replace"))
        return 0
    if kisa in ("ASCIIEncoding", "UTF8Encoding", "UnicodeEncoding"):
        return cagir(vm, "System.Text.Encoding", ad, o, a, p, donus)
    if kisa == "BitConverter":
        if ad == "ToString":
            return "-".join(f"{x:02X}" for x in ba(a[0]))
        if ad == "GetBytes":
            t = p[0]
            return bd((int(a[0]) & (1 << SARMA.get(t, (32,))[0]) - 1).to_bytes(SARMA.get(t, (32,))[0] // 8, "little")) if t in SARMA else bd(struct.pack("<d", a[0]))
        n = {"ToInt32": ("int", 4), "ToUInt32": ("uint", 4), "ToInt16": ("short", 2), "ToUInt16": ("ushort", 2), "ToInt64": ("long", 8), "ToUInt64": ("ulong", 8), "ToChar": ("char", 2)}.get(ad)
        return daralt(int.from_bytes(ba(a[0])[a[1]:a[1] + n[1]], "little"), n[0]) if n else 0
    if kisa in ("Math", "MathF"):
        f = {"Abs": abs, "Max": max, "Min": min, "Pow": lambda x, y: float(x) ** y if abs(x) < 1e6 and abs(y) < 500 or x == 0 else math.inf, "Sqrt": lambda x: math.sqrt(x) if x >= 0 else math.nan, "Floor": math.floor, "Ceiling": math.ceil, "Round": lambda x, *z: round(x, *[n for n in z if isinstance(n, int)][:1]), "Sin": math.sin, "Cos": math.cos, "Tan": math.tan, "Log": lambda x, *z: math.log(x, *z), "Log10": math.log10, "Exp": math.exp, "Sign": lambda x: (x > 0) - (x < 0), "Truncate": math.trunc, "Atan2": math.atan2}.get(ad)
        try:
            y = f(*a) if f else 0
        except (ValueError, OverflowError):
            return math.nan
        return float(y) if donus in ("double", "float", "System.Decimal") else y
    # ---------------- diziler ve koleksiyonlar
    if kisa == "RuntimeHelpers":
        if ad == "InitializeArray":
            d, j = a[0], a[1][1]
            rva = vm.M.fv.get(j & 0xFFFFFF, 0)
            t = d.tip
            b = SARMA.get(t, (32, 1))[0] // 8 if t not in ("double", "float") else 8 if t == "double" else 4
            v = vm.M.k.rva(rva, b * len(d))
            for i in range(len(d)):
                q = v[b * i:b * i + b]
                d[i] = daralt(int.from_bytes(q, "little"), t) if t in SARMA else struct.unpack("<d" if b == 8 else "<f", q)[0]
        elif ad == "GetHashCode":
            return 1
        elif ad == "CreateSpan" and isinstance(a[0], tuple):
            return _hazir_veri(vm, a[0][1] & 0xFFFFFF, vm.genel[0] if vm.genel else "byte")
        elif ad == "GetSubArray":
            return _tipli(a[0][a[1].d["b"].x[0]:], a[0].tip) if isinstance(a[1], Nesne) and "b" in a[1].d else a[0]
        return None
    if kisa == "Array" or isinstance(o, Dizi) and ad in ("get_Length", "GetLength", "Clone", "CopyTo", "GetValue", "SetValue", "get_Rank", "GetUpperBound", "get_LongLength", "get_Count", "GetEnumerator", "get_Item", "set_Item", "Get", "Set"):
        return _dizi(vm, ad, o, a, yer)
    if kisa == "Buffer" and ad == "BlockCopy":
        x, i, y, j, n = a
        if x.tip == "byte" and y.tip == "byte":
            v = ba(x)[i:i + n]
            y[j:j + len(v)] = list(v)
        else:                                           # farklı türde diziler arasında bayt bayt kopya
            boy = lambda t: SARMA[t][0] // 8 if t in SARMA else 8 if t == "double" else 4
            hb = lambda d: b"".join(struct.pack({"double": "<d", "float": "<f"}[d.tip], q) if d.tip in ("double", "float") else (int(q) & (1 << 8 * boy(d.tip)) - 1).to_bytes(boy(d.tip), "little") for q in d)
            v, w, b = hb(x), bytearray(hb(y)), boy(y.tip)
            w[j:j + n] = v[i:i + n]
            y[:] = [struct.unpack("<d" if b == 8 else "<f", w[q:q + b])[0] if y.tip in ("double", "float") else daralt(int.from_bytes(w[q:q + b], "little"), y.tip) for q in range(0, len(y) * b, b)]
        return None
    if kisa in ("Enumerable", "ParallelEnumerable"):
        return _linq(vm, ad, a, yer, donus)
    if isinstance(o, Nesne) and isinstance(o.x, (list, dict)) or kisa in ("Enumerator", "IEnumerator") or ad in ("MoveNext", "get_Current") or ad == "GetEnumerator":
        return _kol(vm, o, ad, a, yer)
    if kisa == "KeyValuePair" or isinstance(o, Nesne) and o.tip == "KeyValuePair":
        return o.d.get(ad[4:]) if ad.startswith("get_") else None
    if kisa.startswith(("Tuple", "ValueTuple")):
        return o.d.get(ad[4:]) if ad.startswith("get_") else yeni(vm, "System.ValueTuple", a, p) if ad == "Create" else None
    # ---------------- delege
    if isinstance(o, Temsil) and ad in ("Invoke", "DynamicInvoke"):
        return vm.delege(o, a)
    if kisa == "Delegate" and ad == "Combine":
        if a[0] is None:
            return a[1]
        a[0].d.append(a[1])
        return a[0]
    if kisa == "Interlocked" and a and isinstance(a[0], Ref):
        x = a[0].al()
        if ad == "CompareExchange":
            if x is a[2] or isinstance(x, int) and isinstance(a[2], int) and x == a[2]:
                a[0].koy(a[1])
            return x
        y = {"Exchange": lambda: a[1], "Increment": lambda: w32(x + 1), "Decrement": lambda: w32(x - 1), "Add": lambda: w32(x + a[1])}[ad]()
        a[0].koy(y)
        return x if ad == "Exchange" else y
    # ---------------- rastgele, zaman
    if isinstance(o, Nesne) and isinstance(o.x, NetRnd):
        r = o.x
        if ad == "Next":
            if not a:
                return r.orn()
            al, us = (0, a[0]) if len(a) == 1 else a
            return al + int(r.dbl() * (us - al))
        if ad == "NextDouble":
            return r.dbl()
        if ad == "NextBytes":
            for i in range(len(a[0])):
                a[0][i] = r.orn() % 256
            return None
    # ---------------- şifreleme
    if isinstance(o, Nesne) and "tur" in o.d:
        if ad.startswith("set_"):
            x = a[0]
            o.d[ad[4:]] = x
            return None
        if ad in ("GenerateKey", "GenerateIV", "get_Key", "get_IV"):
            x = ad[-2:] if ad.endswith("IV") else "Key"
            if o.d.get(x) is None or ad[0] == "G":
                o.d[x] = Dizi([0] * ({"DES": 8, "3DES": 24 if x == "Key" else 8}.get(o.d["tur"]) or (16 if x == "IV" else int(o.d.get("KeySize", 256)) // 8)))
            return o.d[x] if ad[0] == "g" else None
        if ad in ("CreateDecryptor", "CreateEncryptor"):
            n = Nesne("Donusturucu")
            n.d = {"alg": o, "coz": ad == "CreateDecryptor", "Key": a[0] if a else o.d["Key"], "IV": a[1] if len(a) > 1 else o.d["IV"]}
            return n
        if ad.startswith("get_"):
            return o.d.get(ad[4:], {"BlockSize": 128 if o.d["tur"] == "AES" else 64, "KeySize": 256}.get(ad[4:]))
        return None
    if isinstance(o, Nesne) and o.tip == "Donusturucu":
        if ad == "TransformFinalBlock":
            return bd(_donustur(vm, o, ba(a[0])[a[1]:a[1] + a[2]]))
        return None
    if ad == "Create" and re.match(r"(?:MD5|SHA\d+|Aes|Rijndael|TripleDES|DES)", kisa):
        return yeni(vm, tip, [], [])
    if isinstance(o, Nesne) and "ozet" in o.d and ad in ("ComputeHash", "HashData"):
        v = ba(a[0]) if isinstance(a[0], list) else bytes(a[0].x or b"")
        h = hmac.new(o.d["hk"], v, o.d["ozet"]) if "hk" in o.d else hashlib.new(o.d["ozet"], v)
        s.uretilen.setdefault(h.hexdigest().encode(), yer)
        return bd(h.digest())
    if ad == "HashData" and re.match(r"(?:MD5|SHA\d+)", kisa):
        return bd(hashlib.new(kisa.lower(), ba(a[0])).digest())
    if isinstance(o, Nesne) and o.tip.endswith("Rfc2898DeriveBytes") and ad == "GetBytes":
        y = o.x[o.d["k"]:o.d["k"] + a[0]]
        o.d["k"] += a[0]
        return bd(y)
    # ---------------- akışlar
    if isinstance(o, Nesne) and (isinstance(o.x, bytearray) or "alt" in o.d):
        return _akis(vm, o, ad, a, p, yer)
    # ---------------- pencereler
    if kisa in ("MessageBox", "Interaction", "MsgBox") or ad in ("MsgBox", "InputBox"):
        if ad == "InputBox":
            return vm.satir() or ""
        vm.yaz(" ".join(yz(vm, x) for x in a if isinstance(x, (str, Kutu, int)) and not type(x) is int) + "\n")
        return 1
    if kisa == "Application" and ad == "Run":
        vm.dugmeler(a[0] if a else None)
        return None
    if ad.startswith("add_") and a and isinstance(a[0], Temsil):
        if re.match(r"add_(?:Click|Load|Shown|KeyDown|KeyPress|TextChanged|MouseClick|Tick|CheckedChanged|Command|Activated)$", ad):
            vm.olaylar.append(a[0])
        return None
    if ad in ("get_Text", "get_Password") and "string" == donus:
        x = vm.metin_kutu.get(id(o))
        if x is None or x == "" and (tip.endswith(("TextBox", "TextBoxBase", "Control", "PasswordBox")) or o is not None and getattr(o, "tip", "").endswith("TextBox")):
            x = vm.metin_kutu[id(o)] = vm.satir() or ""
        return x
    if ad in ("set_Text", "set_Content", "set_Title"):
        x = yz(vm, a[0])
        vm.metin_kutu[id(o)] = x
        if x and not vm.derin < 2:
            vm.yaz(x + "\n") if vm.s.okunan or vm.metin_kutu else None
        return None
    # ---------------- sistem
    if kisa in ("Environment", "Application") and ad in ("Exit", "FailFast", "ExitThread"):
        raise Bitti("çıkış")
    if kisa == "Environment":
        if ad == "GetEnvironmentVariable":
            s.olay.append(("ortam değişkeni okuma", yz(vm, a[0])))
            return None
        if ad == "GetCommandLineArgs":
            d = Dizi(["challenge.exe", *vm.arg_])
            d.tip = "string"
            return d
        return {"get_UserName": "kali", "get_MachineName": "BILGISAYAR", "get_NewLine": "\r\n", "get_TickCount": 100000, "get_ProcessorCount": 4, "get_CurrentDirectory": "C:\\"}.get(ad, "" if donus == "string" else 0)
    if kisa == "Debugger":
        s.olay.append(("hata ayıklayıcı kontrolü", f"Debugger.{ad.replace('get_', '')}"))
        return 0
    if kisa == "Thread" and ad == "Sleep" or kisa == "Task" and ad == "Delay":
        s.olay.append(("bekleme", f"{a[0]} ms"))
        return None
    if kisa in ("DateTime", "DateTimeOffset", "TimeSpan", "Stopwatch") or isinstance(o, Nesne) and o.tip == "Tarih":
        if donus in ("int", "long"):
            return {"get_Year": 2024, "get_Month": 1, "get_Day": 1, "get_Ticks": I8(638396640000000000)}.get(ad, 0)
        if donus == "string":
            return "2024"
        if donus in ("double", "bool"):
            return 0
        return Nesne("Tarih")
    if kisa in ("Registry", "RegistryKey"):
        if a and isinstance(a[0], str):
            s.olay.append((f"kayıt defteri ({ad})", " | ".join(yz(vm, x) for x in a)))
        return None if ad in ("GetValue", "OpenSubKey") and False else Nesne("Microsoft.Win32.RegistryKey") if donus.endswith("RegistryKey") else None
    if kisa in ("File", "Directory", "Path", "Process", "WebClient", "Dns", "Mutex", "FileStream", "HttpClient", "TcpClient", "Assembly") or k.startswith(("System.Net", "System.Diagnostics")):
        if kisa == "Path":
            return {"Combine": lambda: "\\".join(yz(vm, x) for x in a), "GetFileName": lambda: a[0].replace("/", "\\").rsplit("\\", 1)[-1], "GetTempPath": lambda: "C:\\Temp\\"}.get(ad, lambda: a[0] if a else "")()
        y = [yz(vm, x) if not isinstance(x, list) else ba(x)[:200].decode("latin-1") for x in a if isinstance(x, (str, list, Kutu))]
        if y:
            s.olay.append((f"{kisa}.{ad}", " | ".join(y)[:1000]))
        if ad.startswith("Read"):
            d = getattr(vm, "dosyalar", {}).get(a[0].replace("\\", "/").rsplit("/", 1)[-1])
            if d is None:
                vm.hata("System.IO.FileNotFoundException", f"Could not find file '{a[0]}'.")
            if ad == "ReadAllText":
                return d.decode("utf-8", "replace")
            if ad == "ReadAllBytes":
                return bd(d)
            q = Dizi(d.decode("utf-8", "replace").splitlines())
            q.tip = "string"
            return q
        for x in a[1:]:
            if isinstance(x, (str, Dizi)) and ad.startswith(("Write", "Append")):
                s.yazi.append(x.encode() if isinstance(x, str) else ba(x) if x.tip == "byte" else b"")
        return 0 if donus in SARMA else "" if donus == "string" else Nesne(donus)
    if kisa == "Regex":
        try:
            r = o.d.get("r") if isinstance(o, Nesne) else None
            x, d = (a[0], a[1]) if r is None and len(a) > 1 else (a[0], r)
            if d is None or len(x) > 5000 or len(d) > 300:
                return 0 if donus in SARMA else None
            if ad == "IsMatch":
                return int(re.search(d, x) is not None)
            if ad == "Replace":
                return re.sub(d, re.sub(r"\$(\d)", r"\\\1", a[-1]), x)
        except re.error:
            pass
        return None
    # ---------------- nesne
    if ad == "ToString":
        return yz(vm, o, AD.get(k, ""), a[0] if a and isinstance(a[0], str) else "")
    if ad in ("Equals", "ReferenceEquals", "op_Equality"):
        x, y = (o, a[0]) if o is not None and len(a) == 1 else a[:2] if len(a) > 1 else (o, a[0])
        return int(esit(vm, x, y))
    if ad == "op_Inequality":
        return int(not esit(vm, a[0], a[1]))
    if ad == "GetHashCode":
        return hash(o) & 0x7FFFFFFF if isinstance(o, (int, str)) else 1
    if ad == "GetType" or ad == "GetTypeFromHandle":
        return Nesne("System.Type", a[0] if ad == "GetTypeFromHandle" and a else o)
    if isinstance(o, Nesne) and "mesaj" in o.d:
        return {"get_Message": o.d["mesaj"], "get_StackTrace": "", "get_InnerException": None}.get(ad)
    if ad == ".ctor":
        if isinstance(o, Nesne) and a and isinstance(a[0], str) and "Exception" in tip:
            o.d["mesaj"] = a[0]
        return None
    if isinstance(o, Nesne) and ad.startswith("get_"):
        if ad in o.d:
            return o.d[ad]
        if donus not in SARMA and donus not in ("string", "double", "float"):
            o.d[ad] = y = Nesne(donus)
            return y
    if isinstance(o, Nesne) and ad.startswith("set_"):
        o.d["get_" + ad[4:]] = a[0]
        return None
    if donus in SARMA:
        return 0
    if donus in ("double", "float"):
        return 0.0
    if donus == "string":
        return ""
    return Nesne(donus) if donus != "void" else None


def _yazi(vm, ad, o, a, p, yer):
    if ad in ("op_Equality", "op_Inequality", "Equals", "Compare", "CompareOrdinal", "CompareTo"):
        x, y = (o, a[0]) if o is not None and ad in ("Equals", "CompareTo") else (a[0], a[1])
        y = y.x if isinstance(y, Kutu) else y
        kucuk = any(t == "bool" and v for t, v in zip(p, a)) or any(isinstance(v, int) and v in (1, 3, 5) for v in a[1:] if type(v) is int)
        if isinstance(x, str) and isinstance(y, str):
            vm.kiyas(x, y, yer)
            if kucuk:
                x, y = x.lower(), y.lower()
        if ad in ("Compare", "CompareOrdinal", "CompareTo"):
            x, y = x or "", y or ""
            return (x > y) - (x < y)
        return int((x == y) == (ad != "op_Inequality"))
    if ad in ("Concat", "Join"):
        if ad == "Join":
            q = a[1:]
            d = q[0] if len(q) == 1 else q
            t = getattr(d, "tip", p[1].strip("[]") if len(p) > 1 else "")
            el = d.x if isinstance(d, Nesne) and isinstance(d.x, list) else d if isinstance(d, list) else hep(vm, d)
            tek = "char" if "char" in (p[1] if len(p) > 1 else "") or t == "char" else t
            r = (a[0] if isinstance(a[0], str) else chr(a[0]) if isinstance(a[0], int) else "").join(yz(vm, x, tek) for x in el)
        else:
            d = a[0] if len(a) == 1 and not isinstance(a[0], (str, Kutu)) and a[0] is not None else a
            el = d if isinstance(d, list) else hep(vm, d)
            r = "".join(yz(vm, x, "char" if "char" in "".join(p) else "") for x in el)
        if len(r) > 10_000_000:
            raise Bitti("çok büyük veri")
        vm.uret(r, yer)
        return r
    if ad == "Format":
        a = [x for x, t in zip(a, p) if "IFormatProvider" not in t]
        r = bicim(vm, a[0], ek(vm, a[1:], p))
        vm.uret(r, yer)
        return r
    if ad in ("IsNullOrEmpty", "IsNullOrWhiteSpace"):
        return int(not (a[0] or "").strip() if "White" in ad else not a[0])
    if ad == "Copy":
        return a[0]
    if o is None:
        if not a or ad not in ("Intern",):
            vm.hata("System.NullReferenceException", "Object reference not set to an instance of an object.")
        return a[0]
    if ad == "get_Length":
        return len(o)
    if ad == "get_Chars":
        if not 0 <= a[0] < len(o):
            vm.hata("System.IndexOutOfRangeException", "Index was outside the bounds of the array.")
        return ord(o[a[0]])
    y = lambda x: chr(x) if isinstance(x, int) else x or ""
    if ad == "Substring":
        i = a[0]
        n = a[1] if len(a) > 1 else len(o) - i
        if i < 0 or n < 0 or i + n > len(o):
            vm.hata("System.ArgumentOutOfRangeException", "Index and length must refer to a location within the string.")
        return o[i:i + n]
    if ad == "ToCharArray":
        d = Dizi(ord(c) for c in (o[a[0]:a[0] + a[1]] if len(a) > 1 else o))
        d.tip = "char"
        return d
    if ad in ("ToUpper", "ToUpperInvariant"):
        return o.upper()
    if ad in ("ToLower", "ToLowerInvariant"):
        return o.lower()
    if ad in ("Trim", "TrimStart", "TrimEnd"):
        c = "".join(map(chr, a[0])) if a and isinstance(a[0], list) and a[0] else chr(a[0]) if a and isinstance(a[0], int) else None
        return {"Trim": o.strip, "TrimStart": o.lstrip, "TrimEnd": o.rstrip}[ad](c)
    if ad == "Replace":
        r = o.replace(y(a[0]), y(a[1]))
        vm.uret(r, yer)
        return r
    if ad in ("StartsWith", "EndsWith", "Contains"):
        x = y(a[0])
        if len(x) > 1:
            vm.kiyas(o[:len(x)] if ad == "StartsWith" else o[-len(x):] if ad == "EndsWith" else o, x, yer, "strncmp" if ad == "StartsWith" else "strstr")
        return int({"StartsWith": o.startswith, "EndsWith": o.endswith, "Contains": lambda z: z in o}[ad](x))
    if ad in ("IndexOf", "LastIndexOf"):
        return o.find(y(a[0]), *([a[1]] if len(a) > 1 and p[1] == "int" else [])) if ad == "IndexOf" else o.rfind(y(a[0]))
    if ad == "IndexOfAny":
        return min((o.find(chr(c)) for c in a[0] if chr(c) in o), default=-1)
    if ad == "Split":
        c = [chr(x) for x in a[0]] if isinstance(a[0], list) and a[0] and isinstance(a[0][0], int) else list(a[0]) if isinstance(a[0], list) else [y(a[0])]
        r = re.split("|".join(re.escape(x) for x in c if x), o) if any(c) else o.split()
        if any(type(x) is int and x & 1 for x, t in zip(a[1:], p[1:]) if t != "int"):
            r = [x for x in r if x]
        d = Dizi(r)
        d.tip = "string"
        return d
    if ad in ("PadLeft", "PadRight"):
        c = chr(a[1]) if len(a) > 1 else " "
        if a[0] > 1_000_000:
            raise Bitti("çok büyük veri")
        return o.rjust(a[0], c) if ad == "PadLeft" else o.ljust(a[0], c)
    if ad == "Remove":
        return o[:a[0]] + (o[a[0] + a[1]:] if len(a) > 1 else "")
    if ad == "Insert":
        return o[:a[0]] + a[1] + o[a[0]:]
    if ad == "ToString":
        return o
    if ad == "GetHashCode":
        return w32(functools.reduce(lambda h, c: h * 31 + ord(c), o, 0))
    if ad == "GetEnumerator":
        return _kol(vm, o, ad, a, yer)
    return o


def _yb(vm, o, ad, a, p, yer):
    if ad.startswith("Append"):
        if ad == "AppendFormat":
            t = bicim(vm, a[0], ek(vm, a[1:], p))
        elif len(a) == 2 and p[0] == "char":
            t = chr(a[0]) * a[1]
        elif a and isinstance(a[0], Dizi):
            t = "".join(map(chr, a[0]))
        else:
            t = yz(vm, a[0], p[0]) if a else ""
        o.s.extend(t + ("\r\n" if ad == "AppendLine" else ""))
        if len(o.s) > 5_000_000:
            raise Bitti("çok büyük veri")
        return o
    if ad == "ToString":
        r = "".join(o.s)
        r = r[a[0]:a[0] + a[1]] if len(a) > 1 else r
        vm.uret(r, yer)
        return r
    if ad == "get_Length":
        return len(o.s)
    if ad == "set_Length":
        del o.s[a[0]:]
        return None
    if ad == "get_Chars":
        return ord(o.s[a[0]])
    if ad == "set_Chars":
        o.s[a[0]] = chr(a[1])
        return None
    if ad == "Insert":
        o.s[a[0]:a[0]] = list(yz(vm, a[1], p[1]))
    elif ad == "Remove":
        del o.s[a[0]:a[0] + a[1]]
    elif ad == "Clear":
        o.s.clear()
    elif ad == "Replace":
        c = lambda x: chr(x) if isinstance(x, int) else x or ""
        o.s = list("".join(o.s).replace(c(a[0]), c(a[1])))
    return o


def _convert(vm, ad, a, p):
    x, t = a[0], p[0]
    if isinstance(x, Kutu):
        x, t = x.x, x.t
    if ad == "FromBase64String":
        try:
            y = base64.b64decode(re.sub(r"\s", "", x), validate=True)
        except ValueError:
            vm.hata("System.FormatException", "The input is not a valid Base-64 string")
        vm.uret(y, vm.s.yer)
        return bd(y)
    if ad == "ToBase64String":
        y = base64.b64encode(ba(x)).decode()
        vm.uret(y, vm.s.yer)
        return y
    if ad == "FromHexString":
        return bd(bytes.fromhex(x))
    if ad == "ToHexString":
        return ba(x).hex().upper()
    hedef = {"ToInt32": "int", "ToUInt32": "uint", "ToInt64": "long", "ToUInt64": "ulong", "ToByte": "byte", "ToSByte": "sbyte", "ToInt16": "short", "ToUInt16": "ushort", "ToChar": "char", "ToBoolean": "bool", "ToDouble": "double", "ToSingle": "float", "ToDecimal": "double"}.get(ad)
    if ad == "ToString":
        if len(a) > 1 and isinstance(a[1], int) and a[1] in (2, 8, 16) and isinstance(x, int):
            return format(x & ((1 << SARMA.get(t, (32,))[0]) - 1), {2: "b", 8: "o", 16: "x"}[a[1]])
        return yz(vm, x, t)
    if hedef is None:
        return x
    if x is None:
        return 0
    if isinstance(x, str):
        if hedef == "char":
            return ord(x) if len(x) == 1 else vm.hata("System.FormatException", "String must be exactly one character long.")
        if hedef == "bool":
            return int(x.strip().lower() == "true")
        if len(a) > 1 and type(a[1]) is int and a[1] in (2, 8, 16):
            try:
                return daralt(int(x, a[1]), hedef)
            except ValueError:
                vm.hata("System.FormatException", "Could not find any recognizable digits.")
        return _parse(vm, x, hedef)
    if hedef in ("double", "float"):
        return float(x)
    if hedef == "bool":
        return int(bool(x))
    if isinstance(x, float):
        x = round(x)
    b, i = SARMA[hedef]
    if hedef in ("byte", "char", "sbyte") and not (0 <= x < 1 << b or i and -(1 << b - 1) <= x < 1 << b - 1):
        vm.hata("System.OverflowException", "Value was either too large or too small.")
    return daralt(x, hedef)


def _dizi(vm, ad, o, a, yer):
    if ad in ("get_Length", "get_LongLength", "get_Count", "GetLength"):
        return len(o)
    if ad == "GetUpperBound":
        return len(o) - 1
    if ad == "Clone":
        d = Dizi(o)
        d.tip = o.tip
        return d
    if ad in ("GetValue", "get_Item", "Get"):
        return vm.oge(o, a[0])
    if ad in ("SetValue", "set_Item", "Set"):
        o[a[1] if ad == "SetValue" else a[0]] = a[0] if ad == "SetValue" else a[1]
        return None
    if ad == "CopyTo":
        a[0][a[1]:a[1] + len(o)] = list(o)
        return None
    if ad == "Reverse":
        if len(a) == 3:
            a[0][a[1]:a[1] + a[2]] = a[0][a[1]:a[1] + a[2]][::-1]
        else:
            a[0].reverse()
        return None
    if ad == "Copy" or ad == "ConstrainedCopy":
        if len(a) == 3:
            a[1][:a[2]] = a[0][:a[2]]
        else:
            a[2][a[3]:a[3] + a[4]] = a[0][a[1]:a[1] + a[4]]
        return None
    if ad == "Sort":
        if len(a) > 1 and isinstance(a[1], list):
            z = sorted(range(len(a[0])), key=lambda i: a[0][i])
            x, y = [a[0][i] for i in z], [a[1][i] for i in z]
            a[0][:], a[1][:] = x, y
        elif all(isinstance(x, (int, float)) for x in a[0]) or all(isinstance(x, str) for x in a[0]):
            a[0].sort()
        return None
    if ad == "IndexOf":
        return a[0].index(a[1]) if a[1] in a[0] else -1
    if ad == "Resize":
        d, n = a[0].al(), a[1]
        if n > 5_000_000:
            raise Bitti("çok büyük dizi")
        y = Dizi((list(d or []) + [vm.sifir(getattr(d, "tip", "byte"))] * n)[:n])
        y.tip = getattr(d, "tip", "byte")
        a[0].koy(y)
        return None
    if ad == "Empty":
        return Dizi()
    if ad == "GetEnumerator":
        return _kol(vm, o, ad, a, yer)
    if ad in ("ConvertAll", "Find", "Exists", "FindIndex", "TrueForAll", "ForEach", "FindAll"):
        return _linq(vm, {"ConvertAll": "Select", "Find": "FirstOrDefault", "Exists": "Any", "TrueForAll": "All", "FindAll": "Where", "ForEach": "Select"}.get(ad, ad), a, yer, "")
    return None


class Gezgin:
    def __init__(self, l_):
        self.l, self.k = l_, -1


def _kol(vm, o, ad, a, yer):
    """List, Dictionary, HashSet, Stack, Queue ve gezginler"""
    if isinstance(o, Nesne) and isinstance(o.x, Gezgin):
        g = o.x
        if ad == "MoveNext":
            g.k += 1
            return int(g.k < len(g.l))
        if ad == "get_Current":
            return g.l[g.k] if 0 <= g.k < len(g.l) else None
        return None
    if ad == "GetEnumerator":
        n = Nesne("Gezgin")
        n.x = Gezgin(hep(vm, o))
        return n
    if not isinstance(o, Nesne) or o.x is None:
        return 0 if ad == "MoveNext" else None
    x = o.x
    if ad == "get_Count" or ad == "get_Length":
        return len(x)
    if ad == "Clear":
        x.clear()
        return None
    if isinstance(x, dict):
        k = a[0].x if a and isinstance(a[0], Kutu) else a[0] if a else None
        if o.d.get("kume"):
            if ad == "Add":
                y = k not in x
                x[k] = None
                return int(y)
            if ad == "Contains":
                return int(k in x)
            return None
        if ad == "get_Item":
            if k not in x:
                vm.hata("System.Collections.Generic.KeyNotFoundException", "The given key was not present in the dictionary.")
            return x[k]
        if ad in ("set_Item", "Add", "TryAdd"):
            x[k] = a[1]
            return 1
        if ad in ("ContainsKey", "Contains"):
            return int(k in x)
        if ad == "ContainsValue":
            return int(k in x.values())
        if ad == "TryGetValue":
            a[1].koy(x.get(k, vm.sifir("int") if any(isinstance(y, int) for y in x.values()) else None))
            return int(k in x)
        if ad == "Remove":
            return int(x.pop(k, BOS) is not BOS)
        if ad in ("get_Keys", "get_Values"):
            n = Nesne("Liste")
            n.x = list(x if ad == "get_Keys" else x.values())
            return n
        return None
    if ad == "get_Item":
        return vm.oge(x, a[0]) if 0 <= a[0] < len(x) else vm.hata("System.ArgumentOutOfRangeException", "Index was out of range.")
    if ad == "set_Item":
        x[a[0]] = a[1]
    elif ad in ("Add", "Push", "Enqueue", "AddLast"):
        x.append(a[0])
        if len(x) > 3_000_000:
            raise Bitti("çok büyük dizi")
    elif ad == "AddRange":
        x.extend(hep(vm, a[0]))
    elif ad == "Insert":
        x.insert(a[0], a[1])
    elif ad == "RemoveAt":
        del x[a[0]]
    elif ad == "Remove":
        y = a[0] in x
        if y:
            x.remove(a[0])
        return int(y)
    elif ad == "RemoveRange":
        del x[a[0]:a[0] + a[1]]
    elif ad == "Contains":
        if isinstance(a[0], str) and len(x) < 200:
            for y in x:
                if isinstance(y, str):
                    vm.kiyas(a[0], y, yer)
        return int(a[0] in x)
    elif ad == "IndexOf":
        return x.index(a[0]) if a[0] in x else -1
    elif ad in ("ToArray",):
        d = Dizi(x)
        d.tip = o.d.get("tip") or ("string" if x and isinstance(x[0], str) else "byte" if x and all(isinstance(y, int) and 0 <= y < 256 for y in x) else "object")
        vm.don(d, yer)
        return d
    elif ad == "Reverse":
        x.reverse()
    elif ad == "Sort":
        try:
            x.sort()
        except TypeError:
            pass
    elif ad in ("Pop", "Dequeue", "Peek"):
        if not x:
            vm.hata("System.InvalidOperationException", "empty")
        return x[-1 if o.tip.endswith("Stack") else 0] if ad == "Peek" else x.pop(-1 if ad == "Pop" else 0)
    elif ad == "ForEach":
        for y in list(x):
            vm.delege(a[0], [y])
    elif ad in ("ConvertAll", "Find", "Exists", "FindIndex", "FindAll", "TrueForAll"):
        return _linq(vm, {"ConvertAll": "Select", "Find": "FirstOrDefault", "Exists": "Any", "TrueForAll": "All", "FindAll": "Where"}.get(ad, ad), [o, *a], yer, "")
    return None


BOS = object()


def _linq(vm, ad, a, yer, donus):
    def L(x):
        n = Nesne("Liste")
        n.x = list(x)
        return n
    if ad == "Range":
        return L(range(a[0], a[0] + min(a[1], 1_000_000)))
    if ad == "Repeat":
        return L([a[0]] * min(a[1], 1_000_000))
    if ad == "Empty":
        return L([])
    x = hep(vm, a[0])
    f = a[1] if len(a) > 1 else None
    g = lambda *z: vm.delege(f, list(z))
    n = len(vm.M.imza(vm.M.uye(f.u)[4])[2]) if isinstance(f, Temsil) else 0
    if ad == "Select":
        return L(g(y, i) if n == 2 else g(y) for i, y in enumerate(x))
    if ad == "SelectMany":
        return L(z for y in x for z in hep(vm, g(y)))
    if ad == "Where":
        return L(y for i, y in enumerate(x) if (g(y, i) if n == 2 else g(y)))
    if ad == "ToArray":
        d = Dizi(x)
        t = a[0] if not isinstance(a[0], Nesne) else None
        d.tip = getattr(t, "tip", "char" if isinstance(t, str) else "string" if x and isinstance(x[0], str) else "int")
        vm.don(d, yer)
        return d
    if ad in ("ToList", "AsEnumerable", "Cast", "OfType", "AsParallel"):
        return L(y.x if isinstance(y, Kutu) else y for y in x)
    if ad == "Reverse":
        return L(x[::-1])
    if ad == "Concat":
        return L(x + hep(vm, a[1]))
    if ad == "SequenceEqual":
        y = hep(vm, a[1])
        vm.kiyas(x, y, yer)
        return int(x == y)
    if ad == "Any":
        return int(any(g(y) for y in x) if f else bool(x))
    if ad == "All":
        return int(all(g(y) for y in x))
    if ad == "Count":
        return sum(1 for y in x if g(y)) if f else len(x)
    if ad == "Sum":
        y = sum(g(y) for y in x) if f else sum(x)
        return w32(y) if isinstance(y, int) and donus == "int" else y
    if ad in ("Max", "Min"):
        return (max if ad == "Max" else min)(map(g, x) if f else x)
    if ad in ("First", "FirstOrDefault", "Last", "LastOrDefault", "Single", "ElementAt", "Find"):
        if ad == "ElementAt":
            return x[a[1]]
        y = [z for z in x if g(z)] if f else x
        return (y[-1] if ad.startswith("Last") else y[0]) if y else None if ad.endswith("Default") else vm.hata("System.InvalidOperationException", "Sequence contains no elements")
    if ad == "FindIndex":
        return next((i for i, y in enumerate(x) if g(y)), -1)
    if ad == "Skip":
        return L(x[a[1]:])
    if ad == "Take":
        return L(x[:a[1]])
    if ad == "Zip":
        y = hep(vm, a[1])
        f2 = a[2] if len(a) > 2 else None
        return L(vm.delege(f2, [p, q]) if f2 else _kv(p, q) for p, q in zip(x, y))
    if ad == "Aggregate":
        if len(a) == 2:
            r = x[0]
            for y in x[1:]:
                r = g(r, y)
            return r
        r = a[1]
        for y in x:
            r = vm.delege(a[2], [r, y])
        return r
    if ad in ("OrderBy", "OrderByDescending"):
        return L(sorted(x, key=g, reverse=ad.endswith("ing")))
    if ad == "Distinct":
        return L(dict.fromkeys(x))
    if ad == "Contains":
        return int(a[1] in x)
    if ad == "ToDictionary":
        o = Nesne("Dictionary")
        o.x = {g(y): vm.delege(a[2], [y]) if len(a) > 2 else y for y in x}
        return o
    raise Bitti(f"desteklenmeyen LINQ işlevi: {ad}")


def _kodlama(e):
    t = str(e.d if isinstance(e, Nesne) else "") + str(getattr(e, "tip", "")) + str(getattr(e, "x", ""))
    return "utf-16-be" if re.search(r"(?i)bigendian|utf-16-?be", t) else "utf-16-le" if re.search(r"(?i)unicode|utf-?16", t) else "latin-1" if re.search(r"(?i)latin|default|1252|8859", t) else "utf-8"


def _akis(vm, o, ad, a, p, yer):
    s = o
    if "alt" in o.d and not o.tip.endswith("CryptoStream"):         # okuyucu, yazıcı
        t = o.d["alt"]
        z = re.fullmatch(r"Read(String|SByte|Byte|Char|Boolean|U?Int(?:16|32|64)|Single|Double)", ad)
        if z and t is not None and o.tip.endswith("BinaryReader"):
            v, k, z = bytes(t.x), t.d.get("k", 0), z.group(1)
            if z == "String":                           # boy 7 bitlik parçalarla yazılı
                n = kay = 0
                while k < len(v):
                    n |= (v[k] & 127) << kay
                    kay, k = kay + 7, k + 1
                    if v[k - 1] < 128:
                        break
                b = v[k:k + n]
                y = b.decode(_kodlama(o.d.get("kodlama")), "replace")
                vm.uret(y, yer)
            else:
                n = {"SByte": 1, "Byte": 1, "Char": 1, "Boolean": 1, "Single": 4, "Double": 8}.get(z) or int(z[-2:]) // 8
                b = v[k:k + n]
                if len(b) == n:
                    import struct
                    y = struct.unpack("<f" if z == "Single" else "<d", b)[0] if z in ("Single", "Double") else int.from_bytes(b, "little", signed=z[0] in "SI")
                    y = I8(y) if n == 8 and z != "Double" else y
            if len(b) < n:
                vm.hata("System.IO.EndOfStreamException")
            t.d["k"] = k + n
            return y
        if t is None:
            y = yz(vm, a[0]) if a else ""
            if ad.startswith("Write"):
                vm.s.yazi.append(y.encode())
            return None if not ad.startswith("Read") else ""
        if ad in ("ReadToEnd", "ReadLine", "ReadBytes"):
            b = bytes(t.x)[t.d.get("k", 0):]
            if ad == "ReadLine":
                b = b.split(b"\n")[0]
            if ad == "ReadBytes":
                b = b[:a[0]]
            t.d["k"] = t.d.get("k", 0) + len(b) + (ad == "ReadLine")
            y = b.decode("utf-8", "replace").rstrip("\r") if ad != "ReadBytes" else bd(b)
            vm.uret(bytes(b), yer)
            return y
        if ad in ("Write", "WriteLine"):
            t.x += (yz(vm, a[0], p[0]) + ("\r\n" if ad == "WriteLine" else "")).encode() if a and not isinstance(a[0], Dizi) else ba(a[0]) if a else b"\r\n"
        if ad in ("Close", "Dispose", "Flush"):
            _bosalt(vm, t)
        return None
    if ad in ("Write", "WriteByte"):
        v = ba(a[0])[a[1]:a[1] + a[2]] if ad == "Write" else bytes([a[0] & 255])
        z = s.d.get("asil")
        if z is None:
            s.x += v
            return None
        k = s.d.get("k", 0)
        if k + len(v) > len(z):
            vm.hata("System.NotSupportedException", "Memory stream is not expandable.")
        s.x[k:k + len(v)] = v
        z[k:k + len(v)] = list(v)
        s.d["k"] = k + len(v)
        return None
    if ad in ("FlushFinalBlock", "Close", "Dispose"):
        if s.tip.endswith("CryptoStream") and s.d["kip"] == 1:
            _bosalt(vm, s)
        return None
    if ad in ("Read", "ReadByte"):
        _bosalt(vm, s)
        k = s.d.get("k", 0)
        if ad == "ReadByte":
            s.d["k"] = k + 1
            return s.x[k] if k < len(s.x) else -1
        v = s.x[k:k + a[2]]
        a[0][a[1]:a[1] + len(v)] = list(v)
        s.d["k"] = k + len(v)
        return len(v)
    if ad == "ToArray":
        vm.uret(bytes(s.x), yer)
        return bd(s.x)
    if ad == "CopyTo":
        _bosalt(vm, s)
        a[0].x += s.x[s.d.get("k", 0):]
        return None
    if ad == "get_Length":
        return I8(len(s.x))
    if ad == "set_Position" or ad == "Seek":
        s.d["k"] = int(a[0])
        return I8(0)
    if ad == "get_Position":
        return I8(s.d.get("k", 0))
    return None
