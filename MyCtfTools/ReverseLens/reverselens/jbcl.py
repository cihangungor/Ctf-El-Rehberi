"""Java sanal makinesi için temel kitaplığın (java.lang, java.util, javax.crypto, swing) karşılıkları."""
import base64
import functools
import hashlib
import math
import re

from . import jbek, sifre
from .jvm import F4, ILKEL, Lam, Rnd, ac, bayt_, cevir, dz, kis
from .netbcl import Gezgin
from .netvm import I8, Dizi, Kutu, Nesne, w32, w64
from .sanal import Bitti


def anahtar_kaynagi(vm, k):
    """Anahtar, yazdığımız girdiden nasıl üretilmiş?"""
    g = [x for x in vm.kutular.values() if isinstance(x, str)] + bytes(vm.girdi).decode("utf-8", "replace").split("\n")
    for x in dict.fromkeys(g):
        b = x.encode("utf-8", "replace")
        if len(b) < 3:
            continue
        if b == k:
            return " (yazdığın metin)"
        if len(k) % len(b) == 0 and b * (len(k) // len(b)) == k:
            return f" (yazdığın metnin {len(k) // len(b)} kez tekrarı)"
        if b.ljust(len(k), b"\0") == k:
            return " (yazdığın metin, sonu 0 ile doldurulmuş)"
        for a in ("md5", "sha256", "sha1"):
            if hashlib.new(a, b).digest()[:len(k)] == k:
                return f" (yazdığın metnin {a.upper()} özeti)"
    return ""


def yz(vm, x, t=""):
    """toString"""
    if isinstance(x, Kutu):
        t, x = {v: k for k, v in ILKEL.items()}.get(x.t, ""), x.x
    if x is None:
        return "null"
    if isinstance(x, str):
        return x
    if t == "C":
        return chr(x)
    if t == "Z":
        return "true" if x else "false"
    if isinstance(x, int):
        return str(int(x))
    if isinstance(x, float):
        if x != x or abs(x) == math.inf:
            return "NaN" if x != x else "Infinity" if x > 0 else "-Infinity"
        return f"{x:.8g}" if isinstance(x, F4) and "." in f"{x:.8g}" else repr(float(x)) if abs(x) < 1e7 else f"{x:E}"
    if isinstance(x, Dizi):
        return "[" + x.tip + "@1b6d3586"
    if isinstance(x, Nesne):
        n = vm.bul(x.tip, "toString", "()Ljava/lang/String;")
        if n is not None:
            return vm.cagir(n, [x]) or "null"
        if x.d.get("yb") is not None:
            return "".join(x.d["yb"])
        if isinstance(x.x, list):
            return "[" + ", ".join(yz(vm, y) for y in x.x) + "]"
        if isinstance(x.x, dict):
            return "{" + ", ".join(f"{yz(vm, a)}={yz(vm, b)}" for a, b in x.x.items()) + "}"
        if isinstance(x.x, int):
            return str(int(x.x))
        if "mesaj" in x.d:
            return x.tip.replace("/", ".") + (f": {x.d['mesaj']}" if x.d["mesaj"] else "")
        return x.tip.replace("/", ".") + "@1b6d3586"
    return str(x)


def bicim(vm, f, a):
    a, i = list(a), 0

    def g(m):
        nonlocal i
        if m.group(3) == "n":
            return "\n"
        if m.group(3) == "%":
            return "%"
        x = a[i] if i < len(a) else vm.hata("java/util/MissingFormatArgumentException", m.group(0))
        i += 1
        y, h = ac(x), m.group(3)
        if len(re.sub(r"\D", "", m.group(1) or "")) > 5:
            raise Bitti("çok büyük veri")
        if h in "sS":
            s = yz(vm, x)
            return ("%" + (m.group(1) or "") + "s") % (s.upper() if h == "S" else s)
        if h == "b":
            return yz(vm, x)
        if h == "c":
            return chr(y) if isinstance(y, int) else str(y)
        if h in "xX" and isinstance(y, int) and y < 0:
            y += 1 << (64 if isinstance(y, I8) else 8 if isinstance(x, Kutu) and x.t == "byte" else 32)
        if h in "dxXo" and not isinstance(y, int):
            vm.hata("java/util/IllegalFormatConversionException", h)
        return ("%" + (m.group(1) or "").replace(",", "") + h) % y
    return re.sub(r"%([-+ 0#,]*\d*(?:\.\d+)?)?(\$)?([sSdxXcfobneE%])", g, f)


def kurucu(vm, c, o, a, q):
    """Kitaplık sınıfının kurucusu; yazı gibi yerli değer dönerse nesnenin yerine geçer"""
    k = c.split("/")[-1]
    if k == "String":
        if not a:
            return ""
        x = a[0]
        if isinstance(x, str):
            return x
        if isinstance(x, Nesne):
            return yz(vm, x)
        if x.tip == "C":
            y = "".join(map(chr, x if len(a) < 3 else x[a[1]:a[1] + a[2]]))
        else:
            e = a[-1]
            b = bayt_(x if len(a) < 3 or not isinstance(a[1], int) else x[a[1]:a[1] + a[2]])
            y = b.decode(e.x if isinstance(e, Nesne) and e.x else e if isinstance(e, str) else "utf-8", "replace")
        vm.uret(y, vm.s.yer)
        return y
    if o is None or jbek.kurucu(vm, c, o, a):
        return None
    if k in ("StringBuilder", "StringBuffer"):
        o.d["yb"] = list(yz(vm, a[0])) if a and not isinstance(a[0], int) else []
    elif k in ("Scanner", "BufferedReader", "InputStreamReader", "Console"):
        o.d["girdi"] = True
        x = a[0] if a else None
        if isinstance(x, str):
            o.d["metin"] = x
        elif isinstance(x, Nesne) and "dosya" in x.d:
            o.d["metin"] = ""
        elif isinstance(x, Nesne) and "metin" in x.d:
            o.d["metin"] = x.d["metin"]
    elif k in ("ArrayList", "LinkedList", "Vector", "Stack", "ArrayDeque", "PriorityQueue"):
        o.x = list(hep(vm, a[0])) if a and not isinstance(a[0], int) else []
    elif k in ("HashMap", "TreeMap", "LinkedHashMap", "Hashtable", "ConcurrentHashMap"):
        o.x = dict(a[0].x) if a and isinstance(a[0], Nesne) and isinstance(a[0].x, dict) else {}
    elif k in ("HashSet", "TreeSet", "LinkedHashSet"):
        o.x, o.d["kume"] = {anah(x): x for x in hep(vm, a[0])} if a and not isinstance(a[0], int) else {}, True
    elif k == "Random" or k == "SecureRandom":
        o.x = Rnd(a[0] if a and isinstance(a[0], int) else 0)
    elif k == "SecretKeySpec":
        o.x = bayt_(a[0])
        o.d["alg"] = a[-1]
    elif k in ("IvParameterSpec",):
        o.x = bayt_(a[0])
    elif k == "BigInteger":
        try:
            o.x = int(a[0], a[1] if len(a) > 1 else 10) if isinstance(a[0], str) else int.from_bytes(bayt_(a[-1]), "big", signed=len(a) == 1) if isinstance(a[-1], list) else 0
        except ValueError:
            vm.hata("NumberFormatException", f'For input string: "{a[0]}"')
    elif k in ("File", "FileReader", "FileInputStream", "FileWriter", "FileOutputStream", "URL", "Socket", "PrintWriter"):
        x = a[0]
        y = x if isinstance(x, str) else x.d.get("dosya", "") if isinstance(x, Nesne) else ""
        o.d["dosya"] = y
        vm.s.olay.append((f"{k} oluşturma", " ".join([y] + [str(z) for z in a[1:] if isinstance(z, int)])))
        if k in ("FileReader", "FileInputStream"):
            vm.hata("java/io/FileNotFoundException", y + " (No such file or directory)")
    elif k == "ByteArrayInputStream":
        o.d["metin"] = bayt_(a[0]).decode("latin-1")
    elif k in ("Thread",):
        o.d["is"] = a[0] if a else None
    elif k in ("Integer", "Long", "Character", "Boolean", "Byte", "Double"):
        return Kutu({"Integer": "int", "Long": "long", "Character": "char", "Boolean": "bool", "Byte": "byte", "Double": "double"}[k], a[0] if not isinstance(a[0], str) else int(a[0]))
    elif k.startswith("J") or "awt" in c or "swing" in c:
        y = next((x for x in a if isinstance(x, str)), "")
        if y:
            vm.kutular[id(o)] = y
    else:
        o.d["mesaj"] = next((x for x in a if isinstance(x, str)), "") if k.endswith(("Exception", "Error")) or vm.alt(o.tip, "java/lang/Exception") else o.d.get("mesaj", "")
    return None


def anah(x):
    """Sözlük anahtarı"""
    return (x.t, x.x) if isinstance(x, Kutu) else x


def geri(k):
    return Kutu(*k) if isinstance(k, tuple) else k


def hep(vm, x):
    if x is None:
        vm.hata("NullPointerException")
    if isinstance(x, Dizi):
        return [Kutu(ILKEL[x.tip], y) if x.tip in ILKEL else y for y in x]
    if isinstance(x, Nesne):
        if isinstance(x.x, dict):
            return [geri(k) for k in x.x] if x.d.get("kume") else [_giris(k, v) for k, v in x.x.items()]
        if isinstance(x.x, list):
            return list(x.x)
        if isinstance(x.x, Gezgin):
            return x.x.l[x.x.k + 1:]
        b = getattr(vm, "bul", None)                    # programın kendi yazdığı koleksiyon sınıfı
        if b and (n := b(x.tip, "toArray", "()[Ljava/lang/Object;")) is not None:
            return list(vm.cagir(n, [x]) or [])
        if b and (n := b(x.tip, "iterator", "()Ljava/util/Iterator;")) is not None:
            g, c = vm.cagir(n, [x]), []
            if isinstance(g, Nesne) and not isinstance(g.x, Gezgin):
                while len(c) < 5000 and vm.cagir(b(g.tip, "hasNext", "()Z"), [g]):
                    c.append(vm.cagir(b(g.tip, "next", "()Ljava/lang/Object;"), [g]))
                return c
            return hep(vm, g) if g is not None else []
    return []


def _giris(k, v):
    o = Nesne("Giris")
    o.d = {"k": geri(k), "v": v}
    return o


def _karsi(vm, a, b):
    """compareTo: kendi yazdığı Comparable sınıfları da olur"""
    if isinstance(a, Nesne) and hasattr(vm, "bul"):
        n = vm.bul(a.tip, "compareTo", "(Ljava/lang/Object;)I")
        if n is not None:
            return ac(vm.cagir(n, [a, b]))
    a, b = ac(a), ac(b)
    return (a > b) - (a < b)


def esit(vm, a, b):
    a, b = ac(a), ac(b)
    if isinstance(a, (str, int)) and isinstance(b, (str, int)):
        vm.kiyas(a, b, vm.s.yer)
        return type(a) is type(b) and a == b or isinstance(a, int) and isinstance(b, int) and int(a) == int(b)
    if isinstance(a, Nesne):
        n = vm.bul(a.tip, "equals", "(Ljava/lang/Object;)Z")
        if n is not None:
            return bool(vm.cagir(n, [a, b]))
        if isinstance(b, Nesne) and isinstance(a.x, (list, dict, int, bytes)):
            return a.x == b.x
    return a is b


def _sayi(vm, s, taban=10, boy=32):
    if s is None:
        vm.hata("NumberFormatException", "null")
    if not re.fullmatch(r"[+-]?[0-9a-zA-Z]+", s):
        vm.hata("NumberFormatException", f'For input string: "{s}"')
    try:
        x = int(s, taban)
    except ValueError:
        vm.hata("NumberFormatException", f'For input string: "{s}"')
    if not -(1 << boy - 1) <= x < 1 << boy - 1:
        vm.hata("NumberFormatException", f'For input string: "{s}"')
    return I8(x) if boy == 64 else x


def cagir(vm, c, u, o, a, q, dn):
    r = jbek.cagir(vm, c, u, o, a, q, dn)
    if r is not jbek.YOK:
        return r
    r = _cagir(vm, c, u, o, a, q, dn)
    return r


def _cagir(vm, c, u, o, a, q, dn):
    s, k, yer = vm.s, c.split("/")[-1], vm.s.yer
    if k == "PrintStream" or k == "PrintWriter" and isinstance(o, Nesne):
        if u in ("println", "print", "write", "append"):
            y = ("".join(map(chr, a[0])) if isinstance(a[0], Dizi) and a[0].tip == "C" else yz(vm, a[0], q[0]) if u != "write" or not isinstance(a[0], int) else chr(a[0] & 255)) if a else ""
            if k == "PrintWriter" and "dosya" in o.d:
                s.yazi.append(y.encode())
            else:
                vm.yaz(y + ("\n" if u == "println" else ""))
            return o
        if u in ("printf", "format"):
            vm.yaz(bicim(vm, a[-2], a[-1]))
            return o
        return None
    if isinstance(o, str) or k == "String":
        return _yazi(vm, u, o, a, q, yer)
    if isinstance(o, Nesne) and "yb" in o.d:
        return _yb(vm, u, o, a, q, yer)
    if isinstance(o, Nesne) and "girdi" in o.d or k == "Console" or o is not None and isinstance(o, Nesne) and o.tip == "java/lang/System.in":
        return _girdi(vm, u, o, a)
    if k in ("Integer", "Long", "Short", "Byte", "Character", "Boolean", "Double", "Float", "Number") or isinstance(o, Kutu):
        return _kutu(vm, k, u, o, a, q, dn)
    if k in ("Math", "StrictMath"):
        f = {"abs": abs, "max": max, "min": min, "pow": lambda x, y: math.pow(x, y), "sqrt": lambda x: math.sqrt(x) if x >= 0 else math.nan, "floor": math.floor, "ceil": math.ceil, "round": lambda x: math.floor(x + 0.5), "sin": math.sin, "cos": math.cos, "tan": math.tan, "log": lambda x: math.log(x) if x > 0 else -math.inf, "log10": math.log10, "exp": math.exp, "random": lambda: 0.5, "floorMod": lambda x, y: x % y, "floorDiv": lambda x, y: x // y, "cbrt": lambda x: math.copysign(abs(x) ** (1 / 3), x), "signum": lambda x: float((x > 0) - (x < 0))}.get(u)
        try:
            y = f(*a) if f else 0
        except (OverflowError, ValueError):
            y = math.inf
        return float(y) if dn == "D" else F4(y) if dn == "F" else I8(y) if dn == "J" else w32(y)
    if k == "System":
        if u == "exit":
            raise Bitti("çıkış")
        if u == "arraycopy":
            x, i, y, j, n = a
            if x is None or y is None:
                vm.hata("NullPointerException")
            if i < 0 or j < 0 or n < 0 or i + n > len(x) or j + n > len(y):
                vm.hata("ArrayIndexOutOfBoundsException")
            y[j:j + n] = x[i:i + n]
            return None
        if u == "getenv" and a and a[0] == "PATH" and hasattr(vm, "apk"):
            return "/system/bin:/system/xbin"
        if u in ("getenv", "getProperty"):
            s.olay.append(("ortam değişkeni okuma", yz(vm, a[0]) if a else ""))
            return {"line.separator": "\n", "os.name": "Linux", "user.name": "kali"}.get(a[0]) if a else None
        return I8(1700000000000) if dn == "J" else 1 if dn == "I" else "\n" if u == "lineSeparator" else None
    if k in ("Arrays", "Collections", "Objects", "List", "Set", "Map") and o is None:
        return _yardimci(vm, k, u, a, q, dn)
    if k in ("Stream", "IntStream", "LongStream", "Collectors") or isinstance(o, Nesne) and o.tip == "akis":
        return _akis(vm, k, u, o, a, q, dn)
    if isinstance(o, Nesne) and u in ("stream", "chars", "parallelStream"):
        n = Nesne("akis")
        n.x = hep(vm, o)
        return n
    if isinstance(o, Nesne) and isinstance(o.x, (list, dict, Gezgin)):
        return _kol(vm, u, o, a, yer)
    if isinstance(o, Nesne) and o.tip == "Giris":
        return {"getKey": o.d["k"], "getValue": o.d["v"]}.get(u)
    if isinstance(o, Nesne) and isinstance(o.x, Rnd):
        r = o.x
        if u == "nextInt":
            return r.n(32) if not a else r.sinir(a[0]) if len(a) == 1 else a[0] + r.sinir(a[1] - a[0])
        if u == "nextLong":
            return w64((r.n(32) << 32) + r.n(32))
        if u == "nextBoolean":
            return r.n(1) & 1
        if u == "nextDouble":
            return (((r.n(26) & 0x3FFFFFF) << 27) + (r.n(27) & 0x7FFFFFF)) * (1.0 / (1 << 53))
        if u == "nextBytes":
            i = 0
            while i < len(a[0]):
                x = r.n(32)
                for _ in range(4):
                    if i < len(a[0]):
                        a[0][i] = kis(x, "B")
                        x >>= 8
                        i += 1
            return None
        if u == "setSeed":
            o.x = Rnd(a[0])
        return None
    # ---------------- base64, özet, şifre
    if k == "Base64" and u.startswith("get"):
        return Nesne("b64", "url" if "Url" in u else "std")
    if isinstance(o, Nesne) and o.tip == "b64" or k in ("Base64$Decoder", "Base64$Encoder", "DatatypeConverter", "Base64"):
        x = a[0]
        if u in ("decode", "parseBase64Binary"):
            x = x if isinstance(x, str) else bayt_(x).decode("latin-1")
            try:
                y = base64.b64decode(re.sub(r"\s", "", x).replace("-", "+").replace("_", "/") + "=" * (-len(x) % 4))
            except ValueError:
                vm.hata("IllegalArgumentException", "Illegal base64 character")
            vm.uret(y, yer)
            return dz([kis(z, "B") for z in y])
        if u == "parseHexBinary":
            return dz([kis(z, "B") for z in bytes.fromhex(x)])
        if u == "printHexBinary":
            return bayt_(x).hex().upper()
        y = base64.b64encode(bayt_(x)).decode()
        vm.uret(y, yer)
        return y if dn.startswith("L") else dz(y.encode())
    if k == "MessageDigest" or k == "Mac":
        if u == "getInstance":
            n = Nesne("java/security/MessageDigest")
            n.x = bytearray()
            n.d["alg"] = a[0].replace("-", "").replace("Hmac", "").lower()
            return n
        if u == "isEqual":
            vm.kiyas(bayt_(a[0]), bayt_(a[1]), yer)
            return int(list(a[0]) == list(a[1]))
        if u == "init":
            o.d["hk"] = a[0].x
        if u == "update" or a and u in ("digest", "doFinal"):
            o.x += bayt_(a[0]) if isinstance(a[0], list) else bytes([a[0] & 255])
        if u in ("digest", "doFinal"):
            import hmac
            h = hmac.new(o.d["hk"], bytes(o.x), o.d["alg"]) if "hk" in o.d else hashlib.new(o.d["alg"], bytes(o.x))
            o.x = bytearray()
            s.uretilen.setdefault(h.hexdigest().encode(), yer)
            return dz([kis(z, "B") for z in h.digest()])
        return None
    if k == "Cipher":
        if u == "getInstance":
            n = Nesne("javax/crypto/Cipher")
            p = a[0].split("/") + ["ECB", "PKCS5Padding"]
            n.d.update(alg={"DESede": "3DES"}.get(p[0], p[0]), kip=p[1] if len(p) > 3 else "ECB", dolgu="No" not in (p[2] if len(p) > 4 else "PKCS5Padding"))
            return n
        if u == "init":
            o.d.update(coz=a[0] == 2, k=a[1].x if isinstance(a[1], Nesne) else b"", iv=a[2].x if len(a) > 2 and isinstance(a[2], Nesne) and isinstance(a[2].x, bytes) else b"")
            return None
        if u in ("doFinal", "update"):
            v = bayt_(a[0]) if a else b""
            if v and len(v) <= 4096 and len(s.olay) < 400 and o.d["k"]:
                s.olay.append(("şifre çözme" if o.d["coz"] else "şifreleme", f"{o.d['alg']}/{o.d['kip']}, anahtar {len(o.d['k'])} bayt{anahtar_kaynagi(vm, o.d['k'])}" + (f", IV (hex) {o.d['iv'].hex()}" if o.d["iv"] else "") + (f", veri (Base64) {base64.b64encode(v).decode()}" if o.d["coz"] else "")))
            try:
                y = sifre.rc4(o.d["k"], v) if o.d["alg"] in ("RC4", "ARCFOUR") else sifre.blok(o.d["alg"], o.d["kip"].replace("8", ""), o.d["k"], o.d["iv"], v, o.d["coz"], o.d["dolgu"], 128)
            except (ValueError, KeyError) as h:
                vm.hata("javax/crypto/BadPaddingException", str(h))
            vm.uret(y, yer)
            return dz([kis(z, "B") for z in y])
        return None
    if isinstance(o, Nesne) and isinstance(o.x, int) or k == "BigInteger":
        return _buyuk(vm, u, o, a)
    # ---------------- pencere
    if k == "JOptionPane":
        if u == "showInputDialog":
            return vm.satir()
        if u in ("showMessageDialog", "showConfirmDialog"):
            vm.yaz(" ".join(yz(vm, x) for x in a[1:] if isinstance(x, (str, Kutu))) + "\n")
        return 0
    if u in ("addActionListener", "addMouseListener", "addKeyListener", "setOnAction"):
        vm.olaylar.append(a[0])
        return None
    if u in ("getText", "getPassword") and dn != "V":
        x = vm.kutular.get(id(o))
        if x is None:
            x = vm.kutular[id(o)] = vm.satir() or ""
        return x if u == "getText" else dz(map(ord, x), "C")
    if u == "setText" and a:
        vm.kutular[id(o)] = yz(vm, a[0])
        vm.yaz(yz(vm, a[0]) + "\n")
        return None
    if u in ("invokeLater", "invokeAndWait", "runLater"):
        return vm.lam(a[0], [])
    # ---------------- iş parçacığı, dosya, çalışma zamanı
    if k == "IDN" and a:
        return a[0]
    if u == "getProviders" and k == "Security":
        return dz([Nesne("java/security/Provider")], "Ljava/security/Provider;")
    if k == "Provider" and u == "getName":
        return "AndroidOpenSSL"
    if k == "Thread" and u in ("getId", "threadId"):
        return I8(1)
    if k == "Thread" and u in ("getName", "getPriority", "isInterrupted", "interrupted"):
        return "main" if u == "getName" else 5 if u == "getPriority" else 0
    if k == "Thread":
        if u == "sleep":
            s.olay.append(("bekleme", f"{int(a[0])} ms"))
        elif u == "start" and isinstance(o, Nesne):
            f = o.d.get("is")
            n = vm.bul(o.tip if f is None else getattr(f, "tip", ""), "run", "()V")
            if isinstance(f, Lam):
                vm.lam(f, [])
            elif n is not None:
                vm.cagir(n, [f or o])
        return Nesne("java/lang/Thread") if dn.startswith("L") else None
    if k == "Runtime":
        if u == "exec":
            s.olay.append(("komut çalıştırma", yz(vm, a[0]) if isinstance(a[0], str) else " ".join(map(str, a[0]))))
            return Nesne("java/lang/Process")
        if u in ("exit", "halt"):
            raise Bitti("çıkış")
        return Nesne("java/lang/Runtime") if dn.startswith("L") else I8(0) if dn == "J" else 1
    if k in ("Files", "Paths", "Path", "File", "URL", "FileOutputStream", "FileWriter", "HttpURLConnection"):
        for x in a:
            if isinstance(x, str):
                s.olay.append((f"{k}.{u}", x))
            elif isinstance(x, Dizi) and u in ("write",):
                s.yazi.append(bayt_(x))
        if u.startswith("read"):
            vm.hata("java/io/NoSuchFileException", "")
    # ---------------- istisna, sınıf, kutulu işlevler
    if isinstance(o, Nesne) and "mesaj" in o.d:
        if u in ("getMessage", "getLocalizedMessage"):
            return o.d["mesaj"] or None
        if u == "printStackTrace":
            vm.yaz(yz(vm, o) + "\n")
            return None
        if u == "toString":
            return yz(vm, o)
    if u == "getClass":
        return Nesne("java/lang/Class", o)
    if isinstance(o, Nesne) and o.tip == "java/lang/Class" or isinstance(o, tuple):
        ad = o[1] if isinstance(o, tuple) else getattr(o.x, "tip", "java/lang/String")
        return ad.replace("/", ".") if u in ("getName", "toString") else ad.split("/")[-1] if u == "getSimpleName" else 0 if dn == "Z" else None
    if u == "equals":
        return int(esit(vm, o, a[0]))
    if u == "hashCode":
        return 1
    if u == "toString":
        return yz(vm, o)
    if u == "clone":
        return dz(o, o.tip)
    if isinstance(o, Lam):
        return vm.lam(o, a)
    if dn == "Z" or dn in "IBCS":
        return 0
    if dn == "J":
        return I8(0)
    if dn in "FD":
        return 0.0
    if dn == "V":
        return None
    if dn == "Ljava/lang/String;":
        return ""
    if dn[0] == "[":                                    # getTrustManagers() gibi: içinde tek öğe olan dizi
        t = dn[1:]
        return dz([Nesne("javax/net/ssl/X509" + t[15:-1])] if t.startswith("Ljavax/net/ssl/") else [], t)
    return Nesne(dn.strip("L;"))


def _girdi(vm, u, o, a):
    d = o.d if isinstance(o, Nesne) else {}

    def satir():
        if "metin" in d:
            if not d["metin"]:
                return None
            x, _, d["metin"] = d["metin"].partition("\n")
            return x
        if vm.kutular.get("artik"):
            x = vm.kutular["artik"]
            vm.kutular["artik"] = ""
            return x
        return vm.satir()
    if u in ("useDelimiter", "useLocale"):
        d["ayrac"] = yz(vm, a[0]) if u == "useDelimiter" else d.get("ayrac")
        return o
    if u == "next" and d.get("ayrac") in ("\\A", "\\Z", "\\z") and "metin" in d:       # dosyanın tamamı tek parça
        x, d["metin"] = d["metin"], ""
        return x if x else vm.hata("java/util/NoSuchElementException")
    if u in ("readLine", "readPassword"):
        if a and isinstance(a[0], str):
            vm.yaz(bicim(vm, a[0], a[1] if len(a) > 1 else []))
        x = satir()
        return x if u == "readLine" or x is None else dz(map(ord, x), "C")
    if u == "nextLine":
        x = satir()
        return x if x is not None else vm.hata("java/util/NoSuchElementException", "No line found")
    if u.startswith("next"):
        x = ""
        for _ in range(20):
            x = satir()
            if x is None:
                vm.hata("java/util/NoSuchElementException")
            if x.strip():
                break
        x = x.strip()
        t, _, k = x.partition(" ")
        if k:
            if "metin" in d:
                d["metin"] = k + "\n" + d["metin"]
            else:
                vm.kutular["artik"] = k
        if u == "next":
            return t
        try:
            return I8(t) if u == "nextLong" else float(t) if u in ("nextDouble", "nextFloat") else int(t.lower() == "true") if u == "nextBoolean" else _sayi(vm, t)
        except Exception as h:
            if type(h).__name__ in ("NetHata", "ValueError"):
                vm.hata("java/util/InputMismatchException", f'For input string: "{t}"')
            raise
    if u.startswith("hasNext"):
        if "metin" in d:
            return int(bool(d["metin"]))
        k = vm.girdi[vm.gk:].split(b"\n")[0].strip()
        return int(vm.gk < len(vm.girdi) and (u != "hasNextInt" or k.lstrip(b"-").isdigit()))
    if u == "read":
        x = satir()
        return ord(x[0]) if x else -1
    return None


def _yazi(vm, u, o, a, q, yer):
    if o is None:                                       # statik
        if u in ("valueOf", "copyValueOf"):
            y = "".join(map(chr, a[0])) if isinstance(a[0], Dizi) and a[0].tip == "C" else yz(vm, a[0], q[0])
        elif u == "format":
            y = bicim(vm, a[-2], a[-1])
        elif u == "join":
            y = yz(vm, a[0]).join(yz(vm, x) for x in (hep(vm, a[1]) if not isinstance(a[1], Dizi) else a[1]))
        else:
            return ""
        vm.uret(y, yer)
        return y
    x = a[0] if a else None
    h = lambda z: chr(z) if isinstance(z, int) else yz(vm, z)
    if u in ("equals", "equalsIgnoreCase", "contentEquals"):
        y = x if isinstance(x, str) else yz(vm, x) if u == "contentEquals" else None
        if y is None:
            return 0
        vm.kiyas(o, y, yer)
        return int(o == y if u != "equalsIgnoreCase" else o.lower() == y.lower())
    if u in ("compareTo", "compareToIgnoreCase"):
        vm.kiyas(o, x, yer)
        p, r = (o, x) if u == "compareTo" else (o.lower(), x.lower())
        return next((ord(m) - ord(n) for m, n in zip(p, r) if m != n), len(p) - len(r))
    if u == "length":
        return len(o)
    if u == "charAt" or u == "codePointAt":
        if not 0 <= x < len(o):
            vm.hata("StringIndexOutOfBoundsException", f"index {x}, length {len(o)}")
        return ord(o[x])
    if u in ("substring", "subSequence"):
        e = a[1] if len(a) > 1 else len(o)
        if not 0 <= x <= e <= len(o):
            vm.hata("StringIndexOutOfBoundsException", f"begin {x}, end {e}, length {len(o)}")
        return o[x:e]
    if u == "toCharArray":
        return dz(map(ord, o), "C")
    if u == "getBytes":
        return dz([kis(z, "B") for z in o.encode(x.x if isinstance(x, Nesne) and x.x else x if isinstance(x, str) else "utf-8", "replace")])
    if u in ("startsWith", "endsWith", "contains"):
        y = yz(vm, x)
        if len(y) > 1:
            vm.kiyas(o[:len(y)] if u == "startsWith" else o[-len(y):] if u == "endsWith" else o, y, yer, "strncmp" if u == "startsWith" else "strstr")
        return int({"startsWith": lambda: o.startswith(y, *a[1:]), "endsWith": lambda: o.endswith(y), "contains": lambda: y in o}[u]())
    if u in ("indexOf", "lastIndexOf"):
        return o.find(h(x), *a[1:]) if u == "indexOf" else o.rfind(h(x), 0, *([max(0, a[1] + len(h(x)))] if len(a) > 1 else []))
    if u == "regionMatches":
        kh, x1, y, x2, n = a if len(a) == 5 else (0, *a)
        if x1 < 0 or x2 < 0 or x1 + n > len(o) or x2 + n > len(y):
            return 0
        p, r = o[x1:x1 + n], y[x2:x2 + n]
        vm.kiyas(p, r, yer)
        return int(p.lower() == r.lower() if kh else p == r)
    if u == "getChars":
        a[2][a[3]:a[3] + a[1] - x] = [ord(z) for z in o[x:a[1]]]
        return None
    if u == "codePointCount":
        return a[1] - x
    if u == "chars":
        n = Nesne("akis")
        n.x = [Kutu("int", ord(z)) for z in o]
        n.d["int"] = True
        return n
    if u == "hashCode":
        return w32(functools.reduce(lambda p, z: p * 31 + ord(z) & 0xFFFFFFFF, o, 0))
    if u in ("isEmpty", "isBlank"):
        return int(not o or u == "isBlank" and not o.strip())
    if u == "matches":
        return int(_re(vm, x, lambda: re.fullmatch(x, o)) is not None)
    if u == "split":
        n = a[1] if len(a) > 1 and isinstance(a[1], int) else 0
        y = _re(vm, x, lambda: re.split(x, o, maxsplit=max(0, n - 1))) if x and n != 1 else [o] if n == 1 else list(o)
        while y and not y[-1] and n == 0:
            y.pop()
        return dz(y, "Ljava/lang/String;")
    f = {"toUpperCase": o.upper, "toLowerCase": o.lower, "trim": o.strip, "strip": o.strip, "concat": lambda: o + (x or ""), "replace": lambda: o.replace(h(x), h(a[1])), "replaceAll": lambda: _re(vm, x, lambda: re.sub(x, re.sub(r"\$(\d)", r"\\\1", a[1]), o)), "replaceFirst": lambda: _re(vm, x, lambda: re.sub(x, a[1], o, count=1)), "repeat": lambda: o * x if len(o) * x < 5_000_000 else vm.hata("OutOfMemoryError"), "intern": lambda: o, "toString": lambda: o, "formatted": lambda: bicim(vm, o, a[0])}.get(u)
    if f is None:
        return o if u not in ("getClass",) else Nesne("java/lang/Class", Nesne("java/lang/String"))
    y = f()
    vm.uret(y, yer)
    return y


def _re(vm, p, f):
    if len(p) > 200:
        raise Bitti("uzun düzenli ifade")
    try:
        return f()
    except re.error:
        vm.hata("java/util/regex/PatternSyntaxException", p)


def _yb(vm, u, o, a, q, yer):
    s = o.d["yb"]
    if u == "append":
        x = a[0]
        t = "".join(map(chr, x)) if isinstance(x, Dizi) and x.tip == "C" else yz(vm, x, q[0])
        s.extend(t if len(a) < 3 else t[a[1]:a[2]])
        if len(s) > 5_000_000:
            raise Bitti("çok büyük veri")
        return o
    if u in ("toString", "substring"):
        y = "".join(s)
        y = y[a[0]:a[1] if len(a) > 1 else None] if u == "substring" else y
        vm.uret(y, yer)
        return y
    if u == "length":
        return len(s)
    if u == "charAt":
        return ord(s[a[0]]) if 0 <= a[0] < len(s) else vm.hata("StringIndexOutOfBoundsException", f"index {a[0]}")
    if u == "reverse":
        s.reverse()
    elif u == "setCharAt":
        s[a[0]] = chr(a[1])
        return None
    elif u == "insert":
        s[a[0]:a[0]] = list(yz(vm, a[1], q[1]))
    elif u == "deleteCharAt":
        del s[a[0]]
    elif u == "delete":
        del s[a[0]:a[1]]
    elif u == "setLength":
        del s[a[0]:]
        return None
    elif u == "indexOf":
        return "".join(s).find(a[0])
    elif u == "isEmpty":
        return int(not s)
    elif u == "chars":
        return _yazi(vm, "chars", "".join(s), [], [], yer)
    elif u == "equals":
        return int(o is a[0])
    return o


KUTU = {"Integer": "int", "Long": "long", "Short": "short", "Byte": "byte", "Character": "char", "Boolean": "bool", "Double": "double", "Float": "float"}


def _kutu(vm, k, u, o, a, q, dn):
    t = KUTU.get(k, "int")
    if isinstance(o, Kutu):
        x = o.x
        if u.endswith("Value"):
            return cevir(x, {"int": "i", "long": "l", "double": "d", "float": "f", "byte": "b", "char": "c", "short": "s"}.get(u[:-5], "i")) if u != "booleanValue" else x
        if u == "equals":
            y = a[0]
            if isinstance(y, Kutu):
                vm.kiyas(int(x), int(y.x), vm.s.yer) if isinstance(x, int) and isinstance(y.x, int) else None
                return int(y.t == o.t and y.x == x)
            return 0
        if u == "compareTo":
            return (x > ac(a[0])) - (x < ac(a[0]))
        if u == "hashCode":
            return w32(int(x))
        return yz(vm, o)
    x = a[0] if a else 0
    if u == "valueOf" or u in ("parseInt", "parseLong", "parseByte", "parseShort", "parseUnsignedInt", "decode"):
        if isinstance(x, str) or x is None:
            if t == "bool":
                y = int((x or "").lower() == "true")
            elif t in ("double", "float"):
                try:
                    y = float(x)
                except (ValueError, TypeError):
                    vm.hata("NumberFormatException", f'For input string: "{x}"')
            elif u == "decode":
                y = _sayi(vm, x[2:] if x.lower().startswith("0x") else x, 16 if x.lower().startswith("0x") else 10)
            else:
                y = _sayi(vm, x, a[1] if len(a) > 1 else 10, 64 if t == "long" else 33 if "Unsigned" in u else 32)
                y = w32(y) if t != "long" else y
        else:
            y = x
        return Kutu(t, y) if dn.startswith("L") else y
    if u in ("parseDouble", "parseFloat", "parseBoolean"):
        if u == "parseBoolean":
            return int((x or "").lower() == "true")
        try:
            return float(x)
        except (ValueError, TypeError):
            vm.hata("NumberFormatException", f'For input string: "{x}"')
    if u == "toString":
        return yz(vm, x, {"char": "C", "bool": "Z"}.get(t, "")) if len(a) < 2 else _taban(x, a[1])
    if u in ("toHexString", "toBinaryString", "toOctalString"):
        return format(x & ((1 << 64 if t == "long" else 1 << 32) - 1), {"H": "x", "B": "b", "O": "o"}[u[2]])
    if t == "char":
        c = chr(x) if isinstance(x, int) else x
        if u in ("isDigit", "isLetter", "isLetterOrDigit", "isAlphabetic", "isUpperCase", "isLowerCase", "isWhitespace", "isSpaceChar"):
            return int({"isDigit": c.isdigit, "isLetter": c.isalpha, "isAlphabetic": c.isalpha, "isLetterOrDigit": c.isalnum, "isUpperCase": c.isupper, "isLowerCase": c.islower}.get(u, c.isspace)())
        if u in ("toUpperCase", "toLowerCase"):
            y = c.upper() if u == "toUpperCase" else c.lower()
            return ord(y) if len(y) == 1 else x
        if u in ("getNumericValue", "digit"):
            return int(c, 36) if c.isalnum() and c.isascii() and int(c, 36) < (a[1] if len(a) > 1 else 36) else -1
        if u == "forDigit":
            return ord("0123456789abcdefghijklmnopqrstuvwxyz"[x])
        if u == "compare":
            return a[0] - a[1]
        if u == "toChars":
            return dz([x], "C")
    b = 64 if t == "long" else 32
    m = (1 << b) - 1
    f = {"compare": lambda: (a[0] > a[1]) - (a[0] < a[1]), "sum": lambda: a[0] + a[1], "max": lambda: max(a), "min": lambda: min(a), "bitCount": lambda: bin(x & m).count("1"), "highestOneBit": lambda: 1 << (x & m).bit_length() - 1 if x & m else 0, "lowestOneBit": lambda: (x & m) & -(x & m), "numberOfLeadingZeros": lambda: b - (x & m).bit_length(), "numberOfTrailingZeros": lambda: ((x & m) & -(x & m)).bit_length() - 1 if x & m else b, "reverse": lambda: int(format(x & m, f"0{b}b")[::-1], 2), "rotateLeft": lambda: (x & m) << (a[1] & b - 1) | (x & m) >> (-a[1] & b - 1), "rotateRight": lambda: (x & m) >> (a[1] & b - 1) | (x & m) << (-a[1] & b - 1), "reverseBytes": lambda: int.from_bytes((x & m).to_bytes(b // 8, "little"), "big"), "toUnsignedInt": lambda: x & 255 if t == "byte" else x & 0xFFFF, "signum": lambda: (x > 0) - (x < 0), "charCount": lambda: 1 + (x > 0xFFFF), "hashCode": lambda: x, "logicalXor": lambda: a[0] ^ a[1], "isNaN": lambda: int(x != x)}.get(u)
    y = f() if f else 0
    return w64(y) if dn == "J" else w32(y) if isinstance(y, int) else y


def _taban(x, b):
    h, y, n = "0123456789abcdefghijklmnopqrstuvwxyz", "", abs(x)
    while True:
        y = h[n % b] + y
        n //= b
        if not n:
            return ("-" if x < 0 else "") + y


def _liste(l_):
    n = Nesne("java/util/ArrayList")
    n.x = list(l_)
    return n


def _yardimci(vm, k, u, a, q, dn):
    x = a[0] if a else None
    if u in ("equals", "deepEquals") and len(a) == 2:
        if isinstance(x, Dizi) and isinstance(a[1], Dizi):
            vm.kiyas([y & 255 if x.tip == "B" else ac(y) for y in x], [y & 255 if x.tip == "B" else ac(y) for y in a[1]], vm.s.yer)
            return int(list(map(ac, x)) == list(map(ac, a[1])))
        return int(esit(vm, x, a[1]) if x is not None else a[1] is None)
    if u == "toString":
        return "null" if x is None else "[" + ", ".join(yz(vm, y, x.tip) for y in x) + "]" if isinstance(x, Dizi) else yz(vm, x)
    if u in ("copyOf", "copyOfRange"):
        b, e = (0, a[1]) if u == "copyOf" else (a[1], a[2])
        if e - b > 5_000_000:
            raise Bitti("çok büyük dizi")
        return dz((list(x[b:e]) + [vm.sifir(x.tip)] * (e - b))[:e - b], x.tip)
    if u == "fill":
        if len(a) == 2:
            x[:] = [a[1]] * len(x)
        else:
            x[a[1]:a[2]] = [a[3]] * (a[2] - a[1])
        return None
    if u in ("sort", "parallelSort"):
        l_ = x if isinstance(x, Dizi) else x.x
        f = a[1] if len(a) > 1 else None
        l_.sort(key=functools.cmp_to_key(lambda p, r: ac(vm.lam(f, [p, r])) or 0) if f is not None else functools.cmp_to_key(lambda p, r: _karsi(vm, p, r)))
        return None
    if u in ("asList", "of", "copyOf", "ofEntries") or u.startswith(("unmodifiable", "empty", "singleton", "synchronized")):
        if k == "Map" or u == "emptyMap":
            n = Nesne("java/util/HashMap")
            n.x = {anah(p): r for p, r in zip(a[::2], a[1::2])}
            return n
        if u.startswith(("unmodifiable", "synchronized")):
            return x
        n = _liste(x if isinstance(x, Dizi) and len(a) == 1 else [] if u.startswith("empty") else a)
        if k == "Set":
            n.x, n.d["kume"] = {anah(y): y for y in n.x}, True
        return n
    if u == "stream":
        n = Nesne("akis")
        n.x = hep(vm, x)
        n.d["int"] = x.tip in ILKEL
        return n
    if u == "reverse":
        x.x.reverse()
        return None
    if u == "swap":
        x.x[a[1]], x.x[a[2]] = x.x[a[2]], x.x[a[1]]
        return None
    if u == "shuffle":
        r = a[1].x if len(a) > 1 else Rnd(0)
        for i in range(len(x.x), 1, -1):
            j = r.sinir(i)
            x.x[i - 1], x.x[j] = x.x[j], x.x[i - 1]
        return None
    if u in ("max", "min"):
        return (max if u == "max" else min)(hep(vm, x), key=ac)
    if u == "hashCode" and isinstance(x, Dizi):
        return w32(functools.reduce(lambda p, z: p * 31 + int(ac(z)) & 0xFFFFFFFF, x, 1))
    if u == "requireNonNull":
        return x if x is not None else vm.hata("NullPointerException", "")
    if u in ("isNull", "nonNull"):
        return int((x is None) == (u == "isNull"))
    if u == "hash":
        return 1
    return 0 if dn in "IZ" else None


def _kol(vm, u, o, a, yer):
    x, y = o.x, a[0] if a else None
    if isinstance(x, Gezgin):
        if u == "hasNext":
            return int(x.k + 1 < len(x.l))
        if u == "next":
            x.k += 1
            return x.l[x.k] if x.k < len(x.l) else vm.hata("java/util/NoSuchElementException")
        return None
    if u in ("iterator", "listIterator"):
        n = Nesne("Gezgin")
        n.x = Gezgin(hep(vm, o))
        return n
    if u == "size":
        return len(x)
    if u == "isEmpty" or u == "empty":
        return int(not x)
    if u == "clear":
        x.clear()
        return None
    if u == "toString":
        return yz(vm, o)
    if u == "forEach":
        for z in hep(vm, o):
            vm.lam(y, [z.d["k"], z.d["v"]] if isinstance(x, dict) and not o.d.get("kume") else [z])
        return None
    if u == "equals":
        return int(esit(vm, o, y))
    if isinstance(x, dict):
        k = anah(y)
        if o.d.get("kume"):
            if u == "add":
                r = k not in x
                x[k] = y
                return int(r)
            return int(k in x) if u == "contains" else int(x.pop(k, BOS) is not BOS) if u == "remove" else None
        if u == "put":
            r = x.get(k)
            x[k] = a[1]
            return r
        if u in ("get", "getOrDefault"):
            return x.get(k, a[1] if len(a) > 1 else None)
        if u == "containsKey":
            return int(k in x)
        if u == "containsValue":
            return int(any(esit(vm, y, z) for z in x.values()))
        if u == "remove":
            return x.pop(k, None)
        if u in ("putIfAbsent",):
            return x.setdefault(k, a[1])
        if u == "merge":
            x[k] = vm.lam(a[2], [x[k], a[1]]) if k in x else a[1]
            return x[k]
        if u in ("computeIfAbsent",):
            if k not in x:
                x[k] = vm.lam(a[1], [y])
            return x[k]
        return _liste([geri(z) for z in x] if u == "keySet" else x.values() if u == "values" else hep(vm, o)) if u in ("keySet", "values", "entrySet") else None
    if u in ("add", "push", "addLast", "offer", "addElement"):
        if len(a) == 2:
            x.insert(a[0], a[1])
            return None
        if u == "push" and not o.tip.endswith("Stack"):
            x.insert(0, y)
        else:
            x.append(y)
        if len(x) > 3_000_000:
            raise Bitti("çok büyük dizi")
        return 1 if u != "push" else y
    if u == "addFirst":
        x.insert(0, y)
        return None
    if u in ("get", "elementAt"):
        return x[y] if 0 <= y < len(x) else vm.hata("IndexOutOfBoundsException", f"Index {y} out of bounds for length {len(x)}")
    if u == "set":
        r, x[y] = x[y], a[1]
        return r
    if u == "addAll":
        x.extend(hep(vm, y))
        return 1
    if u == "remove":
        if isinstance(y, int):
            return x.pop(y)
        for i, z in enumerate(x):
            if esit(vm, z, y):
                del x[i]
                return 1
        return 0
    if u in ("pop", "poll", "removeFirst", "removeLast", "pollFirst", "peek", "peekFirst", "getFirst", "getLast", "firstElement", "lastElement"):
        if not x:
            return None if u in ("poll", "peek", "pollFirst", "peekFirst") else vm.hata("java/util/EmptyStackException")
        i = -1 if o.tip.endswith("Stack") and u in ("pop", "peek") or "ast" in u else 0
        return x[i] if u.startswith(("peek", "get", "first", "last")) else x.pop(i)
    if u in ("contains", "indexOf"):
        i = next((i for i, z in enumerate(x) if esit(vm, y, z)), -1)
        return i if u == "indexOf" else int(i >= 0)
    if u == "toArray":
        return dz(x, "Ljava/lang/Object;")
    if u == "sort":
        return _yardimci(vm, "Collections", "sort", [o, *([y] if y is not None else [])], [], "V")
    if u == "subList":
        return _liste(x[a[0]:a[1]])
    return None


BOS = object()


def _akis(vm, k, u, o, a, q, dn):
    def A(l_, tam=None):
        n = Nesne("akis")
        n.x = list(l_)
        n.d["int"] = o.d.get("int") if tam is None and isinstance(o, Nesne) else tam
        return n
    if k == "Collectors":
        return Nesne("toplayici", (u, a))
    if o is None:
        if u in ("range", "rangeClosed"):
            return A((Kutu("int", x) for x in range(a[0], min(a[1] + (u == "rangeClosed"), a[0] + 1_000_000))), True)
        return A(hep(vm, a[0]) if a and isinstance(a[0], Dizi) else a, u != "of" or k != "Stream")
    x, f = o.x, a[0] if a else None
    g = lambda *z: vm.lam(f, list(z))
    if u in ("map", "mapToObj", "mapToInt", "mapToLong", "boxed", "asLongStream"):
        return A(map(g, x) if f is not None else x, u in ("mapToInt", "mapToLong") or u == "map" and o.d.get("int"))
    if u == "filter":
        return A(z for z in x if ac(g(z)))
    if u in ("forEach", "forEachOrdered"):
        for z in x:
            g(z)
        return None
    if u in ("allMatch", "anyMatch", "noneMatch"):
        r = [bool(ac(g(z))) for z in x]
        return int(all(r) if u == "allMatch" else any(r) if u == "anyMatch" else not any(r))
    if u == "sum":
        r = sum(ac(z) for z in x)
        return I8(r) if dn == "J" else w32(r)
    if u == "count":
        return I8(len(x))
    if u == "toArray":
        return dz([ac(z) for z in x], "I") if o.d.get("int") else dz(x, "Ljava/lang/Object;")
    if u in ("sorted", "distinct", "limit", "skip"):
        return A(sorted(x, key=ac) if u == "sorted" else {anah(z): z for z in x}.values() if u == "distinct" else x[:f] if u == "limit" else x[f:])
    if u == "reduce":
        r = a[0]
        for z in x:
            r = vm.lam(a[1], [r if isinstance(r, Kutu) or not isinstance(r, int) else Kutu("int", r), z])
        return ac(r) if dn in ILKEL else r
    if u == "toList":
        return _liste(x)
    if u == "collect" and isinstance(f, Nesne) and f.tip == "toplayici":
        ad, p = f.x
        if ad == "joining":
            y = (p[0] if p else "").join(yz(vm, z) for z in x)
            y = (p[1] if len(p) > 1 else "") + y + (p[2] if len(p) > 2 else "")
            vm.uret(y, vm.s.yer)
            return y
        return _liste(x)
    if u == "collect":                                  # collect(StringBuilder::new, appendCodePoint, append)
        r = vm.lam(a[0], [])
        for z in x:
            if isinstance(r, Nesne) and "yb" in r.d:
                r.d["yb"].append(chr(ac(z)) if isinstance(ac(z), int) else yz(vm, z))
        return r
    raise Bitti(f"desteklenmeyen Java akış işlevi: {u}")


def _buyuk(vm, u, o, a):
    def B(x):
        if x.bit_length() > 200_000:
            raise Bitti("çok büyük sayı")
        n = Nesne("java/math/BigInteger")
        n.x = x
        return n
    if o is None:
        return B(int(a[0])) if a else B(0)
    x = o.x
    y = a[0].x if a and isinstance(a[0], Nesne) else a[0] if a else 0
    if u == "equals":
        vm.kiyas(int(x), int(y), vm.s.yer) if isinstance(y, int) and abs(x) < 1 << 63 else None
        return int(x == y)
    if u == "compareTo":
        return (x > y) - (x < y)
    if u == "modPow":
        return B(pow(x, y, a[1].x))
    if u == "modInverse":
        return B(pow(x, -1, y))
    if u == "pow" and x.bit_length() * y > 200_000:
        raise Bitti("çok büyük sayı")
    if u == "toString":
        return _taban(x, y or 10)
    if u == "toByteArray":
        b = x.to_bytes(x.bit_length() // 8 + 1, "big", signed=True)
        vm.uret(b.lstrip(b"\0"), vm.s.yer)
        return dz([kis(z, "B") for z in b])
    if u in ("intValue", "longValue"):
        return w32(x) if u[0] == "i" else w64(x)
    f = {"add": lambda: x + y, "subtract": lambda: x - y, "multiply": lambda: x * y, "divide": lambda: x // y, "mod": lambda: x % y, "remainder": lambda: x % y, "xor": lambda: x ^ y, "and": lambda: x & y, "or": lambda: x | y, "shiftLeft": lambda: x << min(y, 200_000), "shiftRight": lambda: x >> y, "pow": lambda: x ** y, "negate": lambda: -x, "abs": lambda: abs(x), "gcd": lambda: math.gcd(x, y), "sqrt": lambda: math.isqrt(x)}.get(u)
    return B(f()) if f else x.bit_length() if u == "bitLength" else None
