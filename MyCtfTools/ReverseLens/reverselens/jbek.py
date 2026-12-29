"""Java kitaplığının ek sınıfları: bayt akışları, düzenli ifade, JSON, ByteBuffer, Optional, StringTokenizer..."""
import json
import re

from .netvm import I8, Dizi, Kutu, Nesne

YOK = object()
AKIS = ("InputStream", "ByteArrayInputStream", "BufferedInputStream", "DataInputStream", "FileInputStream", "AssetInputStream")


def _b():
    from . import jbcl
    return jbcl


def kurucu(vm, c, o, a):
    """→ True: işlendi"""
    k = c.split("/")[-1]
    B = _b()
    if o is None:
        return False
    x = a[0] if a else None
    if k in ("ByteArrayOutputStream", "DataOutputStream", "BufferedOutputStream") or k in ("OutputStreamWriter", "BufferedWriter", "PrintWriter", "PrintStream", "FilterOutputStream") and isinstance(x, Nesne) and "cikis" in x.d:
        o.d["cikis"] = x.d["cikis"] if isinstance(x, Nesne) and "cikis" in x.d else bytearray()
    elif k in ("ByteArrayInputStream", "BufferedInputStream", "DataInputStream"):
        o.d["giris"] = [B.bayt_(x if len(a) < 3 else x[a[1]:a[1] + a[2]]), 0] if isinstance(x, list) else x.d.get("giris") if isinstance(x, Nesne) else [b"", 0]
        if o.d["giris"] is None:
            o.d.pop("giris")
            return False
        o.d["metin"] = o.d["giris"][0].decode("latin-1")
    elif k in ("InputStreamReader", "BufferedReader", "Scanner", "StringReader") and isinstance(x, Nesne) and "giris" in x.d:
        g = x.d["giris"]
        o.d["girdi"], o.d["metin"] = True, g[0][g[1]:].decode("utf-8", "replace")
    elif k == "StringReader":
        o.d["girdi"], o.d["metin"] = True, B.yz(vm, x)
    elif k in ("StringWriter", "CharArrayWriter"):
        o.d["yb"] = []
    elif k == "StringTokenizer":
        d = B.yz(vm, a[1]) if len(a) > 1 else " \t\n\r\f"
        o.d["parca"] = [z for z in re.split("[" + re.escape(d) + "]", x) if z]
    elif k == "JSONObject":
        try:
            m = {B.yz(vm, B.geri(k)): v for k, v in x.x.items()} if isinstance(x, Nesne) and isinstance(x.x, dict) else {}
            o.d["json"] = json.loads(x) if isinstance(x, str) else {k: v.d["json"] if isinstance(v, Nesne) and "json" in v.d else (bool(v.x) if v.t == "bool" else v.x) if isinstance(v, Kutu) else v for k, v in m.items() if v is None or isinstance(v, (str, Kutu)) or isinstance(v, Nesne) and "json" in v.d}
        except ValueError:
            vm.hata("org/json/JSONException", "Value " + str(x)[:60] + " cannot be converted to JSONObject")
    elif k == "JSONArray":
        try:
            o.d["json"] = json.loads(x) if isinstance(x, str) else []
            if isinstance(o.d["json"], dict):
                o.d["json"] = [o.d["json"]]
        except ValueError:
            vm.hata("org/json/JSONException", "Value cannot be converted to JSONArray")
    elif k in ("AtomicInteger", "AtomicLong", "AtomicBoolean", "AtomicReference"):
        o.d["atom"] = x if a else 0 if k != "AtomicReference" else None
    else:
        return False
    return True


def _json(vm, x, dn):
    if isinstance(x, (dict, list)):
        o = Nesne("org/json/JSONObject" if isinstance(x, dict) else "org/json/JSONArray")
        o.d["json"] = x
        return o
    if dn in "ZIJD" and dn != "":
        return {"Z": lambda: int(bool(x)), "I": lambda: int(x or 0), "J": lambda: I8(int(x or 0)), "D": lambda: float(x or 0)}[dn]()
    if x is None:
        return None
    if dn == "Ljava/lang/String;" and not isinstance(x, str):
        return json.dumps(x)
    return x if isinstance(x, str) else Kutu("bool", int(x)) if isinstance(x, bool) else Kutu("int", x) if isinstance(x, int) else Kutu("double", x)


def cagir(vm, c, u, o, a, q, dn):
    """→ YOK: bu sınıf burada değil"""
    k, B = c.split("/")[-1], _b()
    x = a[0] if a else None
    d = o.d if isinstance(o, Nesne) else {}
    if "giris" in d:
        g = d["giris"]
        kal = len(g[0]) - g[1]
        if u == "available":
            return kal
        if u == "read" and not a or u in ("readByte", "readUnsignedByte"):
            if not kal:
                return -1
            g[1] += 1
            y = g[0][g[1] - 1]
            return y - 256 if u == "readByte" and y > 127 else y
        if u in ("read", "readFully", "readNBytes") and isinstance(x, list):
            i, n = (a[1], a[2]) if len(a) > 2 else (0, len(x))
            v = g[0][g[1]:g[1] + n]
            g[1] += len(v)
            x[i:i + len(v)] = [z - 256 if z > 127 else z for z in v]
            return len(v) if v or not n else -1
        if u in ("readInt", "readLong", "readShort", "readUTF"):
            n = {"readInt": 4, "readLong": 8, "readShort": 2}.get(u) or 2 + int.from_bytes(g[0][g[1]:g[1] + 2], "big")
            v = g[0][g[1]:g[1] + n]
            g[1] += n
            return v[2:].decode("utf-8", "replace") if u == "readUTF" else I8(int.from_bytes(v, "big", signed=True)) if u == "readLong" else int.from_bytes(v, "big", signed=True)
        if u in ("readAllBytes", "readNBytes"):
            v = g[0][g[1]:] if u == "readAllBytes" else g[0][g[1]:g[1] + x]
            g[1] += len(v)
            return B.dz(v)
        if u == "skip":
            n = min(kal, x)
            g[1] += n
            return I8(n)
        if u in ("reset", "close", "mark"):
            g[1] = 0 if u == "reset" else g[1]
            return None
        if u == "markSupported":
            return 1
    if "cikis" in d:
        y = d["cikis"]
        if u in ("append", "print", "println", "newLine"):
            y += (B.yz(vm, x, q[0]) if a else "").encode("utf-8", "replace") + (b"\n" if u in ("println", "newLine") else b"")
            return o if dn[0] == "L" else None
        if u in ("write", "writeBytes", "writeByte", "writeInt"):
            if isinstance(x, list):
                y += B.bayt_(x if len(a) < 3 else x[a[1]:a[1] + a[2]])
            elif isinstance(x, str):
                y += x.encode("utf-8" if u == "write" else "latin-1", "replace")
            elif x is not None:
                y += int(x & 0xFFFFFFFF).to_bytes(4, "big") if u == "writeInt" else bytes([x & 255])
            return None
        if u == "toByteArray":
            return B.dz(bytes(y))
        if u == "toString":
            s = bytes(y).decode("utf-8", "replace")
            vm.uret(s, vm.s.yer)
            return s
        if u == "size":
            return len(y)
        if u in ("close", "flush", "reset"):
            if u == "reset":
                y.clear()
            return None
    if "yb" in d and k in ("StringWriter", "Writer", "CharArrayWriter") and u in ("write", "append"):
        d["yb"].extend(chr(x) if isinstance(x, int) else B.yz(vm, x))
        return o if dn != "V" else None
    if "parca" in d:
        p = d["parca"]
        if u in ("hasMoreTokens", "hasMoreElements"):
            return int(bool(p))
        if u == "countTokens":
            return len(p)
        if u in ("nextToken", "nextElement"):
            return p.pop(0) if p else vm.hata("java/util/NoSuchElementException")
    if "json" in d:
        j = d["json"]
        if u in ("length",):
            return len(j)
        if "SUNUCU_YANITI" in j and isinstance(j, dict) and u != "toString" and x not in j:     # sunucunun ne döneceği bilinmiyor: <alan adı>
            if hasattr(vm, "ag"):
                vm.ag.alan(x)
            if u in ("has", "isNull"):
                return int(u == "has")
            if u.startswith(("get", "opt")):
                if "JSON" in u or dn.startswith("Lorg/json"):
                    return _json(vm, [dict(j)] if "Array" in u else dict(j), dn)
                return f"<{x}>" if dn[0] == "L" else _json(vm, vm.ag.sayi(x) if hasattr(vm, "ag") and dn in "IJ" else 1, dn)
        if u in ("has", "isNull"):
            return int((x in j if isinstance(j, dict) else x < len(j)) == (u == "has"))
        if u == "put":
            y = a[-1]
            y = y.d["json"] if isinstance(y, Nesne) and "json" in y.d else y.x if isinstance(y, Kutu) else y
            if isinstance(j, dict):
                j[x] = bool(y) if q[-1] == "Z" else y
            elif len(a) > 1:
                j.extend([None] * (x + 1 - len(j)))
                j[x] = y
            else:
                j.append(y)
            return o
        if u == "toString":
            s = json.dumps(j, indent=x if isinstance(x, int) else None, separators=None if isinstance(x, int) else (",", ":"), ensure_ascii=False)
            vm.uret(s, vm.s.yer)
            return s
        if u == "keys":
            return B.cagir(vm, "java/util/List", "iterator", B._liste(list(j)), [], [], "Ljava/util/Iterator;")
        if u.startswith(("get", "opt")):
            try:
                y = j[x]
            except (KeyError, IndexError, TypeError):
                if u.startswith("opt"):
                    return a[1] if len(a) > 1 else "" if dn.endswith("String;") else 0 if dn in "ZI" else I8(0) if dn == "J" else 0.0 if dn == "D" else None
                vm.hata("org/json/JSONException", f"No value for {B.yz(vm, x)}")
            return _json(vm, y, dn)
    if "atom" in d:
        e = d["atom"]
        if u in ("get", "getPlain", "intValue", "longValue"):
            return e
        if u in ("set", "lazySet"):
            d["atom"] = x
            return None
        if u in ("incrementAndGet", "getAndIncrement", "decrementAndGet", "getAndDecrement", "addAndGet", "getAndAdd", "getAndSet"):
            d["atom"] = x if u == "getAndSet" else e + (x if "Add" in u or u.startswith("add") else 1 if "ncrement" in u else -1)
            return e if u.startswith("getAnd") else d["atom"]
        if u == "compareAndSet":
            if e == x:
                d["atom"] = a[1]
            return int(e == x)
    if c == "java/util/regex/Pattern" or c.startswith("java/util/regex/Match"):
        return _duzenli(vm, B, k, u, o, a, dn)
    if c == "java/util/Optional":
        if o is None:
            y = Nesne(c)
            y.d["ops"] = x if a else None
            return y
        y = d.get("ops")
        if u in ("isPresent", "isEmpty"):
            return int((y is not None) == (u == "isPresent"))
        if u in ("get", "orElseThrow"):
            return y if y is not None else vm.hata("java/util/NoSuchElementException", "No value present")
        if u == "orElse":
            return y if y is not None else x
        if u in ("map", "ifPresent", "filter", "orElseGet"):
            if u == "orElseGet":
                return y if y is not None else vm.lam(x, [])
            z = vm.lam(x, [y]) if y is not None else None
            if u == "ifPresent":
                return None
            w = Nesne(c)
            w.d["ops"] = z if u == "map" else y
            return w
    if k == "ByteBuffer" or "tampon" in d:
        return _tampon(vm, B, u, o, a, dn)
    return YOK


def _duzenli(vm, B, k, u, o, a, dn):
    x = a[0] if a else None
    if k == "Pattern":
        if o is None:
            f = a[1] if len(a) > 1 and isinstance(a[1], int) else 0
            if u == "compile":
                y = Nesne("java/util/regex/Pattern")
                y.d["re"] = B._re(vm, x, lambda: re.compile(x, (re.I if f & 2 else 0) | (re.S if f & 32 else 0) | (re.M if f & 8 else 0)))
                return y
            if u == "matches":
                return int(bool(B._re(vm, x, lambda: re.fullmatch(x, B.yz(vm, a[1])))))
            if u == "quote":
                return re.escape(x)
        if u == "matcher":
            y = Nesne("java/util/regex/Matcher")
            y.d.update(re=o.d["re"], s=B.yz(vm, x), m=None, yer=0)
            return y
        if u in ("pattern", "toString"):
            return o.d["re"].pattern
        if u == "split":
            return B.dz([z or "" for z in o.d["re"].split(B.yz(vm, x))], "Ljava/lang/String;")
        return YOK
    if not isinstance(o, Nesne) or "re" not in o.d:
        return YOK
    d = o.d
    if u in ("matches", "find", "lookingAt"):
        d["m"] = d["re"].fullmatch(d["s"], d.get("bas", 0)) if u == "matches" else d["re"].match(d["s"], d.get("bas", 0)) if u == "lookingAt" else d["re"].search(d["s"], d["yer"])
        if u == "find" and d["m"]:
            d["yer"] = max(d["m"].end(), d["m"].start() + 1)
        return int(bool(d["m"]))
    if u in ("group", "start", "end"):
        if d["m"] is None:
            vm.hata("java/lang/IllegalStateException", "No match found")
        return getattr(d["m"], u)(*a)
    if u == "groupCount":
        return d["re"].groups
    if u in ("replaceAll", "replaceFirst"):
        return d["re"].sub(re.sub(r"\$(\d)", r"\\\1", x), d["s"], count=0 if u == "replaceAll" else 1)
    if u == "region":
        d["bas"] = d["yer"] = x
        return o
    if u == "reset":
        d["yer"], d["m"], d["bas"] = 0, None, 0
        return o
    return YOK


def _tampon(vm, B, u, o, a, dn):
    x = a[0] if a else None
    if o is None:
        y = Nesne("java/nio/ByteBuffer")
        y.d["tampon"] = x if u == "wrap" else B.dz([0] * int(x))
        y.d.update(yer=0, son=len(y.d["tampon"]), kucuk=False)
        return y
    d = o.d
    v = d["tampon"]
    m = re.fullmatch(r"(get|put)(Int|Long|Short|Char)?", u)
    if m:
        n = {"Int": 4, "Long": 8, "Short": 2, "Char": 2}.get(m.group(2), 1)
        s = "little" if d["kucuk"] else "big"
        if m.group(1) == "get":
            if isinstance(x, list):
                x[:] = v[d["yer"]:d["yer"] + len(x)]
                d["yer"] += len(x)
                return o
            p = d["yer"] if x is None else x
            y = 0
            for z in v[p:p + n] if s == "big" else v[p:p + n][::-1]:
                y = y << 8 | z & 255
            d["yer"] += n if x is None else 0
            from .jvm import kis, w32, w64
            return w64(y) if n == 8 else w32(y) if n == 4 else kis(y, "C" if m.group(2) == "Char" else "S" if n == 2 else "B")
        if isinstance(x, list):
            v[d["yer"]:d["yer"] + len(x)] = Dizi(x)
            d["yer"] += len(x)
            return o
        p, y = (d["yer"], x) if len(a) == 1 else (x, a[1])
        r = [y >> 8 * i & 255 for i in range(n)]
        v[p:p + n] = [z - 256 if z > 127 else z for z in (r if s == "little" else r[::-1])]
        d["yer"] += n if len(a) == 1 else 0
        return o
    if u == "order":
        d["kucuk"] = isinstance(x, Nesne) and "LITTLE" in str(x.x or x.d.get("ad", "")) or x == "LITTLE_ENDIAN"
        return o
    if u == "array":
        return v
    if u in ("position", "limit", "capacity", "remaining"):
        if a:
            d["yer" if u == "position" else "son"] = x
            return o
        return {"position": d["yer"], "limit": d["son"], "capacity": len(v), "remaining": d["son"] - d["yer"]}[u]
    if u in ("flip", "rewind", "clear"):
        if u == "flip":
            d["son"] = d["yer"]
        d["yer"] = 0
        return o
    if u == "hasRemaining":
        return int(d["yer"] < d["son"])
    return YOK
