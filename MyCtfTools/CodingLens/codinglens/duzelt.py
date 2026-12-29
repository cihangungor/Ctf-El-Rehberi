"""Kodu düzeltme: önce derlenmesini engelleyen yazım hataları, sonra flag'i bozan küçük mantık hataları."""
import ast
import copy
import difflib

import keyword
import re

import warnings

PY_KELIME = ["print", "import", "from", "def", "return", "for", "while", "in", "range", "if", "elif", "else", "lambda", "and", "or", "not", "is", "class", "try", "except", "finally", "with", "as", "break", "continue", "pass", "True", "False", "None", "global", "assert", "raise", "yield"]
C_KELIME = ["int", "char", "void", "return", "while", "for", "if", "else", "unsigned", "include", "define", "struct", "const", "static", "sizeof", "switch", "case", "break", "continue", "default", "typedef", "double", "float", "long", "short", "bool", "string", "public", "class", "private", "using", "namespace", "using", "main", "printf", "scanf", "strlen", "strcmp", "strcpy", "puts", "putchar", "malloc", "memcpy", "memset", "fopen", "fclose", "fgets", "cout", "cin", "endl", "std", "String", "System", "out", "println", "Console", "WriteLine", "new", "import", "package", "extends", "null", "true", "false", "length", "charAt"]


def py_hata(s):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            compile(s, "kod.py", "exec", dont_inherit=True)
            return None
        except SyntaxError as h:
            return h.lineno or 1, h.offset or 1, h.msg or "", h
        except (ValueError, RecursionError, MemoryError, OverflowError):
            return 1, 1, "bozuk", None


def _gir(x):
    return len(x) - len(x.lstrip(" \t"))


def _parca(x):
    """Satırdaki sözcük sınırları (yazıların içi hariç)"""
    k, y = {0, len(x)}, 0
    for m in re.finditer(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\w+|[^\w\s]", x):
        k |= {m.start(), m.end()}
        y = m.end()
    assert y >= 0
    return sorted(k)


def _yorumsuz(x, im="#"):
    """(kod bölümü, açıklama)"""
    t = None
    for i, c in enumerate(x):
        if t:
            if c == t and x[i - 1] != "\\":
                t = None
        elif c in "\"'":
            t = c
        elif x.startswith(im, i):
            return x[:i].rstrip(), x[i:]
    return x.rstrip(), ""


def _py_aday(L, no, of, msj):
    """Hatalı satır için olası düzeltmeler: [(açıklama, yeni satır listesi)]"""
    i = min(max(no - 1, 0), len(L) - 1)
    x = L[i]
    kod, ac = _yorumsuz(x)
    c = []

    def ek(ad, y, j=i):
        z = list(L)
        z[j:j + 1] = y if isinstance(y, list) else [y]
        c.append((ad, z))
    son = lambda s: s + (("  " + ac) if ac else "")
    if "expected ':'" in msj or re.match(r"\s*(?:if|elif|else|for|while|def|class|try|except|with|finally)\b", kod) and not kod.endswith(":"):
        ek("satır sonuna : ekle", son(kod + ":"))
        if kod.endswith((";", ".", ",")):
            ek("satır sonuna : koy", son(kod[:-1] + ":"))
    if "indented block" in msj:
        on = next((L[j] for j in range(i - 1, -1, -1) if L[j].strip() and _yorumsuz(L[j])[0].endswith(":")), "")
        g = _gir(on)
        e = i
        while e < len(L) and (not L[e].strip() or _gir(L[e]) == _gir(x)):
            e += 1
        for n in dict.fromkeys((e, i + 1)):          # bloğun tamamı veya yalnızca bu satır
            z = list(L)
            for j in range(i, n):
                if z[j].strip():
                    z[j] = " " * (g + 4) + z[j].lstrip()
            c.append(("içeri al (girinti)", z))
        return c
    if "unexpected indent" in msj or "unindent" in msj or "inconsistent" in msj or "TabError" in msj:
        z = [q.expandtabs(4) for q in L]
        c.append(("sekmeleri boşluğa çevir", z))
        on = [_gir(z[j]) for j in range(i - 1, -1, -1) if z[j].strip()]
        ona = next((z[j] for j in range(i - 1, -1, -1) if z[j].strip()), "")
        for g in dict.fromkeys(([on[0] + 4] if _yorumsuz(ona)[0].endswith(":") else []) + on[:12] + [0]):
            q = list(z)
            q[i] = " " * g + q[i].lstrip()
            c.append(("girintiyi düzelt", q))
        return c
    if "never closed" in msj:
        a = kod[of - 1:of] or "("
        k = {"(": ")", "[": "]", "{": "}"}.get(a, ")")
        ek(f"kapanmayan {a} işaretini kapat", son(kod + k))
        if kod.endswith(":"):
            ek(f"kapanmayan {a} işaretini kapat", son(kod[:-1] + k + ":"))
        for j in range(i + 1, min(i + 40, len(L))):
            if L[j].strip():
                ek(f"kapanmayan {a} işaretini kapat", L[j].rstrip() + k, j)
    if "unmatched" in msj or "does not match" in msj:
        for k in (of - 1, of - 2, of):
            if 0 <= k < len(x) and x[k] in ")]}":
                ek(f"fazla {x[k]} işaretini sil", x[:k] + x[k + 1:])
                for y in ")]}":
                    if y != x[k]:
                        ek(f"{x[k]} yerine {y}", x[:k] + y + x[k + 1:])
    if "unterminated" in msj or "EOL while" in msj or "EOF while" in msj:
        for q in "\"'":
            for k in dict.fromkeys([len(kod)] + [m.start() for m in re.finditer(r"[)\],:]", x)][::-1] + _parca(x)[::-1]):
                ek("eksik tırnağı ekle", x[:k] + q + x[k:])
                if kod.count("(") > kod.count(")"):
                    ek("eksik tırnağı ve parantezi ekle", x[:k] + q + ")" + x[k:])
    if "==" in msj or re.match(r"\s*(?:if|elif|while)\b", kod):
        y = re.sub(r"(?<![=!<>+\-*/%^&|:])=(?!=)", "==", x)
        if y != x:
            ek("= yerine ==", y)
    # sık yapılan yazım hataları
    for a, b, ad in ((r"&&", " and ", "&& yerine and"), (r"\|\|", " or ", "|| yerine or"), (r"\belse\s+if\b", "elif", "else if yerine elif"), (r"=>", ">=", "=> yerine >="), (r"=<", "<=", "=< yerine <="), (r"<>", "!=", "<> yerine !="), (r"!(?=\w|\()", "not ", "! yerine not"), (r"(\w+)\+\+", r"\1 += 1", "++ yerine += 1"), (r"(\w+)--", r"\1 -= 1", "-- yerine -= 1"), (r"^(\s*)(?:function|func|fonksiyon)\b", r"\1def", "function yerine def"), (r"[“”]", '"', "eğik tırnağı düzelt"), (r"[‘’]", "'", "eğik tırnağı düzelt"), (r"\{\s*$", ":", "{ yerine :"), (r"\s*;\s*$", "", "satır sonundaki ; sil"), (r"\btrue\b", "True", "true yerine True"), (r"\bfalse\b", "False", "false yerine False"), (r"\bnull\b", "None", "null yerine None")):
        y = re.sub(a, b, x)
        if y != x:
            ek(ad, y)
    for m in re.finditer(r"[A-Za-z_]+", re.sub(r"\"[^\"]*\"|'[^']*'", lambda q: " " * len(q.group(0)), kod)):
        w = m.group(0)
        if not keyword.iskeyword(w) and w not in PY_KELIME:
            for y in difflib.get_close_matches(w, PY_KELIME, 2, 0.6):
                ek(f"{w} yerine {y}", x[:m.start()] + y + x[m.end():])
    # genel: hatanın çevresine işaret ekle / sil
    yer = sorted(_parca(x), key=lambda k: abs(k - of + 1))[:14]
    for k in yer:
        for y in (")", "(", ",", ":", "]", "[", "\"", "'", "+", "=", "==", " in ", "}", "*"):
            ek(f"{y.strip()} ekle", x[:k] + y + x[k:])
    p = _parca(x)
    for a, b in zip(p, p[1:]):
        if x[a:b].strip() and abs(a - of + 1) < 25:
            ek(f"{x[a:b].strip()} sil", x[:a] + x[b:])
    if i and "invalid syntax" in msj or "never closed" in msj:                  # hata çoğu zaman bir önceki satırdadır
        q, a_ = _yorumsuz(L[i - 1])
        for y in (")", "]", "\"", "'", "\")", "')", ":", "}"):
            z = list(L)
            z[i - 1] = q + y + (("  " + a_) if a_ else "")
            c.append((f"önceki satırın sonuna {y} ekle", z))
    return c


def py_yazim(s, en=12):
    """Derlenene kadar düzelt → (yeni kaynak, [açıklamalar]) veya (None, [...])"""
    s = s.replace("\r\n", "\n").replace("\ufeff", "")
    ac, iki = [], None
    for _ in range(en):
        h = py_hata(s)
        if h is None:
            return s, ac
        no, of, msj, _ = h
        if "Missing parentheses" in msj or re.search(r"(?m)^\s*(?:print|exec)\s+[^=(\s]", s):
            from reverselens.pykod import iki_uc
            if iki is None:
                iki = iki_uc(s.encode("utf-8", "replace")).decode("utf-8", "replace")
                if py_hata(iki) is None:
                    return iki, ac + ["Python 2 yazımı Python 3'e çevrildi (print, raw_input...)"]
                if (py_hata(iki) or (0,))[0] > no:
                    s, ac = iki, ac + ["Python 2 yazımı Python 3'e çevrildi (print, raw_input...)"]
                    continue
        L = s.split("\n")
        en_iyi = None
        for ad, z in _py_aday(L, no, of, msj):
            y = "\n".join(z)
            if y == s:
                continue
            q = py_hata(y)
            if q is None:
                en_iyi = (10 ** 9, ad, y)
                break
            if q[0] > no and (en_iyi is None or q[0] > en_iyi[0]):
                en_iyi = (q[0], ad, y)
        if en_iyi is None:
            return None, ac + [f"{no}. satır düzeltilemedi: {msj}"]
        ac.append(f"{no}. satır: {en_iyi[1]}")
        s = en_iyi[2]
    return None, ac


def py_calisma(s, hata, adlar):
    """Çalışırken çıkan hata için olası düzeltmeler: [(açıklama, yeni kaynak)]"""
    c = []
    m = re.search(r"NameError: (?:name )?'?(\w+)'?", hata)
    if m:
        a = m.group(1)
        MOD = {"base64", "hashlib", "random", "string", "os", "sys", "math", "re", "struct", "binascii", "itertools", "functools", "time", "zlib", "codecs", "hmac", "secrets", "json", "operator", "socket", "marshal"}
        if a in MOD:
            c.append((f"eksik 'import {a}' eklendi", f"import {a}\n" + s))
        for mod, l_ in (("base64", ("b64decode", "b64encode", "b32decode", "b16decode", "b85decode")), ("itertools", ("cycle", "product", "permutations", "chain")), ("functools", ("reduce",)), ("hashlib", ("md5", "sha256", "sha1")), ("binascii", ("unhexlify", "hexlify")), ("Crypto.Cipher", ("AES", "DES", "ARC4")), ("Crypto.Util.Padding", ("pad", "unpad")), ("Crypto.Util.number", ("long_to_bytes", "bytes_to_long", "inverse")), ("string", ("ascii_lowercase", "ascii_uppercase", "ascii_letters", "digits", "printable"))):
            if a in l_:
                c.append((f"eksik 'from {mod} import {a}' eklendi", f"from {mod} import {a}\n" + s))
        if a in ("raw_input", "xrange", "unichr", "unicode", "long"):
            y = {"raw_input": "input", "xrange": "range", "unichr": "chr", "unicode": "str", "long": "int"}[a]
            c.append((f"{a} yerine {y}", re.sub(rf"\b{a}\b", y, s)))
        tum = set(re.findall(r"\b[A-Za-z_]\w*\b", s)) | set(PY_KELIME) | {"len", "ord", "chr", "str", "int", "bytes", "input", "hex", "enumerate", "zip", "list", "sum", "open", "reversed", "join", "sorted", "map"}
        for y in difflib.get_close_matches(a, sorted(tum - {a}), 5, 0.55):
            c.append((f"{a} yerine {y}", re.sub(rf"\b{a}\b", y, s)))
    m = re.search(r"AttributeError: (?:'\w+' object has no attribute '(\w+)'|(\w+))", hata)
    if m:
        a = m.group(1) or m.group(2)
        AT = [x for t in (str, bytes, list, dict, int) for x in dir(t) if not x.startswith("_")] + ["b64decode", "b64encode", "sha256", "md5", "hexdigest", "digest", "randint", "choice", "seed", "ascii_lowercase", "ascii_uppercase", "ascii_letters"]
        for y in dict.fromkeys(difflib.get_close_matches(a, AT, 4, 0.55)):
            c.append((f".{a} yerine .{y}", re.sub(rf"\.{a}\b", "." + y, s)))
        if a == "encode":
            c.append((".encode() sil", re.sub(r"\.encode\([^)]*\)", "", s)))
        if a == "decode":
            c.append((".decode() sil", re.sub(r"\.decode\([^)]*\)", "", s)))
    return c


# ==================== küçük mantık hataları: ağaç üzerinde tek değişiklik ====================

IKILI = {ast.Add: (ast.Sub, ast.BitXor), ast.Sub: (ast.Add, ast.BitXor), ast.BitXor: (ast.Add, ast.Sub, ast.BitOr, ast.BitAnd), ast.BitOr: (ast.BitXor, ast.BitAnd, ast.Add), ast.BitAnd: (ast.BitXor, ast.BitOr, ast.Mod), ast.Mult: (ast.FloorDiv, ast.Add, ast.Pow), ast.Div: (ast.FloorDiv, ast.Mult, ast.Mod), ast.FloorDiv: (ast.Mult, ast.Mod), ast.Mod: (ast.FloorDiv, ast.BitAnd), ast.LShift: (ast.RShift,), ast.RShift: (ast.LShift,), ast.Pow: (ast.BitXor, ast.Mult)}
KIYAS = {ast.Lt: (ast.LtE, ast.Gt, ast.GtE), ast.LtE: (ast.Lt, ast.GtE), ast.Gt: (ast.GtE, ast.Lt), ast.GtE: (ast.Gt, ast.LtE), ast.Eq: (ast.NotEq,), ast.NotEq: (ast.Eq,), ast.In: (ast.NotIn,), ast.NotIn: (ast.In,), ast.Is: (ast.IsNot,), ast.IsNot: (ast.Is,)}
IM = {ast.Add: "+", ast.Sub: "-", ast.BitXor: "^", ast.BitOr: "|", ast.BitAnd: "&", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.LShift: "<<", ast.RShift: ">>", ast.Pow: "**", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=", ast.In: "in", ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}
ISLEV = {"ord": ("chr",), "chr": ("ord",), "min": ("max",), "max": ("min",), "hex": ("bin", "str"), "bin": ("hex",), "int": ("ord",), "str": ("chr",), "b64encode": ("b64decode",), "b64decode": ("b64encode", "b32decode"), "encode": ("decode",), "decode": ("encode",), "upper": ("lower",), "lower": ("upper",), "sorted": ("list",), "encrypt": ("decrypt",), "unhexlify": ("hexlify",), "hexlify": ("unhexlify",), "append": ("extend",), "ljust": ("rjust",), "rjust": ("ljust", "zfill"), "lstrip": ("rstrip", "strip"), "any": ("all",), "all": ("any",)}


def py_mutasyon(s):
    """[(açıklama, yeni ağaç)] tek değişiklikli kodlar, en olası olanlar önce"""
    try:
        a0 = ast.parse(s)
    except (SyntaxError, ValueError, RecursionError):
        return []
    n = len(list(ast.walk(a0)))
    c = []
    islevler = {x.name for x in ast.walk(a0) if isinstance(x, ast.FunctionDef)}
    adlar = {x.id for x in ast.walk(a0) if isinstance(x, ast.Name)} - {"print", "range", "len", "ord", "chr", "str", "int"}

    def ek(oncelik, no, ad, fn):
        c.append((oncelik, no, ad, fn))
    for no, x in enumerate(ast.walk(a0)):
        st = f"{getattr(x, 'lineno', '?')}. satır: "
        if isinstance(x, (ast.BinOp, ast.AugAssign)):
            for y in IKILI.get(type(x.op), ()):
                ek(1, no, st + f"{IM[type(x.op)]} yerine {IM[y]}", lambda q, y=y: setattr(q, "op", y()))
            if isinstance(x, ast.BinOp) and isinstance(x.op, (ast.Sub, ast.Mod, ast.FloorDiv, ast.LShift, ast.Pow, ast.Add)):
                ek(3, no, st + "iki yanı yer değiştir", lambda q: (lambda l_, r: (setattr(q, "left", r), setattr(q, "right", l_)))(q.left, q.right))
            if isinstance(x, ast.BinOp) and isinstance(x.left, ast.BinOp):        # (a + b) % c ile a + b % c
                ek(2, no, st + "parantezin yerini değiştir", lambda q: _don(q, True))
            if isinstance(x, ast.BinOp) and isinstance(x.right, ast.BinOp):
                ek(2, no, st + "parantezin yerini değiştir", lambda q: _don(q, False))
        elif isinstance(x, ast.Compare) and len(x.ops) == 1:
            for y in KIYAS.get(type(x.ops[0]), ()):
                ek(1, no, st + f"{IM[type(x.ops[0])]} yerine {IM[y]}", lambda q, y=y: q.ops.__setitem__(0, y()))
        elif isinstance(x, ast.Constant) and isinstance(x.value, int) and not isinstance(x.value, bool):
            v = x.value
            for y in dict.fromkeys([v + 1, v - 1] + {255: [256], 256: [255], 25: [26], 65: [97], 97: [65], 16: [10, 2], 10: [16], 2: [16, 8], 8: [16, 7], 0: [1], 1: [0, 2]}.get(v, []) + ([-v] if v else [])):
                if y >= 0 or v >= 0:
                    ek(2 if abs(y - v) == 1 else 3, no, st + f"{v} yerine {y}", lambda q, y=y: setattr(q, "value", y))
        elif isinstance(x, ast.Constant) and isinstance(x.value, bool):
            ek(2, no, st + f"{x.value} yerine {not x.value}", lambda q: setattr(q, "value", not q.value))
        elif isinstance(x, ast.BoolOp):
            ek(1, no, st + "and / or değiştir", lambda q: setattr(q, "op", ast.Or() if isinstance(q.op, ast.And) else ast.And()))
        elif isinstance(x, ast.UnaryOp) and isinstance(x.op, (ast.Not, ast.USub, ast.Invert)):
            ek(2, no, st + "tersini alma", lambda q: setattr(q, "op", ast.UAdd() if not isinstance(q.op, ast.Not) else ast.Not()) or (setattr(q, "operand", ast.UnaryOp(ast.Not(), q.operand)) if isinstance(q.op, ast.Not) else None))
        elif isinstance(x, (ast.If, ast.While)) and not isinstance(x.test, ast.Compare):
            ek(3, no, st + "koşulun tersi", lambda q: setattr(q, "test", ast.UnaryOp(ast.Not(), q.test)))
        elif isinstance(x, ast.Call):
            f = x.func.id if isinstance(x.func, ast.Name) else x.func.attr if isinstance(x.func, ast.Attribute) else ""
            for y in ISLEV.get(f, ()):
                ek(2, no, st + f"{f} yerine {y}", lambda q, y=y: setattr(q.func, "id" if isinstance(q.func, ast.Name) else "attr", y))
            if f in islevler:
                for y in sorted(islevler - {f}):
                    ek(1, no, st + f"{f}() yerine {y}()", lambda q, y=y: setattr(q.func, "id" if isinstance(q.func, ast.Name) else "attr", y))
            if f == "range" and x.args:
                k = 0 if len(x.args) == 1 else 1
                for d in (1, -1):
                    ek(1, no, st + f"range sınırı {'+1' if d > 0 else '-1'}", lambda q, k=k, d=d: q.args.__setitem__(k, ast.BinOp(q.args[k], ast.Add() if d > 0 else ast.Sub(), ast.Constant(1))))
                ek(3, no, st + "range'i ters sırada dolaş", lambda q: _sar(q, "reversed"))
            if len(x.args) == 2 and f not in ("range",):
                ek(3, no, st + f"{f} içindeki iki değeri yer değiştir", lambda q: q.args.reverse())
            if len(x.args) >= 1 and f not in ("print", "range", "len"):
                for w in ("encode", "decode"):
                    ek(4, no, st + f"{f} içindeki değere .{w}() ekle", lambda q, w=w: q.args.__setitem__(0, ast.Call(ast.Attribute(q.args[0], w, ast.Load()), [], [])))
        elif isinstance(x, ast.Subscript) and isinstance(x.slice, ast.Slice):
            ek(2, no, st + "[::-1] ile ters çevir", lambda q: setattr(q.slice, "step", None if q.slice.step is not None else ast.UnaryOp(ast.USub(), ast.Constant(1))))
        elif isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load) and x.id in adlar and len(adlar) <= 14:
            for y in sorted(adlar - {x.id} - islevler):
                ek(4, no, st + f"{x.id} yerine {y}", lambda q, y=y: setattr(q, "id", y))
        if hasattr(x, "body") and isinstance(x.body, list):                       # döngünün içinde kalmış return / print / sıfırlama
            for bi, b in enumerate(x.body):
                if isinstance(b, (ast.For, ast.While, ast.If)) and len(b.body) > 1:
                    ek(1, no, f"{b.body[-1].lineno}. satır: döngünün dışına al", lambda q, bi=bi: q.body.insert(bi + 1, q.body[bi].body.pop()))
                    ek(3, no, f"{b.body[0].lineno}. satır: döngünün önüne al", lambda q, bi=bi: q.body.insert(bi, q.body[bi].body.pop(0)))
                if isinstance(b, (ast.For, ast.While)) and bi + 1 < len(x.body):
                    ek(2, no, f"{x.body[bi + 1].lineno}. satır: döngünün içine al", lambda q, bi=bi: q.body[bi].body.append(q.body.pop(bi + 1)))
                if not isinstance(b, (ast.FunctionDef, ast.Import, ast.ImportFrom, ast.ClassDef)) and len(x.body) > 1:
                    ek(4, no, f"{b.lineno}. satır: satırı sil", lambda q, bi=bi: q.body.pop(bi))
        if isinstance(x, ast.While):                    # sayaç artırılmamış: sonsuz döngü
            deg = {z.id for z in ast.walk(x) if isinstance(z, ast.Name) and isinstance(z.ctx, ast.Store)}
            for v in sorted({z.id for z in ast.walk(x.test) if isinstance(z, ast.Name)} - deg - {"len", "range"}):
                for op, im in (("+", "+= 1"), ("-", "-= 1")):
                    ek(0, no, f"{x.body[-1].lineno}. satırdan sonra: {v} {im} ekle", lambda q, v=v, op=op: q.body.append(ast.parse(f"{v} {op}= 1").body[0]))
    for f in sorted(islevler):                       # hiç çağrılmayan işlevi çağır
        if not any(isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == f for x in ast.walk(a0)):
            fd = next(x for x in ast.walk(a0) if isinstance(x, ast.FunctionDef) and x.name == f)
            if len(fd.args.args) == 0:
                ek(0, 0, f"{f}() işlevini çağır", lambda q, f=f: q.body.append(ast.parse(f"print({f}())").body[0]))
    c.sort(key=lambda t: t[0])
    y = []
    for _, no, ad, fn in c:
        y.append((ad, no, fn))
    assert n >= 0
    return a0, y


def _sar(q, ad):
    k = copy.copy(q)
    q.func, q.args, q.keywords = ast.Name("list", ast.Load()), [ast.Call(ast.Name(ad, ast.Load()), [ast.Call(k.func, k.args, k.keywords)], [])], []


def _don(q, sol):
    """(a op b) op2 c  ↔  a op (b op2 c)"""
    if sol:
        i = q.left
        a, b, c, o1, o2 = i.left, i.right, q.right, i.op, q.op
        q.left, q.op, q.right = a, o1, ast.BinOp(b, o2, c)
    else:
        i = q.right
        a, b, c, o1, o2 = q.left, i.left, i.right, q.op, i.op
        q.left, q.op, q.right = ast.BinOp(a, o1, b), o2, c


def uygula(a0, no, fn):
    """Ağacın kopyasında no. düğümü değiştir"""
    a = copy.deepcopy(a0)
    for i, x in enumerate(ast.walk(a)):
        if i == no:
            fn(x)
            break
    return ast.fix_missing_locations(a)


# ==================== C, C++, Java, C# ====================

def fixit(s, h, ad):
    """gcc'nin kendi düzeltme önerileri (fix-it)"""
    L = s.split("\n")
    c = []
    for m in re.finditer(r'fix-it:"([^"]*)":\{(\d+):(\d+)-(\d+):(\d+)\}:"((?:[^"\\]|\\.)*)"', h):
        a, b, d, e = map(int, m.groups()[1:5])
        if a == d and a <= len(L):
            c.append((a, b, e, m.group(6).replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")))
    if not c:
        return None, ""
    a, b, e, y = c[0]
    x = L[a - 1].encode("utf-8", "surrogatepass")
    eski = x[b - 1:e - 1].decode("utf-8", "replace")
    L[a - 1] = (x[:b - 1] + y.encode() + x[e - 1:]).decode("utf-8", "replace")
    if y.strip().startswith("#include") and b == 1 and e == 1:
        L[a - 1] = y.rstrip("\n") + "\n" + x.decode("utf-8", "replace")
    return "\n".join(L), f"{a}. satır: " + (f"{eski} yerine {y.strip()}" if eski.strip() else f"eksik {y.strip()} eklendi")


def hata_satiri(h, dil):
    """Derleyicinin ilk hatası: (satır, sütun, ileti)"""
    m = re.search(r"(?m)^[^\n:(]*?(?:kod|[A-Z]\w*)\.\w+[:(](\d+)[:,]?(\d+)?\)?:?\s*(?:fatal )?error:?\s*(.*)$", h)
    if m:
        d = h[m.end():].split("\n")[1:5]
        sut = next((len(x) - len(x.lstrip()) + 1 for x in d if x.strip() == "^"), 0)     # javac: ^ işareti
        ek = " ".join(x.strip() for x in d if "symbol:" in x)
        return int(m.group(1)), int(m.group(2) or 0) or sut, m.group(3) + (" " + ek if ek else "")
    return None


ANAHTAR_SOZ = {"return", "int", "char", "void", "while", "for", "if", "else", "unsigned", "include", "define", "struct", "const", "static", "sizeof", "switch", "case", "break", "continue", "double", "float", "long", "short", "string", "public", "class", "private", "using", "namespace", "printf", "scanf", "strlen", "strcmp", "strcpy", "puts", "putchar", "malloc", "memcpy", "memset", "fopen", "fclose", "fgets", "cout", "endl", "String", "System", "println", "Console", "WriteLine", "import", "extends", "length", "charAt", "main", "stdio", "stdlib", "iostream", "vector", "Length", "ReadLine", "Substring", "Convert", "Encoding"}


def yazim_toplu(s):
    """retrun → return, pritnf → printf, <stdoi.h> → <stdio.h>, cout < → cout << : hepsi birden"""
    c, y = [], s
    ic = [m.span() for m in re.finditer(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)+'|//[^\n]*|/\*[\s\S]*?\*/", s)]
    disi = "".join(" " if any(a <= i < b for a, b in ic) else h for i, h in enumerate(s)) if len(s) < 60_000 else s
    for w in dict.fromkeys(re.findall(r"\b[A-Za-z_]{3,}\b", disi)):
        if w in ANAHTAR_SOZ or w in C_KELIME or len(re.findall(rf"\b{w}\b", disi)) > 2 or re.search(rf"\b(?:int|char|void|bool|string|String|auto|var|double|float|long|byte|class|struct)\s*[*&\[\]]*\s*{w}\b", disi):
            continue
        k = sorted((x for x in ANAHTAR_SOZ if sorted(x) == sorted(w)), key=len) or [x for x in difflib.get_close_matches(w, ANAHTAR_SOZ, 1, 0.84) if abs(len(x) - len(w)) <= 1 and x.lower() != w.lower()]
        if k:
            y = re.sub(rf"\b{w}\b", k[0], y)
            c.append(f"{w} yerine {k[0]}")
    z = re.sub(r"(\bcout\s*)<(?![<=])", r"\1<<", y)
    z = re.sub(r"(\bcin\s*)>(?![>=])", r"\1>>", z)
    if z != y:
        c.append("cout < yerine cout <<")
    return (z, "; ".join(c)) if z != s else None


def derlenen_aday(s, no, sut, msj):
    """Hatalı satır için olası düzeltmeler"""
    L = s.split("\n")
    c = []

    def ek(ad, y, j):
        z = list(L)
        z[j] = y
        c.append((f"{j + 1}. satır: {ad}", "\n".join(z)))
    m = re.search(r"undefined reference to [`'‘](\w+)", msj) or re.search(r"symbol:\s+\w+\s+(\w+)", msj) or re.search(r"[‘'`](\w+)[’'] (?:was not declared|undeclared|has not been declared|does not name)|name [`'](\w+)' does not exist|unknown type name [‘'`](\w+)", msj)
    if m:
        a = next(x for x in m.groups() if x)
        tum = set(re.findall(r"\b[A-Za-z_]\w*\b", s)) | set(C_KELIME)
        for y in difflib.get_close_matches(a, sorted(tum - {a}), 5, 0.6):
            c.append((f"{a} yerine {y}", re.sub(rf"\b{a}\b", y, s)))
    m = re.match(r"\s*'(.)' expected|.*?expected '(.)'|.*Unexpected symbol.*expecting.*`(.)'", msj)
    if m:                                           # derleyici ne beklediğini söylüyor
        y = next(x for x in m.groups() if x)
        for j in (no - 1, no - 2):
            if 0 <= j < len(L) and L[j].strip():
                k, ac = _yorumsuz(L[j], "//")
                ek(f"sonuna {y} ekle", k + y + ("  " + ac if ac else ""), j)
                if 0 < sut <= len(L[j]) and j == no - 1:
                    ek(f"{y} ekle", L[j][:sut - 1] + y + L[j][sut - 1:], j)
    for j in (no - 1, no - 2, no - 3):
        if not 0 <= j < len(L) or not L[j].strip():
            continue
        x = L[j]
        k, ac = _yorumsuz(x, "//")
        ac = ("  " + ac) if ac else ""
        for y in (";", ")", ");", "\"", "\");", "{", "}", "'", ",", "]", "];", "\n}"):
            ek(f"sonuna {y.strip()} ekle", k + y + ac, j)
        if k.endswith(";"):
            for y in (")", "\"", "\")", "]", "'"):
                ek(f"{y} ekle", k[:-1] + y + ";" + ac, j)
        if k.endswith("{"):
            ek(") ekle", k[:-1].rstrip() + ") {" + ac, j)
        for m in re.finditer(r"[A-Za-z_]+", re.sub(r"\"[^\"]*\"", lambda q: " " * len(q.group(0)), k)):
            w = m.group(0)
            if w not in C_KELIME and s.count(w) < 3:
                for y in difflib.get_close_matches(w, C_KELIME, 2, 0.7):
                    ek(f"{w} yerine {y}", x[:m.start()] + y + x[m.end():], j)
        if j == no - 1:
            for p in sorted(_parca(x), key=lambda q: abs(q - sut + 1))[:8]:
                for y in (";", ")", "(", "\"", ",", "+", "=", "==", "]", "["):
                    ek(f"{y} ekle", x[:p] + y + x[p:], j)
            p = _parca(x)
            for a, b in zip(p, p[1:]):
                if x[a:b].strip():
                    ek(f"{x[a:b].strip()} sil", x[:a] + x[b:], j)
    c.append(("dosya sonuna } ekle", s.rstrip() + "\n}\n"))
    return c


OP = {"+": ("-", "^"), "-": ("+", "^"), "^": ("+", "-", "|", "&"), "|": ("^", "&"), "&": ("^", "|"), "*": ("+", "/"), "/": ("*",), "%": ("&", "/"), "<<": (">>",), ">>": ("<<",), "<": ("<=", ">"), "<=": ("<", ">="), ">": (">=", "<"), ">=": (">", "<="), "==": ("!=",), "!=": ("==",), "&&": ("||",), "||": ("&&",), "+=": ("-=", "^="), "-=": ("+=", "^="), "^=": ("+=", "-=", "|="), "|=": ("^=",), "&=": ("^=",), "++": ("--",), "--": ("++",), "*=": ("+=",)}


def c_mutasyon(s):
    """C, C++, Java, C#, JS: işaret ve sayı değişiklikleri → [(açıklama, yeni kaynak)]"""
    c = []
    for m in re.finditer(r"\bwhile\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*\{", s):      # sayaç artırılmamış döngü
        d, i = 1, m.end()
        while i < len(s) and d:
            d += {"{": 1, "}": -1}.get(s[i], 0)
            i += 1
        g = s[m.end():i - 1]
        for v in dict.fromkeys(re.findall(r"\b[A-Za-z_]\w*\b(?!\s*\()", m.group(1))):
            if not re.search(rf"\b{v}\s*(?:\+\+|--|[-+*/^|&]?=(?!=))|(?:\+\+|--)\s*{v}\b", g):
                for op in ("++", "--"):
                    c.append((0, f"{s.count(chr(10), 0, i) + 1}. satırdan önce: {v}{op}; ekle", s[:i - 1] + f" {v}{op}; " + s[i - 1:]))
    d = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|(?m:^\s*#[^\n]*)|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)+'|(\b0[xX][0-9a-fA-F]+\b|\b\d+\b)|(<<=|>>=|\+\+|--|&&|\|\||<<|>>|<=|>=|==|!=|\+=|-=|\^=|\|=|&=|\*=|[+\-^|&*/%<>])|(\b[A-Za-z_]\w*)(?=\s*\()")
    isl = {m.group(1) for m in re.finditer(r"(?m)^\s*(?:static\s+|public\s+|private\s+|unsigned\s+)*(?:int|void|char|bool|string|String|long|double|float|byte\[\]|char\[\])\s*\*?\s*(\w+)\s*\([^;]*\)\s*\{", s)} - {"main", "Main"}
    for m in d.finditer(s):
        st = f"{s.count(chr(10), 0, m.start()) + 1}. satır: "
        if m.group(1):
            v = int(m.group(1), 0) if not re.fullmatch(r"0\d+", m.group(1)) else int(m.group(1), 8)
            for y in dict.fromkeys([v + 1, v - 1] + {255: [256], 256: [255], 97: [65], 65: [97], 25: [26], 0: [1]}.get(v, [])):
                if y >= 0:
                    c.append((2, st + f"{m.group(1)} yerine {y}", s[:m.start()] + str(y) + s[m.end():]))
        elif m.group(2):
            if m.group(2) == "*" and re.search(r"(?:char|int|void|FILE|string|unsigned|const|struct \w+|[(,=])\s*$", s[max(0, m.start() - 20):m.start()]):
                continue
            if m.group(2) == "<" and re.match(r"<\w+>", s[m.start():]) or m.group(2) in ("<<", ">>") and re.search(r"(?:cout|cin|\"|endl)\s*$", s[max(0, m.start() - 12):m.start()]):
                continue
            for y in OP.get(m.group(2), ()):
                c.append((1, st + f"{m.group(2)} yerine {y}", s[:m.start()] + y + s[m.end():]))
        elif m.group(3) and m.group(3) in isl:
            on = s[max(0, m.start() - 30):m.start()]
            if re.search(r"(?:int|void|char|bool|string|String|long|double|float|\*|\])\s*$", on):
                continue
            for y in sorted(isl - {m.group(3)}):
                c.append((1, st + f"{m.group(3)}() yerine {y}()", s[:m.start(3)] + y + s[m.end(3):]))
    c.sort(key=lambda t: t[0])
    return [(a, b) for _, a, b in c]


def yorum_ac(s, dil):
    """Yorum satırı yapılmış kod: 'print(flag)' gibi satırları aç"""
    c = []
    im = "#" if dil == "py" else "//"
    L = s.split("\n")
    for i, x in enumerate(L):
        m = re.match(rf"(\s*){re.escape(im)}\s?(.*)$", x)
        if m and re.search(r"\w+\s*\(.*\)|=|return|^\s*(?:for|if|while)\b", m.group(2)) and not re.search(r"(?i)\b(?:the|this|bu|ve|için|to|is|a)\b.* \w+ \w+", m.group(2)):
            z = list(L)
            z[i] = m.group(1) + m.group(2)
            c.append((f"{i + 1}. satır: yorum işaretini kaldır", "\n".join(z)))
    for m in re.finditer(r"/\*([\s\S]*?)\*/", s) if im == "//" else ():
        if ";" in m.group(1):
            c.append((f"{s.count(chr(10), 0, m.start()) + 1}. satır: /* */ içindeki kodu aç", s[:m.start()] + m.group(1) + s[m.end():]))
    return c


