"""Kaynak kodu elimizde olan sorular: Python, JavaScript, PowerShell, VBScript, Batch, PHP, assembly."""
import base64
import binascii
import os
import re
import zlib

from stegolens import yapi


def tur(v, ad):
    """Betik türü"""
    a = ad.lower()
    for son, t in ((".py", "py"), (".pyw", "py"), (".js", "js"), (".ps1", "ps1"), (".vbs", "vbs"), (".vbe", "vbs"), (".bat", "bat"), (".cmd", "bat"), (".php", "php"), (".asm", "asm"), (".s", "asm"), (".html", "html"), (".htm", "html"), (".hta", "html"), (".c", "c"), (".cpp", "c"), (".cs", "cs"), (".java", "java"), (".lua", "lua"), (".rb", "rb"), (".sh", "sh"), (".au3", "au3"), (".wat", "wat")):
        if a.endswith(son):
            return t
    y = v[:20000]
    if re.match(rb"#!.*python", y) or re.search(rb"(?m)^(?:from [\w.]+ import |import \w+(?:, ?\w+)*\s*$|def \w+\(.*\):|if __name__ ?==|print\s*\(|exec\()", y) and not re.search(rb"(?m)[;{]\s*$", y[:3000]):
        return "py"
    if re.match(rb"#!.*(?:bash|sh)\b", y):
        return "sh"
    if y.startswith(b"<?php"):
        return "php"
    if re.search(rb"(?i)\b(?:invoke-expression|iex|write-host|new-object|\[convert\]::|\[char\]|param\s*\()", y) and b"$" in y:
        return "ps1"
    if re.search(rb"(?i)wscript\.|createobject\(|\bdim \w+|chrw?\(\d+\)", y):
        return "vbs"
    if re.search(rb"(?im)^@?echo off|^set \w+=|%\w+:~\d", y):
        return "bat"
    if re.search(rb"(?i)<script|<html", y):
        return "html"
    if re.search(rb"\b(?:function\s*\w*\s*\(|var \w+\s*=|let \w+\s*=|const \w+\s*=|=>|document\.|console\.log|eval\(|String\.fromCharCode)", y) or re.fullmatch(rb"[\[\]()!+\s;]+", y):
        return "js"
    if re.search(rb"(?im)^\s*(?:section|global|mov|xor|push|int)\s+\S", y) and re.search(rb"(?im)^\s*(?:mov|xor|push|pop|jmp|cmp)\s", y):
        return "asm"
    return ""


AD = {"py": "Python", "js": "JavaScript", "ps1": "PowerShell", "vbs": "VBScript", "bat": "Windows toplu iş (batch)", "php": "PHP", "asm": "Assembly", "html": "Web sayfası", "c": "C / C++", "cs": "C#", "java": "Java", "lua": "Lua", "rb": "Ruby", "sh": "Linux kabuk (bash)", "au3": "AutoIt", "wat": "WebAssembly"}


def incele(m, i):
    v = i.v
    t = tur(v, i.ad or os.path.basename(i.yer))
    if not t or len(v) > 60_000_000:
        return False
    if v[:2] in (b"\xff\xfe", b"\xfe\xff"):
        v = v.decode("utf-16", "replace").encode()
    v = gomulu(m, i, v)
    if len(v) > 5_000_000:
        return False
    m.durum(f"{i.kisa()}: {AD[t]} kodu")
    m.r.ekle("PROGRAM", f"{i.kisa()}: {AD[t]} kaynak kodu, {v.count(10) + 1} satır")
    acik(m, i, v)
    aes_coz(m, i, v)
    if t == "py":
        python(m, i, v)
    elif t == "asm":
        assembly(m, i, v)
    elif t == "c":
        from . import pwn
        pwn.kaynak(m, i, v)
    if t != "py":
        temizle(m, i, v, t)
    sayi_listeleri(m, i, v)
    return True


UZUN = re.compile(rb"(['\"`])([0-9a-fA-F]{2000,}|[A-Za-z0-9+/\r\n]{2000,}={0,2})\1")


def gomulu(m, i, v):
    """Kodun içine hex veya base64 olarak gömülmüş dosyalar: çıkarılır, kodda yerine kısa bir yazı kalır"""
    def al(g):
        y = g.group(2)
        try:
            d, ad = (bytes.fromhex(y.decode()), "hex") if re.fullmatch(rb"[0-9a-fA-F]+", y) and not len(y) & 1 else (base64.b64decode(y), "base64")
        except (ValueError, binascii.Error):
            return g.group(0)
        if yapi.tur(d) or d[:4] in (b"\x7fELF", b"\0asm") or d[:2] == b"MZ":
            m.dosya(d, i, f"Kodun içine gömülü dosya ({ad})")
            return g.group(1) + b"GOMULU_DOSYA" + g.group(1) if len(y) > 200_000 else g.group(0)
        return g.group(0)
    return UZUN.sub(al, v)


def aes_coz(m, i, v):
    """Kodda hem şifreli yazı hem parola veya anahtar duruyorsa (CryptoJS.AES, openssl enc)"""
    from flaglens import aescoz
    from flaglens.parola import YAYGIN
    y = v.decode("utf-8", "replace")
    if "U2FsdGVkX1" in y or aescoz.IZ.search(y):
        for ad, c in aescoz.coz(y, YAYGIN):
            m.metin(c, i, ad)
            z = c.decode("utf-8", "replace").strip()
            if z.isprintable() and 3 < len(z) < 3000:
                m.t.okunan.setdefault(z, (i.kisa(), i.zincir + (ad,)))


ACIKLAMA = re.compile(rb"(?:#|//|\b[Rr][Ee][Mm]\b|;|--)[^\r\n]{4,}|/\*[\s\S]*?\*/|<!--[\s\S]*?-->|\"{3}[\s\S]*?\"{3}|'{3}[\s\S]*?'{3}")


def acik(m, i, v, *islem):
    """Kodda açık duran flag'ler ve açıklama satırları. Kodun tamamı FlagLens'e verilmez: yazı parçaları arasındaki kod yanıltır."""
    for g in list(m.b.desen.finditer(v))[:200]:
        f = g.group(0).strip()
        if m.b.guven(f, False) == "kesin" and not re.search(rb"[\"'`]\s*[+&.,]|[+&.]\s*[\"'`]|\n|%\w+%", f):
            m.t.flag(f.decode("utf-8", "replace"), "kesin", f"{i.kisa()}, {v.count(10, 0, g.start()) + 1}. satır", i.zincir + islem, dosya=i.yol if i.zincir else "")
    y = [x.group(0) for x in ACIKLAMA.finditer(v)][:500]
    if y:
        m.metin(b"\n".join(re.sub(rb"^(?:#+|//+|/\*+|<!--)\s?", b"", x) for x in y), i, *islem, "Koddaki açıklama satırları")


def python(m, i, v, *islem):
    """Python kaynağı: compile ile bayt koda çevrilir (çalıştırılmaz), sabitlerine bakılır, sanal makinede yürütülür"""
    from . import pykod, python_
    k = pykod.derle(v)
    if k is None:
        if m.vakit():
            temizle(m, i, v, "py", *islem)
        return
    python_.kod_incele(m, i, k, *islem)


def sayi_listeleri(m, i, v, *islem):
    """[12, 45, 0x33 ...] biçimindeki diziler"""
    for n, g in enumerate(re.finditer(rb"(?:[\[({,=]|\bdb\b|\bdw\b|\bdd\b)\s*((?:-?(?:0[xX][0-9a-fA-F]+|[0-9a-fA-F]+h|\d+)\s*,\s*){3,}(?:0[xX][0-9a-fA-F]+|[0-9a-fA-F]+h|\d+))", v)):
        if n > 200:
            break
        x = [int(y[:-1], 16) if y[-1:] == b"h" else int(y, 0) if not re.fullmatch(rb"0\d+", y) else int(y) for y in re.split(rb"\s*,\s*", g.group(1).strip()) if re.fullmatch(rb"-?(?:0[xX][0-9a-fA-F]+|[0-9a-fA-F]+h|\d+)", y) and (y[-1:] == b"h" or not re.search(rb"[a-fA-F]", y[2:] if y[:2].lower() == b"0x" else y) or y[:2].lower() == b"0x")]
        x = [y + 256 if -129 < y < 0 else y for y in x]
        if len(x) >= 4 and all(0 <= y < 256 for y in x):
            m.metin(bytes(x), i, *islem, "koddaki sayı listesi", sozcuk=False)
            m.diziler(bytes(x), i, "koddaki sayı listesi", *islem)


# ==================== metin düzeyinde temizleme ====================

def _tek(s):
    try:
        return str(int(s, 0) if not re.fullmatch(r"0\d+", s) else int(s))
    except ValueError:
        return s


def cozumle(s, t):
    """Kaçış dizileri, karakter kodları ve yazı birleştirmeleri"""
    h = lambda x: chr(int(x.group(1), 16))
    if t in ("js", "html", "php", "cs", "java", "c", "py", "lua"):
        s = re.sub(r"\\x([0-9a-fA-F]{2})", h, s)
        s = re.sub(r"\\u\{?([0-9a-fA-F]{4,5})\}?", h, s)
        s = re.sub(r"\\([0-3]?[0-7]{2})(?!\d)", lambda x: chr(int(x.group(1), 8)), s)
    s = re.sub(r"%u([0-9a-fA-F]{4})", h, s)
    if len(re.findall(r"%[0-9a-fA-F]{2}", s)) > 5:
        s = re.sub(r"%([0-9a-fA-F]{2})", h, s)
    s = re.sub(r"(?i)String\.fromCharCode\(((?:\s*(?:0x[0-9a-f]+|\d+)\s*,?)+)\)", lambda x: "'" + "".join(chr(int(y, 0) % 0x110000) for y in re.findall(r"0x[0-9a-fA-F]+|\d+", x.group(1))) + "'", s)
    s = re.sub(r"(?i)\bchr[wb]?\$?\(\s*(?:&H([0-9a-f]+)|(0x[0-9a-f]+)|(\d+))\s*\)", lambda x: "'" + chr((int(x.group(1), 16) if x.group(1) else int(x.group(2) or x.group(3), 0 if x.group(2) else 10)) % 0x110000) + "'", s)
    s = re.sub(r"(?i)\[char\]\s*\(?(0x[0-9a-f]+|\d+)\)?", lambda x: "'" + chr(int(x.group(1), 0) % 0x110000) + "'", s)
    if t == "ps1":
        s = re.sub(r"`(?=[^\s0abfnrtv])", "", s)
    if t == "bat":
        s = re.sub(r"\^(?=.)", "", s)
        d = {}
        for _ in range(4):
            for x in re.finditer(r'(?im)^\s*@?set\s+"?([^=\s"]+)=([^\r\n"]*)"?', s):
                d[x.group(1).lower()] = x.group(2)

            def deg(x):
                y = d.get(x.group(1).lower())
                if y is None:
                    return x.group(0)
                if x.group(2) is not None:
                    a = int(x.group(2))
                    b = x.group(3)
                    y = y[a:] if b is None else y[a:][:int(b)] if int(b) >= 0 else y[a:int(b)]
                return y
            s = re.sub(r"%([^%\s:]+)(?::~(-?\d+)(?:,(-?\d+))?)?%", deg, s)
    for _ in range(30):                                 # 'ab' + 'cd'
        y = re.sub(r"""(['"])((?:(?!\1)[^\\\r\n]|\\.){0,5000})\1\s*[+&.]\s*(['"])((?:(?!\3)[^\\\r\n]|\\.){0,5000})\3""", lambda x: x.group(1) + x.group(2) + x.group(4) + x.group(1), s)
        if y == s:
            break
        s = y
    return s


def temizle(m, i, v, t, *islem):
    s0 = s = v.decode("utf-8", "replace")
    if t in ("js", "html"):
        s = paket_ac(s)
        if re.search(r"(?:\[\]|!\[\]|\+\[\]){1}", s) and len(re.findall(r"[^\[\]()!+\s;]", s)) < 5 and len(s) > 100:
            m.not_al(f"{i.kisa()}: JSFuck ile yazılmış (yalnızca []()!+ karakterleri). dcode.fr/jsfuck-language veya tarayıcıda F12 → Console: sondaki () yerine .toString() yazıp Enter'a bas.")
    y = cozumle(s, t)
    if y != s0:
        z = m.t.cikti(f"{i.guvenli()}_temiz.txt", y)
        if z:
            m.r.ekle("KAYNAK KOD", f"{i.kisa()}: kaçış dizileri ve birleştirmeler çözülmüş hali: {z}")
        acik(m, i, y.encode("utf-8", "replace"), *islem, "Koddaki yazıları birleştir")
    # dizi değişkenleri: var _0x = ['..','..'] ve dizi[3] kullanımı
    for x in re.finditer(r"(?:var|let|const)?\s*(\w+)\s*=\s*\[((?:\s*(['\"])(?:(?!\3).)*\3\s*,?)+)\]", y):
        e = [q.group(2) for q in re.finditer(r"(['\"])((?:(?!\1).)*)\1", x.group(2))]
        g = [e[int(n, 0)] for n in re.findall(re.escape(x.group(1)) + r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", y) if int(n, 0) < len(e)]
        if len(g) >= 2:
            m.metin("".join(g), i, *islem, f"{x.group(1)} dizisindeki yazıları kullanım sırasıyla birleştir")
    yz = [q.group(2) for q in re.finditer(r"""(['"`])((?:(?!\1)[^\\]|\\.){3,200000})\1""", y)]
    for q in dict.fromkeys(yz):
        b = q.encode("utf-8", "replace")
        c = ac(b)
        for ad, d in c:
            if tur(d, ""):
                acik(m, i, d, *islem, "Koddaki yazı", ad)
            else:
                m.metin(d, i, *islem, "Koddaki yazı", ad)
            if len(d) > 60 and tur(d, "") and m.vakit():
                w = m.t.cikti(f"{i.guvenli()}_acilan_kod.txt", d)
                if w:
                    m.r.ekle("KAYNAK KOD", f"{i.kisa()}: gizlenmiş kodun açık hali: {w}")
                if len(islem) < 12:
                    temizle(m, i, d, tur(d, ""), *islem, "Koddaki yazı", ad)
        if not c and len(b) >= 4:
            m.metin(b, i, *islem, "Koddaki yazı", sozcuk=len(b) < 60)
    if t == "bat":
        for x in re.finditer(r'(?im)^\s*@?(?:set|echo)\s+"?(?:[^=\s"]+=)?([^\r\n"]{4,})', y):
            m.metin(x.group(1), i, *islem, "Batch değişkeni", sozcuk=len(x.group(1)) < 60)
    for x in re.findall(r"(?i)-e(?:nc|c|ncodedcommand)?\s+['\"]?([A-Za-z0-9+/=]{24,})", y):
        try:
            d = base64.b64decode(x + "=" * (-len(x) % 4)).decode("utf-16-le", "replace").encode()
            acik(m, i, d, *islem, "PowerShell -EncodedCommand'ı aç")
            if len(islem) < 12:
                temizle(m, i, d, "ps1", *islem, "PowerShell -EncodedCommand'ı aç")
        except (ValueError, binascii.Error):
            pass
    for x in re.finditer(r"(?i)(?:===?|!==?|-eq|-ne|equals\()\s*(['\"])((?:(?!\1).){3,200})\1", y):
        m.r.ekle("KARŞILAŞTIRILAN DEĞERLER", f"{i.kisa()}: kod şu yazıyla karşılaştırıyor: {x.group(2)}")
    m.r.yazilar(y.encode("utf-8", "replace"), i.ad)


def ac(b):
    """Base64, hex, sıkıştırma: okunur çıkarsa"""
    c = []
    for ad, f in (("Base64", lambda: base64.b64decode(re.sub(rb"\s", b"", b), validate=True)), ("Hex", lambda: binascii.unhexlify(b))):
        if len(b) < 8:
            continue
        try:
            d = f()
        except (ValueError, binascii.Error):
            continue
        for sad, g in (("Gzip", 31), ("Zlib", 15), ("Deflate", -15)):
            try:
                o = zlib.decompressobj(g)
                e = o.decompress(d, 20_000_000)
                if len(e) > 8 and o.eof:
                    c.append((f"{ad} → {sad}", e))
                    break
            except zlib.error:
                continue
        else:
            if d[1::2].count(0) > len(d) * 0.4:
                d = d.decode("utf-16-le", "replace").encode()
            if d and sum(32 <= x < 127 or x in (9, 10, 13) or x > 0xC2 for x in d) > len(d) * 0.95:
                c.append((ad, d))
    return c


def paket_ac(s):
    """Dean Edwards packer: eval(function(p,a,c,k,e,d)...)"""
    for _ in range(5):
        x = re.search(r"\}\s*\(\s*(['\"])(.*?)(?<!\\)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['\"])(.*?)\5\.split\((['\"])\|\7\)", s, re.S)
        if not x or "eval(" not in s:
            return s
        p, a, c, k = x.group(2), int(x.group(3)), int(x.group(4)), x.group(6).split("|")
        p = p.replace("\\" + x.group(1), x.group(1)).replace("\\\\", "\\")
        har = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

        def ad(n):
            y = ""
            while True:
                y = har[n % a] + y
                n //= a
                if not n:
                    return y
        if not 2 <= a <= 62 or c > 20000:
            return s
        d = {ad(n): k[n] for n in range(min(c, len(k))) if k[n]}
        s = re.sub(r"\b\w+\b", lambda y: d.get(y.group(0), y.group(0)), p)
    return s


# ==================== assembly ====================

def assembly(m, i, v):
    """NASM kaynağı: derlenir (nasm varsa) ve sanal işlemcide yürütülür"""
    from stegolens.araclar import ARACLAR, calistir, var
    ARACLAR.setdefault("nasm", ("nasm", "assembly kodunu derleme"))
    if not var("nasm"):
        m.eksik("nasm")
        return
    if re.search(rb"(?im)^\s*%?(?:include|incbin)\b", v):
        m.not_al(f"{i.kisa()}: başka dosya içeren assembly kodu, otomatik derlenmedi.")
        return
    y = m.gecici.yaz(v, ".asm")
    from . import ikili
    b64 = bool(re.search(rb"(?i)\b(?:r[a-d]x|r[sd]i|r[sb]p|r\d+|syscall|bits 64)\b", v))
    for bic in ("elf64", "elf32") if b64 else ("elf32", "elf64"):
        o = y + "." + bic
        calistir(["nasm", "-f", bic, "-o", o, y], 20)
        if os.path.exists(o):
            with open(o, "rb") as f:
                k = nesne(ikili, f.read())
            if k:
                m.r.ekle("PROGRAM", "  assembly kodu derlendi, sanal işlemcide yürütülecek")
                m.program(type(i)(k, i.yer, i.zincir + ("assembly kodunu derle (nasm)",), i.derinlik + 1, i.ad), ikili.ac(k))
            return
    m.not_al(f"{i.kisa()}: assembly kodu nasm ile derlenemedi (başka bir derleyicinin yazımı olabilir).")


def nesne(ikili, v):
    """nasm .o dosyası → çalıştırılabilir küçük ELF (ld gerekmez)"""
    import struct
    b64 = v[4] == 2
    u = "<"
    sh, ses, sn, stx = (struct.unpack(u + "Q", v[40:48])[0], *struct.unpack(u + "HHH", v[58:64])) if b64 else (struct.unpack(u + "I", v[32:36])[0], *struct.unpack(u + "HHH", v[46:52]))
    B = [struct.unpack(u + ("IIQQQQIIQQ" if b64 else "IIIIIIIIII"), v[sh + i * ses:sh + (i + 1) * ses]) for i in range(sn)]
    yer, a, g = {}, 0x401000, bytearray()
    for n, b in enumerate(B):
        if b[2] & 2 and b[5]:
            a = a + 15 & ~15
            yer[n] = a
            d = b"\0" * b[5] if b[1] == 8 else v[b[4]:b[4] + b[5]]
            g += b"\0" * (a - 0x401000 - len(g)) + d
            a += b[5]
    if len(g) > 50_000_000:
        return None
    sem, giris, adl = [], 0x401000, b""
    for n, b in enumerate(B):
        if b[1] == 2:
            s = B[b[6]]
            adl = v[s[4]:s[4] + s[5]]
            m = 24 if b64 else 16
            for i in range(b[5] // m):
                q = v[b[4] + m * i:b[4] + m * i + m]
                ad, _, _, sx, de = struct.unpack("<IBBHQ", q[:16]) if b64 else (lambda t: (t[0], t[3], t[4], t[5], t[1]))(struct.unpack("<IIIBBH", q))
                x = yer.get(sx, 0) + de if sx < 0xFF00 else de
                sem.append((x, adl[ad:adl.find(b"\0", ad)], sx))
    for b in B:
        if b[1] in (4, 9) and b[7] in yer:
            h = yer[b[7]]
            m = (24 if b[1] == 4 else 16) if b64 else (12 if b[1] == 4 else 8)
            for i in range(b[5] // m):
                q = v[b[4] + m * i:b[4] + m * i + m]
                o, inf = struct.unpack("<QQ" if b64 else "<II", q[:16 if b64 else 8])
                sn_, t = (inf >> 32, inf & 0xFFFFFFFF) if b64 else (inf >> 8, inf & 255)
                if sn_ >= len(sem):
                    return None
                S, k = sem[sn_][0], h + o - 0x401000
                if sem[sn_][2] == 0:
                    return None                             # dış fonksiyon (printf gibi) bağlanamaz
                boy = 8 if b64 and t == 1 else 4 if t in (1, 2, 4, 10, 11) else 2 if t in (12, 13, 20, 21) else 1
                A = struct.unpack("<q", q[16:24])[0] if b[1] == 4 and b64 else int.from_bytes(g[k:k + boy], "little", signed=True)
                x = S + A - (h + o if t in (2, 4) else 0)
                g[k:k + boy] = (x & (1 << 8 * boy) - 1).to_bytes(boy, "little")
    giris = next((x for x, ad, sx in sem if ad in (b"_start", b"main", b"start", b"_main") and sx), giris)
    ds = [(x, ad) for x, ad, sx in sem if ad and sx and sx < 0xFF00]
    st = b"\0" + b"".join(ad + b"\0" for _, ad in ds)
    sy, o = b"\0" * (24 if b64 else 16), 1
    for x, ad in ds:
        t = 0x12 if any(yer.get(n) is not None and B[n][2] & 4 and yer[n] <= x < yer[n] + B[n][5] for n in yer) else 0x11
        sy += struct.pack("<IBBHQQ", o, t, 0, 1, x, 0) if b64 else struct.pack("<IIIBBH", o, x, 0, t, 0, 1)
        o += len(ad) + 1
    bas = 0x1000
    hs = bas + len(g) + len(sy) + len(st)
    if b64:
        h = b"\x7fELF\2\1\1" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, giris, 64, hs, 0, 64, 56, 1, 64, 4, 3)
        h += struct.pack("<IIQQQQQQ", 1, 7, bas, 0x401000, 0x401000, len(g), len(g), 0x1000)
        SH = lambda *a: struct.pack("<IIQQQQIIQQ", *a)
    else:
        h = b"\x7fELF\1\1\1" + b"\0" * 9 + struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, giris, 52, hs, 0, 52, 32, 1, 40, 4, 3)
        h += struct.pack("<IIIIIIII", 1, bas, 0x401000, 0x401000, len(g), len(g), 7, 0x1000)
        SH = lambda *a: struct.pack("<IIIIIIIIII", *a)
    sb = SH(0, 0, 0, 0, 0, 0, 0, 0, 0, 0) + SH(0, 1, 7, 0x401000, bas, len(g), 0, 0, 16, 0) + SH(0, 2, 0, 0, bas + len(g), len(sy), 3, 1, 8, 24 if b64 else 16) + SH(0, 3, 0, 0, bas + len(g) + len(sy), len(st), 0, 0, 1, 0)
    return h.ljust(bas, b"\0") + bytes(g) + sy + st + sb
