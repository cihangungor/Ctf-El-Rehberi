"""Kodlamalar. Her fonksiyon bayt alır, (işlem adı, çözülmüş bayt) çiftleri üretir."""
import base64
import bz2
import gzip
import html
import io
import lzma
import quopri
import re
import urllib.parse
import zlib

from .bicim import yazdirilabilir

IMZALAR = [(b"PK\x03\x04", "zip"), (b"\x1f\x8b\x08", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"), (b"\x89PNG\r\n", "png"),
           (b"GIF8", "gif"), (b"\xff\xd8\xff", "jpg"), (b"%PDF", "pdf"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
           (b"\x7fELF", "elf"), (b"SQLite format 3", "sqlite"), (b"RIFF", "wav"), (b"ID3", "mp3"), (b"OggS", "ogg"),
           (b"MZ\x90", "exe"), (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng")]
SINIR = 200_000_000                     # açılan verinin en büyük boyu


def imza(veri):
    for i, ad in IMZALAR:
        if veri.startswith(i):
            return ad
    return "tar" if veri[257:262] == b"ustar" else None


def _dolgu(t, n):
    return t + b"=" * (-len(t) % n)


def b64(t):
    if not re.fullmatch(rb"[A-Za-z0-9+/_-]{4,}={0,3}", t):
        return
    g = t.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")
    if len(g) % 4 == 1:
        g = g[:-1]
    try:
        yield "Base64", base64.b64decode(_dolgu(g, 4))
    except ValueError:
        pass


def b32(t):
    g = t.rstrip(b"=").upper()
    if len(g) < 8 or not (t.isupper() or t.islower()):
        return
    if re.fullmatch(rb"[A-Z2-7]+", g) and len(g) % 8 not in (1, 3, 6):
        try:
            yield "Base32", base64.b32decode(_dolgu(g, 8))
        except ValueError:
            pass
    if re.fullmatch(rb"[0-9A-V]+", g) and len(g) % 8 not in (1, 3, 6):
        try:
            tablo = bytes.maketrans(b"0123456789ABCDEFGHIJKLMNOPQRSTUV", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
            yield "Base32hex", base64.b32decode(_dolgu(g.translate(tablo), 8))
        except ValueError:
            pass


B32_DIGER = (("z-base-32", b"ybndrfg8ejkmcpqxot1uwisza345h769"), ("Crockford Base32", b"0123456789abcdefghjkmnpqrstvwxyz"), ("Geohash / Base32 (0-9 b-z)", b"0123456789bcdefghjkmnpqrstuvwxyz"))


def b32_diger(t):
    """Harf sırası değişik Base32'ler: z-base-32, Crockford"""
    g = t.rstrip(b"=")
    if not (g.islower() or g.isupper()) or not 13 <= len(g) <= 20000 or not re.search(rb"\d", g):
        return
    g = g.lower()
    for ad, alfabe in B32_DIGER:
        if not g.translate(None, alfabe):
            n = 0
            yer = {h: i for i, h in enumerate(alfabe)}
            for h in g:
                n = n << 5 | yer[h]
            yield ad, (n >> len(g) * 5 % 8).to_bytes(len(g) * 5 // 8, "big")


def hexa(t):
    g = re.sub(rb"(?i)^0x", b"", t)
    if len(g) >= 6 and re.fullmatch(rb"[0-9A-Fa-f]+", g):
        g = g[:len(g) // 2 * 2] if len(g) > 12 else g
        if len(g) % 2 == 0:
            yield "Hex", bytes.fromhex(g.decode())


A58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
A62 = [b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
       b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"]


def _taban(t, alfabe):
    n = 0
    yer = {h: i for i, h in enumerate(alfabe)}
    for h in t:
        n = n * len(alfabe) + yer[h]
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def b58_62(t):
    if not 8 <= len(t) <= 20000 or not t.isalnum():
        return
    if not re.search(rb"[0OIl]", t) and re.search(rb"[a-z]", t) and re.search(rb"[A-Z]", t):
        yield "Base58", _taban(t, A58)
    if re.search(rb"\d", t) and re.search(rb"[a-zA-Z]", t):
        for a in A62:
            yield "Base62", _taban(t, a)
        if t.isupper() or t.islower():
            yield "Base36", _taban(t.upper(), A62[0][:36])


Z85 = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
B85 = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
A91 = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'
A45 = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def b85(t):
    if len(t) < 7 or len(t) > 5_000_000:
        return
    ic = t[2:-2] if t.startswith(b"<~") and t.endswith(b"~>") else t
    try:
        yield "ASCII85", base64.a85decode(ic)
    except ValueError:
        pass
    try:
        yield "Base85", base64.b85decode(t)
    except ValueError:
        pass
    if not t.translate(None, Z85):
        try:
            yield "Z85", base64.b85decode(t.translate(bytes.maketrans(Z85, B85)))
        except ValueError:
            pass


def b91(t):
    if len(t) < 8 or len(t) > 20000 or t.translate(None, A91):
        return
    v, b, n, cikti = -1, 0, 0, bytearray()
    yer = {h: i for i, h in enumerate(A91)}
    for h in t:
        c = yer[h]
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                cikti.append(b & 255)
                b >>= 8
                n -= 8
            v = -1
    if v + 1:
        cikti.append((b | v << n) & 255)
    yield "Base91", bytes(cikti)


A92 = b"!" + bytes(range(35, 96)) + bytes(range(97, 126))


def b92(t):
    if len(t) < 8 or len(t) > 20000 or t.translate(None, A92):
        return
    yer = {h: i for i, h in enumerate(A92)}
    b = "".join(f"{yer[x] * 91 + yer[y]:013b}" for x, y in zip(t[::2], t[1::2])) + (f"{yer[t[-1]]:06b}" if len(t) % 2 else "")
    if all(len(x) == 13 for x in re.findall(r".{13}", b)) and not any(yer[x] * 91 + yer[y] > 8191 for x, y in zip(t[::2], t[1::2])):
        yield "Base92", bytes(int(b[i:i + 8], 2) for i in range(0, len(b) - 7, 8))


def b45(t):
    """Base45'te boşluk da bir karakterdir; baştaki/sondaki boşluk silinmiş olabilir."""
    if len(t) < 8 or len(t) > 20000 or t.translate(None, A45):
        return
    for d in (t, t + b" ", b" " + t):
        c = _b45(d)
        if c is not None and (d is t or yazdirilabilir(c) > 0.97):
            yield "Base45", c


def _b45(t):
    if len(t) % 3 == 1:
        return None
    cikti = bytearray()
    for i in range(0, len(t), 3):
        p = [A45.index(h) for h in t[i:i + 3]]
        n = sum(x * 45 ** j for j, x in enumerate(p))
        if n > (65535 if len(p) == 3 else 255):
            return None
        cikti += n.to_bytes(len(p) - 1, "big")
    return bytes(cikti)


def buyuk_sayi(t):
    """RSA'dan çıkan uzun sayı: long_to_bytes"""
    if t.isdigit() and 12 <= len(t) <= 4000:
        n = int(t)
        yield "Büyük sayı → bayt (long_to_bytes)", n.to_bytes((n.bit_length() + 7) // 8, "big")


def bitisik_ondalik(t):
    """8384777784 → 83 84 77 77 84"""
    if not t.isdigit() or not 10 <= len(t) <= 3000:
        return
    i, cikti = 0, bytearray()
    while i < len(t):
        n = 3 if t[i:i + 1] == b"1" else 2
        d = int(t[i:i + n])
        if not 32 <= d <= 126 or len(t[i:i + n]) < n:
            return
        cikti.append(d)
        i += n
    yield "Ondalık ASCII (bitişik)", bytes(cikti)


def ikilik(t):
    """0 ve 1'ler: 8 bit, 7 bit; ters çevrilmiş anlam (0=1)."""
    g = re.sub(rb"[^01]", b"", t)
    if len(g) < 21:
        return
    for ad, y in (("", g), (" (0 ve 1 yer değiştirmiş)", g.translate(bytes.maketrans(b"01", b"10")))):
        for n in (8, 7):
            for ters in (False, True):
                bayt = bytes(int((y[i:i + n][::-1] if ters else y[i:i + n]), 2) for i in range(0, len(y) - n + 1, n))
                if yazdirilabilir(bayt) > 0.95:
                    yield f"İkilik (binary), {n} bit" + ad + (" bit sırası ters" if ters else ""), bayt
                elif n == 8 and not ad and not ters:
                    yield "İkilik (binary), 8 bit", bayt


TOKEN = [b64, b32, b32_diger, hexa, b58_62, buyuk_sayi, bitisik_ondalik]
SEMBOLLU = [b85, b91, b92, b45]


# ---------- Bütün metne uygulananlar ----------

def tum_metin(v):
    if b"%" in v and re.search(rb"(?:%[0-9A-Fa-f]{2}){2}|(?:&%23x?[0-9A-Fa-f]+;[^&%]?){3}|%25[0-9A-Fa-f]{2}|%7[Bb].+%7[Dd]", v):
        yield "URL Decode", urllib.parse.unquote_to_bytes(v)
    if b"&" in v and re.search(rb"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]{2,8});", v):
        yield "HTML Entity", html.unescape(v.decode("utf-8", "replace")).encode("utf-8", "replace")
    if b"\\" in v and (re.search(rb"\\u\{?[0-9A-Fa-f]{2}", v) or len(re.findall(rb"\\x[0-9A-Fa-f]{2}|\\[0-3]?[0-7]{2}", v)) >= 3):
        def kac(m):
            g = m.group(0)
            if g[1:2] == b"u":
                n = int(re.sub(rb"[^0-9A-Fa-f]", b"", g[2:]), 16)
                return chr(n).encode("utf-8", "replace") if n < 0x110000 else g
            return bytes([int(g[2:], 16) if g[1:2] == b"x" else int(g[1:], 8) & 255])
        yield "Unicode / kaçış karakteri (\\u, \\x, \\oktal)", re.sub(rb"\\u\{[0-9A-Fa-f]{1,6}\}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\[0-3]?[0-7]{2}", kac, v)
    if b"=" in v and re.search(rb"(?:=[0-9A-F]{2}){2}", v):
        yield "Quoted-Printable", quopri.decodestring(v)
    if b"begin " in v and b"\nend" in v:
        for m in re.finditer(rb"begin \d{3,4} [^\n]*\n(.*?)\nend", v, re.S):
            cikti = bytearray()
            for s in m.group(1).split(b"\n"):
                s = s.rstrip(b"\r")
                if s:
                    n, g = (s[0] - 32) & 63, bytearray()
                    s = s[1:] + b" " * 4
                    for i in range(0, len(s) - 3, 4):
                        a, b, c, d = ((h - 32) & 63 for h in s[i:i + 4])
                        g += bytes([a << 2 | b >> 4, (b & 15) << 4 | c >> 2, (c & 3) << 6 | d])
                    cikti += g[:n]
            yield "UUEncode", bytes(cikti)


# ---------- Sıkıştırma ve kaplar ----------

def _oku(ac):
    try:
        with ac as f:
            return f.read(SINIR)
    except Exception:
        return None


def sikistirma(v):
    if v[:3] == b"\x1f\x8b\x08":
        c = _oku(gzip.GzipFile(fileobj=io.BytesIO(v)))
        if c is None:
            try:
                c = zlib.decompressobj(31).decompress(v, SINIR)
            except zlib.error:
                c = None
        if c:
            yield "Gzip aç", c
    if v[:3] == b"BZh":
        c = _oku(bz2.BZ2File(io.BytesIO(v)))
        if c:
            yield "Bzip2 aç", c
    if v[:6] == b"\xfd7zXZ\x00" or v[:3] == b"\x5d\0\0":
        c = _oku(lzma.LZMAFile(io.BytesIO(v)))
        if c:
            yield "XZ aç", c
    if len(v) > 8 and v[0] & 15 == 8 and (v[0] << 8 | v[1]) % 31 == 0:
        try:
            yield "Zlib aç", zlib.decompressobj().decompress(v, SINIR)
        except zlib.error:
            pass


def ham_deflate(v):
    if 8 < len(v) < 200_000:
        try:
            c = zlib.decompressobj(-15).decompress(v, SINIR)
            if len(c) > 5 and yazdirilabilir(c) > 0.97:
                yield "Raw Inflate", c
        except zlib.error:
            pass


# ---------- Harf şifreleri (süslü parantez yazılamayanlar) ----------

MORS = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
        "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
        "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
        "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9", "..--.-": "_",
        "-.--.": "{", "-.--.-": "}", "-....-": "-", ".-.-.-": ".", "--..--": ",", "..--..": "?", "-.-.--": "!", "---...": ":",
        "-..-.": "/", ".--.-.": "@", "-...-": "="}


def mors(yazi):
    y = yazi.translate(str.maketrans("•·*–—−_", "...----")).strip()
    kelimeler = re.split(r"\s*[/|]\s*|\s{3,}|\n+", y)
    cikti, tamam, hep = [], 0, 0
    for k in kelimeler:
        s = ""
        for p in k.split():
            hep += 1
            h = MORS.get(p) or (p if p in ("{", "}", "(", ")", "?", "!") else None)
            tamam += h is not None
            s += h or "?"
        cikti.append(s)
    if hep >= 4 and tamam / hep > 0.85:
        yield "Mors", " ".join(cikti).encode()


def bacon(bitler):
    """bitler: '0' ve '1'"""
    for ad, tr in (("", str.maketrans("", "")), (" (A ve B yer değiştirmiş)", str.maketrans("01", "10"))):
        b = bitler.translate(tr)
        s = [int(b[i:i + 5], 2) for i in range(0, len(b) - 4, 5)]
        yield "Bacon, 26 harf" + ad, bytes(65 + n if n < 26 else 63 for n in s)
        a24 = b"ABCDEFGHIKLMNOPQRSTUWXYZ"
        yield "Bacon, 24 harf" + ad, bytes(a24[n] if n < 24 else 63 for n in s)


def brainfuck(kod, sinir=3_000_000):
    kod = [k for k in kod if k in "+-<>[],."]
    yigin, es = [], {}
    for i, k in enumerate(kod):
        if k == "[":
            yigin.append(i)
        elif k == "]":
            if not yigin:
                return
            es[i] = yigin.pop()
            es[es[i]] = i
    if yigin or "." not in kod:
        return
    bant, p, i, n, c = {}, 0, 0, 0, bytearray()
    while i < len(kod) and n < sinir and len(c) < 20000:
        k = kod[i]
        n += 1
        if k == ">": p += 1
        elif k == "<": p -= 1
        elif k == "+": bant[p] = (bant.get(p, 0) + 1) & 255
        elif k == "-": bant[p] = (bant.get(p, 0) - 1) & 255
        elif k == ".": c.append(bant.get(p, 0))
        elif k == "[" and not bant.get(p, 0): i = es[i]
        elif k == "]" and bant.get(p, 0): i = es[i]
        i += 1
    if c and (len(c) < 4 or len(set(c)) > 1):
        yield "Brainfuck çalıştır", bytes(c)


def whitespace(kod, sinir=300_000):
    """Whitespace dili: yalnızca boşluk, sekme ve satır sonu komuttur"""
    k = "".join({" ": "S", "\t": "T", "\n": "L"}.get(c, "") for c in kod)
    p, etiket, es = 0, {}, []

    def sayi():
        nonlocal p
        e = k.find("L", p)
        if e < 0:
            raise ValueError
        x, p = k[p:e], e + 1
        return x
    IS = [("SS", "it", 1), ("SLS", "kop", 0), ("STS", "sec", 1), ("SLT", "yer", 0), ("SLL", "at", 0), ("STL", "kay", 1), ("TSSS", "+", 0), ("TSST", "-", 0), ("TSSL", "*", 0), ("TSTS", "/", 0), ("TSTT", "%", 0),
          ("TTS", "koy", 0), ("TTT", "al", 0), ("LSS", "et", 2), ("LST", "cagir", 2), ("LSL", "git", 2), ("LTS", "sifir", 2), ("LTT", "eksi", 2), ("LTL", "don", 0), ("LLL", "bitir", 0), ("TLSS", "harf", 0), ("TLST", "rakam", 0), ("TLTS", "oku", 0), ("TLTT", "okus", 0)]
    try:
        while p < len(k):
            for d, ad, a in IS:
                if k.startswith(d, p):
                    p += len(d)
                    x = sayi() if a else None
                    if a == 1:
                        x = (int(x[1:].replace("S", "0").replace("T", "1") or "0", 2) * (-1 if x[:1] == "T" else 1)) if x else 0
                    if ad == "et":
                        etiket[x] = len(es)
                    es.append((ad, x))
                    break
            else:
                break
    except ValueError:
        pass
    y, h, c, don, i, n = [], {}, bytearray(), [], 0, 0
    try:
        while i < len(es) and n < sinir and len(c) < 20000:
            ad, x = es[i]
            i += 1
            n += 1
            if ad == "it": y.append(x)
            elif ad == "kop": y.append(y[-1])
            elif ad == "sec": y.append(y[-1 - x])
            elif ad == "yer": y[-1], y[-2] = y[-2], y[-1]
            elif ad == "at": y.pop()
            elif ad == "kay": y[-1 - x:-1] = []
            elif ad in "+-*/%":
                b, a = y.pop(), y.pop()
                y.append(a + b if ad == "+" else a - b if ad == "-" else a * b if ad == "*" else a // b if ad == "/" else a % b)
            elif ad == "koy":
                b, a = y.pop(), y.pop()
                h[a] = b
            elif ad == "al": y.append(h.get(y.pop(), 0))
            elif ad == "cagir":
                don.append(i)
                i = etiket[x]
            elif ad == "git" or ad in ("sifir", "eksi") and (lambda v: v == 0 if ad == "sifir" else v < 0)(y.pop()): i = etiket[x]
            elif ad == "don": i = don.pop()
            elif ad == "bitir": break
            elif ad == "harf": c += chr(y.pop()).encode("utf-8") if y[-1] > 255 else bytes([y.pop()])
            elif ad == "rakam": c += b"%d" % y.pop()
            elif ad in ("oku", "okus"): h[y.pop()] = 0
    except (IndexError, KeyError, ValueError, ZeroDivisionError, OverflowError):
        pass
    if len(c) >= 3 and len(set(c)) > 2 and sum(32 <= b < 127 or b in b"\r\n\t" or b > 0xC2 for b in c) == len(c):
        yield "Whitespace dilindeki programı çalıştır (boşluk ve sekmeler)", bytes(c)


def whitespace_ara(yazi):
    """Whitespace programı dosyanın tamamı da olabilir, normal bir yazının altındaki boş görünen bölüm de"""
    yazi = yazi.replace("\r\n", "\n")
    if yazi.count("\t") < 12 or yazi.count("\n") < 6:
        return
    g = [m.group(0) for m in re.finditer(r"[ \t\n]{40,}", yazi)]
    ay = [g_[k:] for g_ in sorted(g, key=len, reverse=True)[:3] for k in [0] + [m.end() for m in re.finditer("\n", g_)][:3]]
    if len(yazi) < 300_000:
        ay.append(yazi)
    gor = set()
    for x in ay:
        for ad, c in whitespace(x):
            if c not in gor:
                gor.add(c)
                yield ad, c


OOK = {("Ook.", "Ook?"): ">", ("Ook?", "Ook."): "<", ("Ook.", "Ook."): "+", ("Ook!", "Ook!"): "-",
       ("Ook!", "Ook."): ".", ("Ook.", "Ook!"): ",", ("Ook!", "Ook?"): "[", ("Ook?", "Ook!"): "]"}
