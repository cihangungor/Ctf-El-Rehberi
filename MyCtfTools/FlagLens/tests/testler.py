"""FlagLens testleri. Çalıştır: python3 tests/testler.py [quick|deep] [ada göre süz]"""
import base64 as b
import binascii
import bz2
import codecs
import gzip
import io
import lzma
import os
import random
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from flaglens.bicim import Bicim  # noqa: E402
from flaglens.motor import Motor  # noqa: E402
from flaglens import cozuculer as C, sifreler as S  # noqa: E402

random.seed(7)
F = "STMCTF{gizli_mesaj_42}"
E = F.encode()
xr = lambda d, k: bytes(c ^ k[i % len(k)] for i, c in enumerate(d))


def kat(x, n, f=b.b64encode):
    for _ in range(n):
        x = f(x)
    return x


def sezar(s, k):
    return "".join(chr((ord(c) - 65 + k) % 26 + 65) if "A" <= c <= "Z" else chr((ord(c) - 97 + k) % 26 + 97) if "a" <= c <= "z" else c for c in s)


def vig(s, key, f=lambda c, k: c + k):
    o, j = "", 0
    for c in s:
        if c.isascii() and c.isalpha():
            a = 65 if c.isupper() else 97
            o += chr(f(ord(c) - a, ord(key[j % len(key)]) - 97) % 26 + a)
            j += 1
        else:
            o += c
    return o


def cit(t, r):
    s = [""] * r
    for i, c in enumerate(t):
        x = i % (2 * r - 2)
        s[min(x, 2 * r - 2 - x)] += c
    return "".join(s)


def sutun(t, key):
    n = len(key)
    return "".join(t[k::n] for k in sorted(range(n), key=lambda i: (key[i], i)))


def xxd(d, w=16):
    return "".join("%08x: %-39s  %s\n" % (i, " ".join(d[i:i + w].hex()[j:j + 4] for j in range(0, 2 * w, 4)), "".join(chr(c) if 32 <= c < 127 else "." for c in d[i:i + w])) for i in range(0, len(d), w))


def hd(d):
    return "".join("%08x  %s  |%s|\n" % (i, d[i:i + 16].hex(" "), "".join(chr(c) if 32 <= c < 127 else "." for c in d[i:i + 16])) for i in range(0, len(d), 16))


def uu(d):
    return "begin 644 a.txt\n" + "".join(binascii.b2a_uu(d[i:i + 45]).decode() for i in range(0, len(d), 45)) + "`\nend\n"


def taban(d, a):
    n, s = int.from_bytes(d, "big"), ""
    while n:
        n, r = divmod(n, len(a))
        s = chr(a[r]) + s
    return s


def b91(d):
    v = n = 0
    o = ""
    A = C.A91.decode()
    for x in d:
        v |= x << n
        n += 8
        if n > 13:
            w = v & 8191
            if w > 88:
                v >>= 13; n -= 13
            else:
                w = v & 16383; v >>= 14; n -= 14
            o += A[w % 91] + A[w // 91]
    if n:
        o += A[v % 91] + (A[v // 91] if n > 7 or v > 90 else "")
    return o


def b45(d):
    o, A = "", C.A45.decode()
    for i in range(0, len(d), 2):
        p = d[i:i + 2]
        n = int.from_bytes(p, "big")
        for _ in range(len(p) + 1):
            o += A[n % 45]
            n //= 45
    return o


def bf(d):
    o, onceki = "", 0
    for c in d:
        o += ("+" * (c - onceki) if c >= onceki else "-" * (onceki - c)) + "."
        onceki = c
    return o


def mors(s):
    t = {v: k for k, v in C.MORS.items()}
    return " ".join("/" if c == " " else t[c] for c in s)


def zp(dosyalar, **k):
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
        for ad, v in dosyalar.items():
            z.writestr(ad, v)
        z.comment = k.get("notu", b"")
    return f.getvalue()


def tgz(ad, v):
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w:gz") as t:
        i = tarfile.TarInfo(ad)
        i.size = len(v)
        t.addfile(i, io.BytesIO(v))
    return f.getvalue()


sar = lambda s, n: "\n".join(s[i:i + n] for i in range(0, len(s), n))
B64 = b.b64encode(E).decode()
B32 = b.b32encode(E).decode()
rast = lambda n: bytes(random.randrange(256) for _ in range(n))
gurultu = "\n".join("".join(random.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:", k=random.randint(8, 40))) for _ in range(3000))
duz = "Bu bir ders notudur ve icinde pek bir sey yoktur. "
TR = "Ağ güvenliği önemlidir, şifreler uzun olmalıdır. "


def tr_sezar(s, n):
    return S._tr_cevir(s, lambda i: i + n)


def iki(bitler, a, c):
    return bitler.replace("0", a).replace("1", c)


bit = "".join(f"{c:08b}" for c in E)
bacon = "".join(f"{ord(c) - 65:05b}" for c in "STMCTFGIZLIMESAJ")
zw = "Merhaba" + iki(bit, "\u200b", "\u200c") + " dunya"

T = {
    # --- düz ve parçalı
    "duz": F, "kucuk harf": F.lower(), "bosluklu parantez": ("STMCTF { gizli }", "STMCTF { gizli }"),
    "turkce harfli": ("STMCTF{çığ_düştü_ğü}", "STMCTF{çığ_düştü_ğü}"), "dosyanin ortasinda": gurultu + "\nx=" + F + ";\n" + gurultu,
    "iki satira bolunmus": F[:12] + "\n" + F[12:], "her satirda bir harf": "\n".join(F), "json parcali": "\n".join('{"id":%d,"veri":"%s"}' % (i, F[i * 6:i * 6 + 6]) for i in range(4)),
    "json tek nesne": '{"a":{"x":"%s"},"b":[{"x":"%s"},{"x":"%s"}]}' % (F[:8], F[8:15], F[15:]), "numarali karisik": "parca3: _42}\nparca1: STMCTF{giz\nparca2: li_mesaj\n",
    "part x/y": "part 2/3 = li_mesaj\npart 3/3 = _42}\npart 1/3 = STMCTF{giz", "ayni satirda flag1 flag2": 'flag1="STMCTF{giz" x flag2="li_mesaj" y flag3="_42}"',
    "koda bolunmus": 'char *a = "STMC" "TF{gizli" + "_mesaj_42}";', "char dizisi": "char s[] = {" + ", ".join(f"'{c}'" for c in F) + "};",
    "aralikli nokta": ".".join(F), "aralikli bosluk": " ".join(F), "aralikli tire": "-".join(F), "her 3. karakter": "".join(c + random.choice("qwxz") + random.choice("qwxz") for c in F),
    "akrostis": "\n".join(c + "asdf ghjk" for c in F), "html etiketli": "".join(f"<b>{c}</b>" for c in F), "ansi renkli": "".join(f"\x1b[3{i % 8}m{c}\x1b[0m" for i, c in enumerate(F)),
    "yarim degil iki flag": ("STMCTF{sahte} ve STMCTF{asil_olan}", "STMCTF{asil_olan}"), "ic ice parantez": ("STMCTF{a{b}c}", "STMCTF{a{b}c}"),
    # --- base ailesi
    "base64": B64, "base64 dolgusuz": B64.rstrip("="), "base64 url": b.urlsafe_b64encode(b"\xc3\xbf\xc3\xbe??>>" + E).decode(), "base64 x2": kat(E, 2).decode(), "base64 x5": kat(E, 5).decode(), "base64 x12": kat(E, 12).decode(),
    "base64 x25": kat(E, 25).decode(), "base64 hex karisik x10": kat(kat(E, 3), 3, lambda x: x.hex().encode() if len(x) % 2 else b.b64encode(x)).decode(), "base64 4KB metin": b.b64encode((duz * 80 + F).encode()).decode(),
    "base64 satirli": sar(b.b64encode((duz * 4 + F).encode()).decode(), 76), "base64 iki flag": (b.b64encode(b"STMCTF{sahte} asil: " + E).decode(), F), "base64 gurultude": gurultu + "\nveri: " + B64 + "\n" + gurultu,
    "base64 x4 gurultude": gurultu + "\nveri: " + kat(E, 4).decode() + "\n" + gurultu, "base64 satira bolunmus kisa": sar(B64, 9), "base64 \\n kacisli": 'k="' + "\\n".join(sar(b.b64encode((duz + F).encode()).decode(), 20).split("\n")) + '"',
    "base32": B32, "base32 dolgusuz": B32.rstrip("="), "base32 kucuk": B32.lower().rstrip("="), "base32hex": b.b32hexencode(E).decode(), "base32 sonra base64": b.b64encode(B32.encode()).decode(),
    "base85": b.b85encode(E).decode(), "ascii85": b.a85encode(E).decode(), "ascii85 adobe": b.a85encode(E, adobe=True).decode(), "ascii85 tirnakli": 'x = "' + b.a85encode(E).decode() + '"', "z85": b.b85encode(E + b"  ").translate(bytes.maketrans(C.B85, C.Z85)).decode(),
    "base91": b91(E), "base45": b45(E), "base58": taban(E, C.A58), "base62": taban(E, C.A62[0]), "base62 ters alfabe": taban(E, C.A62[1]), "base36": taban(E, C.A62[0][:36]), "buyuk sayi": str(int.from_bytes(E, "big")), "rsa m =": "m = " + str(int.from_bytes(E, "big")),
    "hex": E.hex(), "hex buyuk bosluklu": E.hex(" ").upper(), "hex 0x virgul": ", ".join("0x%02x" % c for c in E), "hex \\x": "".join("\\x%02x" % c for c in E), "hex 0x tek": "0x" + E.hex(), "hex :": E.hex(":"), "hex tek haneli 0x": ", ".join(hex(c) for c in E),
    "hex x3": kat(E, 3, lambda x: x.hex().encode()).decode(), "xxd": xxd(b"\0\1\2abcdefghi" + E + b"\0" * 9), "hexdump -C": hd(b"abc" + E + rast(20)), "wireshark": "".join("%04x   %s\n" % (i, (b"GET / " + E)[i:i + 16].hex(" ")) for i in range(0, 28, 16)),
    "gdb 8 bayt": "\n".join("0x7ffe%04x:\t0x%016x\t0x%016x" % (i, *(int.from_bytes((E + b"\0" * 16)[i + k:i + k + 8], "little") for k in (0, 8))) for i in range(0, 24, 16)), "ida qword": "\n".join(f"  v{i} = 0x{int.from_bytes((E + bytes(8))[i:i + 8], 'little'):X};" for i in range(0, 24, 8)),
    "asm mov": "\n".join(f"  4011{i:02x}: c6 45  mov BYTE PTR [rbp-{hex(0x40 - i)}],0x{c:02x}" for i, c in enumerate(E)), "asm h": "\n".join(f"mov [esp+{i}], {c:02X}h" for i, c in enumerate(E)),
    "binary": " ".join(f"{c:08b}" for c in E), "binary bitisik": bit, "binary 7 bit": "".join(f"{c:07b}" for c in E), "binary ters": bit.translate(str.maketrans("01", "10")), "binary satirlarda": "\n".join(f"{c:08b}" for c in E), "binary emoji": iki(bit, "😀", "😡"), "binary ab": iki(bit, "a", "b"),
    "decimal": " ".join(map(str, E)), "decimal virgul": "[" + ", ".join(map(str, E)) + "]", "decimal bitisik": "".join(map(str, E)), "decimal satir satir": "\n".join(map(str, E)), "octal": " ".join("%o" % c for c in E), "octal \\": "".join("\\%o" % c for c in E), "decimal +10": " ".join(str(c + 10) for c in E), "decimal x3": " ".join(str(c * 3) for c in E), "port 40000+": "\n".join(f"10.0.2.5:{40000 + c}" for c in E), "chr()": "+".join(f"chr({c})" for c in E),
    "url": "".join("%%%02X" % c for c in E), "url cift": "".join("%%25%02X" % c for c in E), "html": "".join(f"&#{c};" for c in E), "html hex": "".join(f"&#x{c:x};" for c in E), "unicode": "".join("\\u%04x" % c for c in E), "unicode {}": "".join("\\u{%x}" % c for c in E), "qp": "".join("=%02X" % c for c in E), "uuencode": uu(E),
    "gzip b64": b.b64encode(gzip.compress(E)).decode(), "zlib b64": b.b64encode(zlib.compress(E)).decode(), "deflate b64": b.b64encode(zlib.compress((duz + F).encode())[2:-4]).decode(), "bz2 b64": b.b64encode(bz2.compress(E)).decode(), "xz b64": b.b64encode(lzma.compress(E)).decode(), "zlib hex": zlib.compress(E).hex(), "gzip x3 b64": b.b64encode(gzip.compress(b.b64encode(gzip.compress(E)))).decode(),
    "zip b64": b.b64encode(zp({"a.txt": E})).decode(), "powershell": "powershell -enc " + b.b64encode(f"Write-Host '{F}'".encode("utf-16-le")).decode(), "jwt": "Cookie: token=" + ".".join(b.urlsafe_b64encode(x).decode().rstrip("=") for x in (b'{"alg":"HS256"}', b'{"user":"ali","flag":"' + E + b'"}', b"imzaimza")), "jwt icinde b64": ".".join(b.urlsafe_b64encode(x).decode().rstrip("=") for x in (b'{"alg":"none"}', b'{"d":"' + B64.encode() + b'"}')) + ".",
    # --- harf şifreleri
    "rot13": codecs.encode(F, "rot13"), "sezar 7": sezar(F, 7), "sezar 7 cumlede": sezar(duz + F + " tamam", 7), "atbash": F.translate(S.HARF_T[25][1].decode("latin-1")), "affine": "".join(chr((5 * (ord(c) - 65) + 8) % 26 + 65) if c.isupper() else chr((5 * (ord(c) - 97) + 8) % 26 + 97) if c.islower() else c for c in F),
    "rot47": "".join(chr(33 + (ord(c) - 33 + 47) % 94) for c in F), "rot47 kaydirma 20": "".join(chr(33 + (ord(c) - 33 + 20) % 94) for c in F), "turkce sezar 5": tr_sezar(F, 5), "turkce sezar cumlede": (tr_sezar(TR + "STMCTF{çok_gizli_şey}", 11), "STMCTF{çok_gizli_şey}"), "turkce atbash": S._tr_cevir(F, lambda i: 28 - i),
    "ters": F[::-1], "ters cumlede": (duz + F)[::-1], "base64 ters": B64[::-1], "base64 ters satirli": sar(b.b64encode((duz * 3 + F).encode()).decode()[::-1], 60), "hex ters": E.hex()[::-1], "rot13+base64": b.b64encode(codecs.encode(F, "rot13").encode()).decode(), "base64+rot13": codecs.encode(B64, "rot13"), "base64+sezar 5": sezar(B64, 5), "base64 x3+rot13": codecs.encode(kat(E, 3).decode(), "rot13"), "base64 x2+ters": kat(E, 2).decode()[::-1], "base64 swapcase": B64.swapcase(), "rot13 ters": codecs.encode(F, "rot13")[::-1], "ters+base64+hex": b.b64encode(E[::-1]).hex(),
    "vigenere listede": vig(F, "secret"), "vigenere bilinmeyen 4": vig(F, "kedi"), "vigenere bilinmeyen 6": vig(F, "pendik"), "vigenere uzun, dosyada": "anahtar: istanbul\n" + vig(F, "istanbul"), "vigenere uzun, metinde gecen": "Bu soruyu galatasaray taraftari yazdi.\n" + vig(F, "galatasaray"), "vigenere cumlede": "ipucu: anahtar kalem\n" + vig(duz + F, "kalem"), "beaufort": "anahtar=kalem\n" + vig(F, "kalem", lambda c, k: k - c),
    "rail fence 3": cit(F, 3), "rail fence 5": cit(F, 5), "sutunlu 4": sutun(F, "2413"), "sutunlu 6": sutun(F, "315264"), "sutunlu kelime": "anahtar: zebralar\n" + sutun(F, "zebralar"), "scytale 4": "".join(F[i::4] for i in range(4)), "ikiserli takas": "".join(F[i:i + 2][::-1] for i in range(0, len(F), 2)), "dorderli ters": "".join(F[i:i + 4][::-1] for i in range(0, len(F), 4)), "dondurulmus": F[9:] + F[:9],
    "mors": (mors("STMCTF GIZLI MESAJ"), "STMCTF{GIZLI MESAJ}"), "mors parantezli": (mors("STMCTF{GIZLI_MESAJ}"), "STMCTF{GIZLI_MESAJ}"), "a1z26": ("19-20-13-3-20-6-7-9-26-12-9", "STMCTF{GIZLI}"), "bacon": (iki(bacon, "A", "B"), "STMCTF{GIZLIMESAJ}"), "buyuk kucuk harf binary": ("".join(c.upper() if x == "1" else c.lower() for c, x in zip("lorem ipsum dolor sit amet consectetur " * 9 and "loremipsumdolorsitametconsectetur" * 9, bit)), F),
    "brainfuck": bf(E), "bosluk sekme": iki(bit, " ", "\t") + "\n", "satir sonu bosluk": "\n".join("satir" + iki(bit[i:i + 8], " ", "\t") for i in range(0, len(bit), 8)), "gorunmez karakter": zw, "unicode tag": "Merhaba" + "".join(chr(0xE0000 + c) for c in E), "fullwidth": "".join(chr(ord(c) + 0xFEE0) for c in F), "kalin unicode": "".join(chr(0x1D400 + ord(c) - 65) if c.isupper() else chr(0x1D41A + ord(c) - 97) if c.islower() else c for c in F), "zalgo": "".join(c + "\u0336" for c in F), "braille": ("⠎⠞⠍⠉⠞⠋⠶", None), "kiril benzer": F.replace("T", "Т").replace("a", "а").replace("i", "і"),
    # --- XOR
    "xor tek hex": xr(E, b"\x5a").hex(), "xor tek b64": b.b64encode(xr(E, b"\xa7")).decode(), "xor kedi": xr(E, b"kedi").hex(), "xor pendik": xr(E, b"pendik").hex(), "xor 7 bayt rastgele": xr(E, b"\x91\x12\xf3\x44\x85").hex(), "xor cumle icinde": xr((duz + F).encode(), b"ab1").hex(), "xor uzun anahtar dosyada": "anahtar: istanbulbogazi\nsifreli: " + xr(E, b"istanbulbogazi").hex(), "xor iki parca": (lambda k: "a = " + k.hex() + "\nb = " + xr(E, k).hex())(rast(len(E))), "xor sira no": bytes(c ^ i for i, c in enumerate(E)).hex(), "xor c dizisi": "int e[]={" + ",".join(str(c ^ 0x37) for c in E) + "};", "xor 0x dizisi": "unsigned char e[]={" + ",".join("0x%02x" % (c ^ 0x37) for c in E) + "};", "rc4 dosyada": "key: sakarya\nct: " + S.rc4(E, b"sakarya").hex(), "bayt +3": bytes((c + 3) & 255 for c in E).hex(),
    # --- tablo / ağ
    "tshark hex sutun": "\n".join(f"{i}\t0.{i}\t10.0.2.5\t{c:02x}" for i, c in enumerate(E)), "tshark harf": "\n".join(f"{i} 10.0.2.5 icmp {c}" for i, c in enumerate(F)), "csv ondalik": "no,ip,len\n" + "\n".join(f"{i},10.0.2.{i},{c}" for i, c in enumerate(E)), "dns base32": "\n".join(f"{i}\t{p}.evil.example" for i, p in enumerate([B32.rstrip("=")[k:k + 10] for k in range(0, 36, 10)])), "dns hex tekrarli": "\n".join(f"{p}.kotu.example\n{p}.kotu.example" for p in [E.hex()[k:k + 8] for k in range(0, len(E) * 2, 8)]), "dns base64 satir": "\n".join(f"10.0.2.5 -> 8.8.8.8 DNS query {p}.x.example" for p in [B64[k:k + 8] for k in range(0, len(B64), 8)]),
}
# ikili dosyalar ve kaplar (bayt)
T.update({
    "ikili dosya": rast(3000) + E + b"\0" + rast(3000), "ikili utf16": rast(2001) + F.encode("utf-16-le") + rast(2000), "utf16 dosya": F.encode("utf-16"), "utf16be dosya": F.encode("utf-16-be"), "ikili xor 0x5a": rast(5000) + xr(E, b"\x5a") + rast(5000), "ikili xor kedi": rast(5000) + xr(E, b"kedi") + rast(5000), "ikili ters": rast(2000) + E[::-1] + rast(2000), "ikili base64": rast(2000) + B64.encode() + b"\0" + rast(2000), "ikili base64 x3": rast(2000) + b"\0" + kat(E, 3) + b"\0" + rast(2000),
    "ikili 4 bayt ters": bytes(16) + Motor.blok_ters(E + b"\0\0", 4) + bytes(64), "gz": gzip.compress(E), "tar.gz": tgz("gizli/a.txt", B64.encode()), "zip": zp({"a.txt": "bos", "b/c.txt": F}), "docx gibi": zp({"word/document.xml": "<w:t>STMCTF{gizli</w:t></w:r><w:r><w:t>_mesaj_42}</w:t>"}), "zip notu": zp({"a": "b"}, notu=E), "zip icinde zip": zp({"i.zip": zp({"x.txt": kat(E, 2)})}), "resmin sonunda zip": b"\x89PNG\r\n\x1a\n" + rast(500) + zp({"f.txt": F}), "pdf": b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(b"BT [(STMC)-10(TF{gizli)3(_mesaj_42})] TJ ET") + b"\nendstream", "exif yorumu": b"\xff\xd8\xff\xe1" + rast(50) + b"\0Comment\0" + kat(E, 1) + b"\0" + rast(900),
    "nibble swap": bytes((c >> 4 | c << 4) & 255 for c in E) + bytes(4), "ebcdic": F.encode("cp037"),
})


def dene(v, bek, derin, bicim="stmctf", sure=None):
    with tempfile.TemporaryDirectory() as d:
        yol = os.path.join(d, "o.bin")
        with open(yol, "wb") as f:
            f.write(v if isinstance(v, bytes) else v.encode("utf-8"))
        m = Motor(Bicim([bicim] if bicim else []), derin, sure or (900 if derin else 60), os.path.join(d, "s"))
        m.yol_ekle(yol)
        m.calis()
    return m, bek.lower() in {k.lower() for k in m.flagler}


if __name__ == "__main__":
    mod = sys.argv[1] if len(sys.argv) > 1 else "quick"
    suz = sys.argv[2] if len(sys.argv) > 2 else ""
    ok, kalan, en = 0, [], []
    for ad, v in T.items():
        if suz not in ad:
            continue
        bek = F
        if isinstance(v, tuple):
            v, bek = v
            if bek is None:
                continue
        t = time.time()
        try:
            m, iyi = dene(v, bek, mod == "deep")
        except Exception as h:
            if suz:
                raise
            iyi, m = False, None
            print("HATA", ad, type(h).__name__, h)
        en.append((time.time() - t, ad))
        if iyi:
            ok += 1
            if suz:
                print("TAMAM", ad, [(b_.flag, b_.guven, b_.satir, b_.zincir) for b_ in m.flagler.values()])
        else:
            kalan.append(ad)
            print("KACTI", ad, [(b_.flag, b_.zincir) for b_ in (m.flagler.values() if m else [])][:3], flush=True)
    print(f"\n{mod}: {ok} / {ok + len(kalan)} bulundu. En yavaş: {sorted(en)[-3:]}")
    sys.exit(bool(kalan))
