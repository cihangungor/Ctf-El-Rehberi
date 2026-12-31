"""Şifreleyen kod + şifreli sonuç → flag. Kodun flag'i nereden aldığını ve sonucu nereye yazdığını bulur, ters.py ile çözer."""
import ast
import base64
import os
import random
import re
import string
import time

from flaglens import dil
from flaglens.bicim import govde_puani

from reverselens import cizge
from reverselens.cizge import Yay
from reverselens.izle import izle
from .ters import SIK, Ters, geri

IZLENEN = ("py", "java", "cs", "c", "cpp", "asm")
IZ = "CL_IZ" in os.environ                            # geliştirme için ayrıntı

FLAGAD = re.compile(r"(?i)flag|plain|mesaj|message|\bmsg|secret|gizli|bayrak|metin|\btext|clear|duz|input|girdi|parola|passw|\bpt\b|\bm\b|word|sifre|veri|data")
YERTUT = re.compile(r"(?i)redact|\?{2,}|\.{3,}|x{4,}|\*{3,}|_{4,}|fake|dummy|placeholder|your|buraya|silindi|gizlendi|example|ornek|örnek|deneme|test|todo|here|hidden|censored|bilinmiyor")
ANAHTARAD = re.compile(r"(?i)key|anahtar|\bk\b|(?:^|_|\b)iv(?:$|_|\b|\d)|(?-i:(?<=[a-z])IV$)|nonce|salt|tuz|seed|tohum|pad|shift|kaydir")
COZEN = re.compile(r"(?i)dec|coz|çöz|desifre|inverse|reverse|unscr|geri|ters|open|kurtar|reveal|ac(?:$|_)")
ILETI = re.compile(rb"(?i)error|hata|usage|kullan")


# ==================== metin → sayı dizisi görünümleri ====================

def g_liste(s):
    x = re.findall(rb"-?(?:0x[0-9a-fA-F]+|\d+)", s)
    if len(re.findall(rb"[a-wyzA-WYZ]\d|\d[a-wyzA-WYZ]", re.sub(rb"0x[0-9a-fA-F]+", b"", s))) > len(x) / 3:
        return None                                     # harflerle bitişik rakamlar: hex veya Base64
    if len(x) < 3 or len(re.findall(rb"[A-Za-z]{4,}", re.sub(rb"0x[0-9a-fA-F]+", b"", s))) > 2:
        return None
    try:
        return tuple(int(y, 16) if b"x" in y else int(y) for y in x)
    except ValueError:
        return None


def g_hexliste(s):
    if re.search(rb"[0-9a-fA-F]{3,}", s):
        return None
    x = re.findall(rb"(?<![0-9a-fA-F])(?:0x|\\x)?([0-9a-fA-F]{1,2})(?![0-9a-fA-F])", s)
    return tuple(int(y, 16) for y in x) if len(x) >= 4 and re.fullmatch(rb"[\s0-9a-fA-Fx\\,;:\[\]{}()\"'b-]+", s) else None


def g_hex(s):
    s = re.sub(rb"[\s:]", b"", s)
    s = s[2:] if s[:2] == b"0x" else s
    if len(s) < 8 or len(s) % 2 or not re.fullmatch(rb"[0-9a-fA-F]+", s):
        return None
    return tuple(bytes.fromhex(s.decode()))


def g_hexgrup(s):
    """aynı boyda onaltılık parçalar: c68f4479-80d17bf0 veya 0x12345678 0x0000beef"""
    x = [y[2:] if y[:2] == b"0x" else y for y in re.split(rb"[^0-9a-zA-Z]+", s) if y]
    if len(x) < 2 or len({len(y) for y in x}) != 1 or len(x[0]) < 4 or len(x[0]) % 2 or not all(re.fullmatch(rb"[0-9a-fA-F]+", y) for y in x):
        return None
    return tuple(bytes.fromhex(b"".join(x).decode()))


def g_hexsayi(s):
    """farklı boyda onaltılık sayılar"""
    x = [y[2:] if y[:2] == b"0x" else y for y in re.split(rb"[^0-9a-zA-Z]+", s) if y]
    if len(x) < 2 or max(map(len, x)) < 3 or not all(re.fullmatch(rb"[0-9a-fA-F]+", y) for y in x):
        return None
    return tuple(int(y, 16) for y in x)


def g_b64(s):
    s = re.sub(rb"\s", b"", s)
    if len(s) < 8 or len(s) % 4 or not re.fullmatch(rb"[A-Za-z0-9+/_-]+={0,2}", s):
        return None
    try:
        return tuple(base64.b64decode(s.replace(b"-", b"+").replace(b"_", b"/"), validate=True))
    except ValueError:
        return None


def g_repr(s):
    m = re.search(rb"(?:b|bytearray\(b)?(['\"])(?:(?!\1)[^\\]|\\.)*\1", s, re.S)
    if not m or b"\\" not in s and s[:1] != b"b":
        return None
    try:
        y = ast.literal_eval(re.sub(rb"^bytearray\(", b"", m.group(0)).decode("latin-1"))
    except (ValueError, SyntaxError):
        return None
    return tuple(y) if isinstance(y, bytes) else tuple(map(ord, y))


def g_bit(s):
    s = re.sub(rb"[\s,]", b"", s)
    s = s[2:] if s[:2] == b"0b" else s
    return tuple(s) if len(s) >= 16 and re.fullmatch(rb"[01]+", s) else None


def g_ham(s):
    try:
        return tuple(map(ord, s.decode("utf-8"))) if s else None
    except UnicodeDecodeError:
        return tuple(s)


def g_bayt(s):
    return tuple(s) if s else None


def g_sayi(s):
    x = re.findall(rb"0x[0-9a-fA-F]+|\d{12,}", s)
    return (int(x[0], 0) if x[0][:2] == b"0x" else int(x[0]),) if len(x) == 1 and len(x[0]) >= 12 else None


def g_sayi16(s):
    s = s.strip()
    return (int(s, 16),) if re.fullmatch(rb"(?:0x)?[0-9a-fA-F]{12,}", s) else None


GORUNUM = [("sayı listesi", g_liste), ("hex", g_hex), ("hex listesi", g_hexliste), ("hex grupları", g_hexgrup), ("hex sayılar", g_hexsayi), ("Python bayt yazısı", g_repr), ("bit dizisi", g_bit), ("Base64", g_b64), ("düz yazı", g_ham), ("büyük sayı", g_sayi), ("büyük sayı (hex)", g_sayi16)]


def duz_deger(x):
    """Yalnızca yazı, sayı ve listelerden mi oluşuyor (işlev çağrısı, değişken yok)?"""
    y = re.sub(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\b0x[0-9a-fA-F]+\b", " ", x)
    k = [w for w in re.findall(r"[A-Za-z_]\w*", y) if w not in ("b", "u", "r", "bytes", "fromhex", "bytearray", "int", "char", "unsigned", "new", "byte", "L", "U", "UL", "ULL", "LL", "const", "long", "short", "uint8_t", "uint", "ulong", "n", "print")]
    return not k and bool(re.search(r"[\"'\d]", x))


def satirlar(s):
    """Hedef olabilecek parçalar: tamamı, satırlar, 'ad = değer' sağ tarafı"""
    c = {s.strip(b"\r\n"): 1, s.strip(): 1}
    L = [x.strip() for x in s.replace(b"\r", b"").split(b"\n") if x.strip()]
    for x in L[:400]:
        c[x] = 1
        for m in (re.match(rb"[^=:\[]{1,60}[=:]\s*(.+)$", x), re.search(rb"([\[{(].*[\]})])", x), re.search(rb"(?:is|:|=|>)\s+(\S+)\s*$", x)):
            if m and len(m.group(1)) >= 4:
                c[m.group(1).strip().rstrip(b";")] = 1
        for m in re.finditer(rb"[bB]?\"((?:[^\"\\]|\\.){6,})\"|[bB]?'((?:[^'\\]|\\.){6,})'", x):
            c[m.group(1) or m.group(2)] = 1
            c[m.group(0)] = 1
    if 3 < len(L) < 2000 and all(re.fullmatch(rb"-?\w+", x) for x in L):
        c[b" ".join(L)] = 1
    return [x for x in c if len(x) >= 4]


class Cevirici:
    def __init__(self, m, i, s, dil_, D, dosyalar, son):
        self.m, self.i, self.s, self.dil, self.D, self.dosyalar, self.son = m, i, s, dil_, D, dosyalar, son
        self.b = m.b
        self.onek = [x.encode() + b"{" for x in self.b.parantezli] if self.b.verildi else [b"flag{", b"CTF{", b"ctf{", b"FLAG{", b"picoCTF{", b"HTB{"]
        self.onek = list(dict.fromkeys([x for y in self.onek for x in (y, y.upper(), y.lower())])) if self.b.verildi else self.onek
        self.sonuc = []                                 # [(flag, yöntem, kesin mi)]
        self.notlar, self.kisa = [], []
        self.derlenen = {}

    def vakit(self):
        return time.time() < self.son and not self.sonuc and self.m.vakit()

    def puan(self, b):
        """Dallar arasında seçim: okunur, sözcüğe benzeyen önde"""
        try:
            y = b.decode()
        except UnicodeDecodeError:
            return -5
        g = y[y.find("{") + 1:].rstrip("}")
        sik = sum(1 for c in b if c in b"abcdefghijklmnopqrstuvwxyz_0123456789{}ABCDEFGHIJKLMNOPQRSTUVWXYZ") / max(1, len(b))
        return sik * 2 + (govde_puani(g) if len(g) > 3 else 0) + (dil.govde(g) if len(g) > 5 else 0)

    # ------------------------------------------------------------ girdi nereden geliyor?
    def noktalar(self, q):
        """[(ad, kur)] : kur(p, k) → Calisan.kos için ayarlar"""
        c = []
        s = self.s
        py = self.dil == "py"
        try:
            y, _, r = q.kos(b"Qw7zKx1\nJd4pVn2\n", [], izle=False)
        except Exception as h:                          # yürütülemeyen kod
            self.notlar.append(f"kod sanal makinede yürütülemedi ({type(h).__name__})")
            return []
        self.ilk = r
        olay = list(r.olay)
        modul, anah = {}, {}
        if py:
            for m in re.finditer(r"(?m)^\s*from\s+([\w.]+)\s+import\s+(.+)$", s):
                if self._yok_modul(m.group(1)):
                    for a in re.split(r"\s*,\s*", re.sub(r"[()#].*", "", m.group(2)).strip()):
                        a = a.split(" as ")[0].strip()
                        (modul if FLAGAD.search(a) and not ANAHTARAD.search(a) else anah).setdefault((m.group(1), a), 1)
            for m in re.finditer(r"(?m)^\s*import\s+(\w+)\s*(?:as\s+(\w+))?\s*$", s):
                if self._yok_modul(m.group(1)):
                    for a in dict.fromkeys(re.findall(rf"\b{m.group(2) or m.group(1)}\.(\w+)", s)):
                        (modul if FLAGAD.search(a) and not ANAHTARAD.search(a) else anah).setdefault((m.group(1), a), 1)
        self.anah = list(anah)
        for tip in ("b", "s"):
            for mo, a in modul:
                c.append((f"{mo} modülündeki {a}", lambda p, k, mo=mo, a=a, tip=tip: {"modul": {mo: {a: p if tip == "b" else p.decode("latin-1")}}}))
        if r.okunan:
            c.append(("klavyeden okunan yazı", lambda p, k: {"girdi": p + b"\n" + p + b"\n"}))
            if s.count("input(") > 1 or s.count("scanf(") > 1 or s.count("nextLine(") > 1:
                c.append(("klavyeden okunan ilk yazı", lambda p, k: {"girdi": p + b"\n1\n1\n1\n"}))
        for t, a in olay:
            if t in ("dosya açma", "dosya var mı", "File.ReadAllText", "File.ReadAllBytes"):
                a = re.sub(r"\s+\(\w+\+?b?\)$", "", a)
                ad = re.split(r"[\\/]", a)[-1]
                if ad and not re.search(r"(?i)out|cikti|enc|cipher|\.py$|challenge", ad) and all(x[0] != f"{ad} dosyası" for x in c):
                    c.append((f"{ad} dosyası", lambda p, k, ad=ad: {"dosya": {ad: p}}))
        if re.search(r"\bargv\b|\bargs\b|args\[|\bmain\s*\([^)]*(?:char|String)\b[^)]*(?:\*|\[)", s):
            c.append(("komut satırı parametresi", lambda p, k: {"arg": [p]}))
        # kodun içine yazılmış örnek flag: flag = "REDACTED"
        for m in re.finditer(r"""(\w+)\s*(?:\[\s*\d*\s*\])?\s*=\s*(?:new\s+\w+\s*\(\s*)?(b|rb|f|@|L)?(["'])((?:(?!\3)[^\\\n]|\\.)*)\3""", s):
            ad, tip, _, ic = m.groups()
            if len(ic) < 1 and not FLAGAD.search(ad):
                continue
            if self.b.desen.search(ic.encode()) and not YERTUT.search(ic) and self.b.guven(ic.encode(), False) == "kesin" and len(ic) > 12 and not re.search(r"(?i)fake|test|sahte|ornek", ic):
                pass
            p = 2 * bool(YERTUT.search(ic)) + 2 * bool(re.search(r"(?i)flag|bayrak|plain|secret_?m|mesaj|message", ad)) + bool(FLAGAD.search(ad)) - 3 * bool(ANAHTARAD.search(ad)) - 4 * bool(re.search(r"(?i)enc|cipher|sifreli|target|hedef|expected|out|alfabe|alphabet|charset|table", ad))
            if p >= 1:
                c.append((f"{ad} değişkeni", self._sabit(m, ic, tip)))
                c[-1][1].puan = p
        # işleve doğrudan verilen örnek flag: sifrele("CTF{placeholder}")
        for m in re.finditer(r"""([(,]\s*)(b|rb|f|@|L)?(["'])((?:(?!\3)[^\\\n]|\\.)*)\3(?=\s*[),.])""", s):
            if self.b.desen.fullmatch(m.group(4).encode()) and YERTUT.search(m.group(4)):
                x = self._sabit(m, m.group(4), m.group(2))
                if x is not None:
                    x.puan = 6
                    c.append((f"işleve verilen {m.group(4)[:40]} yazısı", x))
        sec = [x for x in c if x[1] is not None]
        sec.sort(key=lambda x: (0 if "modül" in x[0] or "flag" in x[0].lower() else 1 if getattr(x[1], "puan", 0) >= 3 else 2 if "klavye" in x[0] or "dosya" in x[0] or "komut" in x[0] else 3))
        return sec[:8]

    @staticmethod
    def _yok_modul(ad):
        import sys
        k = ad.split(".")[0]
        return k not in getattr(sys, "stdlib_module_names", ()) and k not in ("Crypto", "Cryptodome", "cryptography", "numpy", "requests", "pwn", "sympy", "gmpy2", "PIL", "sage", "z3", "pyaes", "sha3", "tqdm", "termcolor", "colorama", "pycryptodome", "ecdsa", "nacl")

    def _sabit(self, m, ic, tip):
        """Kaynaktaki yazı sabitini değiştiren kurucu"""
        if self.dil == "py":
            def kur(p, k):
                return {"sabit": (ic, p, tip)}
        elif self.dil in ("c", "cpp"):
            def kur(p, k):
                return {"yazi": (m.start(3), m.end(0), p)}
        else:
            oku = "System.Console.ReadLine()" if self.dil == "cs" else "new java.util.Scanner(System.in).nextLine()"
            y = self.s[:m.start(3) - len(tip or "")] + oku + self.s[m.end(0):]

            def kur(p, k):
                return {"kaynak": y, "girdi": p + b"\n"}
        return kur

    # ------------------------------------------------------------ yürütme
    def calistir(self, q, ayar, saat=0, rasgele=None):
        """Ayarı uygula → ((ekran, dosyalar, karşılaştırmalar)) veya None"""
        if "kaynak" in ayar:
            q = self._derle(ayar["kaynak"])
        if "yazi" in ayar:
            a, b, p = ayar["yazi"]
            q = self._c_yazi(a, b, p)
        if q is None:
            return None
        q.saat, q.rasgele = saat, rasgele
        q.ek_modul = {**self.sabit_modul, **ayar.get("modul", {})}
        for mo, d in self.sabit_modul.items():
            if mo in ayar.get("modul", {}):
                q.ek_modul[mo] = {**d, **ayar["modul"][mo]}
        eski = None
        if "sabit" in ayar:
            ic, p, tip = ayar["sabit"]
            eski = self._py_sabit(q, ic, p, tip)
        try:
            y, d, s = q.kos(ayar.get("girdi", b""), ayar.get("arg", ()), ayar.get("dosya"), sure=self.sure, izle=self.izle)
        except Exception:
            return None
        finally:
            for o, x in eski or ():
                o.sabit = x
        if self.dil == "py" and s.neden == "hata" and not d:
            return None
        return y, d, s

    sabit_modul, izle, sure = {}, False, 4.0

    def _derle(self, k):
        if k not in self.derlenen:
            self.derlenen[k] = self.D.yap(k, self.dil)[0]
        return self.derlenen[k]

    @staticmethod
    def _py_sabit(q, ic, p, tip):
        """Bayt koddaki sabiti geçici olarak değiştir"""
        try:
            e = ast.literal_eval(("b" if tip and "b" in tip else "") + repr(ic).replace("\\\\", "\\"))
        except (ValueError, SyntaxError):
            e = ic
        c = []

        def degis(x):
            if isinstance(x, tuple):
                return tuple(map(degis, x))
            if isinstance(x, str) and x == e:
                return p.decode("latin-1")
            if isinstance(x, bytes) and x == (e if isinstance(e, bytes) else e.encode("latin-1", "replace")):
                return p
            return x
        for o in q.k.hepsi():
            y = tuple(degis(x) for x in o.sabit)
            if any(a is not b for a, b in zip(y, o.sabit)):
                c.append((o, o.sabit))
                o.sabit = y
        return c

    def _c_yazi(self, a, b, p):
        """C'de yazı sabiti: aynı boyda iki farklı yazıyla derle, değişen baytları bul, sonra yalnızca o baytları yamala"""
        L = len(p)
        k = ("c", a, L)
        if k not in self.derlenen:
            self.derlenen[k] = None
            har = (string.ascii_letters + string.digits).encode()
            x = bytes(har[i % 62] for i in range(L))
            z = bytes(har[(i * 7 + 13 + i // 62) % 62] for i in range(L))
            z = bytes(u if u != v else har[(har.index(u) + 1) % 62] for u, v in zip(z, x))
            e = []
            for w in (x, z):
                y, _ = self.D.elf(self.s[:a] + '"' + w.decode() + '"' + self.s[b:], self.dil)
                if y is None:
                    return None
                e.append(y)
            if len(e[0]) != len(e[1]):
                return None
            fark = [i for i in range(len(e[0])) if e[0][i] != e[1][i]]
            harita, son = {}, -9
            grup = []
            for i in fark:                              # ardışık parçalar: sıraya göre eşle
                if i != son + 1:
                    grup.append([])
                grup[-1].append(i)
                son = i
            for g in grup:
                d = e[0][g[0]:g[-1] + 1]
                j = x.find(d)
                if j < 0 or e[1][g[0]:g[-1] + 1] != z[j:j + len(d)]:
                    continue                            # derleme kimliği gibi başka farklar
                for n, i in enumerate(g):
                    harita[i] = j + n
            if set(harita.values()) != set(range(L)):
                return None
            from .kaynak import Calisan
            try:
                q = Calisan("makine", e[0], self.sure)
            except ValueError:
                return None
            yer = {}
            for i, j in harita.items():                 # dosya konumu → adres
                for u in q.k.yukle:
                    r = e[0].find(bytes(u.veri[:64])) if len(u.veri) >= 64 else -1
                    if r >= 0 and r <= i < r + len(u.veri):
                        yer[u.adres + i - r] = j
                        break
            if len(yer) != len(harita):
                return None
            self.derlenen[k] = (q, yer)
        w = self.derlenen[k]
        if w is None:
            return None
        q, yer = w
        q.yama = {a_: bytes([p[j]]) for a_, j in yer.items()}
        return q

    # ------------------------------------------------------------ ana akış
    def coz(self, q):
        hedef = self.hedefler()
        ga = self._gizli_anahtar() if self.dil == "py" else None
        if ga and len(re.findall(r"[\"']" + re.escape(ga.group(4)) + r"[\"']", self.s)) > 1:        # flag = "redacted", key = "redacted"
            self.s = self.s[:ga.start(4)] + "ANAHTAR_XXXX" + self.s[ga.end(4):]
            q = self.D.yap(self.s, "py")[0] or q
        nok = self.noktalar(q)
        self.nok_ad = [a for a, _ in nok]
        for ad, kur in nok:
            if not self.vakit():
                break
            self._nokta(q, ad, kur, hedef)
        if self.dil == "py" and self.vakit():
            self._carpilmis(hedef)
        if not self.sonuc and self.dil == "py" and self.vakit():
            self._cozen_islev(hedef)
        return self.sonuc or self.kisa[:3]

    def hedefler(self):
        """Şifreli sonuç nerede? [(kaynağı, bayt, metin mi)]"""
        c = []
        for ad, v in self.dosyalar:
            if len(v) <= 200_000 and v != self.s.encode("utf-8", "replace"):
                c.append((ad, v))
        y = "\n".join(x for x in re.findall(r"(?m)(?:#|//)\s?(.*)$" if self.dil in ("py", "asm") else r"(?m)//\s?(.*)$", self.s)) + "\n" + "\n".join(re.findall(r"/\*([\s\S]*?)\*/|\"\"\"([\s\S]*?)\"\"\"|'''([\s\S]*?)'''", self.s) and ["\n".join(x) for x in re.findall(r"/\*([\s\S]*?)\*/|\"\"\"([\s\S]*?)\"\"\"|'''([\s\S]*?)'''", self.s)] or [])
        if len(y.strip()) >= 6:
            c.append(("koddaki açıklama satırı", y.encode("utf-8", "replace")))
        # kodda duran şifreli değer: enc = "...", [12, 34, ...]
        d = []
        for m in re.finditer(r"(\w+)\s*(?:\[[^\]]*\])?\s*=\s*([^;\n]*(?:\n(?=[^\n]*[\]})])[^;\n]*)*)", self.s):
            if re.search(r"(?i)enc|cipher|\bct\b|sifreli|target|hedef|expected|out|sonuc|result|\bc\b|check|correct|dogru|flag", m.group(1)) and re.search(r"[\[{(\"'\d]", m.group(2)) and not YERTUT.search(m.group(2)) and duz_deger(m.group(2)):
                d.append(m.group(2))
        for m in re.finditer(r"[\[{]\s*(?:-?(?:0x[0-9a-fA-F]+|\d+)\s*,\s*){5,}[^\]}]*[\]}]", self.s):
            d.append(m.group(0))
        if d:
            c.append(("koddaki değer", "\n".join(d).encode("utf-8", "replace")))
        return c

    def _nokta(self, q, ad, kur, hedef):
        on = self.onek[0]
        g = random.Random(21)
        rs = lambda n: bytes(g.choice(SIK[:40]) for _ in range(n))
        rasgele_var = self.dil == "py" and re.search(r"\brandom\b|\burandom\b|\bsecrets\b", self.s)
        for izle in (False, True):
            self.izle = izle and self.dil in ("c", "cpp", "asm")
            for uz in (24, 32, 16, 40, 12):
                a = [self.calistir(q, kur(on + rs(uz - len(on) - 1) + b"}", b""), rasgele=[] if rasgele_var else None) for _ in range(2)]
                if all(a):
                    break
            else:
                a = [self.calistir(q, kur(rs(24), b"")) for _ in range(2)]
                if not all(a):
                    if self.anah and not self.sabit_modul:
                        break
                    return
            if all(a):
                kan = self._kanallar(a[0], a[1], hedef, izle)
                izl = self.dil in IZLENEN
                for tur in (0, 1) if izl else (1,):
                    for kad, al, T, gad in kan:
                        if not self.vakit():
                            return
                        if len(T) >= 3 and not tur and gad != "bit dizisi" and self._parca_parca(q, ad, kur, kad, al, T, gad, rasgele_var):
                            return
                        if len(T) >= 3:
                            self._dene(q, ad, kur, kad, al, T, gad, rasgele_var, tam=tur)
                    if izl and not tur and self.vakit():
                        if self.dil == "py":
                            self._buyuk_sayi(q, ad, kur, hedef)
                        if self.vakit():
                            self._cizge(q, ad, kur, a, hedef, rasgele_var)
            if self.sonuc:
                return
        if self.vakit() and (self.anah or rasgele_var or self._gizli_anahtar()):
            self._anahtarli(q, ad, kur, hedef)

    def _kanallar(self, a, b, hedef, kiyas):
        """Girdiyle değişen çıktılar ile hedefleri aynı görünümde eşle: [(ad, al(sonuç) → demet, T, görünüm adı)]"""
        c = []
        if not kiyas:
            y0, y1 = a[0].split(b"\n"), b[0].split(b"\n")
            if len(y0) == len(y1):
                deg = [n for n, (u, w) in enumerate(zip(y0, y1)) if u != w]
                if deg:
                    if len(deg) == 1:
                        n = deg[0]
                        u, w = y0[n], y1[n]
                        k = 0
                        while k < min(len(u), len(w)) and u[k] == w[k]:
                            k += 1
                        et = u[:k]
                        m = re.match(rb"(.*?[:=>]\s*)(?=\S)", et) or re.match(rb"([A-Za-z ,.!]+\s)(?=\S)", et)
                        et = m.group(1) if m and len(m.group(1)) <= k else b""
                        c += self._esle(f"ekrandaki {n + 1}. satır", lambda r, n=n, e=len(et): (lambda s: s[n][e:] if len(s) > n else None)(r[0].split(b"\n")), a, hedef, et)
                    n0, n1 = deg[0], deg[-1]
                    def bicim(x):
                        return re.sub(rb"-?[0-9a-fA-F]+", b"#", x.strip())
                    while n0 and y0[n0 - 1].strip() and bicim(y0[n0 - 1]) == bicim(y0[deg[0]]):         # hep aynı kalan baştaki satırlar da sonuçtan
                        n0 -= 1
                    while n1 + 1 < len(y0) and y0[n1 + 1].strip() and bicim(y0[n1 + 1]) == bicim(y0[deg[-1]]):
                        n1 += 1
                    if len(deg) > 2 or n1 - n0 > 1:
                        c += self._esle("ekrandaki satırlar", lambda r, a_=n0, b_=n1 - len(y0) + 1: b" ".join(r[0].split(b"\n")[a_:b_ or None]), a, hedef, b"")
            elif a[0] != b[0]:
                c += self._esle("ekran çıktısı", lambda r: b" ".join(x for x in r[0].split(b"\n") if x.strip()), a, hedef, b"")
            for n, (ad, v) in enumerate(a[1]):
                w = next((x for y, x in b[1] if y == ad), None)
                if w is not None and w != v:
                    c += self._esle(f"{ad} dosyası", lambda r, ad=ad: next((x for y, x in r[1] if y == ad), None), a, hedef, b"", True)
        # karşılaştırılan değerler: bir yan girdiyle değişiyor, öbürü sabit
        ka, kb = a[2].kiyas, b[2].kiyas
        for n in range(min(len(ka), len(kb), 60)):
            if ka[n][0] != kb[n][0]:
                break
            for u, w in ((1, 2), (2, 1)):
                if ka[n][w] == kb[n][w] and ka[n][u] != kb[n][u] and len(ka[n][w]) >= 4 and len(ka[n][u]) >= 4:
                    c.append((f"{ka[n][0]} ile karşılaştırılan değer", lambda r, n=n, u=u: tuple(r[2].kiyas[n][u]) if len(r[2].kiyas) > n else None, tuple(ka[n][w]), "bayt"))
        return c

    def _esle(self, ad, al, a, hedef, et, ikili=False):
        c = []
        o = al(a)
        if not o:
            return c
        gr = GORUNUM + ([("bayt", g_bayt)] if ikili else [])
        for gad, g in gr:
            x = g(o)
            if x is None or len(x) < 3 and not gad.startswith("büyük") :
                continue
            for kad, v in hedef:
                for p in ([v] if gad == "bayt" else satirlar(v)):
                    if et and p.startswith(et.strip()) and et.strip():
                        p = p[len(et.strip()):].strip()
                    T = g(p)
                    if gad == "düz yazı" and any(y(o) and y(p) for z, y in GORUNUM[:8] if z != "Base64"):
                        continue
                    if T is None or len(T) < 3 and not gad.startswith("büyük") or gad == "düz yazı" and (kad.startswith("koddaki") and len(p.split()) > 6 or len(T) > 400):
                        continue
                    oran = len(T) / len(x)
                    if not 0.1 < oran < 12 or gad == "sayı listesi" and max(map(abs, T)) > 1000 * (1 + max(map(abs, x))):
                        continue
                    c.append((f"{ad}, elimizdeki sonuç: {kad}", lambda r, g=g: (lambda s: g(s) if s else None)(al(r)), T, gad))
        gor, y = set(), []
        for x in c:
            if x[2] not in gor:
                gor.add(x[2])
                y.append(x)
        return y[:12]

    def _dene(self, q, ad, kur, kad, al, T, gad, rnd, K=0, kk=None, saat=0, tam=1):
        """Ters'i çalıştır, bulunanı kaydet"""
        def E(x):
            p, k = (x[K:], x[:K]) if K else (x, b"")
            if kk:
                r = kk(p, k)
            else:
                r = self.calistir(q, kur(p, k), saat, [] if rnd else None)
            try:
                return al(r) if r else None
            except (IndexError, ValueError, TypeError):
                return None
        sayac = time.time()
        E(b"abcdefghijklmnop" if not K else bytes(K) + b"abcdefghijklmnop")
        tek = time.time() - sayac                   # yavaş programa daha çok süre
        t = Ters(E, T, self.onek, min(self.son, sayac + (max(8, min(90, tek * 500)) if not tam else 60 if not self.m.derin else 400)), self.puan, K)
        t.ciftli = bool(tam)
        y = t.coz()
        if y is None:
            return False
        def yazi(c):
            try:
                return c.decode().isprintable()
            except UnicodeDecodeError:
                return False
        t.kod_say = [c for c in t.kod_say if yazi(c) and c.decode() not in self.s and not any(o.startswith(c[:len(o)]) and len(c) <= len(o) for o in self.onek)]
        if not t.kod_say:
            return False
        for n, c in enumerate(t.kod_say[:5]):
            self._bulundu(c, ad, kad, t.nasil + (f", anahtar {self._goster(t.bulunan_anahtar)}" if K and hasattr(t, "bulunan_anahtar") else ""), len(t.kod_say) == 1 or n == 0 and self.puan(t.kod_say[0]) - self.puan(t.kod_say[1]) > 0.5)
        return True

    def _parca_parca(self, q, ad, kur, kad, al, T, gad, rnd):
        """Her harf kendi (boyu değişebilen) parçasına dönüşüyorsa: harf → parça tablosu çıkar, sonucu parçalara böl"""
        def E(x):
            r = self.calistir(q, kur(x, b""), 0, [] if rnd else None)
            try:
                y = al(r) if r else None
            except (IndexError, ValueError, TypeError):
                return None
            return tuple(y) if y is not None else ()
        o = next((o for o in self.onek if (y := E(o)) and y == T[:len(y)]), None)
        if o is None:
            return False
        a, b = E(o + b"kasim"), E(o + b"nisan")
        bas = E(o)
        if not a or not b or a[:len(bas)] != bas or b[:len(bas)] != bas or len(a) == len(b) == len(bas) + 5 * len(bas) // len(o) and len(bas) % len(o) == 0:
            return False                                # boy sabit: Ters zaten daha genel çözer
        tab = {}
        for h in dict.fromkeys(SIK):
            if not self.vakit():
                return False
            y = E(o + bytes([h]))
            if y and y[:len(bas)] == bas and len(y) > len(bas) and y[len(bas):] not in tab:
                tab[y[len(bas):]] = h
        ters = {h: p for p, h in tab.items()}
        if any(h not in ters for h in b"kasim") or a[len(bas):] != sum((ters[h] for h in b"kasim"), ()):
            return False
        en = max(map(len, tab))
        yol = {len(T): [b""]}                           # sondan başa bütün bölünüşler
        for n in range(len(T) - 1, len(bas) - 1, -1):
            y = [bytes([tab[T[n:n + u]]]) + r for u in range(1, en + 1) if T[n:n + u] in tab for r in yol.get(n + u, ())]
            if y:
                yol[n] = sorted(y, key=self.puan, reverse=True)[:20]
        c = [o + x for x in yol.get(len(bas), ())]
        c = [x for x in c if self.b.desen.fullmatch(x)] or c
        if not c or E(c[0]) != T:
            return False
        self._bulundu(c[0], ad, kad, f"her harfin dönüştüğü parça bulundu ({len(tab)} harf), sonuç parçalara bölündü", len(c) == 1)
        return True

    @staticmethod
    def _goster(k):
        return repr(k.decode()) if all(32 <= c < 127 for c in k) else k.hex()

    def _bulundu(self, c, ad, kad, nasil, tek):
        y = c.decode("utf-8", "replace")
        if any(x[0] == y for x in self.sonuc):
            return
        if len(y) < 6 and not self.b.desen.fullmatch(c):    # sonucun yalnızca bir parçası olabilir: aramayı bitirme
            self.kisa.append((y, f"{ad} bulundu: {nasil} ({kad})", False))
            return
        self.sonuc.append((y, f"{ad} bulundu: {nasil} ({kad})", tek))

    # ------------------------------------------------------------ anahtarı bilinmeyen kod
    def _gizli_anahtar(self):
        """KEY = "REDACTED" gibi yazılmamış anahtar"""
        for m in re.finditer(r"""(\w+)\s*=\s*(b)?(["'])((?:(?!\3)[^\\\n]|\\.)*)\3""", self.s):
            if ANAHTARAD.search(m.group(1)) and (YERTUT.search(m.group(4)) or not m.group(4) and not re.search(r"\b" + m.group(1) + r"\s*\+=", self.s)):
                return m
        return None

    def _anahtarli(self, q, ad, kur, hedef):
        """Bilinen flag başından anahtarı da çöz: anahtar baytları ek bilinmeyen olur"""
        on = self.onek[0]
        ga = self._gizli_anahtar() if self.dil == "py" else None
        rnd = bool(re.search(r"\brandom\b|\burandom\b|\bsecrets\b", self.s))
        boy = [len(on)] + [k for k in (1, 2, 3, 4, 5, 6, 7, 8) if k < len(on)] + [8, 16] if not ga or not re.fullmatch(r"[?*xX_.]+", ga.group(4)) else [len(ga.group(4))]
        for tur, n in [(0, n) for n in boy] * (self.dil in IZLENEN) + [(1, n) for n in boy]:
            for tip in ("b", "s", "i") if self.anah or ga else ("r",):
                if not self.vakit():
                    return
                if tip == "i" and n > 2:
                    continue

                def deger(k, tip=tip):
                    return k if tip == "b" else k.decode("latin-1") if tip == "s" else cizge.sayi(k, "big")

                def kk(p, k):
                    ay = dict(kur(p, k))
                    if tip == "r":
                        return self.calistir(q, ay, 0, list(k))
                    if self.anah:
                        mo = {a: dict(b) for a, b in ay.get("modul", {}).items()}
                        for x, a in self.anah:
                            mo.setdefault(x, {})[a] = deger(k)
                        ay["modul"] = mo
                        return self.calistir(q, ay, 0, [] if rnd else None)
                    e = self._py_sabit(q, ga.group(4), k, ga.group(2))
                    try:
                        return self.calistir(q, ay, 0, [] if rnd else None)
                    finally:
                        for o, x in e:
                            o.sabit = x
                g = random.Random(31)
                rs = lambda u: bytes(g.choice(SIK[:40]) for _ in range(u))
                kb = bytes(g.randrange(1, 120) for _ in range(n))
                a = [kk(on + rs(15) + b"}", kb) for _ in range(2)]
                if not all(a):
                    continue
                if not tur:
                    if self._cizge(q, ad, kur, a, hedef, rnd, n, kk, tip):
                        return
                    continue
                for kad, al, T, gad in self._kanallar(a[0], a[1], hedef, False):
                    if not self.vakit():
                        return
                    if self._dene(q, ad, kur, kad, al, T, gad, rnd, n, kk):
                        return
        # tek bir rastgele sayı (küçük aralık): hepsini dene
        if rnd and self.vakit():
            self._tek_rastgele(q, ad, kur, hedef)

    def _tek_rastgele(self, q, ad, kur, hedef):
        a = [self.calistir(q, kur(self.onek[0] + b"abcdefgh" * 2 + b"}", b""), 0, []) for _ in range(1)]
        r = getattr(getattr(q.t, "rnd_ek", None), "istek", None)
        if not a[0] or not r or len(r) != 1 or r[0][1] - r[0][0] > 70_000:
            return
        b = self.calistir(q, kur(self.onek[0] + b"hgfedcba" * 2 + b"}", b""), 0, [])
        for kad, al, T, gad in self._kanallar(a[0], b, hedef, False) if b else ():
            L = next((L for L in range(len(self.onek[0]) + 1, 81) if len(al(self.calistir(q, kur(self.onek[0] + b"a" * (L - len(self.onek[0]) - 1) + b"}", b""), 0, []) or a[0]) or ()) == len(T)), 0)
            if not L:
                continue
            p = self.onek[0] + b"a" * (L - len(self.onek[0]) - 1) + b"}"
            for x in range(r[0][1] - r[0][0] + 1):
                if not self.vakit():
                    return
                y = self.calistir(q, kur(p, b""), 0, [x])
                y = al(y) if y else None
                if y and len(y) == len(T) and sum(u == w for u, w in zip(y, T)) >= min(len(self.onek[0]), len(T) // 3 + 1):
                    if self._dene(q, ad, kur, kad, al, T, gad, True, 0, lambda p, k, x=x: self.calistir(q, kur(p, k), 0, [x])):
                        f = self.sonuc[-1]
                        self.sonuc[-1] = (f[0], f[1] + f", rastgele sayı {r[0][0] + x}", f[2])
                        return

    # ------------------------------------------------------------ işlem çizgesi (blok şifreler, tablolar, büyük sayılar)
    def _cizge(self, q, ad, kur, a, hedef, rnd, K=0, kk=None, tip="b"):
        """Kodu izleyerek yürüt, bilinen sonuçtan girdiye doğru geri git"""
        def kos(p, k):
            return kk(p, k) if kk else self.calistir(q, kur(p, k), 0, [] if rnd else None)
        for on in self.onek[:4] + ([] if K else [b""]):
            if self.vakit() and self._cizge_onek(q, ad, a, hedef, kos, on, K, tip):
                return True
        return False

    def _cizge_onek(self, q, ad, a, hedef, kos, on, K, tip):
        g = random.Random(77)
        for kad, al, T, gad in self._kanallar(a[0], a[1], hedef, False)[:8]:
            def E(x):
                r = kos(x[K:], x[:K])
                try:
                    return al(r) if r else None
                except (IndexError, ValueError, TypeError):
                    return None
            t = Ters(E, T, [on], min(self.son, time.time() + 20), self.puan, K)
            if len(T) == 1:                         # tek büyük sayı: boy, sayının büyüklüğünden
                b = [(L, E(t.kalip(on, L))) for L in range(len(on) + 2, 70)]
                b = [(abs(y[0].bit_length() - T[0].bit_length()), L) for L, y in b if y and len(y) == 1]
                boy = [L for f, L in sorted(b) if f <= 16][:8]
            else:
                boy = list(dict.fromkeys(L for _, L in t.boylar()))[:6]
            for L in boy:
                if L <= len(on) + 1 or not self.vakit():
                    continue
                kay = []
                for _ in range(4):
                    p = on + bytes(g.choice(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(L - len(on) - bool(on))) + b"}" * bool(on)
                    k = bytes(g.randrange(33, 126) if tip == "s" else g.randrange(1, 255) for _ in range(K))
                    with izle(p, k) as (y, pi, ki):
                        r = kos(pi, ki)
                    try:
                        o = al((bytes(r[0]), r[1], r[2])) if r else None
                    except (IndexError, ValueError, TypeError):
                        o = None
                    if o is None or len(o) != len(T):
                        break
                    kay.append((y, [int(x) for x in o]))
                IZ and print("çizge", kad, gad, L, K, tip, len(kay), [len(y.op) for y, _ in kay])
                if len(kay) < 4 or len({tuple(y.op) for y, _ in kay}) != 1 or not kay[0][0].op:
                    continue
                c = self._cizge_coz(kay, [int(x) for x in T], L, on, tip) or self._cizge_coz(kay, [int(x) for x in T], L, on, tip, False)
                c = [(k, p) for k, p in c if E(k + p) == T]
                p = {x for _, x in c}
                if not p or len(p) > 3:
                    continue
                for x in sorted(p, key=lambda x: -self.puan(x))[:3]:
                    k = next(u for u, w in c if w == x)
                    self._bulundu(x, ad, kad, "kodun her işlemi kaydedildi, bilinen sonuçtan başa doğru geri gidildi" + (f", anahtar {self._goster(k)}" if K else ""), len(p) == 1)
                return True
        return False

    def _cizge_coz(self, kay, T, L, on, tip, sondan=True):
        """[(Kayit, çıktı)] × 4 → [(anahtar, girdi)]"""
        y0 = kay[0][0]
        N = len(y0.op)
        D = list(zip(*(y.d for y, _ in kay)))
        tam, bayt = {}, {}
        for n in range(N)[::-1] if sondan else range(N):    # x + 77 ile (x + 77) & 255 denemelerde aynı çıkabilir: sonuncusu güvenli
            tam.setdefault(D[n], n)
        bil = []
        O = list(zip(*(o for _, o in kay)))
        eksik = 0
        for j, o in enumerate(O):
            if len(set(o)) == 1 and o not in tam:
                if o[0] != T[j]:
                    return []
                continue
            n = tam.get(o)
            if n is not None:
                bil.append((n, -1, T[j]))
                continue
            if not bayt:                            # sayının bir baytı veya işaretsiz/işaretli hâli
                for n in range(N):
                    d = D[n]
                    for w in (8, 16, 32, 64):
                        m = (1 << w) - 1
                        bayt.setdefault((w, tuple(x & m for x in d)), (n, 0))
                    for s in range(8, min(max(x.bit_length() for x in d), 512), 8):
                        bayt.setdefault((8, tuple(x >> s & 255 for x in d)), (n, s))
            for w in (8, 16, 32, 64):
                m = (1 << w) - 1
                if not all(-(m + 1) // 2 <= x <= m for x in o):
                    continue
                r = bayt.get((w, tuple(x & m for x in o)))
                if r:
                    bil.append((r[0], m << r[1], (T[j] & m) << r[1]))
                    break
            else:
                eksik += 1
        if not bil or eksik > len(O) // 3:
            return []
        bas = {i: c for i, c in enumerate(on)}
        if on:
            bas[L - 1] = 125

        def kume(yer):
            if yer >= 1000:
                return range(32, 127) if tip == "s" else range(256)
            return (bas[yer],) if yer in bas else range(32, 127)
        IZ and print("  bilinen", len(bil), "eksik", eksik, "düğüm", N)
        y = Yay(y0, min(self.son, time.time() + (40 if not self.m.derin else 300)), kume)
        try:
            c = y.coz(bil, 8)
        except (TimeoutError, RecursionError, MemoryError):
            c = y.cev if hasattr(y, "cev") else []
        IZ and print("  çözüm", len(c), [bytes(d[i] for i in sorted(d)) for d in c][:3])
        return [(bytes(d[i] for i in sorted(d) if i >= 1000), bytes(d.get(i, bas.get(i, 63)) for i in range(L))) for d in c]

    # ------------------------------------------------------------ büyük sayı (bytes_to_long)
    def _buyuk_sayi(self, q, ad, kur, hedef):
        from . import pyek_sayi
        p = self.onek[0] + b"Kedi_Ankara_42}"
        with pyek_sayi.izle(p) as kay:
            r = self.calistir(q, kur(p, b""))
        if r is None or not kay:
            return
        cik = r[0] + b"\n" + b"\n".join(v for _, v in r[1])
        for kad, v in hedef:
            for tab in (10, 16):
                for x in re.findall(rb"(?<![\w.])\d{9,}(?![\w.])" if tab == 10 else rb"(?<![\w.])(?:0x)?[0-9a-fA-F]{10,}(?![\w.])", v)[:60]:
                    T = int(x, tab)
                    for y in re.findall(rb"\d{9,}" if tab == 10 else rb"(?:0x)?[0-9a-fA-F]{10,}", cik)[:60]:
                        iz = kay.get(int(y, tab))
                        if not iz or len(iz) < 1:
                            continue
                        for b in geri(iz, T)[:3000]:
                            if b <= 0 or b.bit_length() > 4000:
                                continue
                            for son in ("big", "little"):
                                c = b.to_bytes((b.bit_length() + 7) // 8, son)
                                if self.b.desen.fullmatch(c) or any(c.startswith(o) for o in self.onek) and c.endswith(b"}") and all(32 <= z < 127 for z in c):
                                    self._bulundu(c, ad, f"elimizdeki sonuç: {kad}", "sayıya uygulanan işlemler sondan başa geri alındı: " + " → ".join(f"{a}" for a, *_ in iz[:12]), True)
                                    return

    def _carpilmis(self, hedef):
        """flag1 * flag2: flag ikiye bölünüp sayıya çevrilmiş, iki sayı çarpılmış"""
        from flaglens import rsa
        if not re.search(r"bytes_to_long|int\.from_bytes|int\([^\n]*,\s*16\)", self.s) or not re.search(r"\w\s*\*\s*\w", self.s) or re.search(r"\bpow\s*\(", self.s):
            return
        for kad, v in hedef:
            for x in re.findall(rb"(?<![\w.])\d{20,400}(?![\w.])", v)[:5]:
                if not self.vakit():
                    return
                self.m.durum(f"{len(x)} basamaklı sayı çarpanlarına ayrılıyor")
                r = rsa.carpilmis_flag(int(x), self.b.desen, self.onek, min(self.son, time.time() + (60 if not self.m.derin else 600)))
                if r:
                    self._bulundu(r[0], "çarpılan iki parça", kad, "sayı çarpanlarına ayrıldı, çarpanlar iki gruba bölününce ikisi de okunur yazı oldu", True)
                    return

    # ------------------------------------------------------------ kodda hazır duran çözme işlevi
    def _cozen_islev(self, hedef):
        """decrypt(sifreli, anahtar) yazılmış ama çağrılmamış"""
        try:
            a = ast.parse(self.s)
        except (SyntaxError, ValueError):
            return
        fs = [x for x in ast.walk(a) if isinstance(x, ast.FunctionDef) and 1 <= len(x.args.args) <= 4]
        fs.sort(key=lambda f: not COZEN.search(f.name))
        kur = [x.id for y in a.body if isinstance(y, ast.Assign) for x in y.targets if isinstance(x, ast.Name)]
        bic = []
        for kad, v in hedef:
            for p in satirlar(v)[:12]:
                for gad, g in GORUNUM:
                    T = g(p)
                    if T is None or len(T) < 4:
                        continue
                    if all(0 <= x < 256 for x in T):
                        bic.append((kad, repr(bytes(T))))
                        bic.append((kad, repr(bytes(T).decode("latin-1"))))
                    if gad == "sayı listesi":
                        bic.append((kad, repr(list(T))))
                bic.append((kad, repr(p.decode("latin-1"))))
        bic = list(dict.fromkeys(bic))[:40]
        from .kaynak import Calisan
        from reverselens import pykod
        for f in fs[:12]:
            ar = [x.arg for x in f.args.args if x.arg != "self"]
            zor = len(ar) - len(f.args.defaults)
            for kad, x in bic + [("koddaki değişken", k) for k in kur[:12]]:
                if not self.vakit():
                    return
                ek = [k for k in kur if k in ar[1:] or ANAHTARAD.search(k)] or kur
                son = [""] if zor <= 1 else [", " + ", ".join(z) for z in __import__("itertools").permutations(ek[:4], zor - 1)][:12]
                for z in son:
                    k = pykod.derle(self.s + f"\n__s = {f.name}({x}{z})\nprint(); print(__s); print(''.join(map(str, __s)) if isinstance(__s, (list, tuple)) else ''); print(''.join(map(chr, __s)) if isinstance(__s, (list, tuple)) else __s.decode('latin-1') if isinstance(__s, bytes) else '')\n")
                    if k is None:
                        continue
                    y = Calisan("python", k, 2.0).kos(b"")[0]
                    for m in self.b.desen.finditer(y):
                        c = m.group(0)
                        if c.decode("latin-1") not in self.s and self.b.guven(c, True) == "kesin":
                            self._bulundu(c, f"{f.name}({x[:40]}{z})", f"elimizdeki sonuç: {kad}", "kodda hazır duran çözme işlevi çağrıldı", True)
                            return


