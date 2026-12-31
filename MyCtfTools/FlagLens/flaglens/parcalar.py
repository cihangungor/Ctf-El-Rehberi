"""Metnin içine dağıtılmış parçaları bir araya getirir. (işlem, bayt, yer notu) çiftleri üretir."""
import json
import re
import unicodedata
from collections import Counter

GORUNMEZ = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff\u180e\u200e\u200f\u202a\u202c\u202d\u202e"


def dogal(ad):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in re.split(r"(\d+)", str(ad))]


def _ardisik_tek(d):
    return [x for i, x in enumerate(d) if i == 0 or x != d[i - 1]]


def _birlestir(ad, degerler, yer):
    """Bir sütunun değerlerinden olası metinler."""
    cift = [(n, x) for n, x in zip(yer if isinstance(yer, list) else [None] * len(degerler), degerler) if x]
    d = [x for _, x in cift]
    if len(d) > 4 and not re.fullmatch(r"[0-9a-fA-Fx]+", d[0]) and all(re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", x) for x in d[1:]):
        d, cift = d[1:], cift[1:]                   # tablo başlığı
    if len(d) < 3 or len(set(d)) < 3:
        return
    # her değerin iki yanındaki ortak işaretleri at
    yer = lambda: [(n, x.encode()) for n, x in cift]
    yield ad, "".join(d).encode(), yer
    t = _ardisik_tek(d)
    if len(t) != len(d):
        yield ad + ", art arda tekrarlar atıldı", "".join(t).encode(), yer
    if all(re.fullmatch(r"(?:0x)?[0-9a-fA-F]{2}", x) for x in d):
        yield ad + " → Hex", bytes(int(x, 16) for x in d), yer
    if all(re.fullmatch(r"\d{1,6}", x) for x in d):
        yield ad + " (sayılar)", " ".join(d).encode(), yer


def sutunlar(satirlar):
    """Tablo gibi duran satırlarda her sütunu yukarıdan aşağıya okur (tshark, csv, log, DNS)."""
    nolar = [n for n, s in enumerate(satirlar, 1) if s.strip()]
    satirlar = [s for s in satirlar if s.strip()]
    if not 4 <= len(satirlar) <= 200_000:
        return
    for ad, bol in (("sekme", "\t"), ("virgül", ","), ("noktalı virgül", ";"), ("|", "|"), ("boşluk", None), ("nokta", "."), (":", ":"), ("=", "="), ("/", "/")):
        if sum((bol in s) if bol else (" " in s.strip()) for s in satirlar[:200]) < min(len(satirlar), 200) * 0.6:
            continue
        b = [s.split(bol) if bol else s.split() for s in satirlar]
        n, kac = Counter(map(len, b)).most_common(1)[0]
        if n < 2 or n > 60 or kac < len(b) * 0.6:
            continue
        no = [a for a, x in zip(nolar, b) if len(x) == n]
        b = [x for x in b if len(x) == n]
        for i in range(n):
            d = [x[i].strip().strip("\"'") for x in b]
            if max(map(len, d)) <= 300:
                yield from _birlestir(f"{i + 1}. sütunu yukarıdan aşağıya birleştir ({ad} ile ayrılmış)", d, no)
                if bol is None or bol in "\t,;|":       # sütun içinde alan adı: ilk etiket
                    if all("." in x for x in d):
                        yield from _birlestir(f"{i + 1}. sütundaki adresin ilk parçasını birleştir", [x.split(".")[0] for x in d], no)


def json_degerleri(yazi, satirlar):
    kayit = []
    try:
        kayit = [json.loads(yazi)]
    except (ValueError, RecursionError):
        for s in satirlar[:100_000]:
            s = s.strip().rstrip(",")
            if s[:1] in "{[" and s[-1:] in "}]":
                try:
                    kayit.append(json.loads(s))
                except (ValueError, RecursionError):
                    pass
    if not kayit:
        return
    anahtar, sira = {}, []

    def gez(x, ad, der=0):
        if der > 40:
            return
        if isinstance(x, dict):
            for k, y in x.items():
                gez(y, k, der + 1)
        elif isinstance(x, list):
            for y in x:
                gez(y, ad, der + 1)
        elif isinstance(x, (str, int)) and not isinstance(x, bool):
            anahtar.setdefault(str(ad), []).append(str(x))
            sira.append(str(x))
    for k in kayit:
        gez(k, "liste")
    for ad, d in anahtar.items():
        for a, c, y in _birlestir(f"JSON'daki \"{ad}\" değerlerini birleştir", d, ""):
            yield a, c, _sirayla_ara(yazi, y)
    for a, c, y in _birlestir("JSON'daki bütün değerleri birleştir", sira, ""):
        yield a, c, _sirayla_ara(yazi, y)


def _sirayla_ara(yazi, parcalar):
    """Parçaların satırını, yazıda sırayla arayarak bulur."""
    def harita():
        c, k, satir, son = [], 0, 1, 0
        for _, x in parcalar():
            y = x.decode("utf-8", "replace")
            b = yazi.find(y, k)
            if b >= 0:
                satir += yazi.count("\n", son, b)
                k, son = b + len(y), b
            c.append((satir if b >= 0 else None, x))
        return c
    return harita


def numarali(yazi):
    """parca1: STM   part 2/4 = CTF{   [3] abc"""
    for desen in (r"(?im)^\W*(?:par[cç]a|part|b[oö]l[uü]m|piece|chunk|flag|kısım|kisim)[\s_#-]*(\d{1,3})(?:\s*/\s*\d+)?\W*[:=>\-)\]]+\s*[\"']?(.+?)[\"',;]*\s*$",
                  r"(?m)^\s*[\[(#]?(\d{1,3})(?:\s*/\s*\d+)?\s*[\]):;.=>-]+\s*[\"']?(\S.*?)[\"',;]*\s*$",
                  r"(?i)(?:par[cç]a|part|flag|piece|chunk)[\s_]*(\d{1,3})\s*[:=]\s*[\"']?([^\s\"',;]+)"):
        d = [(int(m.group(1)), m.group(2), m.start(2)) for m in re.finditer(desen, yazi)]
        if 2 <= len(d) <= 2000 and len({x[0] for x in d}) > len(d) * 0.6:
            d.sort(key=lambda x: x[0])
            yield "Numaralı parçaları sıraya dizip birleştir", "".join(x[1] for x in d).encode(), lambda d=d: [(yazi.count("\n", 0, k) + 1, b.encode()) for _, b, k in d]


def bas_harfler(yazi, satirlar):
    no = [n for n, s in enumerate(satirlar, 1) if s.strip()]
    d = [s.strip() for s in satirlar if s.strip()]
    if 5 <= len(d) <= 5000:
        yield "Her satırın ilk karakteri", "".join(s[0] for s in d).encode(), lambda: [(n, s[0].encode()) for n, s in zip(no, d)]
        yield "Her satırın son karakteri", "".join(s[-1] for s in d).encode(), lambda: [(n, s[-1].encode()) for n, s in zip(no, d)]
        yield "Her satırın ilk karakteri, aşağıdan yukarıya", "".join(s[0] for s in d[::-1]).encode(), lambda: [(n, s[0].encode()) for n, s in zip(no[::-1], d[::-1])]
        yield "Çapraz okuma (1. satırın 1., 2. satırın 2. karakteri...)", "".join(s[i] for i, s in enumerate(d) if i < len(s)).encode(), lambda: [(n, s[i].encode()) for i, (n, s) in enumerate(zip(no, d)) if i < len(s)]
        for n in (1, 2):
            yield f"Her satırın {n}. kelimesi", " ".join(s.split()[n - 1] for s in d if len(s.split()) >= n).encode(), lambda k=n: [(a, s.split()[k - 1].encode() + b" ") for a, s in zip(no, d) if len(s.split()) >= k]
    k = yazi.split()
    if 5 <= len(k) <= 20000:
        yield "Her kelimenin ilk harfi", "".join(x[0] for x in k).encode(), ""
        yield "Her kelimenin son harfi", "".join(x[-1] for x in k).encode(), ""
        yield "Yalnızca büyük harfler", "".join(h for h in yazi if h.isupper() or h in "{}_").encode(), ""


def satir_gruplari(satirlar):
    """Alt alta bölünmüş Base64 / Hex / Base32 blokları."""
    grup, bas = [], 0
    for i, s in enumerate(satirlar + [""]):
        s = s.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=_-]{2,}", s) and len(s) >= 4 or grup and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
            if not grup:
                bas = i
            grup.append(s)
        else:
            if len(grup) >= 2 and sum(map(len, grup)) >= 12:
                yield "Alt alta satırları birleştir", "".join(grup).encode(), lambda g=grup, b=bas: [(b + 1 + k, x.encode()) for k, x in enumerate(g)]
            grup = []


DOKUM = re.compile(r"\s*(?:0x)?[0-9a-fA-F]{4,16}:?(\s{1,4})((?:[0-9a-fA-F]{2}){1,4}(?:\s|-|$).*|(?:[0-9a-fA-F]{2}){1,4})$")


def dokum_satiri(s):
    """'00000010: 5354 4d43  ...  STMC' satırındaki baytlar. Sağdaki yazı sütunu alınmaz."""
    m = DOKUM.match(s)
    if not m:
        return None
    h, kalan = "", m.group(2)
    while len(h) < 32:
        k = re.match(r"((?:[0-9a-fA-F]{2}){1,4})(\s+|-|$)", kalan)
        if not k or len(h) + len(k.group(1)) > 32:
            break
        h += k.group(1)
        kalan = kalan[k.end():]
        if len(k.group(2)) > 2 or len(k.group(2)) == 2 and len(h) != 16:
            break
    return h


def hex_dokumu(yazi):
    """xxd, hexdump -C, Wireshark, tcpdump çıktısını asıl baytlara çevirir."""
    cikti, harita = "", []
    for no, s in enumerate(yazi.split("\n") + [""], 1):
        h = dokum_satiri(s.rstrip("\r"))
        if h:
            cikti += h
            harita.append((no, bytes.fromhex(h)))
        else:
            if len(cikti) >= 12:
                yield "Hex dökümünü (xxd / hexdump) baytlara çevir", bytes.fromhex(cikti), lambda h=harita: h
            cikti, harita = "", []


def kod_parcalari(v):
    """Kaynak kod ve assembly: parçalı yazılar, 0x.. sayıları, chr(83)."""
    if b'"' in v or b"'" in v:
        y = re.sub(rb"[\"']\s*(?:\+|\.|,|;|\\?\n)?\s*[\"']", b"", v)
        if y != v:
            yield "Koddaki parçalı yazıları birleştir (\"a\" + \"b\")", y, ""
        parca = re.findall(rb"\"([^\"\n]{1,80})\"", v)
        if 3 <= len(parca) <= 20000:
            yield "Tırnak içindeki yazıları birleştir", b"".join(parca), ""
        parca = re.findall(rb"'([^'\n]{1,80})'", v)
        if 3 <= len(parca) <= 20000:
            yield "Tırnak içindeki yazıları birleştir", b"".join(parca), ""
    h = re.findall(rb"(?<![0-9A-Za-z])(?:0x([0-9a-fA-F]{1,2})|([0-9a-fA-F]{2})h)(?![0-9A-Za-z])", v)
    if len(h) >= 5:
        yield "Koddaki 0x.. baytlarını topla", bytes(int(a or b, 16) for a, b in h), ""
    w = re.findall(rb"(?<![0-9A-Za-z])0?(?:0x([0-9a-fA-F]{3,16})|([0-9a-fA-F]{3,16})h)(?![0-9A-Za-z:])", v)
    if w and len(w) < 200_000:
        kucuk, buyuk = bytearray(), bytearray()
        for a, b in w:
            x = (a or b)
            x = bytes.fromhex((x.rjust(len(x) + len(x) % 2, b"0")).decode())
            buyuk += x
            kucuk += x[::-1]
        yield "Koddaki 0x.... değerlerini topla (küçük uçlu / little endian)", bytes(kucuk), ""
        yield "Koddaki 0x.... değerlerini topla", bytes(buyuk), ""
    c = re.findall(rb"(?i)(?:chr|char|fromcharcode|String\.fromCharCode)\s*\(\s*([\d,\s]+)\)", v)
    if c:
        yield "chr(...) sayıları", b" ".join(re.findall(rb"\d+", b" ".join(c))), ""


# ---------- Unicode hileleri ----------

BRAILLE = dict(zip([1, 3, 9, 25, 17, 11, 27, 19, 10, 26, 5, 7, 13, 29, 21, 15, 31, 23, 14, 30, 37, 39, 58, 45, 61, 53], "abcdefghijklmnopqrstuvwxyz"))
BRAILLE.update({0: " ", 60: "#", 56: "_", 42: "{", 59: "}", 36: "-", 32: ""})


def unicode_hileleri(yazi):
    if yazi.isascii():
        return
    g = [h for h in yazi if h in GORUNMEZ]
    if len(g) >= 16:
        yield from ((ad, b, "") for ad, b in iki_sembol("".join(g), "Görünmez karakterler"))
    e = [ord(h) - 0xE0000 for h in yazi if 0xE0020 <= ord(h) <= 0xE007E]
    if e:
        yield "Görünmez Unicode etiketleri (tag)", bytes(e), ""
    s = [ord(h) - 0xFE00 if ord(h) < 0xFE10 else ord(h) - 0xE0100 + 16 for h in yazi if 0xFE00 <= ord(h) <= 0xFE0F or 0xE0100 <= ord(h) <= 0xE01EF]
    if len(s) >= 4:
        yield "Görünmez varyasyon seçicileri", bytes(s), ""
    b = [h for h in yazi if 0x2800 <= ord(h) <= 0x28FF]
    if len(b) >= 4:
        yield "Braille alfabesi", "".join(BRAILLE.get(ord(h) - 0x2800, "?") if 0x2800 <= ord(h) <= 0x28FF else h for h in yazi).encode(), ""

    def sade(h):
        o = ord(h)
        for bas in (0x1F1E6, 0x1F130, 0x1F150, 0x1F170):
            if bas <= o < bas + 26:
                return chr(65 + o - bas)
        return h
    y = "".join(sade(h) for h in yazi)
    y = unicodedata.normalize("NFKC", y)
    y = "".join(h for h in unicodedata.normalize("NFD", y) if not unicodedata.combining(h) or h in "\u0327\u0306\u0308\u0307")
    y = unicodedata.normalize("NFC", y)
    y = "".join(h for h in y if h not in GORUNMEZ and unicodedata.category(h) != "Cf")
    if y != yazi:
        yield "Süslü ve görünmez Unicode karakterlerini sadeleştir", y.encode("utf-8", "replace"), ""
    benzer = str.maketrans("АВСЕНІЈКМОРЅТХУаеорсухіјѕһԁԛԝɡΑΒΕΖΗΙΚΜΝΟΡΤΥΧο", "ABCEHIJKMOPSTXYaeopcyxijshdqwgABEZHIKMNOPTYXo")
    z = y.translate(benzer)
    if z != y:
        yield "Kiril/Yunan benzer harfleri Latin'e çevir", z.encode("utf-8", "replace"), ""


# ---------- İki sembolle yazılanlar ----------

def iki_sembol(t, ad="İki sembol"):
    """'0/1' yerine herhangi iki sembolle yazılmış binary ve Bacon."""
    from .cozuculer import bacon, ikilik
    s = sorted(set(t))
    if len(s) != 2 or len(t) < 21:
        return
    b = t.translate(str.maketrans({s[0]: "0", s[1]: "1"}))
    for a, c in ikilik(b.encode()):
        yield (f"{ad} → " if s != ["0", "1"] else "") + a, c
    if len(t) >= 30:
        for a, c in bacon(b):
            yield f"{ad} → {a}" if s != ["0", "1"] else a, c


def kelime_dizisi(yazi):
    """KAF KEF KEF KAF...: iki kelime 0 ve 1 yerine, üç kelime nokta, çizgi ve ara yerine kullanılmış"""
    from itertools import permutations

    from .cozuculer import mors
    k = yazi.split()
    kume = sorted(set(k))
    if len(k) < 24 or len(kume) not in (2, 3) or max(map(len, kume)) < 2 or min(k.count(x) for x in kume) < 3:
        return
    if len(kume) == 2:
        for ad, b in iki_sembol("".join("01"[kume.index(x)] for x in k), ""):
            yield f"'{kume[0][:20]}' ve '{kume[1][:20]}' kelimeleri 0 ve 1 yerine kullanılmış → " + ad.removeprefix(" → "), b
    else:
        for n, c, a in permutations(kume):
            for ad, b in mors(" ".join("".join({n: ".", c: "-", a: " "}[x] for x in k).split(" "))):
                yield f"{ad} ('{n[:20]}' nokta, '{c[:20]}' çizgi, '{a[:20]}' ara)", b


def sembol_dizileri(yazi, satirlar):
    """Satırlarda ve bütün metinde iki sembollü diziler, Mors, büyük/küçük harf, boşluk/sekme."""
    from .cozuculer import mors
    adaylar = [(s, i + 1) for i, s in enumerate(satirlar[:20000]) if 5 <= len(s) <= 100_000]
    if len(satirlar) > 1 and len(yazi) <= 300_000:
        adaylar.append((yazi, ""))
    for s, yer in adaylar:
        for ad, b in kelime_dizisi(s) if s.count(" ") + s.count("\n") >= 23 else ():
            yield ad, b, yer
        d = s.strip()
        kume = set(d)
        sik = "".join(d.split())
        if len(kume) <= 5 and len(set(sik)) == 2 and len(sik) >= 21:
            for ad, b in iki_sembol(sik):
                yield ad, b, yer
        if len(kume - {"{", "}"}) <= 7 and len(sik) >= 5:
            if not sik.strip(".-/|_•·*–—−{}") or not sik.replace("{", "").replace("}", "").strip(".-/|_•·*–—−"):
                for ad, b in mors(d):
                    yield ad, b, yer
            elif len(set(sik.replace("/", "").replace("|", ""))) == 2 and re.search(r"\s", d):
                a, c = sorted(set(sik.replace("/", "").replace("|", "")))
                for x, y in ((a, c), (c, a)):
                    for ad, b in mors(d.translate(str.maketrans({x: ".", y: "-"}))):
                        yield f"{ad} ('{x}' nokta, '{y}' çizgi)", b, yer
        harf = [h for h in s if h.isalpha() and h.isascii()]
        if 40 <= len(harf) <= 50_000 and 0.12 < sum(map(str.isupper, harf)) / len(harf) < 0.88:
            for ad, b in iki_sembol("".join("1" if h.isupper() else "0" for h in harf), ""):
                yield "Büyük harf = 1, küçük harf = 0 → " + ad.replace(" → ", ""), b, yer
    bos = "".join(m for m in re.findall(r"[ \t]+(?=\n|$)", yazi))
    if len(bos) >= 21 and "\t" in bos and " " in bos:
        for ad, b in iki_sembol(bos, "Satır sonlarındaki boşluk ve sekmeler"):
            yield ad, b, ""
    if "\t" in yazi and len(yazi) <= 300_000:
        for i, s in enumerate(re.findall(r"[ \t]{21,}", yazi)):
            for ad, b in iki_sembol(s, "Boşluk ve sekmeler"):
                yield ad, b, ""
    uz = [str(len(s) - len(s.rstrip(" "))) for s in satirlar[:5000]]
    if len(satirlar) >= 5 and sum(x != "0" for x in uz) > 4:
        yield "Satır sonlarındaki boşluk sayıları", " ".join(uz).encode(), ""
