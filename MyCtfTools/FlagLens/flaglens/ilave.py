"""Etiketli zincir, iki benzer metnin farkı, kaydırılmış Unicode, işaretli sayılar, yazıyla çizilmiş resim."""
import base64
import binascii
import bz2
import codecs
import difflib
import gzip
import re
import zlib
from collections import Counter

ETIKET = re.compile(rb"\s*[\[(<\"']?((?i:base|b)[ _-]?(?:16|32|58|64|85)|(?i:hex|rot[ _-]?13|bz2|bzip2|zlib|gzip|xor[ _-]?.|ters|reverse|binary)(?:[_-]?codec)?)[\])>\"']?[:|=]", re.S)
CIZIM = set(b" _/\\|()-.'`,<>\n\r#*+=:;\"[]")


def _bir(ad, v):
    if ad.lower().startswith("xor"):                    # anahtar harfin büyüğü küçüğü önemli
        k = ord(ad[-1])
        return v.translate(bytes(x ^ k for x in range(256)))
    ad = re.sub(r"[ _-]?codec$", "", ad.lower())
    s = b"".join(v.split())
    if ad.endswith("64"):
        return base64.b64decode(s + b"=" * (-len(s) % 4))
    if ad.endswith("32"):
        return base64.b32decode(s.upper() + b"=" * (-len(s) % 8))
    if ad.endswith("16") or ad == "hex":
        return binascii.unhexlify(s)
    if ad.endswith("85"):
        try:
            return base64.b85decode(s)
        except ValueError:
            return base64.a85decode(s)
    if ad.startswith("rot"):
        return codecs.encode(v.decode("latin-1"), "rot13").encode("latin-1")
    if ad.startswith("bz"):
        return bz2.decompress(v)
    if ad == "zlib":
        return zlib.decompress(v)
    if ad == "gzip":
        return gzip.decompress(v)
    if ad in ("ters", "reverse"):
        return v[::-1]
    raise ValueError


def etiketli(v):
    """'base32:JBSW...' gibi, sıradaki işlemin adı yazılı iç içe kodlama. (kaç adım, işlemler, sonuç) veya None"""
    adimlar = []
    if not ETIKET.match(v[:40]):                        # ilk kat etiketsiz Base64 olabilir
        try:
            if not ETIKET.match(base64.b64decode(v[:40].strip()[:24], validate=True)):
                return None
            v = base64.b64decode(v)
            adimlar.append("base64")
        except ValueError:
            return None
    while len(adimlar) < 5000:
        m = ETIKET.match(v[:40])
        if not m:
            break
        ad = m.group(1).decode("latin-1")
        try:
            c = _bir(ad, v[m.end():])
        except (ValueError, OSError, EOFError, zlib.error, KeyError, TypeError):
            break
        if len(c) < 3:
            break
        v = c
        adimlar.append(ad)
    return (len(adimlar), list(dict.fromkeys(adimlar)), v) if adimlar else None


def farklar(a, b):
    """İki benzer metin: (açıklama, farklı olan harfler). a, b: str"""
    x, y = a.split(), b.split()
    if min(len(x), len(y)) < 5:
        return
    p, q = Counter(x), Counter(y)
    if sum(n * q[k] for k, n in p.items()) > 20_000_000:    # aynı satırı binlerce kez yazan çıktı: karşılaştırma bitmez
        return
    s = difflib.SequenceMatcher(None, x, y, autojunk=False)
    if s.real_quick_ratio() < 0.5 or s.quick_ratio() < 0.5:
        return
    bir, iki, kbir, kiki = [], [], [], []
    esit = 0
    for tur, a1, a2, b1, b2 in s.get_opcodes():
        if tur == "equal":
            esit += a2 - a1
            continue
        if min(a2 - a1, b2 - b1) == 0 and max(a2 - a1, b2 - b1) > 3:
            continue                                    # araya eklenmiş cümle, tek tek değiştirilmiş harf değil
        kbir += x[a1:a2]
        kiki += y[b1:b2]
        p, q = " ".join(x[a1:a2]), " ".join(y[b1:b2])
        if len(p) == len(q):
            for h, k in zip(p, q):
                if h != k:
                    bir.append(h)
                    iki.append(k)
        else:
            for t, c1, c2, d1, d2 in difflib.SequenceMatcher(None, p, q, autojunk=False).get_opcodes():
                if t != "equal" and max(c2 - c1, d2 - d1) <= 12:
                    bir.append(p[c1:c2])
                    iki.append(q[d1:d2])
    if esit < 0.4 * min(len(x), len(y)) or not (bir or iki):
        return
    for ad, c in (("ikincideki farklı harfler", "".join(iki)), ("birincideki farklı harfler", "".join(bir)), ("ikincideki farklı kelimeler", " ".join(kiki)), ("birincideki farklı kelimeler", " ".join(kbir))):
        if len(c) >= 4:
            yield ad, c


def kaydirilmis(yazi, onekler):
    """Bütün harfler aynı miktar kaydırılıp başka alfabeye (Çince, Kiril...) taşınmış: ⼓⼔⼍⼃⼔⼆⼻"""
    if yazi.isascii():
        return
    gor = set()
    for m in list(re.finditer(r"[^\x00-\u02ff\s\ufeff]{6,}", yazi))[:2000]:
        t = m.group(0)
        k = [ord(h) for h in t]
        if max(k) - min(k) > 110 or len(set(k)) < 4:
            continue
        aday = [k[0] - ord(o[0]) for o in onekler if o] + [min(k) - min(k) % 256, min(k) - min(k) % 128]
        for f in dict.fromkeys(aday):
            if f in gor and len(gor) > 50 or min(k) - f < 32 or max(k) - f > 126:
                continue
            gor.add(f)
            yield f"Unicode kaydırma: her karakterin kodundan {f} çıkar", "".join(chr(x - f) for x in k), yazi.count("\n", 0, m.start()) + 1, t


def isaretli_sayilar(yazi):
    """#####83 #####84 ...: aynı işaretin ardından gelen harf kodları"""
    g = {}
    for m in re.finditer(r"([^\w\s]{2,12}|\b[A-Za-z]{2,10}[_:=#-]{1,3})(\d{2,3})(?!\d)", yazi[:5_000_000]):
        if 32 <= int(m.group(2)) < 127:
            g.setdefault(m.group(1), []).append(int(m.group(2)))
    for k, d in g.items():
        if 5 <= len(d) <= 5000:
            yield f"'{k}' işaretinden sonraki sayılar (ASCII kodu)", bytes(d)


def bit_ters(v):
    """Her baytın bitleri ters yazılmış"""
    return v.translate(bytes(int(f"{x:08b}"[::-1], 2) for x in range(256)))


def cizim(v):
    """Baytları aynı miktar kaydırılmış ASCII resim var mı? (kaydırma, yazı)"""
    if not 60 <= len(v) <= 200_000 or len(set(v)) > 24:
        return None
    for f in (0, *(x * y for x in range(1, 128) for y in (1, -1))):
        c = bytes((x - f) % 256 for x in v)
        if c.count(b"\n") >= 3 and c.count(b" ") > len(c) * 0.1 and sum(x in CIZIM for x in c) > len(c) * 0.96 and max(map(len, c.split(b"\n"))) <= 250:
            return f, c.decode("latin-1")
    return None


INGILIZCE = set("th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur us ho wa pa ss so wh ow no ly ck ey pe ge fo mo do tr ot un ut ac ct fr yo".split())


def okunur(yazi):
    """Türkçe veya İngilizce cümleye, linke benziyor mu? 0-1"""
    from .bicim import IKILILER, SADE
    if re.search(r"https?://[\w.-]+\.\w{2,}", yazi):
        return 1.0
    k = yazi.lower().translate(SADE)
    if re.search(r"([a-z])\1{5,}", k):                  # "ssssssss": yazı değil
        return 0.0
    s = [x for x in re.findall(r"[a-z]+", k) if len(x) > 1]
    c = [x[j:j + 2] for x in s for j in range(len(x) - 1)]
    if len(s) < 2 or len(c) < 8 or sum(map(len, s)) < len(yazi) * 0.6:
        return 0.0
    return max(sum(x in IKILILER for x in c), sum(x in INGILIZCE for x in c)) / len(c)


def parcali_sezar(yazi):
    """Her cümlesi ayrı miktarda kaydırılmış metin: '3 Dudvwlu... 15 Gthxb...' → (miktarlar, çözülmüş metin)"""
    from .sifreler import HARF_T
    if not 60 <= len(yazi) <= 20_000 or okunur(yazi) > 0.6:
        return None
    for desen, on in ((r"(?<![\w:.,])(\d{1,2})(?=\s+[A-Za-z])", True), (r"(?<=[.!?])\s+|\n+", False)):
        p = re.split(desen, yazi)
        q = list(zip([None] + p[1::2], p[0::2])) if on else [(None, x) for x in p]
        c, k, iyi, top = [], [], 0, 0
        for no, x in q:
            n = sum(h.isascii() and h.isalpha() for h in x)
            if n < 12:
                c.append((no or "") + x)
                continue
            b = x.encode("utf-8", "replace")
            en = max((okunur(b.translate(t).decode("utf-8", "replace")), a) for a, t in enumerate(t for _, t in HARF_T[:25]))
            duz = okunur(x)
            y, ad = (x, 0) if duz >= en[0] else (b.translate(HARF_T[en[1]][1]).decode("utf-8", "replace"), HARF_T[en[1]][0])
            iyi += max(en[0], duz) >= 0.6
            top += 1
            k.append(ad)
            c.append((no or "") + y)
        if top >= 2 and iyi == top and len({a for a in k if a}) >= 2:
            return k, " ".join(x.strip() for x in c if x.strip())
    return None


BITLER = re.compile(rb"(?<![01])[01]{96,40000}(?![01])")


def kayan_bitler(t, ipler, adim=4000):
    """Kayan yazmaç: her turda 1. ve n. bit XOR'lanıp sona eklenir, baştaki bit atılır. Tur sayısı bilinmese de geri sarar.
    (işlem, çözülmüş yazı)"""
    L = len(t)
    # harflerin büyük küçük farkı 3. bittir: orası serbest
    on = [re.compile(o) for o in {"".join((f"{b:08b}"[:2] + "." + f"{b:08b}"[3:]) if chr(b).isalpha() else f"{b:08b}" for b in ip) for ip in ipler if len(ip) >= 5}]

    def ara(y, ad):
        for p in on:
            for k in [m.start() for m in p.finditer(y)][:20]:
                b = k
                for bas in range(k, max(-1, k - L), -8):    # yazının başı: okunur kaldıkça geriye git
                    v = int(y[bas:bas + 8], 2)
                    if not (32 <= v < 127 or v in (9, 10, 13) or v >= 0x80):
                        break
                    b = bas
                d = bytes(int(y[j:j + 8], 2) for j in range(b, min(b + L, len(y)) - 7, 8))
                if b"}" in d[(k - b) // 8:]:
                    return ad(b), d
    c = ara(t.decode(), lambda b: f"İkilik (binary), {b % 8 + 1}. bitten başlayarak 8'er 8'er oku")
    if c:
        yield c
        return
    s = [c & 1 for c in t]
    for n in range(2, min(33, L)):
        x = s[::-1]                                     # ters sıra: geriye eklemek için
        for _ in range(adim):
            x.append(x[-L] ^ x[-n + 1])
        c = ara("".join(map(str, x[::-1])), lambda b: f"Bit kaydırmayı geri sar (her turda 1. ve {n}. bit XOR'lanıp sona eklenmiş, yaklaşık {adim - b} tur)")
        if c:
            yield c
            return
