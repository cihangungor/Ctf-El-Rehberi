"""Anahtarı aynı dosyada yazan AES: web sayfası (CryptoJS, crypto.subtle), Python kodu, 'key = ... iv = ...' satırları."""
import base64
import binascii
import hashlib
import re
import time

from .aes import Aes
from .bicim import yazdirilabilir

IZ = re.compile(r"(?i)\bAES\b|aes[-_.]?(?:128|192|256|cbc|ecb|ctr|decrypt|encrypt)|CryptoJS|createDecipheriv|crypto\.subtle|Rijndael|U2FsdGVkX1|\biv\s*['\"]?\s*[:=]")
DIZGE = re.compile(r"(?<=[\"'`])([^\"'`\\\n]{4,2000})(?=[\"'`])")      # tırnakları tüketmez: sıkıştırılmış JS'te eşleşme kaymasın
KOD = re.compile(r"[(){};]|=>|^[,.:+?&|\s]|[,.:+?&|=]$")
ATAMA = re.compile(r"(?im)(?<![\w.])([\w \-]{0,24}?(?:key|iv|anahtar|secret|pass\w*|parola|[sş]ifre\w*|cipher\w*|ct|enc\w*|flag|nonce|salt|tuz|mesaj|message|metin|text|input|girdi|cikti|çıktı|output|data|veri))\s*[:=]\s*([^\s\"'`,;]{4,4000})")
AD_ANAHTAR = re.compile(r"(?i)key|iv\b|anahtar|secret|pass|parola|sifre|şifre|nonce")


def _coz64(x):
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", x) and len(x) % 4 == 0:
        try:
            return base64.b64decode(x, validate=True)
        except (ValueError, binascii.Error):
            pass
    return None


def _coz16(x):
    x = x[2:] if x[:2].lower() == "0x" else x
    return bytes.fromhex(x) if len(x) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", x) else None


def _topla(yazi):
    """(şifreli adaylar, sözcük adayları): önce AES çağrısına yakın olanlar"""
    yer = [m.start() for m in IZ.finditer(yazi)][:4000]
    s = {}
    for m in DIZGE.finditer(yazi):
        x = m.group(1)
        ad = yazi[max(0, m.start() - 40):m.start()]
        s.setdefault(x, (3 if KOD.search(x) else 0 if AD_ANAHTAR.search(ad) else 1, m.start()))
    for m in ATAMA.finditer(yazi):
        s.setdefault(m.group(2).strip("b"), (0, m.start(2)))
        s.setdefault(m.group(2), (0, m.start(2)))
    import bisect
    yer.sort()

    def uzak(k):
        i = bisect.bisect_left(yer, k)
        return min([abs(yer[j] - k) for j in (i - 1, i) if 0 <= j < len(yer)] or [10 ** 9])
    ct, kel = [], []
    for x, (p, k) in s.items():
        u = uzak(k)
        for v in (_coz64(x), _coz16(x)):
            if v and len(v) % 16 == 0 and 16 <= len(v) <= 65536 and len(set(v)) > 8:
                ct.append((u, v, x))
        if len(x) <= 200:
            kel.append((p * 5000 + u, x))
    ct.sort(key=lambda q: q[0])
    kel.sort(key=lambda q: q[0])
    return ct[:12], [x for _, x in kel[:400]]


def _anahtarlar(kel):
    """(açıklama, anahtar baytları)"""
    g = set()
    for x in kel:
        b = x.encode("utf-8", "replace")
        a = [("", b)] if len(b) in (16, 24, 32) else []
        for ad, v in (("Base64'ü çözülmüş ", _coz64(x)), ("Hex'i çözülmüş ", _coz16(x))):
            if v and len(v) in (16, 24, 32):
                a.append((ad, v))
        if len(b) not in (16, 24, 32) and 4 <= len(b) < 32:
            a.append(("sıfırla 32 bayta tamamlanmış ", b.ljust(32, b"\0")))
            if len(b) < 16:
                a.append(("sıfırla 16 bayta tamamlanmış ", b.ljust(16, b"\0")))
            else:
                a.append(("ilk 16 baytı alınmış ", b[:16]))
        elif len(b) > 32:
            a.append(("ilk 32 baytı alınmış ", b[:32]))
        a += [("SHA-256'sı alınmış ", hashlib.sha256(b).digest()), ("MD5'i alınmış ", hashlib.md5(b).digest()), ("SHA-1'inin ilk 16 baytı ", hashlib.sha1(b).digest()[:16]), ("MD5'inin hex yazısı ", hashlib.md5(b).hexdigest().encode())]
        for ad, k in a:
            if k not in g:
                g.add(k)
                yield ad, x, k


def _dolgu(b):
    n = b[-1]
    return 1 <= n <= 16 and b.endswith(bytes([n]) * n)


def _iyi(y):
    return len(y) >= 4 and yazdirilabilir(y) >= 0.99


def _evp(p, tuz, n=48, oz="md5"):
    d = o = b""
    while len(d) < n:
        o = hashlib.new(oz, o + p + tuz).digest()
        d += o
    return d[:n]


TUZLU = re.compile(r"U2FsdGVkX1[A-Za-z0-9+/]{11,}(?:\r?\n[A-Za-z0-9+/]{20,})*(?:\r?\n[A-Za-z0-9+/]+)?={0,2}")
PAROLA = re.compile(r"""(?:-pass(?:in)?\s+['"]?pass:|-k\s+|\bpass:)(?:'([^']+)'|"([^"]+)"|([^\s'"`)|;&]+))""")


def openssl(yazi, ek, son):
    """openssl enc -aes-256-cbc -pass pass:... : parola komutta yazar, şifreli yazı U2FsdGVkX1 ile başlar"""
    p = [next(x for x in m.groups() if x) for m in PAROLA.finditer(yazi)]
    for m in list(TUZLU.finditer(yazi))[:20]:
        v = _coz64(re.sub(r"\s", "", m.group(0)))
        if v is None or len(v) < 32 or len(v) % 16:
            continue
        for x in dict.fromkeys(p + list(ek)):
            b, tuz, c = x.encode("utf-8", "replace"), v[8:16], v[16:]
            tur = [(oz, lambda oz=oz: _evp(b, tuz, oz=oz)) for oz in ("sha256", "md5")]
            if "pbkdf2" in yazi or "-iter" in yazi:
                n = int((re.search(r"-iter\s+(\d{1,7})", yazi) or [0, 10000])[1])
                tur.insert(0, (f"pbkdf2, {n} tur", lambda: hashlib.pbkdf2_hmac("sha256", b, tuz, n, 48)))
            for ad, f in tur:
                if time.time() > son:
                    return
                d = f()
                for uz in (32, 16, 24) if x in p else (32,):
                    a = Aes(d[:uz])
                    if _dolgu(bytes(q ^ w for q, w in zip(a.coz(c[-16:]), (d[uz:uz + 16] + c)[-32:-16]))):
                        y = _hepsi(a, c, d[uz:uz + 16])
                        if _iyi(y):
                            yield f"openssl enc -d -aes-{8 * uz}-cbc ({ad}, parola {x!r})", y
                            break
                else:
                    continue
                break
            else:
                continue
            break


def coz(yazi, ek=(), sure=8):
    """(açıklama, açık yazı) üretir. ek: başka dosyalardan gelen kelimeler (parola olabilir)"""
    son = time.time() + sure
    if "U2FsdGVkX1" in yazi:
        yield from openssl(yazi, ek, son)
    yield from _sayacli(yazi, son)
    ct, kel = _topla(yazi)
    if not ct:
        return
    anh = None
    for _, v, x in ct:
        if v[:8] == b"Salted__":                        # CryptoJS.AES.encrypt(yazı, "parola") veya openssl enc
            for p in dict.fromkeys(kel + list(ek)):
                if time.time() > son:
                    return
                for oz in ("md5", "sha256"):
                    d = _evp(p.encode("utf-8", "replace"), v[8:16], oz=oz)
                    c = v[16:]
                    a = Aes(d[:32])
                    if len(c) >= 16 and _dolgu(bytes(q ^ w for q, w in zip(a.coz(c[-16:]), (d[32:] + c)[-32:-16]))):
                        y = _hepsi(a, c, d[32:48])
                        if _iyi(y):
                            yield f"AES (OpenSSL biçimi, parola {p!r})", y
                            return
            continue
        if anh is None:
            anh = [(ad, w, k, Aes(k)) for ad, w, k in _anahtarlar(kel)]
        bulundu = False
        for ad, w, k, a in anh:
            if time.time() > son:
                return
            if w == x:
                continue
            s = a.coz(v[-16:])
            if _dolgu(s):                               # ECB
                y = b"".join(a.coz(v[j:j + 16]) for j in range(0, len(v), 16))
                if _iyi(y[:-y[-1]]):
                    yield f"AES-ECB ({ad}anahtar {w!r})", y[:-y[-1]]
                    bulundu = True
                    break
            tek = len(v) == 16
            if not tek and not _dolgu(bytes(q ^ z for q, z in zip(s, v[-32:-16]))):
                continue
            ivs = [("dosyadaki iv", b) for z in kel[:60] for b in _ivler(z)] + [("iv = anahtar", k[:16]), ("iv sıfır", bytes(16))]
            g = _hepsi(a, v, bytes(16)) if not tek else a.coz(v)
            if not tek and len(g) > 16 and yazdirilabilir(g[16:]) < 0.99:
                if _iyi(_hepsi(a, v[16:], v[:16])):     # iv şifreli verinin başında
                    pass
                else:
                    continue
            bas = a.coz(v[:16])
            en = None
            for ad2, iv in ivs:
                y = bytes(q ^ z for q, z in zip(bas, iv)) + g[16:]
                if tek:
                    if not _dolgu(y):
                        continue
                    y = y[:-y[-1]]
                if _iyi(y):
                    en = (ad2, y)
                    break
            if en:
                yield f"AES-CBC ({ad}anahtar {w!r}, {en[0]})", en[1]
                bulundu = True
                break
            if len(g) > 16 and _iyi(g[16:]):
                yield f"AES-CBC ({ad}anahtar {w!r}, iv verinin ilk 16 baytı veya bilinmiyor)", g[16:]
                bulundu = True
                break
        if bulundu:
            continue


def _hepsi(a, v, iv):
    c = b"".join(bytes(q ^ z for q, z in zip(a.coz(v[j:j + 16]), iv if j == 0 else v[j - 16:j])) for j in range(0, len(v), 16))
    return c[:-c[-1]] if _dolgu(c[-16:]) else c


def _ivler(z):
    b = z.encode("utf-8", "replace")
    c = [b[:16].ljust(16, b"\0")] if len(b) >= 4 else []
    for v in (_coz16(z), _coz64(z)):
        if v and len(v) == 16:
            c.append(v)
    return c


def _sayacli(yazi, son):
    """CTR ve GCM kipi: şifreli veri 16'nın katı olmak zorunda değil, dolgu yok"""
    if not re.search(r"(?i)\b(?:MODE_|AES[-_ ]?(?:128|192|256)?[-_ ]?)?(?:CTR|GCM)\b|MODE_(?:CTR|GCM)|nonce|counter", yazi):
        return
    _, kel = _topla(yazi)
    veri = list(dict.fromkeys(v for x in kel for v in (_coz16(x), _coz64(x)) if v and 8 <= len(v) <= 65536))
    iv = list(dict.fromkeys([v for v in veri if len(v) in (8, 12, 16)] + [x.encode() for x in kel if len(x.encode()) in (8, 12, 16)] + [bytes(16)]))[:20]
    for ad, w, k in _anahtarlar(kel[:40]):
        a = Aes(k)
        for n in iv:
            for bas in ([int.from_bytes(n, "big")] if len(n) == 16 else [int.from_bytes(n.ljust(16, b"\0"), "big") + j for j in (2, 0, 1)]):
                if time.time() > son:
                    return
                blok = a.sifrele((bas % (1 << 128)).to_bytes(16, "big"))
                for v in veri:
                    if v in (k, n) or len(v) < 16 or yazdirilabilir(bytes(p ^ q for p, q in zip(v[:16], blok))) < 0.99:
                        continue
                    y = b"".join(bytes(p ^ q for p, q in zip(v[j:j + 16], a.sifrele(((bas + j // 16) % (1 << 128)).to_bytes(16, "big")))) for j in range(0, len(v), 16))
                    for kip, c in (("CTR", y), ("GCM", y[:-16])):       # GCM: son 16 bayt doğrulama etiketi
                        if len(c) >= 8 and _iyi(c):
                            yield f"AES-{kip} ({ad}anahtar {w!r})", c
                            return
