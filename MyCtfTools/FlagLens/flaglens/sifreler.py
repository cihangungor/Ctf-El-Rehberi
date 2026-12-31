"""Şifreler. Flag'in nasıl başladığını ("stmctf{") bildiğimiz için anahtarı deneyerek değil, hesaplayarak buluruz."""
import base64
import itertools
import math
import re
import time

from .bicim import dil_puani, govde_puani, yazdirilabilir
from .dil import govde

ALT = b"abcdefghijklmnopqrstuvwxyz"
UST = ALT.upper()
TR_K = "abcçdefgğhıijklmnoöprsştuüvyz"
TR_B = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"


# ==================== 1) TABLO ŞİFRELERİ (her bayt hep aynı bayta döner) ====================

def _harf_tablosu(f):
    """f: 0-25 arası harf numarasını çözülmüş numaraya çevirir."""
    k = bytes(ALT[f(i) % 26] for i in range(26))
    return bytes.maketrans(ALT + UST, k + k.upper())


def _bayt(f):
    return bytes(f(i) & 255 for i in range(256))


def _tablolar():
    """(ad, çözme tablosu, tür)"""
    harf = [("ROT13" if n == 13 else f"Sezar (kaydırma {26 - n}), çözmek için ROT{n}", _harf_tablosu(lambda i, n=n: i + n)) for n in range(1, 26)]
    harf.append(("Atbash", _harf_tablosu(lambda i: 25 - i)))
    for a in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
        t = pow(a, -1, 26)
        for b in range(26):
            if (a, b) != (25, 25):
                harf.append((f"Affine (a={a}, b={b})", _harf_tablosu(lambda i, t=t, b=b: t * (i - b))))
    bayt = []
    for n in range(1, 94):
        bayt.append(("ROT47" if n == 47 else f"ROT47 benzeri (kaydırma {n})", _bayt(lambda i, n=n: 33 + (i - 33 + n) % 94 if 33 <= i <= 126 else i)))
    bayt += [(f"XOR (tek bayt, anahtar 0x{k:02x}" + (f" = '{chr(k)}')" if 33 <= k < 127 else ")"), _bayt(lambda i, k=k: i ^ k)) for k in range(1, 256)]
    bayt += [(f"Her bayttan {k} çıkar", _bayt(lambda i, k=k: i - k)) for k in range(1, 256)]
    bayt += [("Hex basamakları yer değiştirmiş (nibble swap)", _bayt(lambda i: i >> 4 | i << 4)),
             ("Bit sırası ters", _bayt(lambda i: int(f"{i:08b}"[::-1], 2))),
             ("EBCDIC", bytes(range(256)).decode("cp037").encode("latin-1"))]
    rakam = [("Rakam + harf ters (0-9 → 9-0, Atbash)", bytes.maketrans(ALT + UST + b"0123456789", ALT[::-1] + UST[::-1] + b"9876543210"))]
    return harf + rakam, bayt


HARF_T, BAYT_T = _tablolar()
HARF_AD = dict(HARF_T)


def _tersi(t):
    s = bytearray(range(256))
    for i, j in enumerate(t):
        s[j] = i
    return bytes(s)


class Hizli:
    """Bütün veride, boyu ne olursa olsun, tek adımlık kodlamaları doğrudan arar.
    Flag'i çözmek yerine 'stmctf{' yazısının o kodlamadaki halini arıyoruz; bu yüzden çok hızlı."""

    def __init__(self, bicim):
        self.b, self.son = bicim, None                  # son: çok büyük dosyada bırakılacak an
        self.harf, self.bayt, self.kod = [], [], []
        for ad, t in HARF_T:
            s = _tersi(t)
            for ip in bicim.kucuk_ipler:
                self.harf.append((ip.translate(s).lower(), ad, t))
        for ad, t in BAYT_T:
            s = _tersi(t)
            for ip in bicim.ipler:
                g = ip.translate(s)
                if g != ip:
                    self.bayt.append((g, ad, t))
        rot = [("", None)] + [(ad, t) for ad, t in HARF_T[:26]] + [("Büyük/küçük harf yer değiştirmiş", bytes.maketrans(ALT + UST, UST + ALT))]
        for ip in bicim.ipler:
            for hiza in range(3):
                g = base64.b64encode(b"\0" * hiza + ip)
                bas = (hiza * 8 + 5) // 6
                son = (hiza + len(ip)) * 8 // 6
                g = g[bas:son]
                if len(g) >= 5:
                    for ad, t in rot:
                        self.kod.append((g.translate(_tersi(t)) if t else g, bas, "Base64", ad, t))
            for hiza in range(5):
                g = base64.b32encode(b"\0" * hiza + ip)
                bas = (hiza * 8 + 4) // 5
                g = g[bas:(hiza + len(ip)) * 8 // 5]
                if len(g) >= 7:
                    self.kod.append((g, bas, "Base32", "", None))
                    self.kod.append((g.lower(), bas, "Base32", "", None))
            for g in {ip.hex(), ip.hex().upper()}:
                self.kod.append((g.encode(), 0, "Hex", "", None))
        self.kod = list({(k[0], k[2]): k for k in self.kod}.values())

        # hızlı bakış tabloları: ilk birkaç bayt → olası kodlamalar
        self.harf_s = {}
        for g, ad, t in self.harf:
            self.harf_s.setdefault(g, (ad, t))
        self.harf_boy = sorted({len(g) for g in self.harf_s}, reverse=True)
        self.dizin = {}
        for k in self.bayt:
            self.dizin.setdefault(len(k[0][:5]), {}).setdefault(k[0][:5], []).append(("b", k))
        for k in self.kod:
            self.dizin.setdefault(5, {}).setdefault(k[0][:5], []).append(("k", k))

    def ara(self, v, bayt=True):
        """(işlemler, konum, çözülmüş parça) üretir."""
        kucuk = v.lower()
        i = kucuk.find(b"{")
        while i >= 0:                               # harf şifrelerinde { yerinde kalır, önündeki harflere bak
            for n in self.harf_boy:
                e = self.harf_s.get(kucuk[max(0, i + 1 - n):i + 1])
                if e:
                    a = i + 1 - n
                    yield [e[0]], a, v[max(0, a - 24):a + 600].translate(e[1])
                    break
            i = kucuk.find(b"{", i + 1)
        if len(v) < 30_000:
            for n, d in self.dizin.items():
                for i in range(len(v) - n + 1):
                    e = d.get(v[i:i + n])
                    if e:
                        for tur, k in e:
                            if v.startswith(k[0], i):
                                if tur == "k":
                                    yield self._kod(v, i, *k[1:])
                                elif bayt:
                                    yield [k[1]], i, v[i:i + 600].translate(k[2])
            return
        buyuk = len(v) > 2_000_000 and self.son
        if bayt:
            for g, ad, t in self.bayt:
                if buyuk and time.time() > self.son:
                    return
                i, say = v.find(g), 0
                while i >= 0 and say < 20:
                    yield [ad], i, v[i:i + 600].translate(t)
                    i = v.find(g, i + 1)
                    say += 1
        for g, bas, tur, ad, t in self.kod:
            if buyuk and time.time() > self.son:
                return
            i, say = v.find(g), 0
            while i >= 0 and say < 50:
                yield self._kod(v, i, bas, tur, ad, t)
                i = v.find(g, i + 1)
                say += 1

    def _kod(self, v, i, bas, tur, ad, t):
        p = re.sub(rb"\\[rn]|\s+", b"", v[max(0, i - bas):i + 1600])
        p = p.translate(t) if t else p
        return ([ad] if ad else []) + [tur], i, self._coz(p, tur)

    @staticmethod
    def _coz(p, tur):
        try:
            if tur == "Hex":
                m = re.match(rb"(?:[0-9A-Fa-f]{2})+", p)
                return bytes.fromhex(m.group(0).decode()) if m else b""
            if tur == "Base32":
                m = re.match(rb"[A-Za-z2-7]+", p)
                g = m.group(0).upper() if m else b""
                g = g[:len(g) // 8 * 8] + (g[len(g) // 8 * 8:] if len(g) % 8 in (2, 4, 5, 7) else b"")
                return base64.b32decode(g + b"=" * (-len(g) % 8))
            m = re.match(rb"[A-Za-z0-9+/_-]+", p)
            g = m.group(0).replace(b"-", b"+").replace(b"_", b"/") if m else b""
            g = g[:-1] if len(g) % 4 == 1 else g
            return base64.b64decode(g + b"=" * (-len(g) % 4))
        except ValueError:
            return b""


# ==================== 2) XOR ====================

def xor(a, b):
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")


def _anahtar_adi(k):
    return f"'{k.decode()}'" if all(33 <= x < 127 for x in k) else "0x" + k.hex()


def _govde_temiz(d, i):
    """i. bayttan başlayan flag kapanıyor mu ve içi yazı mı?"""
    j = d.find(b"}", i)
    return j > 0 and j - i < 400 and yazdirilabilir(d[i:j + 1]) == 1 and b"\n" not in d[i:j + 1]


def _dogal(govde):
    """Flag içinde olağan karakterlerin oranı."""
    return len(re.findall(rb"[A-Za-z0-9_ ]", govde)) / max(1, len(govde))


def _kelime_gibi(k):
    return k.isalnum() and k.isascii() and (k.isdigit() or dil_puani(k.decode("latin-1")) >= 0.5)


def _kelime_gibi2(k):
    return k.isalnum() and k.isascii()


def xor_bul(v, ipler):
    """Flag başlangıcından XOR anahtarını hesaplar. (işlem, çözülmüş, kesin mi)"""
    if len(v) < 6 or len(set(v[:5000])) < 5:            # hep aynı birkaç bayt: her anahtar bir şeye benzetir
        return
    for ip in ipler:
        L = len(ip)
        if L < 5:
            aralik = (1,)
        else:
            aralik = range(1, L - 1)
        for n in aralik:
            if len(v) <= n + 2:
                break
            fark, iz = xor(v[:-n], v[n:]), xor(ip[:-n], ip[n:])
            i, say = fark.find(iz), 0
            while i >= 0 and say < 200:
                say += 1
                k = xor(v[i:i + L], ip)[:n]
                k = bytes(k[(j - i) % n] for j in range(n))
                if any(k) and len(set(k)) > (0 if n == 1 else 1) and k.count(0) <= n // 4:
                    a, b = max(0, i - 2000), i + 2000
                    d = xor(v[a:b], (k[a % n:] + k[:a % n]) * ((b - a) // n + 1))
                    if _govde_temiz(d, i - a) and _dogal(d[i - a + L:d.find(b"}", i - a)]) > 0.6:
                        g = d[i - a + L:d.find(b"}", i - a)]
                        kesin = (L - n >= 3 or L - n == 2 and _kelime_gibi(k)) and (n < 3 or _dogal(g) > 0.85)
                        if kesin and len(v) > 20_000 and L - n < 5 and not _kelime_gibi(k) and govde_puani(g.decode("latin-1")) < 0.45:
                            kesin = False               # büyük dosyada bu kadar benzerlik rastgele de çıkar
                        yield f"XOR (anahtar {_anahtar_adi(k)})", d, kesin
                i = fark.find(iz, i + 1)
        if L == 4:                                  # "thm{" gibi kısa önek: anahtar 2-4 bayt, yazının anlamlı olması şart
            for n in (2, 3, 4):
                k = xor(v[:n], ip[:n])
                if len(v) > 9 and len(v) < 300 and len(set(k)) > 1 and _kelime_gibi2(k):
                    d = xor(v, k * (len(v) // n + 1))
                    if d.startswith(ip) and _govde_temiz(d, 0) and re.fullmatch(rb"[\w!?.\- ]{4,}", d[L:d.find(b"}")]) and d.rstrip().endswith(b"}"):
                        yield f"XOR (anahtar {_anahtar_adi(k)})", d, False
        if L >= 5:                                  # anahtar, bildiğimiz kısım kadar uzun
            for n in (L - 1, L):
                k = xor(v[:n], ip[:n])
                if len(v) > n + 4 and any(k):
                    d = xor(v, k * (len(v) // n + 1))
                    if d.startswith(ip) and _govde_temiz(d, 0) and _dogal(d[L:d.find(b"}")]) > 0.9 and (_kelime_gibi(k) or d.find(b"}") - L >= 5 and govde_puani(d[L:].decode("latin-1")) >= 0.5):
                        yield f"XOR (anahtar {_anahtar_adi(k)})", d, False


class XorKelime:
    """Kelimeleri XOR anahtarı olarak dener. Hepsini tek tek denemek yerine gereken anahtar başını hesaplar, sözlükte arar."""

    def __init__(self, kelimeler, bicim, onemli=()):
        self.ipler, self.d, self.n = bicim.ipler, {}, sorted({len(x) for x in bicim.ipler})
        flagli = lambda k: "{" in k and "}" in k          # flag'in kendisi anahtar olmaz: boş veriyle XOR'lanınca yine flag çıkar
        onemli = [k for k in onemli if not flagli(k)]
        for k in kelimeler:
            if flagli(k):
                continue
            for y in dict.fromkeys((k, k.lower(), k.upper(), k.capitalize())):
                kb = y.encode("utf-8", "replace")
                t = kb * (24 // len(kb) + 1)
                for n in self.n:
                    l = self.d.setdefault(t[:n], [])
                    if len(l) < 60:
                        l.append(y)
        self.onemli = [(k, k.encode() * (12 // len(k.encode()) + 1)) for k in onemli if len(k) > 1]

    def dene(self, v, genis):
        if len(set(v[:5000])) < 5:
            return
        for ip in self.ipler:
            en = []
            for k in self.d.get(xor(v[:len(ip)], ip), ()):      # aynı başlayan kelimelerden en anlamlısını seç
                kb = k.encode("utf-8", "replace")
                d = xor(v, kb * (len(v) // len(kb) + 1))
                j = d.find(b"}")
                if j > 0 and yazdirilabilir(d[:j]) == 1:
                    g = d[len(ip):j]
                    en.append((_dogal(g) + govde_puani(g.decode("utf-8", "replace")), k, d))
            if en:
                p, k, d = max(en, key=lambda x: x[0])
                yield f"XOR (anahtar '{k}')", d, p >= 1.2
        if genis and 8 <= len(v) < 4000:                # flag cümlenin ortasında olabilir
            for k, t in self.onemli:
                if yazdirilabilir(xor(v[:12], t)) == 1:
                    kb = k.encode()
                    d = xor(v, kb * (len(v) // len(kb) + 1))
                    if yazdirilabilir(d) > 0.97:
                        yield f"XOR (anahtar '{k}')", d, True


def sirali_xor(v):
    """Anahtarsız, sıraya bağlı basit işlemler."""
    if len(v) > 5000:
        return
    yield "Her baytı sıra numarasıyla XOR (0'dan)", bytes(b ^ (i & 255) for i, b in enumerate(v))
    yield "Her baytı sıra numarasıyla XOR (1'den)", bytes(b ^ (i + 1 & 255) for i, b in enumerate(v))
    yield "Her bayttan sıra numarasını çıkar", bytes((b - i) & 255 for i, b in enumerate(v))
    yield "Her bayta sıra numarasını ekle", bytes((b + i) & 255 for i, b in enumerate(v))
    yield "Her baytı bir öncekiyle XOR", v[:1] + xor(v[1:], v[:-1])


# ==================== 3) VIGENERE ====================

def _no(h):
    return ord(h) - 97


def vigenere_coz(yazi, anahtar, tur="v", faz=0):
    k, j, c = [_no(h) for h in anahtar.lower() if "a" <= h <= "z"], faz, []
    for h in yazi:
        kh = h.lower() if h.isascii() else ""
        if "a" <= kh <= "z":
            s, a = _no(kh), k[j % len(k)]
            p = {"v": s - a, "b": a - s, "t": s + a}[tur] % 26
            c.append(chr(p + (97 if h == kh else 65)))
            j += 1
        else:
            c.append(h)
    return "".join(c)


TURLER = {"v": "Vigenere", "b": "Beaufort", "t": "Vigenere (ters yön)"}


def _kelime_uyar(k, parca):
    """parca, k kelimesinin tekrarlanan halinin bir yerinde geçiyor mu? Kaçıncı harften?"""
    t = k * (len(parca) // len(k) + 2)
    return t.find(parca, 0, len(k) + len(parca) - 1 + 1)


def vigenere_bul(yazi, bicim, kelimeler):
    """(işlem, çözülmüş yazı, kesin mi) — yazi: küçük bir metin parçası"""
    for m in re.finditer(r"(?<![A-Za-z])([A-Za-z]{3,16})\s?\{[^{}\n]{2,200}\}", yazi):
        yield from _kisa_onek(m, bicim, kelimeler)
        for ad in bicim.harfler:
            sifreli = m.group(1).lower()
            if len(sifreli) != len(ad) or sifreli == ad:
                continue
            for tur, parca in (("v", [(_no(c) - _no(p)) % 26 for c, p in zip(sifreli, ad)]),
                               ("b", [(_no(c) + _no(p)) % 26 for c, p in zip(sifreli, ad)]),
                               ("t", [(_no(p) - _no(c)) % 26 for c, p in zip(sifreli, ad)])):
                pa = "".join(chr(97 + x) for x in parca)
                if len(set(pa)) == 1:
                    continue                        # Sezar, zaten bulunuyor
                token = m.group(0)
                en = []
                for sira, k in enumerate(kelimeler):
                    f = _kelime_uyar(k, pa) if len(k) > 2 else -1
                    if f >= 0:
                        d = vigenere_coz(token, k, tur, f)
                        en.append((govde_puani(re.sub("[^A-Za-z0-9]", "", d[d.find("{"):])) + govde(d[d.find("{"):]) * 0.6 + (f == 0) * 0.1 + (sira < 60) * 0.15, k, d))
                if en:
                    en.sort(key=lambda x: -x[0])
                    yield f"{TURLER[tur]} (anahtar '{en[0][1]}')", en[0][2], en[0][0] >= 0.8 or len(ad) >= 6
                    break
                L = len(pa)
                for n in range(2, L + 1):
                    if all(pa[i] == pa[i % n] for i in range(L)):
                        d = vigenere_coz(token, pa[:n], tur)
                        p = dil_puani(d[d.find("{"):])
                        if L - n >= 2 or p >= (0.5 if tur == "v" else 0.6) or dil_puani(pa[:n]) >= 0.75 and p >= 0.4:
                            yield f"{TURLER[tur]} (anahtar '{pa[:n]}')", d, L - n >= 2
                        break


def _kisa_onek(m, bicim, kelimeler):
    """THM{ gibi 3 harfli önekte birçok kelime uyar; en anlamlı yazıyı vereni seç."""
    for ad in {a.lower() for a in bicim.adlar if len(a) == 3 and a.isascii() and a.isalpha()}:
        if len(m.group(1)) != 3 or m.group(1).lower() == ad:
            continue
        en = []
        for tur, f in (("v", lambda c, p: c - p), ("b", lambda c, p: c + p)):
            pa = "".join(chr(97 + f(_no(c), _no(p)) % 26) for c, p in zip(m.group(1).lower(), ad))
            if len(set(pa)) == 1:
                return
            for sira, k in enumerate(kelimeler):
                if len(k) >= 3 and k.startswith(pa):
                    d = vigenere_coz(m.group(0), k, tur)
                    en.append((govde_puani(re.sub(r"[^A-Za-z0-9]", "", d[4:])) * 0.5 + govde(d[4:]) * 0.5 - (sira > 40) * 0.05, f"{TURLER[tur]} (anahtar '{k}')", d, sira))
        for p, ad2, d, sira in sorted(en, key=lambda x: -x[0])[:3]:
            if p >= 0.3:
                yield ad2, d, sira < 40 and p >= 0.4 or p >= 0.65


def vigenere_ipucu(yazi, bicim):
    """Anahtar bulunamadıysa en azından başını söyle."""
    m = re.fullmatch(r"([A-Za-z]{4,16})\{[^{}\n]{4,200}\}", yazi.strip())
    if m:
        for ad in bicim.harfler:
            if len(ad) == len(m.group(1)) and m.group(1).lower() != ad:
                pa = "".join(chr(97 + (_no(c) - _no(p)) % 26) for c, p in zip(m.group(1).lower(), ad))
                if len(set(pa)) > 1:
                    return pa
    return None


# ==================== 4) TÜRKÇE ALFABE ====================

def _tr_cevir(yazi, f):
    c = []
    for h in yazi:
        if h in TR_K:
            c.append(TR_K[f(TR_K.index(h)) % 29])
        elif h in TR_B:
            c.append(TR_B[f(TR_B.index(h)) % 29])
        else:
            c.append(h)
    return "".join(c)


def turkce(yazi, bicim):
    """29 harfli alfabeyle Sezar ve Atbash."""
    for ad in bicim.adlar:
        if not all(h in TR_K or h in TR_B for h in ad):
            continue
        for n in range(1, 29):
            for y in dict.fromkeys((ad, ad.lower(), ad.upper())):
                s = _tr_cevir(y, lambda i, n=n: i + n) + "{"
                if s in yazi:
                    yield f"Sezar, 29 harfli Türkçe alfabe (kaydırma {n})", _tr_cevir(yazi, lambda i, n=n: i - n)
        for y in dict.fromkeys((ad, ad.lower(), ad.upper())):
            s = _tr_cevir(y, lambda i: 28 - i) + "{"
            if s in yazi:
                yield "Atbash, 29 harfli Türkçe alfabe", _tr_cevir(yazi, lambda i: 28 - i)


# ==================== 5) YER DEĞİŞTİRME (harfler aynı, sırası karışık) ====================

def _cit(t, r, kay=0):
    d = 2 * (r - 1)
    sira = [[] for _ in range(r)]
    for i in range(len(t)):
        x = (i + kay) % d
        sira[min(x, d - x)].append(i)
    c = [""] * len(t)
    for h, i in zip(t, itertools.chain(*sira)):
        c[i] = h
    return "".join(c)


def _sutun_coz(t, sira):
    """Satır satır yazılıp sütun sütun okunmuş metni geri çevirir."""
    n = len(sira)
    tam, artik = divmod(len(t), n)
    s, i = {}, 0
    for k in sira:
        b = tam + (k < artik)
        s[k] = t[i:i + b]
        i += b
    return "".join(s[k][j] for j in range(tam + 1) for k in range(n) if j < len(s[k]))


def _bloklar(t, n):
    return t[:0].join(t[i:i + n][::-1] for i in range(0, len(t), n))


def karisik(t, bicim, derin=False, kelimeler=()):
    """Bütün harfler orada ama sırası karışık. t: str"""
    if not 8 <= len(t) <= 400:
        return
    kt = t.lower()
    ipler = [ip.decode() for ip in bicim.kucuk_ipler if all(kt.count(h) >= ip.decode().count(h) for h in set(ip.decode()))]
    if not ipler or ("}" not in t and not bicim.parantezsiz):
        return

    def uygun(d):
        kd = d.lower()
        return any(ip in kd for ip in ipler)

    for n in range(2, 9):
        d = _bloklar(t, n)
        if uygun(d):
            yield f"Her {n} karakterlik grup ters yazılmış", d
    for r in range(2, min(len(t), 40)):
        for kay in range(2 * (r - 1) if derin or r < 8 else 1):
            d = _cit(t, r, kay)
            if uygun(d):
                yield f"Rail Fence ({r} satır" + (f", kaydırma {kay})" if kay else ")"), d
    for n in range(2, len(t) // 2 + 1):
        for ad, d in ((f"Scytale / sütun okuma ({n} sütun)", _sutun_coz(t, range(n))),
                      (f"Her {n}. karakteri al, başa dön", "".join(t[i::n] for i in range(n)))):
            if uygun(d):
                yield ad, d
    n = len(t)
    y = (n + 1) // 2
    for ad, d in (("Baştan ve sondan birer karakter", "".join(itertools.chain(*itertools.zip_longest(t[:y], t[y:], fillvalue="")))),
                  ("İkinci yarı başa alınmış", t[y:] + t[:y]), ("İkinci yarı başa alınmış", t[n // 2:] + t[:n // 2]),
                  ("Baştan ve sondan sırayla", "".join(itertools.chain(*itertools.zip_longest(t[:y], t[y:][::-1], fillvalue="")))),
                  ("Kelimeler ters yazılmış", " ".join(k[::-1] for k in t.split(" ")))):
        if uygun(d):
            yield ad, d
    if n <= 200:                                        # döndürülmüş: "ctf{...}stm"
        for i in range(1, n):
            d = t[i:] + t[:i]
            if any(d.lower().startswith(ip) for ip in ipler) and d.endswith("}"):
                yield f"Metin {i} karakter döndürülmüş", d
    for k in kelimeler:
        if 3 <= len(k) <= 12:
            s = sorted(range(len(k)), key=lambda i: (k[i], i))
            d = _sutun_coz(t, s)
            if uygun(d):
                yield f"Sütunlu yer değiştirme (anahtar '{k}')", d
    en = []
    for n in range(3, 9 if derin else 7):
        if n > len(t) // 2:
            break
        for s in itertools.permutations(range(n)):
            d = _sutun_coz(t, s)
            if any(d.lower().startswith(ip) for ip in ipler):
                en.append((d, f"Sütunlu yer değiştirme ({n} sütun, sıra {''.join(str(s.index(i) + 1) for i in range(n))})"))
            d = "".join("".join(b[i] for i in s if i < len(b)) for b in (t[j:j + n] for j in range(0, len(t), n)))
            if any(d.lower().startswith(ip) for ip in ipler):      # her n'lik grup aynı biçimde karışmış
                en.append((d, f"Her {n} karakterlik grup karıştırılmış (sıra {''.join(str(i + 1) for i in s)})"))
    # kısa önekte birden çok sıra uyar: sonu } ile biten ve en anlamlı olanlar önce
    en = [(d.rstrip("xX_ \0").endswith("}") + govde_puani(d.split("{", 1)[-1]), d, ad) for d, ad in en]
    for p, d, ad in sorted(en, key=lambda x: -x[0])[:2]:
        if p >= 1.3:
            yield ad, d


# ==================== 6) SAYI DİZİLERİ ====================

def kuralli_sayilar(d, bicim):
    """Her 3. sayıyı al, 123'e bölümünden kalanı ASCII yap: adım ve bölen flag'in başlangıcından hesaplanır"""
    if not 12 <= len(d) <= 60_000 or max(d) < 128:
        return
    for ip in bicim.ipler:
        k = ip.rstrip(b"{")
        if len(k) < 4:
            k = ip                                      # "ctf{": kısa adda parantez de tutmalı
        for adim in range(1, 13 if len(d) < 10_000 else 7):
            for j in range(len(d) - (len(k) - 1) * adim):
                g = 0
                for q, h in enumerate(k):
                    g = math.gcd(g, d[j + q * adim] - h)
                    if 0 < g < 90:
                        break
                else:
                    p = d[j % adim::adim]
                    en = max(k)
                    for m in [g] + [g // x for x in range(2, 60) if g % x == 0] if g else [0]:
                        if m and m <= en:
                            break
                        c = bytes(y if y < 256 else 0 for y in ((x % m if m else x) for x in p))
                        if sum(32 <= y < 127 or y in b"\n\t\r" for y in c) >= len(c) * 0.97 and k in c:
                            ad = (f"Her {adim}. sayıyı al ({j % adim + 1}. sayıdan başla)" if adim > 1 else "") + (f"{', ' if adim > 1 else 'Her sayının '}{m} ile bölümünden kalanı al" if m else "")
                            if adim > 1 or m:
                                yield ad + ", ASCII", c
                            return


def sayilar(d, bicim):
    """[83, 84, ...] gibi sayı dizisinden yazı. (işlem, bayt, süslü parantezsiz mi)"""
    if len(d) < 5:
        return
    for ad, c in kuralli_sayilar(d, bicim):
        yield ad, c, False
    if all(0 <= x <= 255 for x in d):
        yield "Ondalık (ASCII kodu)", bytes(d), False
    if all(set(str(x)) <= set("01234567") for x in d):
        s = [int(str(x), 8) for x in d]
        if all(x <= 255 for x in s):
            yield "Sekizlik (octal)", bytes(s), False
    if all(0 <= x <= 29 for x in d):
        if max(d) <= 26:
            yield "A1Z26 (1=A, 2=B...)", bytes(64 + x if x else 32 for x in d), True
            if max(d) <= 25:
                yield "A0Z25 (0=A, 1=B...)", bytes(65 + x for x in d), True
        yield "Harf sırası, Türkçe alfabe (1=A, 2=B, 4=Ç...)", "".join(TR_B[x - 1] if x else " " for x in d).encode(), True
    for ip in bicim.ipler:                              # sabit sayı eklenmiş / çarpılmış / XOR'lanmış
        n = len(ip)
        for i in range(0, max(1, min(len(d) - n, 300) + 1)):
            p = d[i:i + n]
            if len(p) < n:
                break
            k = p[0] - ip[0]
            if k and all(x - h == k for x, h in zip(p, ip)) and all(0 <= x - k < 256 for x in d):
                yield f"Her sayıdan {k} çıkar, ASCII", bytes(x - k for x in d), False
                return
            k = p[0] ^ ip[0]
            if k > 255 and all(x ^ h == k for x, h in zip(p, ip)) and all(0 <= x ^ k < 256 for x in d):
                yield f"Her sayıyı {k} ile XOR, ASCII", bytes(x ^ k for x in d), False
                return
            if p[0] and p[0] % ip[0] == 0 and p[0] // ip[0] > 1:
                k = p[0] // ip[0]
                if all(x == h * k for x, h in zip(p, ip)) and all(x % k == 0 and x // k < 256 for x in d):
                    yield f"Her sayıyı {k} ile böl, ASCII", bytes(x // k for x in d), False
                    return
        f = [b - a for a, b in zip(d, d[1:])]           # farklar ASCII kodu
        if all(0 <= x <= 255 for x in f):
            y = bytes(f)
            if ip in y:
                yield "Art arda gelen sayıların farkı, ASCII", y, False
                return


# ==================== 7) RC4 ====================

def rc4(v, k):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + k[i % len(k)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    c = bytearray()
    for b in v:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        c.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(c)
