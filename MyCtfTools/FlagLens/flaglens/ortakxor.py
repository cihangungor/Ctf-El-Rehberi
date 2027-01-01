"""Birden çok dosya (veya ağ konuşması) aynı uzun anahtarla XOR'lanmışsa: bilinen dosya başlıkları ve alt alta konan yazılar anahtarı ele verir."""
import math

from . import dil

BASLIK = [b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0", b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA", b"-----BEGIN RSA PRIVATE KEY-----\nMII",
          b"-----BEGIN PRIVATE KEY-----\nMII", b"-----BEGIN CERTIFICATE-----\nMII", b"-----BEGIN PGP ", b"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB", b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
          b"%PDF-1.", b"PK\x03\x04\x14\0", b"PK\x03\x04\x0a\0\0\0\0\0", b"\xff\xd8\xff\xe0\0\x10JFIF\0\x01", b"\xff\xd8\xff\xe1", b"GIF89a", b"GIF87a", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16,
          b"SQLite format 3\0", b"7z\xbc\xaf\x27\x1c\0", b"Rar!\x1a\x07", b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0", b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0", b"<?xml version=\"1.0\"", b"<!DOCTYPE html", b"ID3\x03\0", b"OggS\0\x02", b"\x1f\x8b\x08"]
DOSYA = tuple(x[:8] for x in BASLIK[:1]) + (b"%PDF-", b"PK\x03\x04", b"\xff\xd8\xff", b"GIF8", b"\xd0\xcf\x11\xe0", b"SQLite f", b"7z\xbc\xaf", b"Rar!", b"\x7fELF", b"ID3", b"OggS", b"\x1f\x8b\x08")
SIK = {ord(c): math.log(w) for c, w in zip(" etaoinshrdlucmfwypvbgkjqxz", (18, 10.2, 7.5, 6.5, 6.2, 5.7, 5.7, 5.3, 5, 4.9, 3.4, 3.3, 2.3, 2.3, 2, 1.8, 1.7, 1.6, 1.5, .8, 1.2, 1.6, .6, .1, .1, .1, .1))}
PUAN = [SIK[b] if b in SIK else -1 if 65 <= b <= 90 else -.3 if b in b".,'" else -2.5 if b in b"_{}" else -2 if b in b'"!?-:;()\n\r0123456789' else -5 if 32 <= b < 127 or b == 9 else -6 if b >= 0xC3 else -12 for b in range(256)]


def xor(v, k):
    k = (k * (len(v) // len(k) + 1))[:len(v)]
    return (int.from_bytes(v, "big") ^ int.from_bytes(k, "big")).to_bytes(len(v), "big")


def yazi(v):
    return len(v) >= 16 and sum(32 <= b < 127 or b in (9, 10, 13) or b >= 0xC3 for b in v) >= 0.97 * len(v) and sum(b < 128 for b in v) >= 0.85 * len(v)


def tur(v):
    for h, ad in ((b"\x89PNG", "PNG resmi"), (b"\xff\xd8\xff", "JPEG resmi"), (b"GIF8", "GIF resmi"), (b"%PDF", "PDF belgesi"), (b"PK\x03\x04", "ZIP arşivi veya Office belgesi"), (b"-----BEGIN", "anahtar veya sertifika"), (b"ssh-", "SSH açık anahtarı"), (b"\xd0\xcf", "eski Office belgesi"), (b"\x7fELF", "Linux programı"), (b"MZ", "Windows programı")):
        if v.startswith(h):
            return ad
    return "türü bilinmeyen dosya"


def _sifreli(v):
    return 24 <= len(v) and not v.startswith(DOSYA) and not v.startswith(b"MZ") and sum(32 <= b < 127 or b in (9, 10, 13) for b in v[:2000]) < 0.75 * len(v[:2000]) and v[:2000].count(0) < 0.2 * len(v[:2000])


def periyot(k):
    for p in range(1, len(k) - 7):
        if k[p:] == k[:len(k) - p]:
            return p
    return 0


def _komsu(a, b):
    """Yan yana iki karakterin dil puanı (harf değilse 0)"""
    if 97 <= a < 123 and 65 <= b < 91 or a == 127 or b == 127:       # küçük harften sonra büyük harf
        return -4.0
    a, b = a | 32, b | 32
    if not (97 <= a < 123 and 97 <= b < 123):
        return 0.0
    return max(3.0 + d.logiki[a - 97][b - 97] / 2 for d in dil.diller().values())


def incelt(kisa, ks, bas, guven):
    """Harf sıklığıyla seçilen anahtarı yan yana gelen harflere ve kelimelere bakarak düzeltir. Kararsız sütunlar güvenilmez işaretlenir"""
    aday = {}
    for i in range(bas, len(ks)):
        sut = [v[i] for v in kisa if i < len(v)]
        t = sorted(((sum(PUAN[c ^ q] for c in sut), q) for q in range(256)), reverse=True)
        aday[i] = [(p, q) for p, q in t[:10] if p > t[0][0] - 25]
    for tur in range(3):
        degisti = False
        for i, a in aday.items():
            s = []
            for p, q in a:
                for v in kisa:
                    if i < len(v):
                        c = v[i] ^ q
                        if i:
                            p += _komsu(v[i - 1] ^ ks[i - 1], c)
                        if i + 1 < min(len(v), len(ks)):
                            p += _komsu(c, v[i + 1] ^ ks[i + 1])
                s.append((p, q))
            s.sort(reverse=True)
            guven[i] = len(s) < 2 and sum(i < len(v) for v in kisa) >= 6 or len(s) > 1 and s[0][0] - s[1][0] > 8 and s[0][0] > -0.6 * sum(i < len(v) for v in kisa)
            if s[0][1] != ks[i]:
                ks[i], degisti = s[0][1], True
        if not degisti:
            break


class Sonuc:
    def __init__(self, anahtar, tam, nasil, acik, kararsiz=()):
        self.kararsiz = set(kararsiz)                   # harf sıklığıyla bulunan, yanlış olabilecek anahtar konumları
        self.anahtar, self.tam, self.nasil, self.acik = anahtar, tam, nasil, acik      # acik: ad → çözülen içerik (tam değilse yalnızca başı)


    def supheli(self, v, desen):
        """Çözülen yazıdaki flag'lerden kararsız konuma denk gelenler → (flag'ler, flag'leri işaretsiz yazı)"""
        n, c, y = len(self.anahtar), [], bytearray(v)
        for m in desen.finditer(v) if self.kararsiz else ():
            k = [j for j in range(m.start(), m.end()) if j % n in self.kararsiz]
            if k:
                c.append((m.group(0), "".join("?" if j in k else chr(v[j]) for j in range(m.start(), m.end()))))
                y[v.find(b"{", m.start())] = 40
        return c, bytes(y)


def _tamam(k, sif, nasil, kararsiz=()):
    c = {a: xor(v, k) for a, v in sif}
    iyi = {a: y for a, y in c.items() if y.startswith(DOSYA) or y.startswith(tuple(h[:10] for h in BASLIK if len(h) >= 10)) or yazi(y)}
    return Sonuc(k, True, nasil, iyi, kararsiz) if len(iyi) >= max(2, 0.4 * len(sif)) else None


def coz(belgeler):
    """belgeler: [(ad, içerik)] → Sonuc veya None"""
    sif = [(a, v) for a, v in belgeler if _sifreli(v)][:400]
    if len(sif) < 3:
        return None
    # 1) şifresiz hali elde olan dosya: aynı boyda bir başka dosya
    for a, v in belgeler:
        if len(v) >= 64 and not _sifreli(v) and v.count(v[:1]) != len(v):
            for b, w in sif:
                if len(w) == len(v):
                    k = xor(v, w)
                    p = periyot(k)
                    if 0 < p <= len(k) // 2:
                        s = _tamam(k[:p], sif, f"{b.rsplit('/', 1)[-1]} dosyasının şifresiz hali ({a.rsplit('/', 1)[-1]}) ile XOR'la")
                    else:
                        s = _tamam(k, [(x, y[:len(k)]) for x, y in sif], f"{b.rsplit('/', 1)[-1]} dosyasının şifresiz hali ({a.rsplit('/', 1)[-1]}) ile XOR'la")
                    if s:
                        return s
    # 2) başlıklar: anahtarın başını aynı gösteren dosyalar
    oy = {}
    for a, v in sif:
        for h in BASLIK:
            if len(h) >= 6 and len(v) >= len(h):
                k = xor(v[:len(h)], h)
                oy.setdefault(k[:6], {})[a] = max(k, oy.get(k[:6], {}).get(a, b""), key=len)
    en = max(oy.values(), key=lambda d: (len({v[0] for v in d.values()}), len(d), max(map(len, d.values()))), default={})
    uclu = {v for v in {x: y for x, y in sif if x in en}.values()}
    k = b""
    if len(en) >= 2 and len({v[:12] for v in uclu}) >= 2:      # aynı dosyanın kopyaları kanıt sayılmaz
        for y in sorted(en.values(), key=len):
            if y.startswith(k) or len(y) >= len(k) + 8:
                k = y
    p = periyot(k) if k else 0
    if p:
        s = _tamam(k[:p], sif, "dosya başlıklarından anahtarı hesapla")
        if s:
            return s
    # 3) yazıları alt alta koy: aynı sütun aynı anahtar baytıyla şifreli
    kisa = [v for a, v in sif if a not in en and len(v) < 20_000]
    if len(kisa) < (6 if k else 9):
        return None
    for _ in range(2):
        ks, guven = bytearray(k), [True] * len(k)
        for i in range(len(k), max(map(len, kisa))):
            sut = [v[i] for v in kisa if i < len(v)]
            if len(sut) < 4:
                break
            t = [0] * 256
            for c in sut:
                for q in range(256):
                    t[q] += PUAN[c ^ q]
            b = max(range(256), key=t.__getitem__)
            ks.append(b)
            guven.append(t[b] > -0.6 * len(sut) and len(sut) >= 6)
        if not ks:
            return None
        incelt(kisa, ks, len(k), guven)
        uyan = [v for v in kisa if yazi(xor(v[:len(ks)], bytes(ks)))]
        if len(uyan) < max(4, 0.6 * len(kisa)):
            return None
        if len(uyan) == len(kisa):
            break
        kisa = uyan
    ks = bytes(ks)
    for p in range(4, len(ks) - 11):                    # anahtar tekrar ediyor mu?
        z = [ks[i] == ks[i + p] for i in range(len(ks) - p) if guven[i] and guven[i + p]]
        if len(z) >= 10 and sum(z) >= 0.7 * len(z):
            t = [{} for _ in range(p)]
            for i, b in enumerate(ks):
                t[i % p][b] = t[i % p].get(b, 0) + (3 if guven[i] else 1)
            s = _tamam(bytes(max(x, key=x.get) for x in t), sif, "yazıları alt alta koyup harf sıklığından anahtarı bul", [j for j in range(p) if max(t[j].values()) < 3])
            if s:
                return s
    while guven and not guven[-1]:
        guven.pop()
    ks = ks[:len(guven)]
    if len(ks) < 24:
        return None
    return Sonuc(ks, False, "aynı anahtarla şifrelenmiş yazıları alt alta koyup harf sıklığından anahtarın başını bul", {a: xor(v[:len(ks)], ks) for a, v in sif if len(v) >= 8}, [j for j, x in enumerate(guven) if not x])
