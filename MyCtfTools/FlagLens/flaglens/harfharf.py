"""Harf harf şifrelenen yazılar: her harfi ayrı RSA'yla şifrelenmiş mesaj ve her harfte yeniden alınan hash."""
import base64
import binascii
import hashlib
import re

from . import rsa

LISTE = re.compile(r"(?<![\w.])(?:0x[0-9a-fA-F]+|\d+)(?:[\s,;'\"]+(?:0x[0-9a-fA-F]+|\d+)){5,}(?![\w.])")
HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9A-F]{32}|[0-9A-F]{40}|[0-9A-F]{64})(?![0-9a-fA-F])")
OZET = {32: ("MD5", hashlib.md5), 40: ("SHA-1", hashlib.sha1), 64: ("SHA-256", hashlib.sha256)}


def rsa_harfler(yazi):
    """(açıklama, mesaj): c1 c2 c3 ... her biri tek harfin şifrelisi. 256 olasılık denenir"""
    d = rsa.oku(yazi)
    N = [x for x in d.get("n", []) if x.bit_length() >= 40][:3]
    if not N:
        return
    for g in list(LISTE.finditer(yazi))[:5]:
        C = [int(x, 16) if x[:2] == "0x" else int(x) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", g.group(0)) if len(x) < 5000]
        C = C[1:] if C and C[0] in N else C
        for n in N:
            if len(C) < 6 or max(C) >= n or max(C) < 256 or len(C) > 20_000:
                continue
            E = [x for x in d.get("e", []) if x > 1][:5]
            kume = set(C)
            for e in E:
                t = {pow(h, e, n): h for h in range(256)}
                if kume <= t.keys():
                    yield f"RSA: her harf ayrı şifrelenmiş (e={e}), 256 harfi şifreleyip karşılaştır", bytes(t[x] for x in C)
                    return
            if E:
                continue
            harf = list(range(9, 127))
            us = list(harf)                             # e yazmıyor: sırayla dene, her turda bir kez daha çarp
            for e in range(2, 1100 if n.bit_length() < 5000 else 200):
                us = [u * h % n for u, h in zip(us, harf)]
                if C[0] in us and kume <= set(us):
                    t = dict(zip(us, harf))
                    yield f"RSA: her harf ayrı şifrelenmiş (e={e} bulundu), harfleri şifreleyip karşılaştır", bytes(t[x] for x in C)
                    return


def ozet_zinciri(yazi):
    """[(açıklama, mesaj, kalıp)]: hash(ilk harf), hash(ilk iki harf)... art arda yazılmışsa mesaj baştan kurulur"""
    sonuc, h, on = [], [], b""
    bulunan = list(HASH.finditer(yazi))
    if len(bulunan) < 5:
        return sonuc
    tek = [bytes([c]) for c in range(256)]
    bas = 0

    def bitir(son):
        if len(on) >= 4:
            sonuc.append((f"{OZET[len(h[0])][0]} zinciri: her satır bir harf fazlasının hash'i, harf harf dene", on, yazi[max(0, bas - 400):bas]))
    for g in bulunan[:20_000]:
        x = g.group(0).lower()
        f = OZET[len(x)][1]
        s = next((on + c for c in tek if f(on + c).hexdigest() == x), None) if not on or h and len(h[0]) == len(x) else None
        if s is None and on:
            bitir(g.start())
            on, h = b"", []
            s = next((c for c in tek if f(c).hexdigest() == x), None)
        if s is not None:
            if not on:
                bas = g.start()
            on = s
            h.append(x)
    bitir(len(yazi))
    return sonuc


def anahtar_cikar(acik, onceki):
    """Zincirden çıkan açık yazının şifreli hâli de yazıyorsa (base64, hex) aradaki XOR anahtarı"""
    for t in reversed(re.findall(r"(?<![\w+/=])(?:[A-Za-z0-9+/]{4,}={0,2})(?![\w+/=])", onceki)):
        for coz in (lambda y: base64.b64decode(y, validate=True), binascii.unhexlify):
            try:
                v = coz(t)
            except (binascii.Error, ValueError):
                continue
            if len(v) == len(acik):
                k = bytes(a ^ b for a, b in zip(v, acik))
                if all(32 <= c < 127 for c in k):
                    return k
    return b""
