"""Ham tarama: imajın her baytında flag başlangıcı arar (silinmiş, boş alan, dosya sonu boşluğu, RAM dahil). Hash'i de aynı geçişte hesaplar."""
import base64
import codecs
import hashlib
import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

ADIM = 32 << 20
PAY = 4096
ORTAM = dict(os.environ, LC_ALL="C")


def igneler(b):
    """[(aranan bayt dizisi, tür)]"""
    c = {}
    for a in b.parantezli:
        for x in dict.fromkeys((a, a.lower(), a.upper(), a.capitalize())):
            y = x + "{"
            h = y.encode()
            c.setdefault(h, "düz")
            c.setdefault(y.encode("utf-16-le"), "UTF-16")
            if not b.verildi and x != a:
                continue
            c.setdefault(h[::-1], "ters")
            if len(y) >= 5:
                c.setdefault(codecs.encode(y, "rot13").encode(), "ROT13")
                c.setdefault(h.hex().encode(), "hex")
                c.setdefault(h.hex().upper().encode(), "hex")
            for kay in range(3):                        # Base64: başlangıç yerine göre 3 farklı görünüm
                d = base64.b64encode(b"\0" * kay + h).decode()
                bas, son = (0, 2, 3)[kay], (len(h) + kay) * 8 // 6
                if son - bas >= 6:
                    c.setdefault(d[bas:son].encode(), "Base64")
                    if len(y) >= 6:
                        c.setdefault(d[bas:son].encode("utf-16-le"), "Base64, UTF-16")
    if b.parantezsiz:
        for a in b.parantezsiz:
            c.setdefault(a.encode(), "düz")
            c.setdefault(a.encode("utf-16-le"), "UTF-16")
    return [(k, t) for k, t in c.items() if len(k) >= 4]


def tara(yol, b, bulundu, kontrol=lambda: True, hash_=True, ilerle=lambda y: None, bol=()):
    """bulundu(konum, tür, pencere, pencerenin başı) çağırır. (hash'ler, taranan bayt)"""
    ig, hs = igneler(b), [hashlib.md5(), hashlib.sha1(), hashlib.sha256()] if hash_ else []
    tur = dict(ig)
    with tempfile.NamedTemporaryFile(prefix="forensicslens_", delete=False) as g:
        g.write(b"\n".join(k for k, _ in ig) + b"\n")
    desen = g.name
    try:
        return _tara(yol, b, bulundu, kontrol, hs, ilerle, bol, ig, tur, desen)
    finally:
        os.unlink(desen)


def _bul(v, ig, desen):
    """[(konum, bulunan)]: grep, Python'un aramasından 10 kat hızlıdır"""
    try:
        o = subprocess.run(["grep", "-aobUF", "-f", desen], input=v, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ORTAM).stdout
        c = []
        for m in re.finditer(rb"(\d+):(%s)\n" % b"|".join(re.escape(k) for k, _ in ig), o):
            c.append((int(m.group(1)), m.group(2)))
            if len(c) >= 3000:
                break
        return c
    except OSError:
        return [(m.start(), m.group(0)) for m in re.finditer(b"|".join(re.escape(k) for k, _ in ig), v)][:3000]


def _tara(yol, b, bulundu, kontrol, hs, ilerle, bol, ig, tur, desen):
    n, son, top = 0, b"", 0
    with open(yol, "rb") as f, ThreadPoolExecutor(3) as h:
        boy = f.seek(0, 2)
        f.seek(0)
        while True:
            p = f.read(ADIM)
            if not p:
                break
            isler = [h.submit(x.update, p) for x in hs]
            if p.count(0) != len(p):
                v = son + p
                bas = n - len(son)
                for i, k in _bul(v, ig, desen):
                    if i + len(k) > len(son) or n == 0:
                        bulundu(bas + i, tur[k], v[max(0, i - PAY):i + PAY], bas + max(0, i - PAY))
                for ad, d in bol:
                    for m in d.finditer(v):
                        if m.end() > len(son):
                            ad(bas + m.start(), m)
                son = v[-600:]
            else:
                son = b""
            for x in isler:
                x.result()
            n += len(p)
            top += len(p)
            ilerle(top / boy if boy else 1)
            if not kontrol():
                return [], n
    return [x.hexdigest() for x in hs], n


DIZI = {"Base64": rb"[A-Za-z0-9+/=_\-]", "hex": rb"[0-9A-Fa-f]", "düz": rb"[\x20-\x7e\x80-\xff]", "ters": rb"[\x20-\x7e\x80-\xff]", "ROT13": rb"[\x20-\x7e\x80-\xff]"}


def cevre(t, p, i):
    """Bulunan yerin çevresindeki bütünlüklü yazı"""
    if "UTF-16" in t:
        a = b = i
        while a >= 2 and p[a - 1] in (0, 1) and (p[a - 2] >= 32 or p[a - 1]):
            a -= 2
        while b + 2 <= len(p) and p[b + 1] in (0, 1, 0x20) and (p[b] >= 32 or p[b + 1]):
            b += 2
        return p[a:b].decode("utf-16-le", "replace").encode("utf-8", "replace")
    k = re.compile(DIZI[t])
    a = b = i
    while a > 0 and k.match(p, a - 1):
        a -= 1
    while b < len(p) and k.match(p, b):
        b += 1
    return p[a:b]


def desen_tara(yol, desen, sabit, kontrol=lambda: True):
    """RAM taraması: (ad, konum, bulunan) üretir. sabit: aranan düz bayt dizisi ('sabit' adıyla döner)"""
    son, n = b"", 0
    with open(yol, "rb") as f, ThreadPoolExecutor(4) as h:
        while kontrol():
            p = f.read(ADIM)
            if not p:
                break
            if p.count(0) == len(p):
                son, n = b"", n + len(p)
                continue
            v = son + p
            bas = n - len(son)
            isler = {a: h.submit(_grep_p, v, d) for a, d in desen.items()}
            k = v.find(sabit)
            while k >= 0:
                if k + len(sabit) > len(son) or n == 0:
                    yield "sabit", bas + k, sabit
                k = v.find(sabit, k + 1)
            for a, i in isler.items():
                for k, b in i.result():
                    if k + len(b) > len(son) or n == 0:
                        yield a, bas + k, b
            son = v[-1024:]
            n += len(p)


def _grep_p(v, desen):
    """grep -P: Python re'den hızlıdır; olmazsa Python'a döner"""
    ek = b"" if not desen.startswith(b"(?i)") else b"(?i)"
    try:
        if b"\\s\\S" in desen:
            raise OSError
        d = b"".join(b"\\x%02x" % c if c < 32 else bytes([c]) for c in desen[len(ek):])
        r = subprocess.run(["grep", "-aobP", "--", ek + d], input=v, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ORTAM)
        if r.returncode > 1:
            raise OSError
        c = []
        for s in r.stdout.split(b"\n"):
            a, _, b = s.partition(b":")
            if a.isdigit():
                c.append((int(a), b))
        return c
    except OSError:
        return [(m.start(), m.group(0)) for m in re.finditer(desen, v)]
