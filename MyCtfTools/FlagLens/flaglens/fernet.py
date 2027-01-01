"""Fernet (Python cryptography): gAAAAA... ile başlayan şifreli yazı ve 44 karakterlik anahtar ayrı dosyalarda olabilir."""
import base64
import hashlib
import hmac
import re

from . import aes

TOKEN = re.compile(rb"gAAAAA[\w-]{70,}={0,2}")
ANAHTAR = re.compile(rb"(?<![\w+/=-])[\w+/-]{43}=(?![\w=])")


def _coz(t, k):
    """İmza tutuyorsa açık veri (kesin), tutmuyorsa None"""
    try:
        v, k = base64.urlsafe_b64decode(t + b"=" * (-len(t) % 4)), base64.urlsafe_b64decode(k.replace(b"+", b"-").replace(b"/", b"_"))
    except ValueError:
        return None
    if len(v) < 73 or len(k) != 32 or len(v) % 16 != 9 or not hmac.compare_digest(hmac.new(k[:16], v[:-32], hashlib.sha256).digest(), v[-32:]):
        return None
    return aes.coz(k[16:], v[25:-32], v[9:25])


def coz(belgeler, yapilan=()):
    """belgeler: [(ad, içerik)] → [(şifreli yazının adı, anahtarın adı, anahtar, açık veri, token)]"""
    belgeler = [(a, v) for a, v in belgeler if b"=" in v or b"gAAAAA" in v]
    tok = {}
    for a, v in belgeler:
        for g in TOKEN.finditer(v) if b"gAAAAA" in v else ():
            if g.group(0) not in yapilan and len(tok) < 40:
                tok.setdefault(g.group(0), a)
    if not tok:
        return []
    ana = {}
    for a, v in belgeler:
        for g in ANAHTAR.finditer(v if len(v) < 500_000_000 else v[:500_000_000]):
            if len(ana) < 20_000:
                ana.setdefault(g.group(0), a)
    c = []
    for t, a in tok.items():
        for k, b in ana.items():
            y = _coz(t, k)
            if y is not None:
                c.append((a, b, k.decode(), y, t))
                break
    return c
