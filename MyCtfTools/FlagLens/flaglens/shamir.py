"""Shamir gizli paylaşımı: yeterli sayıda pay (share) varsa sırrı geri kurar."""
import itertools
import math
import re

_POL = {8: 29, 10: 9, 12: 83, 16: 45}                   # secrets.js'in indirgenemez polinomları


def _js(paylar, bit):
    """secrets.js: ilk harf bit sayısı, sonra pay numarası, sonra veri (GF(2^bit))"""
    n = 1 << bit
    us, lg, x = [0] * (2 * n), [0] * n, 1
    for i in range(n - 1):
        us[i] = us[i + n - 1] = x
        lg[x] = i
        x <<= 1
        if x >= n:
            x = (x ^ _POL[bit]) & n - 1
    S = []
    for no, v in paylar:
        b = bin(int(v, 16))[2:].zfill(4 * len(v))
        S.append((no, [int(b[max(0, i - bit):i], 2) for i in range(len(b), 0, -bit)]))
    cik = ""
    for j in range(min(len(d) for _, d in S)):
        t = 0
        for a, d in S:
            k = d[j]
            for b, _ in S:
                if a != b and k:
                    k = us[lg[k] + (lg[b] - lg[a ^ b]) % (n - 1)]
            t ^= k
        cik = bin(t)[2:].zfill(bit) + cik
    i = cik.find("1")                                   # baştaki 1: dolgu işareti
    return cik[i + 1:] if i >= 0 else ""


def _yazi(b):
    """secrets.js str2hex: her harf 16 bit, sondan başa"""
    b = b.zfill(math.ceil(len(b) / 8) * 8)
    v = bytes(int(b[i:i + 8], 2) for i in range(0, len(b), 8))
    c = [v]
    if len(v) % 2 == 0 and v.count(0) >= len(v) // 2 - 1:
        c.append(v[1::2][::-1] if not any(v[::2]) else v[::2][::-1])
    return c


def coz(yazi):
    """(açıklama, baytlar)"""
    g = {}
    for x in dict.fromkeys(re.findall(r"(?<![0-9a-zA-Z])([8ac][0-9a-f]{12,}|g[0-9a-f]{12,})(?![0-9a-zA-Z])", yazi)):
        bit = {"8": 8, "a": 10, "c": 12, "g": 16}[x[0]]
        k = len(f"{(1 << bit) - 1:x}")
        no = int(x[1:1 + k], 16)
        if 0 < no < 256:
            g.setdefault((bit, len(x)), {})[no] = x[1 + k:]
    for (bit, _), p in g.items():
        if 2 <= len(p) <= 12:
            for n in range(2, len(p) + 1):
                for s in itertools.islice(itertools.combinations(sorted(p.items()), n), 20):
                    for v in _yazi(_js(s, bit)):
                        yield f"Shamir gizli paylaşımı: {n} payı birleştir (secrets.js)", v
    # asal sayı tabanlı: (1, 123456...), p = ...
    p = {int(a): int(b) for a, b in re.findall(r"[(\[]\s*(\d{1,3})\s*,\s*(\d{6,})\s*[)\]]", yazi)}
    if 2 <= len(p) <= 30:
        en = max(p.values())
        P = [int(x) for x in re.findall(r"(?i)\b(?:p|prime|asal|mod|modulus|q)\s*(?:=|:)\s*(\d{6,})", yazi)] + [(1 << k) - 1 for k in (61, 89, 107, 127, 521, 607, 1279, 2203) if (1 << k) - 1 > en] + [2 ** 256 - 189, 2 ** 256 - 2 ** 32 - 977]
        for m in dict.fromkeys(x for x in P if x > en):
            for n in range(2, len(p) + 1):
                s = sorted(p.items())[:n]
                try:
                    t = sum(y * math.prod(b * pow(b - a, -1, m) for b, _ in s if b != a) for a, y in s) % m
                except ValueError:
                    break
                yield f"Shamir gizli paylaşımı: {n} payı birleştir (mod {str(m)[:12]}...)", t.to_bytes((t.bit_length() + 7) // 8, "big")
