"""AES: saf Python (bütün Lens araçları ortak kullanır)."""


def _aes_tablo():
    p = q = 1
    s = [0] * 256
    while True:
        p = p ^ (p << 1 & 255) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 0x80:
            q ^= 9
        s[p] = (q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)) & 255 ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    t = [0] * 256
    for i, x in enumerate(s):
        t[x] = i
    return s, t


SB, TB = _aes_tablo()


def _c(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = a << 1 & 255 ^ (0x1B if a & 0x80 else 0)
        b >>= 1
    return r


M9, M11, M13, M14, M2, M3 = ([_c(x, k) for x in range(256)] for k in (9, 11, 13, 14, 2, 3))


class Aes:
    blok = 16

    def __init__(self, k):
        if len(k) not in (16, 24, 32):
            raise ValueError("Incorrect AES key length (%d bytes)" % len(k))
        n = len(k) // 4
        self.tur = n + 6
        w = [list(k[4 * i:4 * i + 4]) for i in range(n)]
        r = 1
        for i in range(n, 4 * (self.tur + 1)):
            t = list(w[-1])
            if i % n == 0:
                t = [SB[x] for x in t[1:] + t[:1]]
                t[0] ^= r
                r = _c(r, 2)
            elif n > 6 and i % n == 4:
                t = [SB[x] for x in t]
            w.append([a ^ b for a, b in zip(w[i - n], t)])
        self.w = [sum(w[4 * i:4 * i + 4], []) for i in range(self.tur + 1)]

    def sifrele(self, b):
        s = [a ^ x for a, x in zip(b, self.w[0])]
        for r in range(1, self.tur + 1):
            s = [SB[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r < self.tur:
                y = []
                for c in range(0, 16, 4):
                    a, b_, c_, d = s[c:c + 4]
                    y += [M2[a] ^ M3[b_] ^ c_ ^ d, a ^ M2[b_] ^ M3[c_] ^ d, a ^ b_ ^ M2[c_] ^ M3[d], M3[a] ^ b_ ^ c_ ^ M2[d]]
                s = y
            s = [a ^ x for a, x in zip(s, self.w[r])]
        return bytes(s)

    def coz(self, b):
        s = [a ^ x for a, x in zip(b, self.w[-1])]
        for r in range(self.tur - 1, -1, -1):
            s = [TB[s[(i - 4 * (i % 4)) % 16]] for i in range(16)]
            s = [a ^ x for a, x in zip(s, self.w[r])]
            if r:
                y = []
                for c in range(0, 16, 4):
                    a, b_, c_, d = s[c:c + 4]
                    y += [M14[a] ^ M11[b_] ^ M13[c_] ^ M9[d], M9[a] ^ M14[b_] ^ M11[c_] ^ M13[d], M13[a] ^ M9[b_] ^ M14[c_] ^ M11[d], M11[a] ^ M13[b_] ^ M9[c_] ^ M14[d]]
                s = y
        return bytes(s)


def coz(k, v, iv=None, kip="cbc"):
    """AES çöz; CBC ve ECB'de PKCS7 dolgusu doğru değilse None"""
    a = Aes(k)
    if kip == "ctr":
        n = int.from_bytes(iv, "big")
        return b"".join(bytes(x ^ y for x, y in zip(v[j:j + 16], a.sifrele(((n + j // 16) % (1 << 128)).to_bytes(16, "big")))) for j in range(0, len(v), 16))
    if not v or len(v) % 16:
        return None
    son = iv or bytes(16)
    c = b""
    for j in range(0, len(v), 16):
        b = v[j:j + 16]
        x = a.coz(b)
        c += bytes(p ^ q for p, q in zip(x, son)) if kip == "cbc" else x
        son = b
    n = c[-1]
    return c[:-n] if 1 <= n <= 16 and c.endswith(bytes([n]) * n) else None
