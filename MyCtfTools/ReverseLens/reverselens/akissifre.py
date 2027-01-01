"""Akış şifreleri: ChaCha20 ve Salsa20 (saf Python)."""
import struct


def _dondur(x, n):
    return (x << n | x >> 32 - n) & 0xFFFFFFFF


def _chacha_blok(s, tur=20):
    x = list(s)

    def q(a, b, c, d):
        x[a] = x[a] + x[b] & 0xFFFFFFFF
        x[d] = _dondur(x[d] ^ x[a], 16)
        x[c] = x[c] + x[d] & 0xFFFFFFFF
        x[b] = _dondur(x[b] ^ x[c], 12)
        x[a] = x[a] + x[b] & 0xFFFFFFFF
        x[d] = _dondur(x[d] ^ x[a], 8)
        x[c] = x[c] + x[d] & 0xFFFFFFFF
        x[b] = _dondur(x[b] ^ x[c], 7)
    for _ in range(tur // 2):
        q(0, 4, 8, 12), q(1, 5, 9, 13), q(2, 6, 10, 14), q(3, 7, 11, 15)
        q(0, 5, 10, 15), q(1, 6, 11, 12), q(2, 7, 8, 13), q(3, 4, 9, 14)
    return struct.pack("<16I", *(a + b & 0xFFFFFFFF for a, b in zip(x, s)))


def chacha20(k, nonce, v, sayac=0):
    """nonce: 12 bayt (IETF) veya 8 bayt (asıl ChaCha)"""
    sab, k = (b"expand 16-byte k", k * 2) if len(k) == 16 else (b"expand 32-byte k", k.ljust(32, b"\0")[:32])
    c = bytearray()
    for i in range(0, len(v), 64):
        n = sayac + i // 64
        son = struct.pack("<I", n & 0xFFFFFFFF) + nonce if len(nonce) == 12 else struct.pack("<Q", n) + nonce.ljust(8, b"\0")[:8]
        ks = _chacha_blok(struct.unpack("<16I", sab + k + son))
        c += bytes(a ^ b for a, b in zip(v[i:i + 64], ks))
    return bytes(c)


def salsa20(k, nonce, v):
    sab, k = (b"expand 16-byte k", k * 2) if len(k) == 16 else (b"expand 32-byte k", k.ljust(32, b"\0")[:32])
    e, c = struct.unpack("<4I", sab), bytearray()
    kk = struct.unpack("<8I", k)
    nn = struct.unpack("<2I", nonce.ljust(8, b"\0")[:8])
    for i in range(0, len(v), 64):
        s = [e[0], *kk[:4], e[1], *nn, i // 64, 0, e[2], *kk[4:], e[3]]
        x = list(s)

        def q(a, b, c_, d):
            x[b] ^= _dondur(x[a] + x[d] & 0xFFFFFFFF, 7)
            x[c_] ^= _dondur(x[b] + x[a] & 0xFFFFFFFF, 9)
            x[d] ^= _dondur(x[c_] + x[b] & 0xFFFFFFFF, 13)
            x[a] ^= _dondur(x[d] + x[c_] & 0xFFFFFFFF, 18)
        for _ in range(10):
            q(0, 4, 8, 12), q(5, 9, 13, 1), q(10, 14, 2, 6), q(15, 3, 7, 11)
            q(0, 1, 2, 3), q(5, 6, 7, 4), q(10, 11, 8, 9), q(15, 12, 13, 14)
        c += bytes(a ^ b for a, b in zip(v[i:i + 64], struct.pack("<16I", *(a + b & 0xFFFFFFFF for a, b in zip(x, s)))))
    return bytes(c)
