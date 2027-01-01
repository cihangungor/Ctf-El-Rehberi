"""BitLocker ile şifreli bölümü parola, 48 haneli kurtarma anahtarı veya açık bırakılmış anahtarla (suspend) çözer."""
import hashlib
import hmac
import os
import re
import struct
import subprocess

import numpy as np

KURTARMA = re.compile(r"(?<!\d)\d{6}(?:-\d{6}){7}(?!\d)")
YONTEM = {0x8000: ("AES-CBC 128, yayıcılı", 16), 0x8001: ("AES-CBC 256, yayıcılı", 32), 0x8002: ("AES-CBC 128", 16), 0x8003: ("AES-CBC 256", 32), 0x8004: ("AES-XTS 128", 16), 0x8005: ("AES-XTS 256", 32)}


def _ecb(k, v, coz):
    if not v:
        return b""
    return subprocess.run(["openssl", "enc", f"-aes-{len(k) * 8}-ecb", "-nopad", "-K", k.hex()] + (["-d"] if coz else []), input=v, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout


def _xor(a, b):
    return (np.frombuffer(a, np.uint8) ^ np.frombuffer(b, np.uint8)).tobytes()


def _ccm(k, nonce, mac, v):
    """AES-CCM (16 baytlık imza, 12 baytlık nonce) → açık veri veya None"""
    n = (len(v) + 15) // 16
    akis = _ecb(k, b"".join(b"\x02" + nonce + i.to_bytes(3, "big") for i in range(n + 1)), False)
    y = _xor(v, akis[16:16 + len(v)])
    x = b"\0" * 16
    for b in [bytes([0x3A]) + nonce + len(v).to_bytes(3, "big")] + [y[i:i + 16].ljust(16, b"\0") for i in range(0, len(y), 16)]:
        x = _ecb(k, _xor(x, b), False)
    return y if hmac.compare_digest(_xor(x, akis[:16]), mac) else None


def _ogeler(v):
    k = 0
    while k + 8 <= len(v):
        n, tur, deger, _ = struct.unpack_from("<4H", v, k)
        if n < 8 or k + n > len(v):
            return
        yield tur, deger, v[k + 8:k + n]
        k += n


def uzat(ilk, tuz):
    """Parola özetini 1 048 576 kez karıştır (bir deneme yaklaşık 1 saniye)"""
    son, sha, kuy = b"\0" * 32, hashlib.sha256, ilk + tuz
    for i in range(0x100000):
        son = sha(son + kuy + i.to_bytes(8, "little")).digest()
    return son


def _is(x):
    return uzat(*x)


def parola_ozeti(p):
    return hashlib.sha256(hashlib.sha256(p.encode("utf-16-le")).digest()).digest()


def kurtarma_ozeti(p):
    s = [int(x) for x in p.split("-")]
    if any(x % 11 or x // 11 > 65535 for x in s):
        return None
    return hashlib.sha256(struct.pack("<8H", *(x // 11 for x in s))).digest()


class Kilit:
    def __init__(self, yol, bas, boy):
        self.yol, self.bas, self.boy = yol, bas, boy
        with open(yol, "rb") as f:
            f.seek(bas)
            s = f.read(512)
            k = s.find(bytes.fromhex("3bd66749292ed84a8399f6a339e3d001"))
            if s[3:11] not in (b"-FVE-FS-", b"MSWIN4.1") or k < 0:
                raise ValueError("başlık")
            self.ust = [x for x in struct.unpack_from("<3Q", s, k + 16) if 0 < x < boy]
            self.sektor = struct.unpack_from("<H", s, 11)[0] or 512
            self.meta = None
            for x in self.ust:
                f.seek(bas + x)
                v = f.read(65536)
                if v[:8] == b"-FVE-FS-":
                    self.meta = v
                    break
        if not self.meta:
            raise ValueError("anahtar bilgisi bozulmuş")
        v = self.meta
        self.acik_boy, self.bas_sektor, self.bas_yer = struct.unpack_from("<Q", v, 16)[0], struct.unpack_from("<I", v, 28)[0], struct.unpack_from("<Q", v, 56)[0]
        n, _, h = struct.unpack_from("<3I", v, 64)
        self.yontem = struct.unpack_from("<I", v, 64 + 36)[0] & 0xFFFF
        self.vmk, self.fvek, self.etiket = [], None, ""
        for tur, deger, d in _ogeler(v[64 + h:64 + n]):
            if tur == 2 and deger == 8:
                self.vmk.append((struct.unpack_from("<H", d, 26)[0], list(_ogeler(d[28:]))))
            elif tur == 3 and deger == 5:
                self.fvek = d
            elif tur == 7:
                self.etiket = d.decode("utf-16-le", "replace").strip("\0")
        self.turler = {t for t, _ in self.vmk}
        self.k = None

    def tuz(self, tur):
        for t, o in self.vmk:
            if t == tur:
                for _, deger, d in o:
                    if deger == 3:
                        return d[4:20]

    @staticmethod
    def _ac(k, d):
        y = _ccm(k, d[:12], d[12:28], d[28:])
        return y and y[12:]

    def _vmk_ac(self, tur, k):
        for t, o in self.vmk:
            for _, deger, d in o if t == tur else ():
                y = self._ac(k, d) if deger == 5 else None
                if y:
                    f = self._ac(y[:32], self.fvek)
                    if f:
                        self.k = f
                        return True
        return False

    def acik_anahtar(self):
        """Koruma askıya alınmışsa (suspend) anahtar diskte açık durur"""
        for t, o in self.vmk:
            k = next((d[4:] for _, deger, d in o if deger == 1), None) if t == 0 else None
            if k and self._vmk_ac(0, k[:32]):
                return True
        return False

    def dene(self, parolalar, kurtarma=(), vakit=lambda: True):
        """Doğru parolayı döndürür. Denemeler yavaştır, işlemci çekirdekleri paylaşır"""
        is_ = [(0x0800, p, kurtarma_ozeti(p)) for p in kurtarma if 0x0800 in self.turler] + [(0x2000, p, parola_ozeti(p)) for p in parolalar if 0x2000 in self.turler]
        is_ = [x for x in is_ if x[2] and self.tuz(x[0])]
        if not is_:
            return None, 0
        from concurrent.futures import ProcessPoolExecutor
        n = max(1, min(4, (os.cpu_count() or 2) - 1))
        say = 0
        with ProcessPoolExecutor(n) as h:
            for b in range(0, len(is_), n):
                if not vakit():
                    break
                parca = is_[b:b + n]
                for (tur, p, _), y in zip(parca, h.map(_is, [(o, self.tuz(t)) for t, _, o in parca])):
                    say += 1
                    if self._vmk_ac(tur, y):
                        return p, say
        return None, say

    # ------------------------------------------------------------ çözme
    def _sektorler(self, v, bas):
        """bas: bölüm içindeki bayt konumu. v'nin boyu sektörün katı"""
        s, n = self.sektor, len(v) // self.sektor
        k = self.k
        if self.yontem in (0x8004, 0x8005):
            u = YONTEM[self.yontem][1]
            k1, k2 = k[:u], k[u:2 * u]
            no = np.arange(bas // s, bas // s + n, dtype="<u8")
            t = np.zeros((n, 2), "<u8")
            t[:, 0] = no
            t = np.frombuffer(_ecb(k2, t.tobytes(), False), "<u8").reshape(n, 2).copy()
            T = np.empty((n, s // 16, 2), "<u8")
            for j in range(s // 16):
                T[:, j] = t
                elde = t[:, 1] >> np.uint64(63)
                t[:, 1] = t[:, 1] << np.uint64(1) | t[:, 0] >> np.uint64(63)
                t[:, 0] = t[:, 0] << np.uint64(1) ^ elde * np.uint64(0x87)
            c = np.frombuffer(v, "<u8").reshape(n, s // 16, 2)
            return (np.frombuffer(_ecb(k1, (c ^ T).tobytes(), True), "<u8").reshape(c.shape) ^ T).tobytes()
        u = YONTEM[self.yontem][1]
        k1 = k[:u]
        iv = np.zeros((n, 2), "<u8")
        iv[:, 0] = np.arange(n, dtype="<u8") * np.uint64(s) + np.uint64(bas)
        ivs = np.frombuffer(_ecb(k1, iv.tobytes(), False), np.uint8).reshape(n, 16)
        c = np.frombuffer(v, np.uint8).reshape(n, s)
        y = np.frombuffer(_ecb(k1, v, True), np.uint8).reshape(n, s) ^ np.concatenate([ivs, c[:, :-16]], 1)
        if self.yontem in (0x8000, 0x8001):
            y = self._yayici(y, iv, k[32:32 + u] if u == 32 or len(k) >= 48 else k[u:2 * u])
        return y.tobytes()

    def _yayici(self, y, iv, k2):
        """Windows 7'nin Elephant yayıcısı (diffuser)"""
        w = np.frombuffer(y.tobytes(), "<u4").reshape(len(y), -1).copy()
        N = w.shape[1]
        rol = lambda a, r: a if not r else a << np.uint32(r) | a >> np.uint32(32 - r)
        for _ in range(3):                              # B yayıcısı
            for i in range(N):
                w[:, i] += w[:, (i + 2) % N] ^ rol(w[:, (i + 5) % N], (0, 10, 0, 25)[i % 4])
        for _ in range(5):                              # A yayıcısı
            for i in range(N):
                w[:, i] += w[:, (i - 2) % N] ^ rol(w[:, (i - 5) % N], (9, 0, 13, 0)[i % 4])
        iv2 = np.frombuffer(iv.tobytes(), np.uint8).reshape(-1, 16).copy()
        iv2[:, 15] = 0x80
        sk = np.concatenate([np.frombuffer(_ecb(k2, iv.tobytes(), False), np.uint8).reshape(-1, 16), np.frombuffer(_ecb(k2, iv2.tobytes(), False), np.uint8).reshape(-1, 16)], 1)
        b = np.frombuffer(w.tobytes(), np.uint8).reshape(len(y), -1)
        return b ^ np.tile(sk, (1, b.shape[1] // 32))

    def _coz(self, v, bas):
        """Hiç yazılmamış (sıfır dolu) sektörleri olduğu gibi bırakır"""
        if v.count(0) == len(v):
            return v
        a = np.frombuffer(v, np.uint8).reshape(-1, self.sektor).any(1)
        w = np.frombuffer(self._sektorler(v, bas), np.uint8).reshape(-1, self.sektor).copy()
        w[~a] = 0
        return w.tobytes()

    def yaz(self, hedef, vakit=lambda: True):
        """Çözülmüş bölümü dosyaya yaz (boş yerler yer kaplamaz)"""
        s, D = self.sektor, 1 << 22
        with open(self.yol, "rb") as f, open(hedef, "wb") as h:
            for k in range(0, self.boy // s * s, D):
                if not vakit():
                    return False
                n = self.bas_sektor * s                 # bölümün ilk sektörleri başka yere taşınmış
                yer = self.bas_yer + k if k < n else k
                boy = min(D, self.boy // s * s - k, n - k if k < n else D)
                f.seek(self.bas + yer)
                v = f.read(boy)
                v = v[:len(v) // s * s]
                if k < n < k + D:
                    f.seek(self.bas + n)
                    w = f.read(min(D - boy, self.boy // s * s - n))
                    v = self._sektorler(v, yer) + self._coz(w[:len(w) // s * s], n)
                else:
                    v = self._coz(v, yer)
                if v.count(0) == len(v):
                    continue
                h.seek(k)
                h.write(v)
            h.truncate(self.boy // s * s)
            for x in self.ust:                          # anahtar bilgisinin durduğu yerler dosya değildir
                h.seek(x)
                h.write(b"\0" * 65536)
        with open(hedef, "rb") as h:
            return h.read(512)[510:512] == b"\x55\xaa"
