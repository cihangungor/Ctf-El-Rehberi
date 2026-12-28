"""FTK Imager'ın parolalı imajları (ADCRYPT: .ad1, .E01, .001): parola denenir, tutarsa imaj çözülür."""
import hashlib
import hmac
import os
import re
import struct
import subprocess

import numpy as np

from .imaj import ImajHatasi

DILIM = 1 << 24
OZET = {1: "sha256", 2: "sha512"}


def sifreli_mi(yol):
    try:
        with open(yol, "rb") as f:
            return f.read(8) == b"ADCRYPT\0"
    except OSError:
        return False


def parcalar(yol):
    """İlk parça → bütün parçalar (.ad1 .ad2, .E01 .E02 ... .EAA, .001 .002)"""
    kok, son = os.path.splitext(yol)
    if re.fullmatch(r"\.[aA][dD]1", son):
        ad = lambda n: f"{kok}{son[:3]}{n}"
    elif re.fullmatch(r"\.[A-Za-z]01", son):
        def ad(n):
            if n < 100:
                return f"{kok}{son[:2]}{n:02d}"
            k, a = n - 100, "a" if son[1].islower() else "A"
            return f"{kok}.{chr(ord(son[1]) + k // 676)}{chr(ord(a) + k // 26 % 26)}{chr(ord(a) + k % 26)}"
    elif re.fullmatch(r"\.00[01]", son):
        ilk = int(son[1:])
        ad = lambda n: f"{kok}.{ilk + n - 1:03d}"
    else:
        return [yol]
    c, n = [yol], 2
    while os.path.exists(ad(n)):
        c.append(ad(n))
        n += 1
    return c


class Kilit:
    def __init__(self, yol):
        with open(yol, "rb") as f:
            b = f.read(4096)
        self.yol = yol
        surum, self.bas, alg, oz, self.tur, tuz, an, im = struct.unpack("<II8xIIIIII", b[8:48])
        self.oz = OZET.get(oz)
        if surum != 1 or not self.oz or alg not in (1, 2, 3) or an not in (16, 24, 32) or 48 + tuz + an + im > len(b) or not 0 < self.tur < 10_000_000:
            raise ImajHatasi("FTK Imager ile şifrelenmiş ama başlığı tanınmadı")
        self.sertifika = tuz > 64                       # parola yerine sertifika kullanılmış
        self.tuz, self.anahtar, self.imza = b[48:48 + tuz], b[48 + tuz:48 + tuz + an], b[48 + tuz + an:48 + tuz + an + im]

    def dene(self, parola):
        k = hashlib.pbkdf2_hmac("sha1", hashlib.new(self.oz, parola.encode()).digest(), self.tuz, self.tur, len(self.anahtar))
        return hmac.compare_digest(hmac.new(k, self.anahtar, self.oz).digest(), self.imza) and _ctr(k, self.anahtar, 0, 0)

    def coz(self, anahtar, klasor):
        """Bütün parçaları çözüp klasöre yazar, ilk parçanın yolunu verir"""
        os.makedirs(klasor, exist_ok=True)
        for n, y in enumerate(parcalar(self.yol)):
            with open(y, "rb") as f, open(os.path.join(klasor, os.path.basename(y)), "wb") as h:
                f.seek(self.bas if n == 0 else 0)
                k = 0
                while v := f.read(DILIM):
                    h.write(_ctr(anahtar, v, n, k))
                    k += len(v) // 16
        return os.path.join(klasor, os.path.basename(self.yol))


def _ctr(anahtar, v, parca, blok):
    """AES-CTR; sayaç küçük uçlu: alt 64 bit blok no, üst 64 bit parça no"""
    n = (len(v) + 15) // 16
    s = np.empty((n, 2), "<u8")
    s[:, 0] = np.arange(blok, blok + n, dtype="<u8")
    s[:, 1] = parca
    try:
        o = subprocess.run(["openssl", "enc", f"-aes-{len(anahtar) * 8}-ecb", "-nopad", "-K", anahtar.hex()], input=s.tobytes(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
    except FileNotFoundError:
        o = b""
    if len(o) != n * 16:
        raise ImajHatasi("parolası bulundu ama çözmek için openssl gerekli: sudo apt install -y openssl")
    return (np.frombuffer(v, np.uint8) ^ np.frombuffer(o, np.uint8)[:len(v)]).tobytes()
