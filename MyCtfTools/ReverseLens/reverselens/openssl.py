"""OpenSSL (libcrypto) fonksiyonlarının karşılığı: özetler, AES ve EVP."""
import hashlib

from . import sifre
from .kitaplik import F, f

TUR = {"md5": "MD5", "sha1": "SHA1", "sha224": "SHA224", "sha256": "SHA256", "sha384": "SHA384", "sha512": "SHA512"}


def _tek(oz):
    def g(t):
        y = hashlib.new(oz, t.bellek(t.arg(0), min(t.arg(1), 1 << 24))).digest()
        a = t.arg(2) or t.ayir(64)
        t.koy(a, y)
        return a
    return g


def _ilk(oz):
    def g(t):
        t.kutu.setdefault("ozet", {})[t.arg(0)] = hashlib.new(oz)
        return 1
    return g


def _ekle(t):
    h = t.kutu.get("ozet", {}).get(t.arg(0))
    if h is not None:
        h.update(t.bellek(t.arg(1), min(t.arg(2), 1 << 24)))
    return 1


def _son(t):
    h = t.kutu.get("ozet", {}).get(t.arg(1))
    if h is not None:
        t.koy(t.arg(0), h.digest())
    return 1


for _a, _b in TUR.items():
    F[_b] = _tek(_a)
    F[_b + "_Init"], F[_b + "_Update"], F[_b + "_Final"] = _ilk(_a), _ekle, _son


# ---- EVP özet
def _kimlik(ad):
    def g(t):
        k = t.kutu.setdefault("evp", {})
        if ad not in k:
            k[ad] = t.ayir(16)
            k[k[ad]] = ad
        return k[ad]
    return g


for _a in TUR:
    F["EVP_" + _a] = _kimlik(_a)
F["EVP_MD_CTX_new"] = F["EVP_MD_CTX_create"] = F["EVP_CIPHER_CTX_new"] = lambda t: t.ayir(256)
F["EVP_MD_CTX_free"] = F["EVP_MD_CTX_destroy"] = F["EVP_CIPHER_CTX_free"] = F["EVP_MD_CTX_init"] = F["EVP_CIPHER_CTX_init"] = F["OpenSSL_add_all_algorithms"] = F["OPENSSL_init_crypto"] = F["ERR_load_crypto_strings"] = lambda t: 1


@f("EVP_DigestInit_ex", "EVP_DigestInit", "EVP_DigestInit_ex2")
def _(t):
    ad = t.kutu.get("evp", {}).get(t.arg(1))
    if ad:
        t.kutu.setdefault("ozet", {})[t.arg(0)] = hashlib.new(ad)
    return 1


F["EVP_DigestUpdate"] = _ekle


@f("EVP_DigestFinal_ex", "EVP_DigestFinal")
def _(t):
    h = t.kutu.get("ozet", {}).get(t.arg(0))
    if h is not None:
        t.koy(t.arg(1), h.digest())
        if t.arg(2):
            t.koy_say(t.arg(2), h.digest_size, 4)
    return 1


@f("EVP_Digest")
def _(t):
    ad = t.kutu.get("evp", {}).get(t.arg(4), "sha256")
    y = hashlib.new(ad, t.bellek(t.arg(0), min(t.arg(1), 1 << 24))).digest()
    t.koy(t.arg(2), y)
    if t.arg(3):
        t.koy_say(t.arg(3), len(y), 4)
    return 1


# ---- AES ve EVP şifre
for _b in (128, 192, 256):
    for _a in ("ecb", "cbc", "ctr", "cfb128", "cfb8", "ofb"):
        F[f"EVP_aes_{_b}_{_a}"] = _kimlik(f"aes-{_b}-{_a}")


@f("AES_set_encrypt_key", "AES_set_decrypt_key", "private_AES_set_encrypt_key", "private_AES_set_decrypt_key")
def _(t):
    t.kutu.setdefault("aes", {})[t.arg(2)] = t.bellek(t.arg(0), (t.arg(1) & 0xFFFF) // 8)
    return 0


def _aes(t, k, kip, iv, v, coz, dolgu=False):
    y = sifre.blok("AES", kip, k, iv, v, coz, dolgu, 128)
    if coz:
        t.s.uretilen.setdefault(y, 0)
    return y


def _tek_aes(coz):
    def g(t):
        k = t.kutu.get("aes", {}).get(t.arg(2))
        if k:
            t.koy(t.arg(1), _aes(t, k, "ECB", None, t.bellek(t.arg(0), 16), coz))
        return 1
    return g


F["AES_encrypt"], F["AES_decrypt"] = _tek_aes(False), _tek_aes(True)


@f("AES_cbc_encrypt")
def _(t):
    k = t.kutu.get("aes", {}).get(t.arg(3))
    n = t.arg(2) + 15 & ~15
    if k and 0 < n < 1 << 20:
        v = t.bellek(t.arg(0), t.arg(2)).ljust(n, b"\0")
        t.koy(t.arg(1), _aes(t, k, "CBC", t.bellek(t.arg(4), 16), v, not t.arg(5) & 1))
    return 1


def _evp_ilk(t, i):
    c = t.kutu.setdefault("sifre", {}).setdefault(t.arg(0), {"v": b"", "cikan": 0, "dolgu": True})
    ad = t.kutu.get("evp", {}).get(t.arg(1))
    if ad and ad.startswith("aes"):
        c.update(ad=ad, v=b"", cikan=0)
    bit = int(c.get("ad", "aes-256-cbc").split("-")[1])
    if t.arg(i):
        c["k"] = t.bellek(t.arg(i), bit // 8)
    if t.arg(i + 1):
        c["iv"] = t.bellek(t.arg(i + 1), 16)
    return 1


F["EVP_DecryptInit_ex"] = F["EVP_EncryptInit_ex"] = lambda t: _evp_ilk(t, 3)
F["EVP_DecryptInit"] = F["EVP_EncryptInit"] = lambda t: _evp_ilk(t, 2)


@f("EVP_CIPHER_CTX_set_padding")
def _(t):
    t.kutu.setdefault("sifre", {}).setdefault(t.arg(0), {"v": b"", "cikan": 0})["dolgu"] = bool(t.arg(1))
    return 1


def _guncelle(coz, son):
    def g(t):
        c = t.kutu.get("sifre", {}).get(t.arg(0))
        if not c or "k" not in c:
            return 0
        if not son:
            c["v"] += t.bellek(t.arg(3), min(t.arg(4) & 0xFFFFFFFF, 1 << 20))
        kip = {"ecb": "ECB", "cbc": "CBC", "ctr": "CTR", "cfb128": "CFB", "cfb8": "CFB", "ofb": "OFB"}[c["ad"].split("-")[2]]
        blokla = kip in ("ECB", "CBC")
        v = c["v"]
        try:
            if blokla and not son:
                n = (len(v) - (1 if coz and c.get("dolgu") else 0)) // 16 * 16
                y = _aes(t, c["k"], kip, c.get("iv"), v[:max(n, 0)], coz) if n > 0 else b""
            else:
                y = _aes(t, c["k"], kip, c.get("iv"), v, coz, blokla and c.get("dolgu"))
        except ValueError:
            return 0
        t.koy(t.arg(1), y[c["cikan"]:])
        t.koy_say(t.arg(2), len(y) - c["cikan"], 4)
        c["cikan"] = len(y)
        return 1
    return g


F["EVP_DecryptUpdate"], F["EVP_EncryptUpdate"] = _guncelle(True, False), _guncelle(False, False)
F["EVP_DecryptFinal_ex"] = F["EVP_DecryptFinal"] = _guncelle(True, True)
F["EVP_EncryptFinal_ex"] = F["EVP_EncryptFinal"] = _guncelle(False, True)
