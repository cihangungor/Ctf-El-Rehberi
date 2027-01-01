"""bincrypter ile şifrelenmiş kabuk betiği: dosya çalıştırılmadan, betiğin kendi değişkenleriyle çözülür.

İlk satırlarda gizli bir açıcı betik, üçüncü satırdan sonra AES-256-CBC ile şifrelenmiş gzip vardır. Parola ya betiğin içindedir (P),
ya sorulur, ya da yalnızca belli bir bilgisayarda açılsın diye makine kimliğiyle (BCV, BCL) kilitlenmiştir.
"""
import base64
import gzip
import hashlib
import io
import os
import re
import time

try:
    from Crypto.Cipher import AES
except ImportError:
    try:
        from Cryptodome.Cipher import AES
    except ImportError:
        AES = None

SINAMA = b"TEST-VALUE-VERIFY"


def _cbc(k, iv, v):
    if AES is not None:
        return AES.new(k, AES.MODE_CBC, iv).decrypt(v)
    from flaglens.aes import Aes                        # kitaplık kurulu değil: yavaş ama çalışır
    a, c = Aes(k), b""
    for j in range(0, len(v), 16):
        c += bytes(x ^ y for x, y in zip(a.coz(v[j:j + 16]), iv))
        iv = v[j:j + 16]
    return c


def _aes(v, parola):
    """openssl enc -d -aes-256-cbc -md sha256 -nosalt -k parola"""
    d = b""
    while len(d) < 48:
        d += hashlib.sha256(d[-32:] + parola).digest()
    if not v or len(v) % 16:
        return b""
    y = _cbc(d[:32], d[32:48], v)
    return y[:-y[-1]] if 1 <= y[-1] <= 16 and y.endswith(bytes([y[-1]]) * y[-1]) else b""


def _kimlik(bcv, sozcuk, belge, sure):
    """(makine kimliği, kullanıcı numarası): betiğin içindeki sınama yazısıyla doğrulanır"""

    def uyar(s, u):
        p = b"B-" + s + b"-" + u
        d = hashlib.sha256(p).digest()
        iv = hashlib.sha256(d + p).digest()[:16]
        return _cbc(d, iv, bcv[:16]) == SINAMA[:16]
    for s in sozcuk:
        for u in (b"0", b"1000", b"1001", b"501", b"33", b"65534", b"1337"):
            if uyar(s, u):
                return s, u
    son = time.time() + sure                            # kullanıcı numarası da bilinmiyor: önce tırnak içindeki kelimeler
    once = [x for v in belge for x in re.findall(rb"['\"`]([^\s'\"`]{2,64})['\"`]", v)]
    for s in list(dict.fromkeys(once + sozcuk)):
        for u in range(2, 70000):
            if uyar(s, b"%d" % u):
                return s, b"%d" % u
        if time.time() > son:
            break
    return None


def _acici(v):
    """Gizlenmiş açıcı betik: yazdırılamayan baytlar atılınca Base64 kalır"""
    k = v.find(b"';eval", 0, 20000)
    if not v.startswith(b"#!") or k < 0:
        return None
    a = bytes(c for c in v[k:k + 60000] if 32 <= c < 127 or c == 10)
    for x in re.findall(rb"[A-Za-z0-9+/=]{400,}", a):
        try:
            d = base64.b64decode(x + b"=" * (-len(x) % 4))
        except ValueError:
            continue
        if b"openssl enc -d" in d and b"_bc_dec" in d:
            return d
    return None


def coz(m, i):
    """Dosya bincrypter çıktısıysa True"""
    a = _acici(i.v)
    if a is None:
        return False
    al = lambda ad: (lambda g: g.group(1).strip(b"'\"") if g else b"")(re.search(rb"(?m)^" + ad + rb"=(\S*)$", a))
    b64 = lambda x: base64.b64decode(x + b"=" * (-len(x) % 4)) if x else b""
    P, S, C, BCV = al(b"P"), al(b"S"), al(b"C"), al(b"BCV")
    m.durum(f"{i.kisa()}: bincrypter ile şifrelenmiş kabuk betiği")
    m.r.ekle("PROGRAM", f"{i.kisa()}: bincrypter ile şifrelenmiş kabuk betiği" + (", yalnızca belli bir bilgisayarda açılıyor (makine kimliğine kilitli)" if BCV else ""))
    m.t.cikti(i.guvenli() + "_acici.txt", a.decode("latin-1"))
    p = i.v.split(b"\n", 2)
    g = p[2][1:] if len(p) > 2 else b""
    for x, y in ((b"B3", b"\n"), (b"B1", b"\0"), (b"B2", b"B")):
        g = g.replace(x, y)
    g = g[:len(g) // 16 * 16]
    sozcuk = list(dict.fromkeys([s.encode() for s in list(m.t.sozcukler)[:3000]] + [s for y, v in m.dosyalar if len(v) < 200_000 and v is not i.v for s in re.findall(rb"[^\s'\"`.,;:()]{2,64}", v)[:3000]]))
    nasil, adaylar = "", []
    if P and not BCV:
        adaylar, nasil = [(b64(P), "parola betiğin içinde yazıyor")], ""
    elif P:
        x = _kimlik(b64(BCV), sozcuk, [v for y, v in m.dosyalar if v is not i.v and len(v) < 200_000], min(60, m.kalan() / 2))
        if x:
            s, u = x
            adaylar.append((_aes(b64(P), s + b"-" + u).rstrip(b"\n"), f"makine kimliği {s.decode('latin-1')}, kullanıcı numarası {u.decode()}"))
        nasil = "Makine kimliği (/etc/machine-id) bulunamadı. Soruda geçen kimliği soru.txt dosyasına yaz, betiğin yanına koy, klasörü araca ver"
    else:
        adaylar = [(s, f"parola {s.decode('latin-1')}") for s in sozcuk]
        nasil = "Betik parola istiyor. Sorudaki ipucu kelimeleri soru.txt dosyasına yaz, betiğin yanına koy, klasörü araca ver"
    for par, ne in adaylar:
        r = 0
        if C:
            x = _aes(b64(C), b"C-" + S + b"-" + par)
            k = re.search(rb"\bR=(\d+)", x)
            r = int(k.group(1)) if k else 0
            if not x:
                continue
        y = _aes(g, S + b"-" + par)[r:]
        k = y.find(b"\x1f\x8b") if y[:2] != b"\x1f\x8b" else 0
        try:
            d = gzip.GzipFile(fileobj=io.BytesIO(y[max(k, 0):])).read(200_000_000) if y else b""
        except (OSError, EOFError, ValueError):
            continue
        if d:
            m.dosya(d, i, f"bincrypter şifresini çöz ({ne})", ad=os.path.basename(i.ad or i.yer).split(".")[0] + "_cozulmus" + (".sh" if d[:2] == b"#!" else ".bin"))
            return True
    m.not_al(f"{i.kisa()}: bincrypter ile şifrelenmiş. {nasil or 'Çözülemedi, dosya bozuk olabilir'}.")
    return True
