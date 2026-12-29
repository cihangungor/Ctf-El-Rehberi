"""Programda duran yazıları yine programın fonksiyonlarına ver; parçalı anahtarlarla sabit şifreli yazıları çöz."""
import base64
import binascii
import re
import time

from . import sifre

HAZIR = re.compile(r"(?i)^(?:https?://|android|androidx|com/|java|kotlin|utf-?8|aes|des|rc4|rsa|sha|md5|[/.:;,\s%-]*$|abc_|[a-z]+/[a-z]+$)")


def _yazilar(c):
    """Uygulamanın kendi kodundaki ve kaynaklarındaki yazılar, ürettiği yazılar"""
    y = []
    oz = getattr(c.t, "oz", None)
    for f in c.st.kullanici():
        if not oz or oz(c.t.Y[f.adres >> 20][0].ad):
            y += [x[2] for x in f.yazi if isinstance(x[2], str)]
    y += [x.decode("utf-8", "replace") for x in c.cikti0.split(b"\n")] + [x.decode("utf-8", "replace") for x in c.ilk.uretilen]
    y += [x.decode("utf-8", "replace") for _, x in getattr(c, "parcalar", ())]
    k = getattr(getattr(c.t, "apk", None), "res", None)
    if k:
        from .java import OLAGAN_A
        for tur, ad, d in list(k.k.values()):
            if tur == "string" and not OLAGAN_A.match(ad) and not re.match(r"abc_|mtrl_|m3c?_|material|common_google|exo_|call_|bottom_|character_|clear_|error_|exposed_|fab_|icon_|item_|nav|password_toggle|path_|search|side_|status_|androidx", ad):
                y += [x for x in d.values() if isinstance(x, str)]
    return list(dict.fromkeys(x.strip() for x in y if 3 <= len(x.strip()) <= 200))


def yazi_ver(c):
    """Uygulamada duran bir yazı başka bir fonksiyonun beklediği parola olabilir"""
    y = [x for x in _yazilar(c) if not HAZIR.match(x) and not any(z.decode() in x for z in ISARET)]
    y.sort(key=lambda x: (" " in x, len(x) > 60))
    fonk = c.t.yazi_isteyen()
    son = min(c.son, time.time() + (12 if not c.uzun else 120))
    for n, ad in fonk[:40 if not c.uzun else 400]:
        t, hic = time.time(), 0
        ilk = c.kos((), [], basla=n << 20, basla_arg=("Qw7zKx1Jd4pVn2",), sure=1.0, sinir=200_000)
        gor = set(ilk.uretilen) | {bytes(ilk.cikti)}
        for x in y[:150 if not c.uzun else 2000]:
            if time.time() > son or c.bulunan and not c.uzun:
                return
            if time.time() - t > (2.5 if not c.uzun else 20):
                break
            s = c.kos((), [], basla=n << 20, basla_arg=(x,), sure=1.0, sinir=200_000)
            c.bak(s, f"{ad} fonksiyonuna uygulamadaki '{x[:60]}' yazısını ver", [x.encode()])
            hic += not (set(s.uretilen) | {bytes(s.cikti)}) - gor
            if hic > 25:                                # girdiye hiç bakmıyor
                break


def yazi_degistir(c):
    """Uygulama native fonksiyona 'fakekey' gibi sahte bir yazı veriyorsa: yerine uygulamadaki başka yazıları koyup baştan yürüt"""
    iz = {n: [x for x in z if not any(q.decode() in x for q in ISARET)] for n, z in getattr(c.t, "arg_iz", {}).items()}
    y = [x for x in _yazilar(c) if not HAZIR.match(x)]
    y.sort(key=lambda x: (" " in x, len(x) > 60))
    son = min(c.son, time.time() + (15 if not c.uzun else 150))
    try:
        for n, z in iz.items():
            s, m = c.t.Y[n]
            for eski in z[:3]:
                for x in y[:60 if not c.uzun else 1000]:
                    if x == eski or time.time() > son:
                        continue
                    c.t.arg_yama = (n, eski, x)
                    r = c.kos()
                    c.bak(r, f"{s.ad.replace('/', '.')}.{m[1]} fonksiyonuna '{eski[:40]}' yerine uygulamadaki '{x[:60]}' yazısını ver, uygulamayı baştan yürüt", [x.encode()])
                    if c.bulunan and not c.uzun:
                        return
    finally:
        c.t.arg_yama = None


def _coz(x):
    """Yazı → olası bayt halleri"""
    c = []
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){8,}", x):
        c.append(("Hex", binascii.unhexlify(x)))
    if re.fullmatch(r"[A-Za-z0-9+/\-_]{11,}={0,2}", x):
        try:
            c.append(("Base64", base64.b64decode(x.replace("-", "+").replace("_", "/") + "==")))
        except (binascii.Error, ValueError):
            pass
    return c


def anahtar_ara(c):
    """AES kullanan ama anahtarı parçalanmış, saklanmış veya hiç kullanılmamış programlar"""
    if not re.search(rb"AES", b" ".join(x[2].encode("utf-8", "replace") for f in c.st.kullanici() for x in f.yazi if isinstance(x[2], str))):
        return
    y = _yazilar(c)
    sinif = {}                                          # sınıfın kısa sabit döndüren fonksiyonları: anahtarın parçaları
    for f in sorted(c.st.fonk.values(), key=lambda f: f.adres):
        k = f.ad.rsplit(".", 1)[0]
        if len(f.yazi) == 1 and f.adet <= 4 and isinstance(f.yazi[0][2], str) and 1 <= len(f.yazi[0][2]) <= 16:
            sinif.setdefault(k, []).append(f.yazi[0][2])
    parca = [("".join(p), f"{k} sınıfındaki {len(p)} fonksiyonun döndürdüğü parçaları birleştir") for k, p in sinif.items() if len(p) >= 2]
    anah = {}
    for x, nasil in parca + [(x, "") for x in y]:
        for ad, k in [("", x.encode("utf-8", "replace"))] + _coz(x):
            if len(k) in (16, 24, 32):
                anah.setdefault(k, nasil + (", " if nasil else "") + f"anahtar {x}" + (f" ({ad})" if ad else ""))
    sifreli = [(x, ad, v) for x in y for ad, v in _coz(x) if len(v) % 16 == 0 and len(v) >= 16]
    son = time.time() + (6 if not c.uzun else 60)
    for k, nasil in list(anah.items())[:300]:
        for x, ad, v in sifreli[:60]:
            for kip, iv, not_ in [("ECB", b"", ""), ("CBC", b"\0" * 16, "IV sıfır"), ("CBC", v[:16], "IV ilk 16 bayt")] + [("CBC", z, f"IV {z.decode('latin-1')}" if z.isascii() else f"IV {z.hex()}") for z in anah if len(z) == 16][:12]:
                if time.time() > son or v in (k, iv) and len(v) == 16:
                    break
                w = v[16:] if not_ == "IV ilk 16 bayt" else v
                try:
                    z = sifre.blok("AES", kip, k, iv, w, True, True) if w else b""
                except (ValueError, KeyError, IndexError):
                    continue
                if len(z) < 4 or not all(32 <= q < 127 or q >= 0xC3 or q in b"\n\r\t" for q in z):
                    continue
                n = f"{nasil}, bu anahtarla '{x[:60]}' yazısını çöz ({ad} → AES-{kip}{', ' + not_ if not_ else ''})"
                c.m.r.ekle("ÇÖZÜLEN ŞİFRELİ YAZILAR", f"{z.decode('utf-8', 'replace')}   ← {n}")
                c.m.metin(z, c.i, n)
                f = c.m.b.desen.search(z) or c.m.b.acik and c.m.b.acik.search(z)
                if f:
                    c.bulunan.add(z)
                    c.m.flag_bul(f.group(0), c.i, n, "çözülen yazıda", zorla=c.m.b.acik is not None and c.m.b.acik.fullmatch(f.group(0)) is not None)


from .cozum import ISARET  # noqa: E402
