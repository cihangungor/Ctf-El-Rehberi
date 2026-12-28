"""Bulunan flag asıl dosyanın neresinde? Dosya adı, satır numarası ve parçalıysa her parçanın yeri."""
import bisect
import time

from .bicim import metin_mi


class Yer(str):
    """Dosya adı. Yanında asıl şifreli yazıyı ve parçaların nereden geldiğini de taşır."""
    kok = b""                   # dosyadaki ilk (en dıştaki) şifreli yazı
    harita = None               # çağrılınca [(dosya, satır, parça), ...] verir

    def ile(self, kok=None, harita=None):
        y = Yer(self)
        y.kok, y.harita = kok if kok is not None else self.kok, harita or self.harita
        return y


def satir_bul(v, konum):
    """Yazı dosyasında satır numarası, ikili dosyada bayt adresi."""
    if v[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in v[:200] and (v[1:400:2].count(0) > 80 or v[0:400:2].count(0) > 80):
        return v.count(b"\n", 0, konum) + 1             # UTF-16 yazı dosyası
    if b"\0" in v[:8192] or not metin_mi(v):
        return f"bayt {konum} (0x{konum:x})"
    return v.count(b"\n", 0, konum) + 1


def _parca_yerleri(parcalar, a, b):
    """Birleştirilmiş yazının a-b arası hangi parçalardan geliyor?"""
    c, konum = [], 0
    for dosya, satir, p in parcalar:
        x, y = max(a, konum), min(b, konum + len(p))
        if x < y:
            s = satir + p.count(b"\n", 0, x - konum) if isinstance(satir, int) else satir
            c.append((dosya, s, p[x - konum:y - konum]))
        konum += len(p)
    return c


def _dizeler(b):
    """Asıl dosyada aranacak yazılar, en güveniliri önce."""
    f = b.flag.encode()
    kok = getattr(b.dosya, "kok", b"")
    for t in (kok, b.girdi, f):
        t = t.strip() if t else b""
        if len(t) >= 4:
            yield t
            yield t[::-1]
    yield f.decode("utf-8", "replace")[::-1].encode()
    for kod in ("utf-16-le", "utf-16-be"):
        yield b.flag.encode(kod)


def _acgozlu(t, v, en_az=3):
    """Koda bölünmüş yazılar: t'yi dosyada aynen geçen uzun parçalara ayırır."""
    c, i, son = [], 0, 0
    while i < len(t):
        a, z = 0, len(t) - i
        while a < z:                                    # dosyada geçen en uzun başlangıç
            o = (a + z + 1) // 2
            if v.find(t[i:i + o]) >= 0:
                a = o
            else:
                z = o - 1
        if a < en_az and a < len(t) - i or not a or len(c) > 60:
            return None
        k = v.find(t[i:i + a], son)
        k = k if k >= 0 else v.find(t[i:i + a])
        c.append((k, t[i:i + a]))
        son, i = k + a, i + a
    return c


def daralt(v, bas, son, dene, sure=8):
    """Flag'i hâlâ veren en dar satır aralığı. Dosyayı ikiye böle böle dener."""
    s, bitis = v.split(b"\n"), time.time() + sure
    if not dene(b"\n".join(s[bas - 1:son])):
        return bas, son
    a, z = bas, son                                     # en küçük son satır
    while a < z and time.time() < bitis:
        o = (a + z) // 2
        if dene(b"\n".join(s[bas - 1:o])):
            z = o
        else:
            a = o + 1
    son = z
    a, z = bas, son                                     # en büyük ilk satır
    while a < z and time.time() < bitis:
        o = (a + z + 1) // 2
        if dene(b"\n".join(s[o - 1:son])):
            a = o
        else:
            z = o - 1
    return a, son


def konumla(b, veri, dene=None):
    """Bulgunun satırını, parçalarını ve dosyadaki şifreli halini doldurur."""
    if b.konumlu:
        return
    b.konumlu = True
    harita = getattr(b.dosya, "harita", None)
    if harita:
        p = [x if len(x) == 3 else (b.dosya, *x) for x in harita()]
        c, tam = b"".join(x[2] for x in p), False
        for t in _dizeler(b):
            k = c.find(t)
            if k >= 0:
                son = k + len(t)
                if len(t) >= 120:                       # yazı kısaltılmıştı, devamını da al
                    while son < len(c) and c[son:son + 1] not in (b" ", b"\n", b'"', b"'", b","):
                        son += 1
                tam = len(t) < 120
                p = _parca_yerleri(p, k, son)
                b.sifreli = c[k:son]
                break
        p = [x for x in p if x[2].strip()]
        dosyalar = list(dict.fromkeys(str(x[0]) for x in p))
        b.parcalar = p
        if len(dosyalar) > 1:
            b.satir, b.yer_adi = None, f"{len(dosyalar)} dosyaya bölünmüş"
        elif p:
            s = [x[1] for x in p if isinstance(x[1], int)]
            b.yer_adi = dosyalar[0]
            b.satir = (min(s), max(s)) if s else b.satir
            v = veri(b.yer_adi)
            if s and not tam and min(s) < max(s) and dene and v and len(v) <= 300_000:
                b.satir = x, y = daralt(v, min(s), max(s), dene)
                b.parcalar = [z for z in p if not isinstance(z[1], int) or x <= z[1] <= y]
        return
    if isinstance(b.satir, int) or b.satir == "dosyanın adı":
        b.sifreli = getattr(b.dosya, "kok", b"") or b.girdi
        return
    v = veri(b.dosya)
    if v is None:
        return
    kayitli = isinstance(b.satir, str) and b.satir.startswith("bayt")
    for t in _dizeler(b):
        k = v.find(t)
        if k >= 0:
            s, e = satir_bul(v, k), satir_bul(v, k + len(t) - 1)
            b.sifreli = t if b"\0" not in t else b.girdi
            b.satir = (s, e) if isinstance(s, int) and isinstance(e, int) else s
            return
    if kayitli:
        return
    if len(v) <= 5_000_000:
        for t in _dizeler(b):
            p = _acgozlu(t, v)
            if p and 2 <= len(p) <= 60 and len(t) / len(p) >= 3:
                yerler = _satirlari(v, [k for k, _ in p])
                b.parcalar = [(str(b.dosya), s, x) for s, (_, x) in zip(yerler, p)]
                s = [s for s in yerler if isinstance(s, int)]
                b.satir = (min(s), max(s)) if s else yerler[0]
                return
    n = v.rstrip(b"\r\n").count(b"\n") + 1
    if n > 1 and dene and len(v) <= 300_000 and metin_mi(v):
        a, z = daralt(v, 1, n, dene)
        if (a, z) != (1, n):
            b.satir, b.sifreli = (a, z), b"\n".join(v.split(b"\n")[a - 1:z])[:120]
            return
    b.satir = "dosyanın tamamı" if n == 1 or not metin_mi(v) else f"dosyanın tamamı (1-{n}. satırlar)"


def _satirlari(v, konumlar):
    if not isinstance(satir_bul(v, 0), int):
        return [satir_bul(v, k) for k in konumlar]
    sonlar = [i for i, h in enumerate(v) if h == 10] if len(v) < 5_000_000 else []
    return [bisect.bisect_left(sonlar, k) + 1 for k in konumlar]


def parca_satiri(dosya, satir, kok, veri):
    """Çözülmüş bir parçanın dosyadaki satırı."""
    if satir is None and kok:
        v = veri(dosya)
        k = v.find(kok) if v else -1
        if k >= 0:
            return satir_bul(v, k)
    return satir
