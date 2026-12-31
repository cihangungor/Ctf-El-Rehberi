"""Program yazdığını şifreleyip gösteriyorsa ve yanında şifreli metin verildiyse: programa bütün karakterleri şifreletir, tablodan geri çözer."""
import os
import re
import time

HARF = bytes(range(32, 127))
UZANTI = (".txt", ".md", ".enc", ".log", ".crypt", ".encrypted", ".locked", ".out", ".dat", "")


def _ortak(l_):
    a, b = min(l_), max(l_)
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return n


def adaylar(m, i):
    """Programın yanında verilen kısa metinlerdeki şifreli olabilecek yazılar"""
    c = {}
    hepsi = list(m.dosyalar)                            # aynı ZIP'ten çıkanlar da
    hepsi += [(b[4] or b[0], b[2]) for b in m.t.belgeler.values() if b[3] and len(b[2]) <= 4000]
    hepsi += [(q[2].ad or q[2].yer, q[2].v) for q in m.kuyruk if len(q[2].v) <= 4000]
    for yol, v in hepsi:
        if v == i.v or not 5 <= len(v) <= 4000 or os.path.splitext(yol)[1].lower() not in UZANTI:
            continue
        for s in v.replace(b"\r", b"").split(b"\n"):
            for x in (s, s.split(b": ", 1)[-1].strip(), *(y for y in s.split() if len(y) >= 8)):
                if len(x) >= 5:
                    c.setdefault(x, yol)
                    if re.fullmatch(rb"(?:[0-9A-Fa-f]{2}){5,}", x):
                        c.setdefault(x.lower(), yol)
                        c.setdefault(x.upper(), yol)
    return list(c.items())[:12]


def coz(m, i, c):
    if c.kabul or c.bulunan or any(b.guven == "kesin" for b in m.t.flagler.values()):
        return
    from .cozum import ISARET

    def kos(p):
        return bytes(c.kos(*c._girdi([p] + list(ISARET[1:4]))).cikti)
    c.son = time.time() + 60 * c.yavas
    o = [kos(x * 12) for x in (b"a", b"b", b"K", b"7")]
    bas, son = _ortak(o), _ortak([x[::-1] for x in o])
    if len({len(x) for x in o}) != 1 or len(set(o)) < 4:
        return
    k, kalan = divmod(len(o[0]) - bas - son, 12)
    if k not in (1, 2) or kalan:
        return
    govde = lambda y: y[bas:len(y) - son]
    if all(govde(y) == x * 12 for x, y in zip((b"a", b"b", b"K", b"7"), o)):
        return
    ad = adaylar(m, i)
    if not ad:
        m.r.ekle("ELLE DEVAM ET", f"{i.kisa()} yazdığını şifreleyip gösteriyor. Soruda şifreli bir metin verildiyse onu mesaj.txt adıyla programın yanına kaydet, klasörü araca ver. Araç geri çözer")
        return
    for h, yol in ad:
        if len(h) % k or not c.vakit():
            continue
        n = len(h) // k
        tablo = [{} for _ in range(n)]
        for x in HARF:
            y = govde(kos(bytes([x]) * n))
            if len(y) != n * k:
                continue
            for p in range(n):
                tablo[p].setdefault(y[p * k:p * k + k], x)
        d = bytes(tablo[p].get(h[p * k:p * k + k], 63) for p in range(n))
        if govde(kos(d)) != h:                          # önceki harflere de bağlı: baştan sona tek tek
            d = b""
            for p in range(n):
                x = next((x for x in HARF if c.vakit() and govde(kos(d + bytes([x]) + b"a" * (n - p - 1)))[:k * (p + 1)] == h[:k * (p + 1)]), None)
                if x is None:
                    break
                d += bytes([x])
            if len(d) < n:
                continue
        nasil = f"{os.path.basename(yol)} dosyasındaki şifreli metni, programa bütün karakterleri şifreletip geri çöz"
        yazi = d.decode("latin-1")
        m.r.ekle("PROGRAMLA ÇÖZÜLEN ŞİFRELİ METİN", f"{h.decode('latin-1')[:200]}   →   {yazi[:200]}")
        g = re.search(rb"[A-Za-z][\w-]{1,30}\{[^{}\s]{3,}$", d)
        if g and not m.b.desen.search(d):               # } şifrelenince görünmeyen karaktere dönmüş, soruda kaybolmuş
            s = govde(kos(d + b"}"))[-k:]
            if m.b.desen.search(d + b"}"):
                z = m.b.desen.search(d + b"}").group(0).decode("latin-1")
                m.t.flag(z, "kesin", i.kisa(), i.zincir + (nasil,), h, kontrol=f"Şifreli metnin sonunda }} işaretinin karşılığı yok (görünmeyen karakter: 0x{s.hex()}). }} işaretini araç ekledi")
                return
        m.metin(d, i, nasil)
