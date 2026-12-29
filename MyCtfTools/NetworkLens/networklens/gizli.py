"""Gizli kanallar: başlık alanlarına, paket boylarına, zamanlamaya ve DNS adlarına saklanmış veri."""
import re

import numpy as np

from stegolens.bitler import paketle

ALAN = {"ip_id": "IP kimlik (ID) alanı", "ttl": "TTL değeri", "tos": "ToS alanı", "seq": "TCP sıra numarası", "ack": "TCP onay (ACK) numarası", "win": "TCP pencere boyu", "urg": "TCP acil işaretçisi", "bayrak": "TCP bayrakları", "uzunluk": "paket boyu",
        "icmp_id": "ICMP kimliği", "icmp_seq": "ICMP sıra numarası", "icmp_kod": "ICMP kodu", "icmp_tip": "ICMP türü", "sport": "kaynak port", "dport": "hedef port", "veri_boyu": "taşınan verinin boyu"}


def _okunur(b):
    return len(b) >= 5 and sum(32 <= c < 127 for c in b) >= len(b) * 0.97 and len(set(b)) >= 4


def _bolum(b):
    """Baştaki veya sondaki olağan paketler araya karışmışsa okunur bölümü ayırır."""
    q = max(re.findall(rb"[\x20-\x7e]{6,}", b), key=len, default=b"")
    return q if len(q) >= max(8, len(b) * 0.5) and len(set(q)) >= 5 else b""


def sayi_dene(m, i, d, ad):
    """Paketlerden sırayla alınan sayılar yazı mı?"""
    d = np.asarray(d, np.int64)
    if len(d) < 4 or (d == d[0]).all() or (np.diff(d) == 1).mean() > 0.9:
        return
    t = d[np.concatenate([[True], d[1:] != d[:-1]])]
    cesit = [("", d)] + ([(", art arda tekrarlar atıldı", t)] if len(t) != len(d) and len(t) >= 4 else [])
    for ek, x in cesit:
        buldu = False
        for y, w in (("", x), (" (son baytı)", x & 255), (" (üst baytı)", x >> 8 & 255), (" (en üst baytı)", x >> 24 & 255)):
            if y and x.max() < 256 or y == " (en üst baytı)" and x.max() < 1 << 24 or w.min() < 0 or w.max() > 255:
                continue
            b = w.astype(np.uint8).tobytes()
            if _okunur(b):
                buldu |= m.metin(b, i, f"Paketlerin {ad} sırayla oku{y}{ek}")
            else:
                for tr, z in m.ara.bak(b, False):
                    if tr == "metin":
                        buldu |= m.metin(z, i, f"Paketlerin {ad} sırayla oku{y}{ek}")
        if x.max() > 255:                                # her sayı 2-4 karakter taşıyor olabilir
            n = 2 if x.max() < 65536 else 4
            b = x.astype(">u4").tobytes() if n == 4 else x.astype(">u2").tobytes()
            for tr, z in m.ara.bak(b, False):
                if tr == "metin":
                    m.metin(z, i, f"Paketlerin {ad} {n} baytlık parçalar halinde oku{ek}")
            if _okunur(b.replace(b"\0", b"")) and n == 2:
                m.metin(b.replace(b"\0", b""), i, f"Paketlerin {ad} 2 baytlık parçalar halinde oku{ek}")
        if buldu:
            break
    u = np.unique(d)
    if 1 < len(u) <= 12 and u.max() - u.min() <= 40 and len(d) >= 8 and u.max() < 256:
        s = (d - u.min()).astype(np.uint8)
        if len(u) == 2:
            bit_dene(m, i, (d == u[1]).astype(np.uint8), f"Paketlerin {ad} 0 ve 1 olarak oku")
        elif s.max() < 10:
            m.metin("".join(map(str, d.tolist())) if u.max() < 10 else "".join(map(str, s.tolist())), i, f"Paketlerin {ad} rakam olarak yan yana yaz")


def bit_dene(m, i, b, ad):
    if len(b) < 32:
        return
    for ters in (False, True):
        x = 1 - b if ters else b
        for kay in range(8):
            for msb in (True, False):
                v = paketle(x[kay:len(x) - (len(x) - kay) % 8], msb)
                iyi = _okunur(v) and kay in (0, 1)
                if iyi or any(t == "metin" for t, _ in m.ara.bak(v, False)):
                    m.metin(v, i, ad + (" (0 ile 1 yer değiştirmiş)" if ters else "") + (f" (ilk {kay} bit atlanmış)" if kay else ""))
        for kay in (0, 1):                               # 7 bitlik ASCII
            y = x[kay:len(x) - (len(x) - kay) % 7].reshape(-1, 7) if len(x) - kay >= 35 else None
            if y is not None:
                v = np.packbits(np.pad(y, ((0, 0), (1, 0))), axis=1).tobytes()
                if _okunur(v):
                    m.metin(v, i, ad + ", 7 bitlik ASCII")


def zaman_dene(m, i, z, ad):
    """Paketler arasındaki süreler: kısa/uzun → 0/1, ya da saniye/ms olarak karakter kodu."""
    d = np.diff(np.asarray(z, float))
    if len(d) < 8 or d.max() <= 0:
        return
    for kat, b in ((1, "saniye"), (10, "onda bir saniye"), (100, "salise"), (1000, "milisaniye")):
        x = np.round(np.clip(np.nan_to_num(d) * kat, 0, 1e6))
        x = np.where(x > 255, 0, x)
        if 4 <= len(x) and np.median(np.abs(d * kat - np.round(d * kat))) < 0.2:
            v = x.astype(np.uint8).tobytes()
            v = v if _okunur(v) else _bolum(v)
            if v:
                m.metin(v, i, f"{ad} paketler arasındaki süreyi ({b}) karaktere çevir")
    p = d[d > 0]
    if len(p) > len(d) * 0.9 and len(d) >= 32:
        g = np.log(np.maximum(d, 1e-6))
        e = (g.min() + g.max()) / 2
        for _ in range(20):
            a, c = g[g <= e], g[g > e]
            if not len(a) or not len(c):
                return
            e = (a.mean() + c.mean()) / 2
        if c.mean() - a.mean() > 0.6 and a.std() + c.std() < c.mean() - a.mean():
            bit_dene(m, i, (g > e).astype(np.uint8), f"{ad} paketler arasındaki kısa/uzun süreleri 0 ve 1 olarak oku")


NUMARALI = re.compile(rb"(?i)(?:^|[^A-Za-z0-9])([A-Za-z][A-Za-z_\-]{1,14}?)?[_\-. =:#]{0,2}(\d{1,6})\s?[:#|;,&~]\s?(?:[A-Za-z]{1,10}=)?([A-Za-z0-9+/_\-]{8,}={0,2})(?![A-Za-z0-9+/_\-=])")
NUMARALI_HAM = re.compile(rb"(?s)^([A-Za-z_\-]{2,14}?)[_\-. ]?(\d{1,6})[:#|](.{4,})$")


def numarali(m, i, paketler):
    """Dosya parçalara bölünmüş, her pakete numarası yazılmış: CHUNK_000:..., /data?chunk=0&data=..., part-3|..."""
    import base64
    from urllib.parse import unquote_to_bytes

    from stegolens import yapi
    grup = {}
    for p in paketler:
        v = p.veri
        if not 6 <= len(v) <= 70_000 or p.proto not in ("tcp", "udp", "icmp"):
            continue
        x = NUMARALI.search(unquote_to_bytes(v[:4000]) if b"%" in v[:4000] else v)
        for tur, y in (("yazı", x), ("ham", NUMARALI_HAM.match(v))):
            if y:
                grup.setdefault((p.src, p.dst, p.proto, tur, (y.group(1) or b"").lower()), {}).setdefault(int(y.group(2)), y.group(3))
    gor = set()
    for (a, b, pr, tur, et), d in sorted(grup.items(), key=lambda x: x[0][3] == "ham"):
        n = sorted(d)
        if len(n) < 4 or n[-1] - n[0] + 1 > len(n) * 1.2 or n[0] > 1 or (a, b, pr) in gor:
            continue
        hep = b"".join(d[k] for k in n)
        ad = f"{pr.upper()} paketlerindeki {len(n)} numaralı parçayı ({et.decode('latin-1')} {n[0]}-{n[-1]}) sırayla birleştir"
        y = m.sanal(f"{i.yer} ({a} → {b} {pr.upper()})")
        y.zincir, y.derinlik = i.zincir, i.derinlik
        eksik = n[-1] - n[0] + 1 - len(n)
        if eksik:
            m.not_al(f"{i.kisa()}: numaralı parçalardan {eksik} tanesi kayıtta yok ({a} → {b}).")
        if tur == "yazı":
            for kod, f in (("Base64", lambda z: base64.b64decode(z.replace(b"-", b"+").replace(b"_", b"/") + b"=" * (-len(z) % 4))), ("Hex", lambda z: bytes.fromhex(z.decode())), ("Base32", lambda z: base64.b32decode(z + b"=" * (-len(z) % 8)))):
                try:
                    w = f(hep)
                except ValueError:
                    continue
                if yapi.tur(w):
                    m.dosya(w, y, ad, kod)
                    gor.add((a, b, pr))
                    break
            else:
                m.metin(hep, y, ad)
        elif yapi.tur(hep):
            m.dosya(hep, y, ad)
            gor.add((a, b, pr))
        else:
            m.metin(hep, y, ad)


def tara(m, i, paketler):
    """Aynı iki uç arasındaki paketlerin her alanını sırayla dener."""
    grup = {}
    for p in paketler:
        if p.proto in ("tcp", "udp", "icmp"):
            grup.setdefault((p.src, p.dst, p.proto, p.alan.get("icmp_tip")), []).append(p)
            if p.proto in ("tcp", "udp"):
                grup.setdefault((p.src, p.dst, p.proto, f"port {p.dport}"), []).append(p)
                grup.setdefault((p.src, p.dst, p.proto, f"port {p.sport} → {p.dport}"), []).append(p)
                if p.proto == "tcp":
                    grup.setdefault((p.src, p.dst, p.proto, f"bayrak 0x{p.alan['bayrak']:x}"), []).append(p)
            if "icmp_id" in p.alan:
                grup.setdefault((p.src, p.dst, p.proto, f"tür {p.alan['icmp_tip']}, kimlik {p.alan['icmp_id']}"), []).append(p)
            grup.setdefault((p.src, "*", p.proto, None), []).append(p)
    gorulen = set()
    for (a, b, pr, ek), g in sorted(grup.items(), key=lambda x: len(x[1])):
        if not m.vakit():
            return
        if len(g) < 4 or len(g) > 50_000:
            continue
        k = (len(g), g[0].no, g[-1].no)
        if k in gorulen:
            continue
        gorulen.add(k)
        ad = f"{a} → {b} {pr.upper()}" + (f" ({ek})" if isinstance(ek, str) else "")
        y = m.sanal(f"{i.yer} ({ad})")
        y.zincir, y.derinlik = i.zincir, i.derinlik
        for al, tr in ALAN.items():
            d = [p.sport if al == "sport" else p.dport if al == "dport" else len(p.veri) if al == "veri_boyu" else p.alan.get(al, 0) for p in g]
            sayi_dene(m, y, d, tr + "nı" if tr.endswith(("alanı", "portı")) else tr)
        zaman_dene(m, y, [p.zaman for p in g], "Bu")
        if pr in ("icmp", "udp"):
            v = [p.veri for p in g]
            if 2 <= len({bytes(x) for x in v}):
                t = [x for j, x in enumerate(v) if j == 0 or x != v[j - 1]]
                hep = b"".join(t)
                if len(hep) < 30_000_000 and (pr == "icmp" or len(g) > 3 and not isinstance(ek, str)):
                    from stegolens import yapi
                    if yapi.tur(hep):
                        m.dosya(hep, y, f"{pr.upper()} paketlerinin taşıdığı veriyi birleştir")
                    elif pr == "icmp" or not all(x[:2] == v[0][:2] for x in v):
                        m.metin(hep, y, f"{pr.upper()} paketlerinin taşıdığı veriyi birleştir")
                if pr == "icmp":
                    n = min(map(len, v))
                    if 1 <= n <= 2000:                   # her paketin yalnızca bir baytı değişiyor olabilir
                        q = np.frombuffer(b"".join(x[:n] for x in v), np.uint8).reshape(len(v), n)
                        for s in np.flatnonzero((q != q[0]).any(0))[:64]:
                            b_ = q[:, s].tobytes()
                            b_ = b_ if _okunur(b_) else _bolum(b_)
                            if b_:
                                m.metin(b_, y, f"ICMP paketlerinin {s + 1}. baytlarını birleştir")
                    if n >= 16 and len(set(map(len, v))) == 1:   # ping dolgusunda 8-16 baytlık parçalar
                        for a_, b__ in ((8, 24), (0, 16), (0, 4), (16, 32), (0, 8)):
                            t = b"".join(dict.fromkeys(bytes(x[a_:b__]) for x in v))
                            if len(t) > 6:
                                m.metin(t, y, f"ICMP verisinin {a_ + 1}-{b__}. baytlarını birleştir")
        for al, tr in (("dolgu", "paket sonundaki fazlalık (Ethernet dolgusu)"), ("ip_secenek", "IP seçenekleri"), ("tcp_secenek", "")):
            v = [p.alan[al] for p in g if al in p.alan]
            if tr and v:
                m.metin(b"".join(v), y, f"Paketlerin {tr}")


# ==================== DNS ====================

def dns(m, i, sorgular, cevaplar):
    """sorgular: [(zaman, kaynak, ad parçaları, tür)]; cevaplar: [(ad parçaları, tür, okunur, ham)]"""
    grup = {}
    for z, k, ad, t in sorgular:
        if len(ad) >= 2:
            n = 2 if len(ad) == 2 or len(ad[-2]) > 3 or len(ad) < 3 else 3
            grup.setdefault((k, b".".join(ad[-n:]).lower()), []).append((z, ad[:-n], t))
    for (k, alan), g in grup.items():
        s, son = [], None
        for _, a, _ in g:
            if a and a != son and a not in s[-3:]:
                s.append(a)
            son = a
        if len(s) < 2 and not (s and max(map(len, s[0])) >= 12):
            continue
        y = m.sanal(f"{i.yer} (DNS sorguları *.{alan.decode('utf-8', 'replace')})")
        y.zincir, y.derinlik = i.zincir, i.derinlik
        ilk = [b"".join(a) for a in s]
        for ad, d in (("adların başındaki parçaları birleştir", ilk), ("yalnızca ilk parçaları birleştir", [a[0] for a in s]), ("yalnızca son parçaları birleştir", [a[-1] for a in s])):
            v = b"".join(d)
            if len(v) >= 6:
                dns_coz(m, y, v, f"DNS sorgularındaki {ad}")
        # sıra numarası taşıyan sorgular: 003.abcdef.kotu.com veya abcdef.3.kotu.com
        for yer in (0, -1):
            if all(len(a) >= 2 and re.fullmatch(rb"[a-z]{0,4}[-_]?\d{1,6}", a[yer]) for a in s):
                q = sorted(s, key=lambda a: int(re.sub(rb"\D", b"", a[yer])))
                dns_coz(m, y, b"".join(b"".join(a[1:] if yer == 0 else a[:-1]) for a in q), "DNS sorgularını numarasına göre sırala, birleştir")
        t = [x[2] for x in g]
        if len(set(t)) > 3:
            sayi_dene(m, y, t, "DNS sorgu türünü")
        if len(s) >= 4 and sum(map(len, ilk)) > 40:
            m.bilgi("ŞÜPHELİ DNS SORGULARI (veri kaçırma olabilir)", f"{len(s)} farklı sorgu: {b'.'.join(s[0]).decode('utf-8', 'replace')[:60]}.{alan.decode('utf-8', 'replace')}")
    txt = [(b".".join(a), y, h) for a, t, y, h in cevaplar if t == 16]
    if txt:
        m.metin(b"\n".join(dict.fromkeys(y for _, y, _ in txt)), i, "DNS TXT cevapları")
        if len(txt) > 1:
            m.metin(b"".join(dict.fromkeys(y for _, y, _ in txt)), i, "DNS TXT cevaplarını birleştir")
    a4 = [h for a, t, y, h in cevaplar if t == 1 and len(h) == 4]
    if len(a4) >= 2:
        for ad, v in (("DNS cevaplarındaki IP adreslerinin baytlarını birleştir", b"".join(dict.fromkeys(a4))), ("DNS cevaplarındaki IP adreslerinin son sayılarını birleştir", bytes(h[3] for h in a4))):
            if _okunur(v.rstrip(b"\0")):
                m.metin(v.rstrip(b"\0"), i, ad)
    a6 = b"".join(dict.fromkeys(h for a, t, y, h in cevaplar if t == 28))
    if _okunur(a6.replace(b"\0", b"")):
        m.metin(a6, i, "DNS cevaplarındaki IPv6 adreslerinin baytlarını birleştir")


def dns_coz(m, y, v, ad):
    """DNS adlarında büyük/küçük harf korunur ama '=' yazılamaz; base32 çoğu zaman küçük harfle gider."""
    from stegolens import yapi
    m.metin(v, y, ad)
    import base64
    s = re.sub(rb"[^A-Za-z0-9+/_\-]", b"", v)
    for tr, f in (("Hex", lambda: bytes.fromhex(s.decode())), ("Base32", lambda: base64.b32decode(s.upper() + b"=" * (-len(s) % 8))), ("Base64", lambda: base64.urlsafe_b64decode(s.replace(b"+", b"-").replace(b"/", b"_") + b"=" * (-len(s) % 4)))):
        try:
            d = f()
        except (ValueError, UnicodeDecodeError):
            continue
        if yapi.tur(d):
            m.dosya(d, y, ad, tr)
