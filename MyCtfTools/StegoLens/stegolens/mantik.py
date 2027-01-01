"""Mantık analizörü kaydı (.sr, .vcd, .csv, .sal): kablodan kaydedilmiş sinyali UART, I2C, SPI, kumanda (RC-5, NEC) ve HDMI-CEC olarak çözer."""
import csv
import io
import re
import struct
import zipfile

import numpy as np

from flaglens.sonraki import YOL, Durum

BAUD = [300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 31250, 38400, 57600, 74880, 76800, 115200, 128000, 230400, 250000, 256000, 460800, 500000, 921600, 1000000, 1500000, 2000000]
BOLUM = "SİNYAL KAYDI (mantık analizörü)"


class Kanal:
    """Bir kablo: başlangıç düzeyi ve düzeyin değiştiği anlar (saniye)"""

    def __init__(self, ad, ilk, t, son):
        self.ad, self.ilk, self.t, self.son = ad, int(ilk), np.asarray(t, np.float64), son

    def duzey(self, x):
        """x anlarındaki düzey"""
        return (np.searchsorted(self.t, x, "right") + self.ilk) & 1

    def ters(self):
        return Kanal(self.ad + " (ters)", 1 - self.ilk, self.t, self.son)


def _ornekli(a, hiz, ad):
    a = a.astype(np.uint8)
    return Kanal(ad, a[0], (np.flatnonzero(a[1:] != a[:-1]) + 1) / hiz, len(a) / hiz)


def oku(v, ad=""):
    """Dosya → kanallar veya None"""
    if v[:2] == b"PK":
        try:
            z = zipfile.ZipFile(io.BytesIO(v))
            n = z.namelist()
            if "metadata" in n and any(x.startswith("logic-1") for x in n):
                return _sr(z, n)
            if "meta.json" in n and any(x.startswith("digital-") for x in n):
                c = [_saleae(z.read(x), x) for x in sorted(n) if x.startswith("digital-")]
                return [x for x in c if x] or []
        except (zipfile.BadZipFile, KeyError, ValueError, RuntimeError, struct.error):
            return None
        return None
    if v[:8] == b"<SALEAE>":
        x = _saleae(v, ad or "kanal")
        return [x] if x else None
    bas = v[:4000]
    if b"$timescale" in bas or b"$enddefinitions" in v[:200_000]:
        return _vcd(v.decode("latin-1"))
    if re.match(rb"(?i)[\"']?(?:time|zaman|t|sample)\b[^\n]{0,20}[,;\t]", bas) and bas.count(b"\n") > 8:
        return _csv(v.decode("utf-8", "replace"))
    return None


def _sr(z, n):
    m = z.read("metadata").decode("utf-8", "replace")
    al = lambda d, v=None: (lambda g: g.group(1).strip() if g else v)(re.search(rf"(?m)^{d}\s*=\s*(.+)$", m))
    h = re.match(r"([\d.]+)\s*([kMG]?)", al("samplerate", "1"))
    hiz = float(h.group(1)) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9}[h.group(2)]
    u = int(al("unitsize", "1"))
    p = [x for x in n if re.fullmatch(r"logic-1(?:-\d+)?", x)]
    p.sort(key=lambda x: int(x.rsplit("-", 1)[1]) if x.count("-") > 1 else 0)
    d = np.frombuffer(b"".join(z.read(x) for x in p), np.uint8)
    d = d[:len(d) // u * u].reshape(-1, u)
    return [_ornekli(d[:, (k - 1) // 8] >> ((k - 1) % 8) & 1, hiz, x) for k, x in ((int(a), b.strip()) for a, b in re.findall(r"(?m)^probe(\d+)\s*=\s*(.+)$", m)) if (k - 1) // 8 < u and len(d)]


def _saleae(v, ad):
    if v[:8] != b"<SALEAE>":
        return None
    s, t = struct.unpack_from("<ii", v, 8)
    if s == 0 and t == 0:
        ilk, b, e, n = struct.unpack_from("<IddQ", v, 16)
        if 44 + 8 * n <= len(v):
            return Kanal(re.sub(r"\.bin$", "", ad), ilk, np.frombuffer(v, "<f8", n, 44) - b, e - b)
    if s == 1 and t == 0:                               # her parça: ilk düzey, örnek hızı, başlangıç, bitiş, geçiş sayısı
        n, k, c, ilk = struct.unpack_from("<Q", v, 16)[0], 24, [], None
        for _ in range(min(n, 100_000)):
            i, h, b, e, g = struct.unpack_from("<IdddQ", v, k)
            c.append(np.frombuffer(v, "<f8", g, k + 36))
            ilk, k = i if ilk is None else ilk, k + 36 + 8 * g
        return Kanal(re.sub(r"\.bin$", "", ad), ilk or 0, np.concatenate(c), e) if c else None
    return None


def _vcd(s):
    b = re.search(r"\$timescale\s+(\d+)\s*([munpf]?s)", s)
    birim = int(b.group(1)) * {"s": 1, "ms": 1e-3, "us": 1e-6, "ns": 1e-9, "ps": 1e-12, "fs": 1e-15}[b.group(2)] if b else 1e-9
    ad = {k: a for k, a in re.findall(r"\$var\s+\w+\s+1\s+(\S+)\s+(.+?)\s*\$end", s)}
    if not ad or len(ad) > 64:
        return None
    t, d, ilk, z = 0, {k: [] for k in ad}, {}, {}
    for x in s.split("$enddefinitions", 1)[-1].split():
        if x[0] == "#":
            t = int(x[1:]) if x[1:].isdigit() else t
        elif x[0] in "01xXzZ" and x[1:] in d:
            y = x[0] == "1"
            if x[1:] not in z:
                ilk[x[1:]] = y
            elif z[x[1:]] != y:
                d[x[1:]].append(t * birim)
            z[x[1:]] = y
    return [Kanal(ad[k], ilk.get(k, 0), d[k], t * birim) for k in ad]


def _csv(s):
    a = ";" if s[:200].count(";") > s[:200].count(",") else "\t" if s[:200].count("\t") > s[:200].count(",") else ","
    r = list(csv.reader(io.StringIO(s), delimiter=a))
    bas, r = [x.strip().strip("\"'") for x in r[0]], [x for x in r[1:] if len(x) == len(r[0])]
    try:
        d = np.array([[float(x or "nan") for x in y] for y in r[:5_000_000]])
    except ValueError:
        return None
    if d.ndim != 2 or d.shape[1] < 2 or len(d) < 8 or (np.diff(d[:, 0]) < 0).any() or d[:, 1:].size == 0:
        return None
    if not np.isin(d[:, 1:], (0, 1)).all():             # ölçülmüş gerilim: ortadan ikiye ayır
        if d.shape[1] > 9 or len(np.unique(d[:5000, 1])) < 3 and np.nanmax(d[:, 1:]) > 50:
            return None
        u, w = np.nanmin(d[:, 1:], 0), np.nanmax(d[:, 1:], 0)
        if ((w - u) < 0.5).all():
            return None
        d[:, 1:] = d[:, 1:] > (u + w) / 2
    t = d[:, 0] - d[0, 0]
    if (t == np.round(t)).all() and t[-1] >= len(t) - 1 and re.match(r"(?i)sample", bas[0]):
        t = t * 1e-6
    k = []
    for j in range(1, d.shape[1]):
        y = d[:, j].astype(int)
        g = np.flatnonzero(y[1:] != y[:-1]) + 1
        k.append(Kanal(bas[j] or f"kanal {j}", y[0], t[g], t[-1]))
    return k


# ==================== UART ====================
def uart(k, bit=8, es=0):
    """(baud, içerik, hatasız çerçeve oranı) listesi, en iyisi başta"""
    c = []
    if len(k.t) < 10:
        return c
    f = np.diff(k.t)
    kisa = np.percentile(f, 2)
    hazir = [b for b in BAUD if abs(b * kisa - 1) < 0.035]              # ölçülen hız standart bir hıza çok yakınsa o kullanılır
    for b in hazir or sorted(BAUD + [round(1 / kisa)], key=lambda b: abs(np.log(b * kisa)))[:6] if kisa > 0 else []:
        d = 1 / b
        if not 0.6 < kisa / d < 1.7 and not (kisa / d) % 1 < 0.15:
            continue
        v, hata, son = bytearray(), 0, -1.0
        dus = k.t[(np.arange(len(k.t)) + k.ilk) % 2 == 1]          # 1 → 0 geçişleri
        orta = (np.arange(bit + es + 2) + 0.5) * d
        for x in dus:
            if x < son:
                continue
            s = k.duzey(x + orta)
            if s[0] != 0 or s[-1] != 1 or es and (int(s[1:1 + bit + 1].sum()) & 1) != (es - 1):
                hata += 1
                son = x + d * 0.5
                continue
            v.append(int((s[1:1 + bit] << np.arange(bit)).sum()))
            son = x + (bit + es + 1.5) * d
            if len(v) > 5_000_000:
                break
        if len(v) >= 4:
            c.append((b, bytes(v), len(v) / (len(v) + hata)))
    return sorted(c, key=lambda x: -(x[2] * (0.5 + _yazi(x[1]))))


def _yazi(v):
    return sum(32 <= x < 127 or x in (9, 10, 13) for x in v) / max(1, len(v))


# ==================== I2C ====================
def i2c(scl, sda):
    """[(adres, oku mu, içerik)] veya boş"""
    o = np.concatenate([np.stack([scl.t, np.zeros(len(scl.t)), (np.arange(len(scl.t)) + 1 + scl.ilk) & 1], 1), np.stack([sda.t, np.ones(len(sda.t)), (np.arange(len(sda.t)) + 1 + sda.ilk) & 1], 1)])
    if len(scl.t) < 18 or len(sda.t) < 4:
        return []
    o = o[np.argsort(o[:, 0], kind="stable")]
    c, d, bit, v, acik, bozuk = scl.ilk, sda.ilk, [], [], False, 0
    r = []

    def kapat():
        nonlocal bozuk
        if acik and v:
            r.append((v[0] >> 1, v[0] & 1, bytes(v[1:])))
        if acik and len(bit) not in (0, 1):
            bozuk += 1
    for _, k, y in o:
        if k == 0:
            c = y
            if y == 1 and acik:
                bit.append(int(d))
                if len(bit) == 9:
                    v.append(int("".join(map(str, bit[:8])), 2))
                    bit = []
        else:
            d = y
            if c == 1:                                  # saat yüksekken veri değişti: başla (1→0) veya bitir (0→1)
                kapat()
                acik, bit, v = y == 0, [], []
    kapat()
    return r if r and bozuk <= len(r) * 0.1 and sum(len(x[2]) for x in r) else []


# ==================== SPI ====================
def spi(saat, veri, sec=None):
    """{(kenar, bit sırası): her işlemin içeriği}"""
    if len(saat.t) < 32:
        return {}
    c = {}
    for kenar in (1, 0):
        t = saat.t[(np.arange(len(saat.t)) + saat.ilk) % 2 == (0 if kenar else 1)]
        b = veri.duzey(t - 1e-12)
        if sec is not None:
            k = np.searchsorted(sec.t, t, "right")
            al = (k + sec.ilk) % 2 == 0
            grup = [b[al & (k == x)] for x in np.unique(k[al])]
        else:
            f = np.diff(t)
            s = np.flatnonzero(f > np.median(f) * 6) + 1
            grup = np.split(b, s)
        g = [x[:len(x) // 8 * 8] for x in grup if len(x) >= 8]
        if sum(len(x) % 8 != 0 for x in grup) > len(grup) * 0.3 or not g:
            continue
        for sira, o in (("MSB", "big"), ("LSB", "little")):
            c[kenar, sira] = [np.packbits(x.astype(np.uint8), bitorder=o).tobytes() for x in g]
    return c


# ==================== kumanda ve CEC ====================
def rc5(k):
    """Kızılötesi RC-5: [(an, adres, komut, toggle)]"""
    c = []
    if len(k.t) < 12:
        return c
    f = np.diff(k.t)
    y = f[(f > 0.0006) & (f < 0.0012)]
    if len(y) < len(f) * 0.25:
        return c
    dinlenme = 1 if k.duzey(np.array([k.t[0] - 1e-4]))[0] else 0
    b = np.flatnonzero(np.r_[True, f > 0.006])
    for i, s in enumerate(b):
        bas = k.t[s]
        n = (b[i + 1] if i + 1 < len(b) else len(k.t)) - s
        if n < 8:
            continue
        x = k.duzey(bas - 0.000889 + (np.arange(28) + 0.5) * 0.000889) != dinlenme
        p = x.reshape(-1, 2)
        if (p[:, 0] == p[:, 1]).any():
            continue
        w = p[:, 1].astype(int)                         # ikinci yarı etkinse 1
        if w[0] == 1:
            c.append((float(bas), int("".join(map(str, w[3:8])), 2), int("".join(map(str, w[8:14])), 2) + (0 if w[1] else 64), int(w[2])))
    return c


def nec(k):
    """Kızılötesi NEC: [(an, adres, komut)]"""
    c, t = [], k.t
    f = np.diff(t)
    for i in np.flatnonzero((f[:-1] > 0.0082) & (f[:-1] < 0.0098) & (f[1:] > 0.004) & (f[1:] < 0.005)):
        d = f[i + 2:i + 2 + 64]
        if len(d) < 63:
            continue
        b = [int(x > 0.0011) for x in d[1::2]] + ([1] if len(d) < 64 else [])
        v = [int("".join(map(str, b[j:j + 8][::-1])), 2) for j in range(0, 32, 8)]
        if v[2] ^ v[3] == 255:
            c.append((float(t[i]), v[0] if v[0] ^ v[1] == 255 else v[0] | v[1] << 8, v[2]))
    return c


def cec(k):
    """HDMI-CEC: [(an, gönderen, alan, işlem, veri, onaylandı mı)]"""
    c = []
    dus = np.flatnonzero((np.arange(len(k.t)) + k.ilk) % 2 == 1)
    dus = dus[dus + 1 < len(k.t)]
    al = k.t[dus + 1] - k.t[dus]
    bas = np.flatnonzero((al > 0.0034) & (al < 0.0040))
    for j, s in enumerate(bas):
        u = al[s + 1:bas[j + 1] if j + 1 < len(bas) else None]
        u = u[:np.argmax(~((u > 0.0002) & (u < 0.0018)))] if (~((u > 0.0002) & (u < 0.0018))).any() else u
        b = (u < 0.00105).astype(int)
        v, onay = [], []
        for q in range(0, len(b) - 9, 10):
            v.append(int("".join(map(str, b[q:q + 8])), 2))
            onay.append(b[q + 9] == 0)
            if b[q + 8]:
                break
        if v:
            c.append((float(k.t[dus[s]]), v[0] >> 4, v[0] & 15, v[1] if len(v) > 1 else None, bytes(v[2:]), all(onay)))
    return c


# ==================== rapor ====================
def _i2c_bak(m, i, b, canli, ver):
    canli = sorted(canli, key=lambda x: -len(x.t))[:8]
    for c in canli:
        for d in canli:
            r = i2c(c, d) if c is not d else []
            if not r or sum(len(x[2]) for x in r) < 2 or len({x[0] for x in r}) > 12 or any(not 3 <= x[0] < 0x78 and x[0] for x in r):
                continue
            for a in dict.fromkeys(x[0] for x in r):
                for oku_ in (0, 1):
                    p = [x[2] for x in r if x[0] == a and x[1] == oku_ and x[2]]
                    if p:
                        ver(b"".join(p), f"I2C (saat {c.ad}, veri {d.ad}), aygıt 0x{a:02X}, {'okunan' if oku_ else 'yazılan'}")
                        if len(p) > 2 and not oku_:             # ilk bayt yazmaç adresi: onsuz da dene
                            m.t.metin(b"".join(x[1:] for x in p), i.yer, i.zincir + (f"Sinyali çöz: I2C aygıt 0x{a:02X}, her yazmada ilk baytı (yazmaç adresi) at",))
            return True
    return False


def bak(m, i):
    """Sinyal kaydıysa çöz, True döndür"""
    k = oku(i.v, i.ad or i.yer)
    if k is None:
        return False
    m.durum(f"{i.kisa()}: mantık analizörü kaydı, {len(k)} kanal")
    b = []
    m.t.bilgi.append((BOLUM, b))
    k = [x for x in k if x is not None]
    if not k:
        b.append(f"{i.kisa()}: Saleae Logic 2 kaydı, bu sürümün iç biçimini okuyamadım. Logic 2 ile aç, Analyzers → Async Serial ekle veya File → Export Data ile CSV olarak kaydet, CSV'yi bana ver")
        return True
    b.append(f"{i.kisa()}: {len(k)} kanal ({', '.join(x.ad for x in k)[:200]}), {max(x.son for x in k):.3g} saniye")
    canli = [x for x in k if len(x.t) >= 8]
    n = [0]

    def ver(v, ne):
        n[0] += 1
        y = m.t.cikti(f"sinyal_{n[0]}_{re.sub(r'[^A-Za-z0-9]+', '_', ne)[:60]}.bin", v)
        o = v[:300].decode("utf-8", "replace") if _yazi(v) > 0.8 else v[:40].hex(" ")
        b.append(f"{ne}: {len(v)} bayt: {' '.join(o.split())[:160]}   → {y}")
        m.t.metin(v, i.yer, i.zincir + (f"Sinyali çöz: {ne}",))
        if _yazi(v) < 0.95:
            m.dosya(v, i, f"Sinyali çöz: {ne}")
    bulundu = False
    if len(canli) >= 2:
        bulundu = _i2c_bak(m, i, b, canli, ver)
    for x in canli if not bulundu else []:
        r = rc5(x)
        if len(r) >= 1:
            bulundu = True
            son = None
            for t, a, q, tg in r[:400]:
                if (a, q, tg) != son:
                    b.append(f"{x.ad}: RC-5 kumanda, {t:.2f}. saniye: sistem {a}, komut {q}")
                son = (a, q, tg)
            continue
        r = nec(x)
        if r:
            bulundu = True
            b.extend(f"{x.ad}: NEC kumanda, {t:.2f}. saniye: adres 0x{a:02X}, komut 0x{q:02X}" for t, a, q in r[:400])
            m.t.metin(bytes(q for _, _, q in r), i.yer, i.zincir + (f"{x.ad}: NEC kumanda komutlarını sırala",))
            continue
        r = cec(x)
        if len(r) >= 2:
            bulundu = True
            for t, g, h, q, d, o in r[:300]:
                y = d.decode("latin-1") if d and _yazi(d) > 0.8 else d.hex(" ")
                b.append(f"{x.ad}: HDMI-CEC, {t:.2f}. saniye: {g}→{h}, işlem 0x{q or 0:02X} {y}" + ("" if o else "   (onaylanmadı)"))
            m.t.metin(b"".join(d for *_, d, _ in r), i.yer, i.zincir + (f"{x.ad}: HDMI-CEC mesajlarını birleştir",))
            continue
        en = []
        if len(canli) > 1 and re.search(r"(?i)clk|sck|clock", x.ad):        # saat hattı: veri değil
            continue
        for y in (x, x.ters()):
            for bit, es in ((8, 0), (8, 1), (8, 2), (7, 0), (7, 1)):
                en += [(o * (0.5 + _yazi(v)) - 0.03 * (bit != 8 or es != 0), f"{y.ad}: UART {bd} baud, {bit}{' NEO'[es + 1]}1", v, o) for bd, v, o in uart(y, bit, es)[:1]]
                if en and max(en)[0] > 1.4:
                    break
        if en:
            p, ne, v, o = max(en)
            saat = len(canli) > 1 and len(v) > 30 and len(set(v)) < 9        # hep aynı birkaç harf: düzenli saat darbesi
            if o > 0.97 and not saat and (len(v) >= 8 or _yazi(v) == 1) and (_yazi(v) > 0.8 or len(canli) == 1):
                bulundu = True
                ver(v, ne)
    if len(canli) >= 2 and not bulundu:
        canli = sorted(canli, key=lambda x: -len(x.t))[:8]
        az = [x for x in k if 2 <= len(x.t) < len(canli[0].t) / 8]
        en = []
        for d in canli[1:]:
            for s in az[:3] + [None]:
                if s is d:
                    continue
                for (kenar, sira), p in spi(canli[0], d, s).items():
                    v = b"".join(p)
                    g = m.b.desen.search(v)
                    en.append((bool(g), _yazi(v) if len(v) > 5 else 0, kenar == 1, sira == "MSB", s is not None, f"SPI (saat {canli[0].ad}, veri {d.ad}{', seçim ' + s.ad if s else ''}), {'yükselen' if kenar else 'düşen'} kenar, {sira} önce", v, d.ad, p))
        for ad in dict.fromkeys(x[7] for x in sorted(en, key=lambda x: x[:5], reverse=True)):
            x = max((y for y in en if y[7] == ad), key=lambda y: y[:5])
            if x[1] > 0.3 or x[0]:
                bulundu = True
                ver(x[6], x[5])
                for n_ in (4, 1, 5) if len(x[8]) > 1 else ():       # bellek okuma: her işlemin başında komut ve adres var
                    m.t.metin(b"".join(y[n_:] for y in x[8]), i.yer, i.zincir + (f"Sinyali çöz: {x[5]}, her işlemde ilk {n_} baytı (komut ve adres) at",))
    if not bulundu:
        b.append("Bilinen bir protokol (UART, I2C, SPI, kumanda, HDMI-CEC) tanıyamadım. PulseView veya Logic 2 ile aç: IoT.md, 2. bölüm")
        m.t.adim.append(Durum(YOL + 0.1, f"Dosyanın kablodan kaydedilmiş sinyal olduğunu buldum ({len(k)} kanal)", "UART, I2C, SPI, kumanda ve HDMI-CEC olarak çözülmedi", "PulseView ile aç, ekranda en kısa darbenin süresini ölç, uygun çözücüyü seç: IoT.md, 2. bölüm", uzun=False))
    return True
