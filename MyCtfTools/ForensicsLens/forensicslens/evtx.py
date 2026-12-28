"""Windows olay kaydı (.evtx) okuyucu. Dosya bozuk veya yarım olsa da sağlam parçaları okur."""
import re
import struct

from . import zaman
from .imaj import guid


class _Parca:
    """64 KB'lık parça: adlar ve şablonlar parça içinde ortaktır."""

    def __init__(self, b):
        self.b, self.adlar, self.sablon = b, {}, {}

    def ad(self, k):
        if k not in self.adlar:
            n = struct.unpack("<H", self.b[k + 6:k + 8])[0]
            self.adlar[k] = self.b[k + 8:k + 8 + 2 * n].decode("utf-16-le", "replace"), 10 + 2 * n
        return self.adlar[k]


def _deger(t, b):
    if t & 0x80:
        t &= 0x7F
        if t == 1:
            return [x for x in b.decode("utf-16-le", "replace").split("\0") if x]
        n = {3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8}.get(t)
        return [_deger(t, b[i:i + n]) for i in range(0, len(b), n)] if n else b.hex()
    n = len(b)
    if t == 0 or n == 0:
        return ""
    if t == 1:
        return b.decode("utf-16-le", "replace").rstrip("\0")
    if t == 2:
        return b.decode("latin-1").rstrip("\0")
    if t in (3, 5, 7, 9):
        return int.from_bytes(b, "little", signed=True)
    if t in (4, 6, 8, 10):
        return int.from_bytes(b, "little")
    if t == 11 and n == 4:
        return struct.unpack("<f", b)[0]
    if t == 12 and n == 8:
        return struct.unpack("<d", b)[0]
    if t == 13:
        return "true" if int.from_bytes(b, "little") else "false"
    if t == 15 and n == 16:
        return "{" + guid(b) + "}"
    if t in (16, 20, 21):
        return hex(int.from_bytes(b, "little"))
    if t == 17 and n == 8:
        return zaman.yazi(zaman.filetime(struct.unpack("<Q", b)[0]))
    if t == 18 and n == 16:
        y, a, _, g, s, d, sn, _ = struct.unpack("<8H", b)
        return f"{y:04}-{a:02}-{g:02} {s:02}:{d:02}:{sn:02}"
    if t == 19 and n >= 8:
        return "S-1-" + "-".join(str(x) for x in (int.from_bytes(b[2:8], "big"), *struct.unpack(f"<{b[1]}I", b[8:8 + 4 * b[1]])))
    return b.hex()


# Ağaç: ("e", ad, [(öznitelik, [parça])], [parça])  parça: str, ("s", sıra) veya eleman
def _coz(p, k, son, derin=0):
    """İkili XML → ağaç parçaları. (liste, yeni konum)"""
    b, c, yigin = p.b, [], []
    if derin > 12:
        return c, son
    hedef = c
    while k < son:
        t = b[k]
        x = t & 0x0F
        if x == 0:
            k += 1
            break
        if x == 0x0F:
            k += 4
        elif x == 1:                                    # eleman başı
            ad = struct.unpack("<I", b[k + 7:k + 11])[0]
            k += 11
            isim, uz = p.ad(ad)
            if ad == k:
                k += uz
            e = ("e", isim, [], [])
            hedef.append(e)
            yigin.append(e)
            if t & 0x40:
                k += 4
            hedef = e[3]
        elif x == 6:
            ad = struct.unpack("<I", b[k + 1:k + 5])[0]
            k += 5
            isim, uz = p.ad(ad)
            if ad == k:
                k += uz
            l_ = []
            yigin[-1][2].append((isim, l_))
            hedef = l_
        elif x == 2:
            k += 1
            hedef = yigin[-1][3]
        elif x in (3, 4):
            k += 1
            yigin.pop()
            hedef = yigin[-1][3] if yigin else c
        elif x == 5:
            n = struct.unpack("<H", b[k + 2:k + 4])[0]
            hedef.append(b[k + 4:k + 4 + 2 * n].decode("utf-16-le", "replace"))
            k += 4 + 2 * n
        elif x == 7:
            n = struct.unpack("<H", b[k + 1:k + 3])[0]
            hedef.append(b[k + 3:k + 3 + 2 * n].decode("utf-16-le", "replace"))
            k += 3 + 2 * n
        elif x == 8:
            hedef.append(chr(struct.unpack("<H", b[k + 1:k + 3])[0]))
            k += 3
        elif x == 9:
            ad = struct.unpack("<I", b[k + 1:k + 5])[0]
            k += 5
            isim, uz = p.ad(ad)
            if ad == k:
                k += uz
            hedef.append({"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(isim, ""))
        elif x in (0x0D, 0x0E):
            hedef.append(("s", struct.unpack("<H", b[k + 1:k + 3])[0]))
            k += 4
        elif x == 0x0C:
            yer = struct.unpack("<I", b[k + 6:k + 10])[0]
            k += 10
            if yer not in p.sablon:
                n = struct.unpack("<I", b[yer + 20:yer + 24])[0]
                p.sablon[yer] = _coz(p, yer + 24, yer + 24 + n, derin + 1)[0], n
            ag, n = p.sablon[yer]
            if yer == k:
                k += 24 + n
            say = struct.unpack("<I", b[k:k + 4])[0]
            if say > 2000:
                raise ValueError("bozuk kayıt")
            t_ = [struct.unpack("<HBx", b[k + 4 + 4 * i:k + 8 + 4 * i]) for i in range(say)]
            k += 4 + 4 * say
            d = []
            for uz, ty in t_:
                d.append(_coz(p, k, k + uz, derin + 1)[0] if ty == 0x21 else _deger(ty, b[k:k + uz]))
                k += uz
            hedef.append(("t", ag, d))
        else:
            raise ValueError(f"bilinmeyen işaret {t:#x}")
    return c, k


def _yazi(l_, d):
    c = []
    for x in l_:
        if isinstance(x, tuple):
            if x[0] == "s":
                v = d[x[1]] if x[1] < len(d) else ""
                c.append(", ".join(str(q) for q in v) if isinstance(v, list) and not any(isinstance(q, tuple) for q in v) else str(v) if not isinstance(v, list) else "")
        else:
            c.append(x)
    return "".join(c)


def _elemanlar(l_, d):
    """(eleman, değerler) çiftleri: şablonların içini de gezer"""
    for x in l_:
        if isinstance(x, tuple):
            if x[0] == "e":
                yield x, d
            elif x[0] == "t":
                yield from _elemanlar(x[1], x[2])
            elif x[0] == "s" and x[1] < len(d) and isinstance(d[x[1]], list) and any(isinstance(q, tuple) for q in d[x[1]]):
                yield from _elemanlar(d[x[1]], ())


class Olay:
    __slots__ = ("no", "id", "zaman", "kaynak", "kanal", "pc", "sid", "veri")


def _olay(ag, no, z):
    o = Olay()
    o.no, o.zaman, o.id, o.kaynak, o.kanal, o.pc, o.sid, o.veri = no, z, 0, "", "", "", "", {}

    def gez(l_, d, yol):
        for (_, ad, oz, ic), d2 in _elemanlar(l_, d):
            y = yol + (ad,)
            if "System" in y[:2]:
                if ad == "EventID":
                    s = _yazi(ic, d2)
                    o.id = int(s) if s.isdigit() else 0
                elif ad == "EventRecordID":
                    s = _yazi(ic, d2)
                    o.no = int(s) if s.isdigit() else no
                elif ad == "Provider":
                    o.kaynak = next((_yazi(q, d2) for a, q in oz if a == "Name"), "")
                elif ad == "TimeCreated" and o.zaman is None:
                    s = next((_yazi(q, d2) for a, q in oz if a == "SystemTime"), "")
                    try:
                        o.zaman = zaman.dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
                    except ValueError:
                        pass
                elif ad == "Channel":
                    o.kanal = _yazi(ic, d2)
                elif ad == "Computer":
                    o.pc = _yazi(ic, d2)
                elif ad == "Security":
                    o.sid = next((_yazi(q, d2) for a, q in oz if a == "UserID"), "")
                elif ad == "System":
                    gez(ic, d2, y)
                continue
            alt = any(True for _ in _elemanlar(ic, d2))
            if alt:
                gez(ic, d2, y)
                continue
            s = _yazi(ic, d2)
            if ad in ("Event", "EventData", "UserData") and not s:
                continue
            isim = next((_yazi(q, d2) for a, q in oz if a == "Name"), "") or (ad if ad != "Data" else "Data")
            n, tek = 1, isim
            while tek in o.veri:
                n += 1
                tek = f"{isim}{n}"
            o.veri[tek] = s
    gez(ag, (), ())
    return o


def oku(v, sinir=2_000_000):
    """Bütün olaylar (üretici). Dosya başlığı bozuk olabilir, parçaları kendisi bulur."""
    yerler = list(range(4096, len(v), 65536)) if v[:8] == b"ElfFile\0" else []
    yerler = [k for k in yerler if v[k:k + 8] == b"ElfChnk\0"]
    if len(yerler) * 65536 < len(v) - 200_000 or not yerler:
        yerler = [m.start() for m in re.finditer(rb"ElfChnk\0", v)]
    gor, n = set(), 0
    for k in yerler:
        b = v[k:k + 65536]
        p = _Parca(b + b"\0" * (65536 - len(b)))
        for m in re.finditer(rb"\*\*\0\0", b):
            q = m.start()
            if q < 512 or q + 24 > len(b):
                continue
            uz, no, z = struct.unpack("<IQQ", b[q + 4:q + 24])
            if not 28 <= uz <= 65536 or b[q + uz - 4:q + uz] != b[q + 4:q + 8]:
                continue
            t = zaman.filetime(z)
            if (no, z) in gor:
                continue
            gor.add((no, z))
            try:
                o = _olay(_coz(p, q + 24, q + uz - 4)[0], no, t)
                if o.zaman is None:
                    continue
                yield o
            except (ValueError, IndexError, struct.error, RecursionError):
                continue
            n += 1
            if n >= sinir:
                return
