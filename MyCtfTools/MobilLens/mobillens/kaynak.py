"""Android ikili XML (AndroidManifest, layout) ve resources.arsc okuma."""
import struct

from reverselens.java import havuz


class Dugum:
    """XML öğesi"""
    def __init__(self, ad, oz):
        self.ad, self.oz, self.cocuk, self.yazi = ad, oz, [], ""

    def hepsi(self):
        yield self
        for c in self.cocuk:
            yield from c.hepsi()

    def bul(self, ad):
        return [x for x in self.hepsi() if x.ad == ad]

    def al(self, ad, yok=None):
        return self.oz.get(ad, yok)


# Kaynak kimliğinden öznitelik adı (ad havuzu boşaltılmış dosyalar için)
OZ = {0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x01010009: "protectionLevel", 0x0101000F: "debuggable", 0x01010010: "exported", 0x01010018: "authorities", 0x0101001D: "launchMode", 0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002A: "path", 0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010270: "targetSdkVersion", 0x01010280: "allowBackup", 0x010100D0: "id", 0x0101014F: "text", 0x01010150: "hint", 0x0101026F: "onClick", 0x01010024: "value", 0x01010025: "resource", 0x01010202: "targetActivity", 0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig", 0x01010119: "src", 0x01010273: "contentDescription", 0x010100D1: "tag", 0x010100DC: "visibility"}


def deger(tip, v, havuz_, ham):
    """Res_value → Python değeri. Kaynak başvurusu: ("@", kimlik)"""
    if tip == 3:
        return havuz_[v] if v < len(havuz_) else ""
    if tip in (1, 2, 7):
        return ("@", v)
    if tip == 0x12:
        return bool(v)
    if tip == 4:
        return struct.unpack("<f", struct.pack("<I", v))[0]
    if tip in (0x10, 0x11):
        return v - (1 << 32) if v >> 31 and tip == 0x10 else v
    if 0x1C <= tip <= 0x1F:
        return f"#{v:08x}"
    if tip == 5:
        return f"{v >> 8}{('px', 'dp', 'sp', 'pt', 'in', 'mm', '', '')[v & 7]}"
    return ham if ham is not None else v


def axml(v):
    """İkili XML → kök Dugum (düz metin XML ise de çözer)"""
    if v[:1] == b"<" or v[:3] == b"\xef\xbb\xbf":
        import xml.etree.ElementTree as ET

        def cev(e):
            d = Dugum(e.tag.split("}")[-1], {k.split("}")[-1]: x for k, x in e.attrib.items()})
            d.cocuk, d.yazi = [cev(c) for c in e], (e.text or "").strip()
            return d
        return cev(ET.fromstring(v))
    H, o = havuz(v, 8)
    kim = []
    kok, yig = Dugum("", {}), []
    yig.append(kok)
    S = lambda i: H[i] if 0 <= i < len(H) else ""
    while o + 8 <= len(v):
        t, hb, b = struct.unpack("<HHI", v[o:o + 8])
        if b < 8:
            break
        if t == 0x180:
            kim = struct.unpack(f"<{(b - hb) // 4}I", v[o + hb:o + hb + (b - hb) // 4 * 4])
        elif t == 0x102:
            _, ad, bas, boy, n = struct.unpack("<iiHHH", v[o + hb:o + hb + 14])
            oz = {}
            for i in range(n):
                p = o + hb + bas + i * boy
                _, a, ham, _, _, tip, x = struct.unpack("<iiiHBBI", v[p:p + 20])
                k = S(a) or (OZ.get(kim[a], f"0x{kim[a]:08x}") if 0 <= a < len(kim) else str(a))
                if 0 <= a < len(kim) and kim[a] in OZ:
                    k = OZ[kim[a]]
                oz[k.split(":")[-1]] = deger(tip, x, H, S(ham) if ham >= 0 else None)
            d = Dugum(S(ad), oz)
            yig[-1].cocuk.append(d)
            yig.append(d)
        elif t == 0x103:
            if len(yig) > 1:
                yig.pop()
        elif t == 0x104:
            yig[-1].yazi += S(struct.unpack("<I", v[o + hb:o + hb + 4])[0]).strip()
        o += b
    return kok.cocuk[0] if kok.cocuk else kok


class Arsc:
    """resources.arsc: kimlik → (tür, ad, değerler)"""
    def __init__(self, v):
        self.k = {}                                 # kimlik → [tür, ad, {ayar: değer}]
        self.ad = {}                                # (tür, ad) → kimlik
        self.paket = ""
        if len(v) < 12:
            return
        hb = struct.unpack("<H", v[2:4])[0]
        self.H, o = havuz(v, hb)
        while o + 8 <= len(v):
            t, hb, b = struct.unpack("<HHI", v[o:o + 8])
            if b < 8:
                break
            if t == 0x200:
                self._paket(v, o, hb, b)
            o += b

    def _paket(self, v, o, hb, b):
        no = struct.unpack("<I", v[o + 8:o + 12])[0]
        self.paket = self.paket or v[o + 12:o + 268].decode("utf-16-le", "replace").split("\0")[0]
        th, _, kh, _ = struct.unpack("<4I", v[o + 268:o + 284])
        T, _ = havuz(v, o + th)
        K, _ = havuz(v, o + kh)
        p, son = o + hb, o + b
        while p + 8 <= son:
            t, h, n = struct.unpack("<HHI", v[p:p + 8])
            if n < 8:
                break
            if t == 0x201:
                self._tur(v, p, h, no, T, K)
            p += n

    def _tur(self, v, p, h, no, T, K):
        tn, bay = v[p + 8], v[p + 9]
        n, bas = struct.unpack("<II", v[p + 12:p + 20])
        ayar = v[p + 28:p + 32].rstrip(b"\0").decode("latin-1") if h > 32 else ""           # dil
        tur = T[tn - 1] if 0 < tn <= len(T) else str(tn)
        if bay & 1:                                 # seyrek
            L = [(struct.unpack("<HH", v[p + h + 4 * i:p + h + 4 * i + 4])) for i in range(n)]
            L = [(a, c * 4) for a, c in L]
        elif bay & 2:
            L = [(i, c * 4) for i, c in enumerate(struct.unpack(f"<{n}H", v[p + h:p + h + 2 * n])) if c != 0xFFFF]
        else:
            L = [(i, c) for i, c in enumerate(struct.unpack(f"<{n}I", v[p + h:p + h + 4 * n])) if c != 0xFFFFFFFF]
        for i, c in L:
            q = p + bas + c
            if q + 8 > len(v):
                continue
            boy, f, a = struct.unpack("<HHI", v[q:q + 8])
            if f & 8:                               # sıkışık kayıt
                x = deger(f >> 8, a, self.H, None)
                a = boy
            elif f & 1:
                m = struct.unpack("<I", v[q + 12:q + 16])[0]
                x = []
                for j in range(min(m, 5000)):
                    g = q + boy + 12 * j
                    kn, _, _, tip, y = struct.unpack("<IHBBI", v[g:g + 12])
                    x.append(deger(tip, y, self.H, None))
            else:
                tip, y = struct.unpack("<BI", v[q + boy + 3:q + boy + 8])
                x = deger(tip, y, self.H, None)
            kim = no << 24 | tn << 16 | i
            ad = K[a] if a < len(K) else str(a)
            e = self.k.setdefault(kim, [tur, ad, {}])
            e[2].setdefault(ayar, x)
            self.ad.setdefault((tur, ad), kim)

    def coz(self, x, der=0):
        """("@", kimlik) → gerçek değer"""
        while isinstance(x, tuple) and len(x) == 2 and x[0] == "@" and der < 8:
            e = self.k.get(x[1])
            if e is None:
                return x
            x = e[2].get("", next(iter(e[2].values()), None))
            der += 1
        return x

    def al(self, kim):
        return self.coz(("@", kim))

    def adi(self, kim):
        e = self.k.get(kim)
        return f"{e[0]}/{e[1]}" if e else f"0x{kim:08x}"
