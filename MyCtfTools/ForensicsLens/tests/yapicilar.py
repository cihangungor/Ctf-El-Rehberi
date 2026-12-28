"""Test için küçük adli dosyalar üretir: registry, evtx, lnk, çöp kutusu, tarayıcı geçmişi, wtmp."""
import datetime as dt
import os
import sqlite3
import struct
import tempfile

E = dt.datetime(1970, 1, 1)


def ft(z):
    return int((z - E).total_seconds() * 10_000_000) + 116_444_736_000_000_000


def u16(s):
    return s.encode("utf-16-le")


# ---------- registry ----------
class Reg:
    """{'Alt\\Anahtar': {'değer': (tür, bayt) | str | int}} → hive dosyası"""

    def __init__(self, d, ad="x", zaman=dt.datetime(2026, 12, 20, 9, 30)):
        self.b, self.z = bytearray(32), zaman
        agac = {}
        for yol, deg in d.items():
            x = agac
            for p in yol.split("\\") if yol else []:
                x = x.setdefault(p, {})
            x.setdefault(None, {}).update(deg)
        self.kok = self.anahtar("ROOT", agac, 0xFFFFFFFF, 0x2C)
        n = (len(self.b) + 4095) // 4096 * 4096
        bos = n - len(self.b)
        if bos:
            self.b += struct.pack("<i", bos) + b"\0" * (bos - 4)
        self.b[:32] = b"hbin" + struct.pack("<IIQQI", 0, n, 0, ft(zaman), 0)
        h = bytearray(4096)
        h[:4] = b"regf"
        struct.pack_into("<IIQIIIIII", h, 4, 1, 1, ft(zaman), 1, 5, 0, 1, self.kok, n)
        h[48:48 + 2 * len(ad)] = u16(ad)
        x = 0
        for i in range(0, 508, 4):
            x ^= struct.unpack("<I", h[i:i + 4])[0]
        struct.pack_into("<I", h, 508, x)
        self.v = bytes(h + self.b)

    def hucre(self, d):
        k = len(self.b)
        n = (len(d) + 4 + 7) // 8 * 8
        self.b += struct.pack("<i", -n) + d + b"\0" * (n - 4 - len(d))
        return k

    def anahtar(self, ad, x, ust, bay=0x20):
        k = self.hucre(b"\0" * (76 + len(ad)))
        alt = [(a, self.anahtar(a, y, k)) for a, y in sorted((q for q in x.items() if q[0] is not None), key=lambda q: q[0].upper())]
        dl = []
        for a, v in x.get(None, {}).items():
            t, h = v if isinstance(v, tuple) else (1, u16(v + "\0")) if isinstance(v, str) else (4, struct.pack("<I", v))
            if len(h) <= 4:
                boy, yer = len(h) | 0x80000000, struct.unpack("<I", h.ljust(4, b"\0"))[0]
            else:
                boy, yer = len(h), self.hucre(h)
            dl.append(self.hucre(b"vk" + struct.pack("<HIIIHH", len(a), boy, yer, t, 1, 0) + a.encode("latin-1")))
        vl = self.hucre(struct.pack(f"<{len(dl)}I", *dl)) if dl else 0xFFFFFFFF
        al = self.hucre(b"lf" + struct.pack("<H", len(alt)) + b"".join(struct.pack("<I", q) + a[:4].encode("latin-1").ljust(4, b"\0") for a, q in alt)) if alt else 0xFFFFFFFF
        h = b"nk" + struct.pack("<HQIIIIIIIIIIIIIIIHH", bay, ft(self.z), 0, ust, len(alt), 0, al, 0xFFFFFFFF, len(dl), vl, 0xFFFFFFFF, 0xFFFFFFFF, 64, 0, 64, 256, 0, len(ad), 0) + ad.encode("latin-1")
        self.b[k + 4:k + 4 + len(h)] = h
        return k


def rot(s):
    import codecs
    return codecs.encode(s, "rot13")


def userassist(n, z):
    return 3, struct.pack("<III", 0, n, 1) + b"\0" * 48 + struct.pack("<Q", ft(z)) + b"\0" * 4


# ---------- evtx ----------
class Evtx:
    def __init__(self, olaylar):
        """[(id, zaman, kaynak, kanal, pc, {alan: değer})]"""
        parcalar, kay, no = [], [], 0
        for o in olaylar:
            no += 1
            kay.append((no, o))
        while kay:
            b, son = bytearray(512), 0
            ilk = kay[0][0]
            while kay:
                r = self.kayit(kay[0][0], kay[0][1], len(b))
                if len(b) + len(r) > 65000:
                    break
                son = len(b)
                b += r
                n = kay.pop(0)[0]
            h = b"ElfChnk\0" + struct.pack("<QQQQIIII", ilk, n, ilk, n, 128, son, len(b), 0)
            b[:len(h)] = h
            import zlib
            struct.pack_into("<I", b, 52, zlib.crc32(bytes(b[512:])))
            struct.pack_into("<I", b, 124, zlib.crc32(bytes(b[:120] + b[128:512])))
            parcalar.append(bytes(b.ljust(65536, b"\0")))
        import zlib
        h = bytearray(4096)
        h[:8] = b"ElfFile\0"
        struct.pack_into("<QQQIHHHH", h, 8, 0, len(parcalar) - 1, no + 1, 128, 1, 3, 4096, len(parcalar))
        struct.pack_into("<I", h, 124, zlib.crc32(bytes(h[:120])))
        self.v = bytes(h) + b"".join(parcalar)

    def kayit(self, no, o, k):
        i, z, kaynak, kanal, pc, veri = o
        self.k = k + 24
        self.b = bytearray(b"\x0f\x01\x01\x00")

        def ad(s):
            yer = self.k + len(self.b) + 4
            h = 0
            for c in s:
                h = (h * 65599 + ord(c)) & 0xFFFFFFFF
            self.b += struct.pack("<IIHH", yer, 0, h & 0xFFFF, len(s)) + u16(s) + b"\0\0"

        def ac(s, oz=()):
            bas = len(self.b)
            self.b += bytes([0x41 if oz else 1]) + b"\xff\xff" + b"\0\0\0\0"
            ad(s)
            if oz:
                yer = len(self.b)
                self.b += b"\0\0\0\0"
                for n, (a, d) in enumerate(oz):
                    self.b += bytes([0x46 if n < len(oz) - 1 else 6])
                    ad(a)
                    deger(d)
                struct.pack_into("<I", self.b, yer, len(self.b) - yer - 4)
            self.b += b"\2"
            return bas

        def deger(s):
            self.b += b"\5\1" + struct.pack("<H", len(s)) + u16(s)

        def kapat(bas):
            self.b += b"\4"
            struct.pack_into("<I", self.b, bas + 3, len(self.b) - bas - 7)

        def tek(s, d, oz=()):
            q = ac(s, oz)
            deger(str(d))
            kapat(q)
        e = ac("Event", [("xmlns", "http://schemas.microsoft.com/win/2004/08/events/event")])
        s = ac("System")
        q = ac("Provider", [("Name", kaynak)])
        kapat(q)
        tek("EventID", i)
        q = ac("TimeCreated", [("SystemTime", z.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"))])
        kapat(q)
        tek("EventRecordID", no)
        tek("Channel", kanal)
        tek("Computer", pc)
        kapat(s)
        d = ac("EventData")
        for a, x in veri.items():
            tek("Data", x, [("Name", a)])
        kapat(d)
        kapat(e)
        self.b += b"\0"
        n = 24 + len(self.b) + 4
        n = (n + 7) // 8 * 8
        g = bytes(self.b).ljust(n - 28, b"\0")
        return b"**\0\0" + struct.pack("<IQQ", n, no, ft(z)) + g + struct.pack("<I", n)


# ---------- küçükler ----------
def lnk(hedef, z, args="", boy=1234, pc="ayse-pc", seri=0x1A2B3C4D, etiket="KINGSTON", tip=2):
    f = 0x82 | (0x20 if args else 0)
    v = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F" + struct.pack("<II", f, 0x20) + struct.pack("<QQQ", ft(z), ft(z), ft(z)) + struct.pack("<IIIHHII", boy, 0, 1, 0, 0, 0, 0)
    vol = struct.pack("<IIII", 17 + len(etiket), tip, seri, 16) + etiket.encode() + b"\0"
    y = hedef.encode("cp1254") + b"\0"
    li = struct.pack("<7I", 0, 28, 1, 28, 28 + len(vol), 0, 28 + len(vol) + len(y)) + vol + y + b"\0"
    v += struct.pack("<I", len(li)) + li[4:]
    if args:
        v += struct.pack("<H", len(args)) + u16(args)
    v += struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + pc.encode().ljust(16, b"\0") + bytes(16) + bytes.fromhex("00112233445511ee8899") + bytes.fromhex("0800271a2b3c") + bytes(32)
    return v + b"\0\0\0\0"


def cop(yol, boy, z):
    return struct.pack("<QQQI", 2, boy, ft(z), len(yol) + 1) + u16(yol + "\0")


def wtmp(l_):
    """[(tip, hat, kullanıcı, adres, zaman)]"""
    c = b""
    for t, hat, k, h, z in l_:
        s = int((z - E).total_seconds())
        ip = bytes(int(x) for x in h.split(".")) if h.count(".") == 3 else b"\0" * 4
        c += struct.pack("<hhi", t, 0, 1234) + hat.encode().ljust(32, b"\0") + b"ts/0" + k.encode().ljust(32, b"\0") + h.encode().ljust(256, b"\0") + struct.pack("<hhiii", 0, 0, 0, s, 0) + ip.ljust(16, b"\0") + bytes(20)
    return c


def gecmis(ziyaret, indir=(), sil=()):
    """Chrome History: ziyaret [(url, başlık, zaman)], indir [(yol, url, zaman, boy)], sil: eklenip silinen adresler"""
    y = os.path.join(tempfile.mkdtemp(), "History")
    d = sqlite3.connect(y)
    cr = lambda z: ft(z) // 10
    d.executescript("""create table meta(key text, value text);create table urls(id integer primary key, url text, title text, visit_count integer default 0, typed_count integer default 0, last_visit_time integer, hidden integer default 0);
    create table visits(id integer primary key, url integer, visit_time integer, from_visit integer, transition integer);create table keyword_search_terms(keyword_id integer, url_id integer, term text, normalized_term text);
    create table downloads(id integer primary key, guid text, current_path text, target_path text, start_time integer, received_bytes integer, total_bytes integer, state integer, danger_type integer, tab_url text);
    create table downloads_url_chains(id integer, chain_index integer, url text);""")
    for n, (u, b, z) in enumerate(ziyaret, 1):
        d.execute("insert into urls values(?,?,?,1,0,?,0)", (n, u, b, cr(z)))
        d.execute("insert into visits values(?,?,?,0,0)", (n, n, cr(z)))
    for n, (p, u, z, boy) in enumerate(indir, 1):
        d.execute("insert into downloads values(?,?,?,?,?,?,?,1,0,'')", (n, "g", p, p, cr(z), boy, boy))
        d.execute("insert into downloads_url_chains values(?,0,?)", (n, u))
    d.commit()
    for n, u in enumerate(sil, 900):
        d.execute("insert into urls values(?,?,?,1,0,?,0)", (n, u, "silinecek", 13300000000000000))
    d.commit()
    d.execute("pragma secure_delete=off")
    d.execute("delete from urls where id>=900")
    d.commit()
    d.close()
    with open(y, "rb") as f:
        return f.read()
