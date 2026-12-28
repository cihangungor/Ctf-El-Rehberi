"""PCAP ve PCAPNG okuyucu: paketleri, TCP konuşmalarını ve başlık alanlarını çıkarır. Ek kütüphane gerekmez."""
import socket
import struct
from collections import namedtuple

Paket = namedtuple("Paket", "no zaman src dst proto sport dport veri alan akis smac dmac")
# alan: ip_id, ttl, tos, seq, ack, win, urg, bayrak, uzunluk, icmp_tip, icmp_kod, icmp_id, icmp_seq


class Kayit:
    def __init__(self):
        self.ham, self.yorumlar, self.sirlar, self.adlar, self.bozuk = [], [], [], [], False   # ham: (zaman, bağlantı türü, veri)
        self.tunel = set()                              # (dış kaynak, dış hedef, tür)


def oku(v):
    k = Kayit()
    try:
        (_ng if v[:4] == b"\x0a\x0d\x0d\x0a" else _pcap)(v, k)
    except struct.error:
        k.bozuk = True
    return k


def _pcap(v, k):
    b = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}.get(v[:4], ("<", 1e6))
    e, bol = b
    tur = struct.unpack(e + "I", v[20:24])[0] & 0xFFFF
    p = 24
    while p + 16 <= len(v):
        s, u, n, _ = struct.unpack(e + "IIII", v[p:p + 16])
        if n > 1_000_000:
            k.bozuk = True
            break
        d = v[p + 16:p + 16 + n]
        k.ham.append((s + u / bol, tur, d))
        p += 16 + n


def _secenek(v, e):
    p, c = 0, []
    while p + 4 <= len(v):
        t, n = struct.unpack(e + "HH", v[p:p + 4])
        if t == 0:
            break
        c.append((t, v[p + 4:p + 4 + n]))
        p += 4 + (n + 3) // 4 * 4
    return c


def _ng(v, k):
    p, e, arayuz = 0, "<", []
    while p + 12 <= len(v):
        t = struct.unpack(e + "I", v[p:p + 4])[0]
        if v[p:p + 4] == b"\x0a\x0d\x0d\x0a":
            e = "<" if v[p + 8:p + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            arayuz = []
        n = struct.unpack(e + "I", v[p + 4:p + 8])[0]
        if n < 12 or n % 4 or p + n > len(v) + 8:
            k.bozuk = True
            break
        d = v[p + 8:p + n - 4]
        if v[p:p + 4] == b"\x0a\x0d\x0d\x0a":
            sec = _secenek(d[16:], e)
        elif t == 1:
            sec = _secenek(d[8:], e)
            c = 1e6
            for a, x in sec:
                if a == 9 and x:
                    c = float(2 ** (x[0] & 127) if x[0] & 128 else 10 ** x[0])
            arayuz.append((struct.unpack(e + "H", d[:2])[0], c))
        elif t == 6:
            i, h, l_, n1, _ = struct.unpack(e + "IIIII", d[:20])
            tur, c = arayuz[i] if i < len(arayuz) else (1, 1e6)
            k.ham.append(((h << 32 | l_) / c, tur, d[20:20 + n1]))
            sec = _secenek(d[20 + (n1 + 3) // 4 * 4:], e)
        elif t == 3:
            k.ham.append((0.0, arayuz[0][0] if arayuz else 1, d[4:]))
            sec = []
        elif t == 10:                                   # gömülü TLS anahtarları
            m = struct.unpack(e + "I", d[4:8])[0]
            k.sirlar.append(d[8:8 + m])
            sec = []
        elif t == 4:
            k.adlar.append(d)
            sec = []
        else:
            sec = []
        for a, x in sec:
            if a in (1, 2, 3, 4) and x.strip(b"\0"):
                k.yorumlar.append((len(k.ham) if t == 6 else 0, x.rstrip(b"\0")))
        p += n


def _ip4(b):
    return ".".join(map(str, b))


def _ip6(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def _tunel(tip, d):
    """GRE, ERSPAN, IP içinde IP ve MPLS tünellerini açar: (tür, içerik, dış adresler)"""
    dis = []
    for _ in range(4):
        if tip == 0x8847 and len(d) > 24:               # MPLS etiketleri
            p = 0
            while p + 4 < len(d) and not d[p + 2] & 1:
                p += 4
            ic = d[p + 4:]
            yeni = {4: 0x800, 6: 0x86DD}.get(ic[0] >> 4) if ic else None
            ad = ("", "", "MPLS")
        elif tip == 0x800 and len(d) > 40 and d[0] >> 4 == 4 and d[9] in (4, 41, 47) and not struct.unpack(">H", d[6:8])[0] & 0x3FFF:
            h = (d[0] & 15) * 4
            y, yeni = d[h:struct.unpack(">H", d[2:4])[0] or None], {4: 0x800, 41: 0x86DD}.get(d[9])
            ic, ad = y, (_ip4(d[12:16]), _ip4(d[16:20]), {4: "IP içinde IP", 41: "6in4", 47: "GRE"}[d[9]])
            if d[9] == 47:
                if len(y) < 8 or y[1] & 7:
                    break
                b, tur = y[0], struct.unpack(">H", y[2:4])[0]
                ic = y[4 + 4 * bool(b & 0x80) + 4 * bool(b & 0x20) + 4 * bool(b & 0x10):]
                if tur in (0x6558, 0x88BE, 0x22EB):     # içinde Ethernet var
                    ic = ic[{0x88BE: 8 if b & 0x10 else 0, 0x22EB: 12}.get(tur, 0):]
                    if len(ic) < 34:
                        break
                    tur, ic = struct.unpack(">H", ic[12:14])[0], ic[14:]
                    while tur == 0x8100 and len(ic) > 4:
                        tur, ic = struct.unpack(">H", ic[2:4])[0], ic[4:]
                yeni = tur
        else:
            break
        if not (yeni == 0x800 and len(ic) >= 20 and ic[0] >> 4 == 4 or yeni == 0x86DD and len(ic) >= 40 and ic[0] >> 4 == 6):
            break
        tip, d = yeni, ic
        dis.append(ad)
    return tip, d, dis


def coz(k):
    """Ham kayıtları Paket listesine çevirir. IP parçalarını birleştirir."""
    c, parca, akislar = [], {}, {}
    for no, (zaman, tur, d) in enumerate(k.ham, 1):
        sm = dm = b""
        tip = None
        if tur == 1:
            if len(d) < 14:
                continue
            dm, sm, tip, d = d[:6], d[6:12], struct.unpack(">H", d[12:14])[0], d[14:]
            while tip in (0x8100, 0x88A8) and len(d) >= 4:
                tip, d = struct.unpack(">H", d[2:4])[0], d[4:]
            if tip == 0x8864 and len(d) > 8:            # PPPoE
                tip, d = {0x21: 0x800, 0x57: 0x86DD}.get(struct.unpack(">H", d[6:8])[0]), d[8:]
        elif tur in (0, 108):
            tip, d = (0x800 if d[4:5] and d[4] >> 4 == 4 else 0x86DD), d[4:]
        elif tur in (12, 14, 101, 228, 229):
            tip = 0x800 if d[:1] and d[0] >> 4 == 4 else 0x86DD
        elif tur == 113 and len(d) >= 16:
            tip, d = struct.unpack(">H", d[14:16])[0], d[16:]
        elif tur == 276 and len(d) >= 20:
            tip, d = struct.unpack(">H", d[:2])[0], d[20:]
        elif tur == 9 and len(d) > 4:
            tip, d = 0x800, d[4:]
        else:
            c.append(Paket(no, zaman, "", "", {105: "wifi", 127: "wifi", 119: "wifi", 189: "usb", 220: "usb", 249: "usb"}.get(tur, f"tür{tur}"), tur, 0, d, {}, None, sm, dm))
            continue
        tip, d, dis = _tunel(tip, d)
        k.tunel.update(dis)
        if tip == 0x800 and len(d) >= 20 and d[0] >> 4 == 4:
            h = (d[0] & 15) * 4
            tos, tam, ipid, fr, ttl, pr = d[1], *struct.unpack(">HHH", d[2:8]), d[8], d[9]
            src, dst = _ip4(d[12:16]), _ip4(d[16:20])
            alan = {"ip_id": ipid, "ttl": ttl, "tos": tos, "uzunluk": tam}
            y = d[h:tam] if tam >= h else d[h:]
            kuyruk = d[tam:] if tam >= h else b""
            if kuyruk.strip(b"\0"):
                alan["dolgu"] = kuyruk
            if h > 20:
                alan["ip_secenek"] = d[20:h]
            if fr & 0x3FFF:                             # parçalanmış paket
                a = (src, dst, ipid, pr)
                parca.setdefault(a, {})[(fr & 0x1FFF) * 8] = y
                q = parca[a]
                if not fr & 0x2000:
                    q["son"] = (fr & 0x1FFF) * 8 + len(y)
                if "son" not in q or sum(len(x) for z, x in q.items() if z != "son") < q["son"]:
                    continue
                y = b"".join(q[z] for z in sorted(z for z in q if z != "son"))
                del parca[a]
        elif tip == 0x86DD and len(d) >= 40:
            pr, ttl = d[6], d[7]
            src, dst = _ip6(d[8:24]), _ip6(d[24:40])
            n = struct.unpack(">H", d[4:6])[0]
            alan = {"ttl": ttl, "ip_id": struct.unpack(">I", d[:4])[0] & 0xFFFFF, "uzunluk": n, "tos": (d[0] & 15) << 4 | d[1] >> 4}
            y = d[40:40 + n]
            while pr in (0, 43, 60) and len(y) > 8:
                pr, y = y[0], y[(y[1] + 1) * 8:]
        else:
            c.append(Paket(no, zaman, ":".join(f"{x:02x}" for x in sm), ":".join(f"{x:02x}" for x in dm), "arp" if tip == 0x806 else f"0x{tip:x}" if tip else "?", 0, 0, d, {}, None, sm, dm))
            continue
        if pr == 6 and len(y) >= 20:
            sp, dp, seq, ack, of, win, _, urg = struct.unpack(">HHIIHHHH", y[:20])
            h = (of >> 12) * 4
            alan.update(seq=seq, ack=ack, win=win, urg=urg, bayrak=of & 0x1FF)
            if h > 20:
                alan["tcp_secenek"] = y[20:h]
            a = tuple(sorted(((src, sp), (dst, dp))))
            if of & 0x12 == 2 and a in akislar and akislar[a][1]:   # aynı kapılarla yeni bağlantı
                akislar[a] = (len({x[0] for x in akislar.values()}) + 10_000 + no, False)
            if a not in akislar:
                akislar[a] = (len(akislar), False)
            if len(y) > h:
                akislar[a] = (akislar[a][0], True)
            c.append(Paket(no, zaman, src, dst, "tcp", sp, dp, y[h:], alan, akislar[a][0], sm, dm))
        elif pr == 17 and len(y) >= 8:
            sp, dp, n = struct.unpack(">HHH", y[:6])
            c.append(Paket(no, zaman, src, dst, "udp", sp, dp, y[8:max(8, n)] if n >= 8 else y[8:], alan, None, sm, dm))
        elif pr in (1, 58) and len(y) >= 4:
            alan.update(icmp_tip=y[0], icmp_kod=y[1])
            if len(y) >= 8:
                alan.update(zip(("icmp_id", "icmp_seq"), struct.unpack(">HH", y[4:8])))
            c.append(Paket(no, zaman, src, dst, "icmp", 0, 0, y[8:], alan, None, sm, dm))
        else:
            c.append(Paket(no, zaman, src, dst, f"ip{pr}", 0, 0, y, alan, None, sm, dm))
    return c


class Akis:
    """Bir TCP konuşması: istemci ve sunucunun gönderdikleri ayrı ayrı."""

    def __init__(self, no, ist, sun):
        self.no, self.ist, self.sun = no, ist, sun
        self.parca = {ist: [], sun: []}
        self.ilk, self.ilk_no = None, None
        self._on, self._web, self.bosluk = {}, None, {}   # bosluk: uç → kayıp paket olan konumlar

    def yon(self, uc):
        """(içerik, [(konum, paket no)])"""
        if uc not in self._on:
            self._on[uc] = self._diz(uc)
        return self._on[uc]

    def web(self):
        """(istekler, cevaplar): HTTP konuşması, bir kez ayrıştırılır."""
        if self._web is None:
            from . import http
            q = http.istekler(self.yon(self.ist)[0])
            self._web = q, [z for z in http.cevaplar(self.yon(self.sun)[0], [z[0] for z in q]) if z[0] >= 200]
        return self._web

    def _diz(self, uc):
        """Baytları sıra numarasına göre dizer; tekrar gönderilenleri atar."""
        p = self.parca[uc]
        if not p:
            return b"", []
        bas = p[0][0]
        p = sorted(((s - bas + 0x80000000) % 0x100000000 - 0x80000000, n, d) for s, n, d in p)
        c, son, yer = bytearray(), p[0][0], []
        for s, n, d in p:
            if s + len(d) <= son and c:
                continue
            if s > son:
                self.bosluk.setdefault(uc, []).append(len(c))
                son = s                                 # kayıp paket: boşluk bırakmadan devam
            d = d[max(0, son - s):] if s < son else d
            yer.append((len(c), n))
            c += d
            son += len(d)
        return bytes(c), yer


def akislar(paketler):
    c = {}
    for p in paketler:
        if p.proto != "tcp":
            continue
        a, b = (p.src, p.sport), (p.dst, p.dport)
        if p.akis not in c:
            syn = p.alan["bayrak"] & 0x12
            ist, sun = (b, a) if syn == 0x12 or syn != 2 and p.sport < p.dport and p.sport < 10_000 else (a, b)
            c[p.akis] = Akis(p.akis, ist, sun)
            c[p.akis].ilk, c[p.akis].ilk_no = p.zaman, p.no
        if p.veri and a in c[p.akis].parca:
            c[p.akis].parca[a].append((p.alan["seq"], p.no, p.veri))
    return list(c.values())


# ---------- DNS ----------

def dns_adi(v, p, der=0):
    c, son = [], None
    while p < len(v) and len(c) < 128 and der < 60:
        n = v[p]
        if n == 0:
            p += 1
            break
        if n & 0xC0 == 0xC0:
            if p + 1 >= len(v):
                break
            son = son or p + 2
            p = (n & 63) << 8 | v[p + 1]
            der += 1
            continue
        c.append(v[p + 1:p + 1 + n])
        p += n + 1
    return c, son or p


def dns(v):
    """(cevap mı, [(ad parçaları, tür)], [(ad, tür, veri, ham veri)]) veya None"""
    if len(v) < 12:
        return None
    _, b, s, a, o, e = struct.unpack(">6H", v[:12])
    if not 1 <= s <= 4 or a + o + e > 200 or b >> 11 & 15 > 5:
        return None
    p, soru, kayit = 12, [], []
    try:
        for _ in range(s):
            ad, p = dns_adi(v, p)
            soru.append((ad, struct.unpack(">H", v[p:p + 2])[0]))
            p += 4
        for _ in range(a + o + e):
            ad, p = dns_adi(v, p)
            t, _, _, n = struct.unpack(">HHIH", v[p:p + 10])
            p += 10
            d = v[p:p + n]
            if t == 16:
                y, q = b"", 0
                while q < len(d):
                    y += d[q + 1:q + 1 + d[q]]
                    q += d[q] + 1
            elif t in (2, 5, 12):
                y = b".".join(dns_adi(v, p)[0])
            elif t == 15:
                y = b".".join(dns_adi(v, p + 2)[0])
            elif t == 1:
                y = _ip4(d).encode()
            else:
                y = d
            kayit.append((ad, t, y, d))
            p += n
    except struct.error:
        pass
    return bool(b & 0x8000), soru, kayit
