"""OLE dosyası (eski Office, atlama listesi, .msg) ve VBA makrosu okuyucu."""
import re
import struct


def akislar(v):
    """{yol: içerik}"""
    if v[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return {}
    ss, ms = 1 << struct.unpack("<H", v[30:32])[0], 1 << struct.unpack("<H", v[32:34])[0]
    nfat, dizin = struct.unpack("<II", v[44:52])
    sinir, mfat, nmfat, difat, ndif = struct.unpack("<IIIII", v[56:76])
    sek = lambda i: v[512 + i * ss if ss == 512 else (i + 1) * ss:][:ss]
    d = list(struct.unpack("<109I", v[76:512]))
    while difat < 0xFFFFFFFA and ndif and len(d) < 100_000:
        x = struct.unpack(f"<{ss // 4}I", sek(difat).ljust(ss, b"\xff"))
        d += x[:-1]
        difat = x[-1]
        ndif -= 1
    fat = []
    for i in d[:max(nfat, 1)]:
        if i < 0xFFFFFFFA:
            fat += struct.unpack(f"<{ss // 4}I", sek(i).ljust(ss, b"\xff"))

    def zincir(k, tablo, al):
        c, gor = [], set()
        while k < len(tablo) and k not in gor:
            gor.add(k)
            c.append(al(k))
            k = tablo[k]
        return b"".join(c)
    db = zincir(dizin, fat, sek)
    g = []
    for i in range(0, len(db) - 127, 128):
        e = db[i:i + 128]
        n = struct.unpack("<H", e[64:66])[0]
        sol, sag, alt = struct.unpack("<III", e[68:80])
        g.append((e[:max(0, n - 2)].decode("utf-16-le", "replace"), e[66], sol, sag, alt, struct.unpack("<I", e[116:120])[0], struct.unpack("<Q", e[120:128])[0] & 0xFFFFFFFF))
    if not g:
        return {}
    mb = zincir(mfat, fat, sek) if nmfat else b""
    mini = struct.unpack(f"<{len(mb) // 4}I", mb[:len(mb) // 4 * 4])
    kok = zincir(g[0][5], fat, sek)
    c = {}

    def gez(i, yol, der):
        if i >= len(g) or der > 5000 or i in gor:
            return
        gor.add(i)
        ad, t, sol, sag, alt, bas, boy = g[i]
        gez(sol, yol, der + 1)
        if t == 2:
            c[yol + ad] = (zincir(bas, mini, lambda k: kok[k * ms:k * ms + ms]) if boy < sinir else zincir(bas, fat, sek))[:boy]
        elif t in (1, 5):
            gez(alt, yol + ad + "/" if t == 1 else yol, der + 1)
        gez(sag, yol, der + 1)
    gor = set()
    gez(0, "", 0)
    return c


def vba_ac(b):
    """MS-OVBA sıkıştırması"""
    c, k = bytearray(), 1
    if not b or b[0] != 1:
        return b""
    while k + 2 <= len(b):
        h = struct.unpack("<H", b[k:k + 2])[0]
        son, bas = min(len(b), k + (h & 0xFFF) + 3), len(c)
        k += 2
        if not h & 0x8000:
            c += b[k:k + 4096]
            k += 4096
            continue
        while k < son:
            f = b[k]
            k += 1
            for i in range(8):
                if k >= son:
                    break
                if f >> i & 1:
                    t = struct.unpack("<H", b[k:k + 2].ljust(2, b"\0"))[0]
                    k += 2
                    bit = 4
                    while 1 << bit < len(c) - bas:
                        bit += 1
                    uz, uzak = (t & 0xFFFF >> bit) + 3, (t >> 16 - bit) + 1
                    for _ in range(uz):
                        c.append(c[-uzak] if uzak <= len(c) else 0)
                else:
                    c.append(b[k])
                    k += 1
    return bytes(c)


def silinmis(v):
    """VBA stomping: makronun okunur kodu silinmiş, derlenmiş hali (p-code) duruyor → [(modül adı, derlenmiş koddaki yazılar)]"""
    c = []
    for ad, d in akislar(v).items():
        if "VBA/" not in ad or ad.rsplit("/", 1)[-1] in ("dir", "_VBA_PROJECT") or ad.rsplit("/", 1)[-1].startswith("__SRP") or b"\xb9\0" not in d:
            continue
        k = d.rfind(b"\0Attribut")
        try:
            y = vba_ac(d[k - 3:]) if k > 2 else b""
        except (IndexError, struct.error):
            y = b""
        if re.search(rb"(?i)\b(?:sub|function|property)\b", y):
            continue
        g, yz = d[:k - 3] if k > 2 else d, []
        for m in re.finditer(rb"\xb9\0(..)", g, re.S):           # LitStr: uzunluk, yazı
            n = int.from_bytes(m.group(1), "little")
            x = g[m.end():m.end() + n]
            if 1 < n == len(x) and all(32 <= b < 127 or b >= 0xC0 or b in (9, 10, 13) for b in x):
                yz.append(x.decode("cp1254", "replace"))
        if yz:
            c.append((ad.rsplit("/", 1)[-1], yz))
    return c


def makrolar(v):
    """vbaProject.bin veya .doc/.xls → [(modül adı, kod)]"""
    c = []
    for ad, d in akislar(v).items():
        for m in re.finditer(rb"\x01.[\xb0-\xbf].{0,2}Attribut", d, re.S):
            try:
                y = vba_ac(d[m.start():])
            except (IndexError, struct.error):
                continue
            y = y.decode("cp1254", "replace")
            govde = "\n".join(s for s in y.replace("\0", "").split("\n") if not s.startswith("Attribute "))
            if govde.strip():
                c.append((ad.rsplit("/", 1)[-1], govde))
            break
    return c
