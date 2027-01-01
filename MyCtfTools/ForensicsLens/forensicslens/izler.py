"""Küçük iz dosyaları: Prefetch, kısayol (LNK), çöp kutusu, $MFT, $UsnJrnl, komut geçmişi, Linux giriş kayıtları."""
import os
import re
import struct

from . import zaman

# ==================== Prefetch ====================


def xpress_huffman(v, boy):
    """Windows 10 Prefetch sıkıştırması (LZXPRESS Huffman)"""
    c, k = bytearray(), 0
    while len(c) < boy and k + 256 < len(v):
        uz = []
        for b in v[k:k + 256]:
            uz += (b & 15, b >> 4)
        k += 256
        tablo, kod = {}, 0                              # (uzunluk, kod) → simge
        for n in range(1, 16):
            for s in range(512):
                if uz[s] == n:
                    tablo[(n, kod)] = s
                    kod += 1
            kod <<= 1
        hizli = [None] * 32768
        for (n, q), s in tablo.items():
            bas = q << 15 - n
            if bas < 32768:
                hizli[bas:bas + (1 << 15 - n)] = [(n, s)] * (1 << 15 - n)
        al = lambda k: v[k] | v[k + 1] << 8 if k + 1 < len(v) else 0
        bit, dolu = al(k) << 16 | al(k + 2), 32
        k += 4
        son = len(c) + 65536
        while len(c) < min(son, boy):
            e = hizli[bit >> 17 & 0x7FFF]
            if e is None:
                return bytes(c)
            n, s = e
            bit = bit << n & 0xFFFFFFFF
            dolu -= n
            if dolu < 16:
                bit |= al(k) << 16 - dolu
                k += 2
                dolu += 16
            if s < 256:
                c.append(s)
                continue
            s -= 256
            uzun, ub = s & 15, s >> 4
            if uzun == 15:
                uzun = v[k] if k < len(v) else 0
                k += 1
                if uzun == 255:
                    uzun = al(k)
                    k += 2
                    if uzun == 0:
                        uzun = al(k) | al(k + 2) << 16
                        k += 4
                    uzun -= 15
                uzun += 15
            uzun += 3
            uzak = (bit >> 32 - ub if ub else 0) + (1 << ub)
            bit = bit << ub & 0xFFFFFFFF
            dolu -= ub
            if dolu < 16:
                bit |= al(k) << 16 - dolu
                k += 2
                dolu += 16
            if uzak > len(c):
                return bytes(c)
            for _ in range(uzun):
                c.append(c[-uzak])
    return bytes(c[:boy])


def prefetch(v):
    """(program adı, çalışma sayısı, [tarihler], [kullandığı dosyalar]) veya None"""
    if v[:4] == b"MAM\x04":
        v = xpress_huffman(v[8:], struct.unpack("<I", v[4:8])[0])
    if v[4:8] != b"SCCA":
        return None
    s = struct.unpack("<I", v[:4])[0]
    ad = v[16:76].decode("utf-16-le", "replace").split("\0")[0]
    if s == 17:
        t, n = v[120:128], struct.unpack("<I", v[144:148])[0]
    elif s == 23:
        t, n = v[128:136], struct.unpack("<I", v[152:156])[0]
    else:
        t = v[128:192]
        n = struct.unpack("<I", v[208:212] if s == 26 or struct.unpack("<I", v[84:88])[0] >= 0x130 else v[200:204])[0]
    z = [x for x in (zaman.filetime(struct.unpack("<Q", t[i:i + 8])[0]) for i in range(0, len(t), 8)) if x]
    yer, boy = struct.unpack("<II", v[100:108])
    return ad, n, z, [x for x in v[yer:yer + boy].decode("utf-16-le", "replace").split("\0") if x]


# ==================== Kısayol (LNK) ====================

LNK = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F"


def lnk(v):
    """{hedef, args, klasor, zamanlar, boy, pc, mac, ag, surucu}"""
    if v[:20] != LNK:
        return None
    f = struct.unpack("<I", v[20:24])[0]
    c = {"oluşturulma": zaman.filetime(struct.unpack("<Q", v[28:36])[0]), "erişim": zaman.filetime(struct.unpack("<Q", v[36:44])[0]), "değişiklik": zaman.filetime(struct.unpack("<Q", v[44:52])[0]), "boy": struct.unpack("<I", v[52:56])[0], "hedef": ""}
    k = 76
    if f & 1:
        n = struct.unpack("<H", v[k:k + 2])[0]
        from .kayit import idlist
        c["hedef"] = "\\".join(idlist(v[k + 2:k + 2 + n]))
        k += 2 + n
    if f & 2:
        n, hb, lf, vo, yb, no, ek = struct.unpack("<7I", v[k:k + 28])
        b = v[k:k + n]
        if lf & 1:
            y = b[yb:].split(b"\0")[0].decode("latin-1")
            if hb >= 36:
                u = struct.unpack("<I", b[28:32])[0]
                y = b[u:].decode("utf-16-le", "replace").split("\0")[0] if u else y
            s = b[ek:].split(b"\0")[0].decode("latin-1")
            c["hedef"] = y + s or c["hedef"]
            if len(b) > vo + 16:
                _, tip, seri, yer = struct.unpack("<4I", b[vo:vo + 16])
                c["surucu"] = {2: "USB / çıkarılabilir", 3: "sabit disk", 4: "ağ", 5: "CD/DVD"}.get(tip, "") + f", seri no {seri >> 16:04X}-{seri & 0xFFFF:04X}" + (f", etiket {b[vo + yer:].split(bytes(1))[0].decode('latin-1')}" if b[vo + yer:vo + yer + 1].strip(b"\0") else "")
        if lf & 2:
            q = struct.unpack("<I", b[no + 8:no + 12])[0]
            c["ag"] = b[no + q:].split(b"\0")[0].decode("latin-1")
            c["hedef"] = c["ag"] + "\\" + b[ek:].split(b"\0")[0].decode("latin-1")
        k += n
    for bit, ad in ((4, "aciklama"), (8, "goreli"), (16, "klasor"), (32, "args"), (64, "simge")):
        if f & bit:
            n = struct.unpack("<H", v[k:k + 2])[0]
            k += 2
            c[ad] = v[k:k + 2 * n].decode("utf-16-le", "replace") if f & 128 else v[k:k + n].decode("latin-1")
            k += 2 * n if f & 128 else n
    m = v.find(b"\x60\0\0\0\x03\0\0\xa0", k)
    if m >= 0:
        c["pc"] = v[m + 16:m + 32].split(b"\0")[0].decode("latin-1")
        g = v[m + 48:m + 64]
        if len(g) == 16 and g[7] >> 4 == 1:
            c["mac"] = ":".join(f"{x:02x}" for x in g[10:16])
    if not c["hedef"]:
        c["hedef"] = c.get("goreli", "")
    return c


def lnk_rapor(v, r, kim, ad, kaynak="kısayol"):
    c = lnk(v)
    if not c or not c["hedef"]:
        return ""
    ek = [x for x in (c.get("args") and f"parametre: {c['args'][:300]}", c.get("surucu"), c.get("pc") and f"bilgisayar {c['pc']}", c.get("mac") and f"MAC {c['mac']}") if x]
    r.ekle("SON AÇILAN DOSYALAR", f"{kim}: {c['hedef']}   ({kaynak} {ad}" + (", " + ", ".join(ek) if ek else "") + (f", dosya {c['boy']} bayt, son değişiklik {zaman.yazi(c['değişiklik'])}" if c["boy"] and c["değişiklik"] else "") + ")")
    if c.get("args"):
        r.komut_bak(c["hedef"] + " " + c["args"], f"kısayol {ad}")
    return f"{c['hedef']} {c.get('args', '')} {c.get('aciklama', '')}"


def jumplist(v, r, kim, ad):
    c = []
    for m in list(re.finditer(re.escape(LNK), v))[:200]:
        try:
            c.append(lnk_rapor(v[m.start():m.start() + 8192], r, kim, ad[:20], "atlama listesi"))
        except (struct.error, IndexError):
            continue
    return "\n".join(x for x in c if x)


# ==================== Çöp kutusu ====================

def cop(v):
    """$I dosyası: (asıl yol, boy, silinme tarihi)"""
    if len(v) < 28 or v[:8] not in (b"\1" + b"\0" * 7, b"\2" + b"\0" * 7):
        return None
    boy, t = struct.unpack("<QQ", v[8:24])
    y = v[24:] if v[0] == 1 else v[28:]
    y = y[:len(y) // 2 * 2].decode("utf-16-le", "replace").split("\0")[0]
    return (y, boy, zaman.filetime(t)) if y else None


# ==================== $MFT ====================

class Mft:
    __slots__ = ("no", "ad", "ust", "silik", "klasor", "si", "fn", "veri", "akis", "boy")


def mft_kayit(b, no=0):
    """1024 baytlık FILE kaydı → Mft veya None"""
    if b[:4] != b"FILE" or len(b) < 1024:
        return None
    uy, un = struct.unpack("<HH", b[4:8])
    if not 40 <= uy <= 60 or un not in (3, 9):
        return None
    b = bytearray(b)
    for i in range(1, un):
        if b[512 * i - 2:512 * i] == b[uy:uy + 2]:
            b[512 * i - 2:512 * i] = b[uy + 2 * i:uy + 2 * i + 2]
    k, bay = struct.unpack("<HH", b[20:24])
    m = Mft()
    if uy >= 48:
        no = struct.unpack("<I", b[44:48])[0]
    m.no, m.ad, m.ust, m.silik, m.klasor, m.si, m.fn, m.veri, m.akis, m.boy = no, "", None, not bay & 1, bool(bay & 2), None, None, None, {}, 0
    en = -1
    while k + 16 < 1024:
        t, n = struct.unpack("<II", b[k:k + 8])
        if t == 0xFFFFFFFF or n < 16 or k + n > 1024:
            break
        dis, na, ny = b[k + 8], b[k + 9], struct.unpack("<H", b[k + 10:k + 12])[0]
        isim = bytes(b[k + ny:k + ny + 2 * na]).decode("utf-16-le", "replace") if na else ""
        if not dis:
            uz, yer = struct.unpack("<IH", b[k + 16:k + 22])
            d = bytes(b[k + yer:k + yer + uz])
            if t == 0x10 and len(d) >= 32:
                m.si = tuple(zaman.filetime(x) for x in struct.unpack("<4Q", d[:32]))
            elif t == 0x30 and len(d) >= 66:
                a = d[66:66 + 2 * d[64]].decode("utf-16-le", "replace")
                puan = {1: 3, 3: 2, 0: 1, 2: 0}.get(d[65], 0)
                if puan > en:
                    en, m.ad, m.ust = puan, a, int.from_bytes(d[:6], "little")
                    m.fn = tuple(zaman.filetime(x) for x in struct.unpack("<4Q", d[8:40]))
            elif t == 0x80:
                if isim:
                    m.akis[isim] = d
                else:
                    m.veri, m.boy = d, len(d)
        elif t == 0x80 and not isim:
            m.boy = struct.unpack("<Q", b[k + 48:k + 56])[0]
        elif t == 0x80:
            m.akis.setdefault(isim, b"")
        k += n
    return m if m.ad or m.veri or m.si else None


def mft_oku(v):
    """$MFT dosyası: {no: Mft}"""
    c = {}
    for i in range(0, len(v) - 1023, 1024):
        if v[i:i + 4] == b"FILE":
            m = mft_kayit(v[i:i + 1024], i // 1024)
            if m:
                c[i // 1024] = m
    return c


def mft_yol(c, m):
    p, gor = [m.ad], set()
    while m.ust is not None and m.ust != 5 and m.ust in c and m.ust not in gor and len(p) < 60:
        gor.add(m.ust)
        m = c[m.ust]
        p.append(m.ad)
    return "/".join(reversed(p))


def mft_rapor(v, r, yaz):
    """Tek başına verilen $MFT: dosya listesi, silinenler, küçük dosyaların içeriği"""
    c, sat, yazi = mft_oku(v), ["durum;yol;boy;oluşturma (UTC);değişiklik;kayıt değişikliği;erişim;gerçek oluşturma ($FILE_NAME)"], []
    for m in c.values():
        if not m.ad:
            continue
        y = mft_yol(c, m)
        t = m.si or m.fn or (None,) * 4
        sat.append(f"{'SİLİNMİŞ' if m.silik else 'var'};{y};{m.boy};{';'.join(zaman.yazi(x) for x in t)};{zaman.yazi(m.fn[0]) if m.fn else ''}")
        zaman_oyunu(r, y, m.si, m.fn)
        if m.silik and not m.klasor:
            r.ekle("SİLİNEN DOSYALAR", f"{y}   ({m.boy} bayt, son değişiklik {zaman.tr(t[1])})")
        for ad, d in [("", m.veri)] + list(m.akis.items()):
            if ad and ad not in ("Zone.Identifier", "SmartScreen") and not y.startswith("$"):
                r.supheli(f"Gizli veri akışı (ADS): {y}:{ad}")
            if d and len(d) > 3:
                yazi.append((y + (":" + ad if ad else ""), d))
        if t[0]:
            r.olay(t[0], "$MFT", f"oluşturuldu: {y}")
            r.olay(t[1], "$MFT", f"değişti: {y}")
    yaz("mft_dosya_listesi.csv", "\n".join(sat))
    return yazi, len(sat) - 1


def zaman_oyunu(r, y, si, fn):
    """Tarihi değiştirilmiş (timestomp) dosya mı?"""
    if si and fn and si[0] and fn[0] and re.search(r"(?i)\.(?:exe|dll|ps1|bat|vbs|scr|sys)$", y) and si[0].microsecond == 0 and (fn[0] - si[0]).days >= 1 and re.search(r"(?i)users/|temp/|programdata/|windows/system32/[^/]+$", y) and not re.search(r"(?i)appdata/local/(?:microsoft|google|programs)|package cache", y):
        r.ekle("ŞÜPHELİ BULGULAR", f"Tarihi değiştirilmiş (timestomp) olabilir: {y}, görünen oluşturma {zaman.yazi(si[0])}, gerçek {zaman.yazi(fn[0])} UTC")


# ==================== $UsnJrnl ====================

USN = {0x100: "oluşturuldu", 0x200: "silindi", 0x1000: "eski adı", 0x2000: "yeni adı", 0x1: "üzerine yazıldı", 0x2: "eklendi"}


def usn(v, r, yaz):
    k, c, n = 0, [], len(v)
    while k < n and v[k:k + 4096].count(0) == len(v[k:k + 4096]):
        k += 4096
    eski = {}
    while k + 60 < n:
        uz = struct.unpack("<I", v[k:k + 4])[0]
        if uz == 0 or v[k + 4:k + 8] not in (b"\2\0\0\0", b"\3\0\0\0") or uz > 1024 or uz < 60:
            k += 8
            continue
        o = 16 if v[k + 4] == 3 else 0
        no = int.from_bytes(v[k + 8:k + 14], "little")
        t, se = struct.unpack("<QI", v[k + 32 + o:k + 44 + o])
        na, ny = struct.unpack("<HH", v[k + 56 + o:k + 60 + o])
        ad = v[k + ny:k + ny + na].decode("utf-16-le", "replace")
        z = zaman.filetime(t)
        for bit, ne in USN.items():
            if se & bit and (bit >= 0x100 or se & 0x80000000):
                c.append(f"{zaman.yazi(z)};{ne};{ad};{no}")
        if se & 0x1000:
            eski[no] = ad
        elif se & 0x2000 and no in eski and eski[no] != ad:
            if not re.search(r"(?i)\.(?:tmp|log\d?|pf|etl|dat|mui|cat|manifest)$|^\$", ad):
                r.ekle("SİLİNEN DOSYALAR", f"Adı değiştirilmiş: {eski[no]} → {ad}   ({zaman.tr(z)}, $UsnJrnl)", z, "$UsnJrnl")
            eski.pop(no)
        elif se & 0x200 and se & 0x80000000 and re.search(r"(?i)\.(?:txt|exe|zip|rar|7z|docx?|xlsx?|pdf|png|jpe?g|ps1|bat|vbs|kdbx|py|lnk)$", ad):
            r.ekle("SİLİNEN DOSYALAR", f"Silinmiş: {ad}   ({zaman.tr(z)}, $UsnJrnl)", z, "$UsnJrnl")
        k += uz + 7 & ~7
    if c:
        yaz("usnjrnl.csv", "UTC;olay;ad;kayıt no\n" + "\n".join(c))
    return len(c)


# ==================== Linux ====================

def utmp(v, r, ad):
    """wtmp, btmp, utmp"""
    n = 0
    for i in range(0, len(v) - 383, 384):
        t, _, pid = struct.unpack("<hhi", v[i:i + 8])
        hat, kim, host = (v[i + a:i + a + b].split(b"\0")[0].decode("utf-8", "replace") for a, b in ((8, 32), (44, 32), (76, 256)))
        sn = struct.unpack("<i", v[i + 340:i + 344])[0]
        z = zaman.unix(sn)
        ip = v[i + 348:i + 364]
        if ip[:4].strip(b"\0") and not host:
            host = ".".join(map(str, ip[:4]))
        if z is None:
            continue
        n += 1
        if t == 7 or ad.startswith("btmp"):
            r.ekle("GİRİŞLER VE ÇIKIŞLAR", f"{'BAŞARISIZ giriş' if ad.startswith('btmp') else 'Giriş'}: {kim or '?'}, {hat}" + (f", nereden {host}" if host else "") + f"   {zaman.tr(z)}", z, ad)
        elif t == 2:
            r.ekle("GİRİŞLER VE ÇIKIŞLAR", f"Bilgisayar açıldı (çekirdek {host})   {zaman.tr(z)}", z, ad)
    return n


def komut_gecmisi(y, r, kim, ad):
    """bash, zsh, fish, PowerShell geçmişi"""
    z = None
    for s in y.split("\n"):
        s = s.rstrip("\r")
        m = re.fullmatch(r"#(\d{9,10})", s.strip())
        if m:
            z = zaman.unix(int(m.group(1)))
            continue
        m = re.match(r": (\d{9,10}):\d+;(.*)", s)
        if m:
            r.komut(kim, ad, m.group(2), zaman.unix(int(m.group(1))))
            continue
        if ad == "fish_history":
            m = re.match(r"- cmd: (.*)|\s+when: (\d+)", s)
            if m and m.group(1):
                z = m.group(1)
            elif m and isinstance(z, str):
                r.komut(kim, ad, z, zaman.unix(int(m.group(2))))
            continue
        r.komut(kim, ad, s, z)
        z = None


def linux(yol, y, r):
    """/etc altındaki ve benzeri küçük ayar dosyaları. İşlediyse True"""
    ad = os.path.basename(yol)
    p = "/" + yol.lower()
    kim = (re.search(r"/home/([^/]+)/", "/" + yol) or [None, "root" if "/root/" in p else ""])[1]
    if p.endswith("/etc/passwd"):
        for s in y.split("\n"):
            x = s.split(":")
            if len(x) >= 7 and x[2].isdigit() and (int(x[2]) == 0 or 1000 <= int(x[2]) < 60000 or not re.search(r"nologin|false|sync|halt|shutdown", x[6])):
                r.kullanici(x[0], tam=x[4].strip(","), ek=f"UID {x[2]}, klasör {x[5]}, kabuk {x[6].strip()}")
                if int(x[2]) == 0 and x[0] != "root":
                    r.supheli(f"root yetkili ikinci kullanıcı: {x[0]} (UID 0, /etc/passwd)")
                if x[1] not in ("x", "*", "!", ""):
                    r.ekle("PAROLA HASH'LERİ", f"{x[0]}:{x[1]}")
    elif p.endswith(("/etc/shadow", "/etc/shadow-")):
        for s in y.split("\n"):
            x = s.split(":")
            if len(x) >= 3 and len(x[1]) > 10:
                r.kullanici(x[0], ek=f"Parola değişimi: {zaman.yazi(zaman.unix(int(x[2]) * 86400))[:10]}" if x[2].isdigit() else "")
                r.ekle("PAROLA HASH'LERİ", f"{x[0]}:{x[1]}")
    elif p.endswith("/etc/hostname"):
        r.ekle("BİLGİSAYAR", f"Bilgisayar adı     : {y.strip()}")
    elif p.endswith(("/etc/os-release", "/usr/lib/os-release")):
        m = re.search(r'PRETTY_NAME="?([^"\n]+)', y)
        if m:
            r.ekle("BİLGİSAYAR", f"İşletim sistemi    : {m.group(1)}")
    elif p.endswith("/etc/timezone"):
        r.ekle("BİLGİSAYAR", f"Saat dilimi        : {y.strip()}")
    elif p.endswith("/etc/hosts"):
        for s in y.split("\n"):
            if s.strip() and not s.strip().startswith("#") and not re.search(r"localhost|ip6-|^127\.0\.1\.1|^::1|^f[ef]0", s):
                r.ekle("BAĞLANILAN AĞLAR", f"/etc/hosts: {s.strip()}")
    elif p.endswith("/etc/sudoers") or "/etc/sudoers.d/" in p:
        for s in y.split("\n"):
            if "NOPASSWD" in s and not s.strip().startswith("#"):
                r.supheli(f"Parolasız sudo ({ad}): {s.strip()}")
    elif re.search(r"/etc/cron(?:tab|\.d/|\.(?:hourly|daily|weekly|monthly)/)|/var/spool/cron/", p):
        for s in y.split("\n"):
            s = s.strip()
            if s and not s.startswith("#") and re.match(r"[\d*@]", s):
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"cron ({yol}): {s}")
                r.komut_bak(s, f"cron {yol}")
                if re.search(r"/tmp/|/dev/shm|curl|wget|base64|nc ", s):
                    r.supheli(f"Şüpheli zamanlanmış iş (cron, {yol}): {s}")
    elif re.search(r"/etc/systemd/system/[^/]+\.service$|/etc/rc\.local$|/etc/ld\.so\.preload$|/etc/profile\.d/", p):
        for s in re.findall(r"^\s*Exec\w+=(.*)$", y, re.M) if p.endswith(".service") else [s for s in y.split("\n") if s.strip() and not s.startswith("#") and s.strip() != "exit 0"][:20] if "profile.d" not in p else []:
            r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"{yol}: {s.strip()}")
            r.komut_bak(s, yol)
            if re.search(r"/tmp/|/dev/shm|/home/|curl|wget|base64", s) or "ld.so.preload" in p:
                r.supheli(f"Açılışta çalışan şüpheli dosya ({yol}): {s.strip()}")
    elif ad == "authorized_keys":
        for s in y.split("\n"):
            if s.strip():
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"SSH ile parolasız girebilen anahtar ({yol}): ...{s.strip()[-60:]}")
    elif ad == "known_hosts":
        for s in y.split("\n"):
            if s.strip():
                r.ekle("BAĞLANILAN AĞLAR", f"{kim}: SSH ile bağlanılan sunucu: {s.split(' ')[0]}")
    elif ad == ".gitconfig" or p.endswith("/.git/config"):
        for s in re.findall(r"(?:email|name|url)\s*=\s*(\S.*)", y):
            r.ekle("KAYITLI HESAPLAR VE FORMLAR", f"git ({yol}): {s}")
    elif re.search(r"/networkmanager/system-connections/|wpa_supplicant.*\.conf$|/netplan/", p):
        s1, s2 = re.search(r'^\s*ssid\s*=\s*"?([^"\n]+)', y, re.M | re.I), re.search(r'^\s*psk\s*=\s*"?([^"\n]+)', y, re.M | re.I)
        if s1:
            r.ekle("BAĞLANILAN AĞLAR", f"Wi-Fi: {s1.group(1)}")
        if s2:
            r.ekle("BULUNAN PAROLALAR", f"Wi-Fi {s1.group(1) if s1 else ''}: {s2.group(1)}   ({yol})")
    else:
        return False
    return True
