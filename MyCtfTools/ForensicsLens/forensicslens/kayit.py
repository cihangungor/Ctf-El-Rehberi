"""Windows kayıt defteri (registry) dosyalarını okur: SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat, Amcache.hve"""
import codecs
import re
import struct

from . import zaman

SZ, EXPAND, BINARY, DWORD, DWORD_BE, MULTI, QWORD = 1, 2, 3, 4, 5, 7, 11


class Kovan:
    def __init__(self, v):
        if v[:4] != b"regf":
            raise ValueError("registry dosyası değil")
        self.v = v
        self.ad = v[48:112].decode("utf-16-le", "replace").split("\0")[0]
        self.kok = Anahtar(self, struct.unpack("<I", v[36:40])[0])

    def hucre(self, k):
        if k == 0xFFFFFFFF or k + 4100 > len(self.v):
            return b""
        n = abs(struct.unpack("<i", self.v[4096 + k:4100 + k])[0])
        return self.v[4100 + k:4096 + k + n]

    def ac(self, yol):
        """'ControlSet001\\Services' → Anahtar veya None"""
        a = self.kok
        for p in yol.split("\\"):
            a = a.alt(p)
            if a is None:
                return None
        return a


class Anahtar:
    __slots__ = ("k", "h", "_alt", "ust")

    def __init__(self, kovan, konum, ust=None):
        self.k, self.h, self._alt, self.ust = kovan, kovan.hucre(konum), None, ust
        if self.h[:2] != b"nk" or len(self.h) < 76:
            raise ValueError("bozuk anahtar")

    @property
    def ad(self):
        n = struct.unpack("<H", self.h[72:74])[0]
        b = self.h[76:76 + n]
        return b.decode("latin-1") if self.h[2] & 0x20 else b.decode("utf-16-le", "replace")

    @property
    def yol(self):
        return (self.ust.yol + "\\" + self.ad) if self.ust and self.ust.ust else self.ad if self.ust else ""

    @property
    def zaman(self):
        return zaman.filetime(struct.unpack("<Q", self.h[4:12])[0])

    def altlar(self):
        if self._alt is None:
            self._alt = []
            if struct.unpack("<I", self.h[20:24])[0]:
                self._liste(struct.unpack("<I", self.h[28:32])[0], 0)
        return self._alt

    def _liste(self, k, der):
        b = self.k.hucre(k)
        t, n = b[:2], struct.unpack("<H", b[2:4])[0] if len(b) >= 4 else 0
        if t in (b"lf", b"lh"):
            konum = [struct.unpack("<I", b[4 + 8 * i:8 + 8 * i])[0] for i in range(n) if len(b) >= 8 + 8 * i]
        elif t in (b"li", b"ri"):
            konum = [struct.unpack("<I", b[4 + 4 * i:8 + 4 * i])[0] for i in range(n) if len(b) >= 8 + 4 * i]
        else:
            return
        for q in konum:
            if t == b"ri" and der < 4:
                self._liste(q, der + 1)
            else:
                try:
                    self._alt.append(Anahtar(self.k, q, self))
                except (ValueError, struct.error):
                    pass

    def alt(self, ad):
        return next((a for a in self.altlar() if a.ad.lower() == ad.lower()), None)

    def degerler(self):
        """{ad: (tür, ham)}"""
        n, k = struct.unpack("<II", self.h[36:44])
        c = {}
        if not n or k == 0xFFFFFFFF:
            return c
        l_ = self.k.hucre(k)
        for i in range(min(n, len(l_) // 4)):
            b = self.k.hucre(struct.unpack("<I", l_[4 * i:4 * i + 4])[0])
            if b[:2] != b"vk" or len(b) < 20:
                continue
            na, boy, yer, tur, bay = struct.unpack("<HIIIH", b[2:18])
            ad = b[20:20 + na].decode("latin-1" if bay & 1 else "utf-16-le", "replace")
            if boy >> 31:
                ham = b[8:8 + (boy & 0x7FFFFFFF)]
            else:
                ham = self.k.hucre(yer)
                if ham[:2] == b"db" and boy > 16344 and len(ham) >= 8:    # büyük veri parçalara bölünür
                    m, li = struct.unpack("<HI", ham[2:8])
                    q = self.k.hucre(li)
                    ham = b"".join(self.k.hucre(struct.unpack("<I", q[4 * j:4 * j + 4])[0])[:16344] for j in range(min(m, len(q) // 4)))
                ham = ham[:boy]
            c[ad] = (tur, ham)
        return c

    def deger(self, ad, yoksa=None):
        for a, (t, h) in self.degerler().items():
            if a.lower() == ad.lower():
                return coz(t, h)
        return yoksa


def coz(t, h):
    if t in (SZ, EXPAND, 6):
        return h[:len(h) // 2 * 2].decode("utf-16-le", "replace").split("\0")[0]
    if t == MULTI:
        return [x for x in h[:len(h) // 2 * 2].decode("utf-16-le", "replace").split("\0") if x]
    if t == DWORD and len(h) >= 4:
        return struct.unpack("<I", h[:4])[0]
    if t == DWORD_BE and len(h) >= 4:
        return struct.unpack(">I", h[:4])[0]
    if t == QWORD and len(h) >= 8:
        return struct.unpack("<Q", h[:8])[0]
    return h


def yuru(a, der=0):
    yield a
    if der < 40:
        for b in a.altlar():
            yield from yuru(b, der + 1)


def yazilar(k, sinir=400_000):
    """Bütün değerler yazı olarak: flag aramak için."""
    c, n = [], 0
    for a in yuru(k.kok):
        for ad, (t, h) in a.degerler().items():
            y = coz(t, h)
            if isinstance(y, list):
                y = " | ".join(y)
            elif isinstance(y, bytes):
                y = ikili_yazi(y)
            if y and not isinstance(y, int):
                c.append(f"{a.yol}\\{ad} = {y}")
                n += 1
                if n > sinir:
                    return c
    return c


def ikili_yazi(b):
    """İkili değerin içindeki okunabilir yazı"""
    if len(b) < 6 or len(b) > 200_000:
        return ""
    if len(b) % 2 == 0 and b[1::2].count(0) > len(b) * 0.4:
        s = b.decode("utf-16-le", "replace").strip("\0")
        if len(s) > 2 and sum(x.isprintable() for x in s) > len(s) * 0.9:
            return s
    m = re.findall(rb"[\x20-\x7e]{6,}", b)
    return " ".join(x.decode() for x in m[:20])


# ==================== neler var? ====================

def _set(k):
    """Kullanılan ControlSet"""
    s = k.ac("Select")
    n = s.deger("Current", 1) if s else 1
    for a in (f"ControlSet{n:03d}", "ControlSet001", "CurrentControlSet"):
        if k.kok.alt(a):
            return a
    return "ControlSet001"


def system(k, r):
    c = _set(k)
    a = k.ac(c + r"\Control\ComputerName\ComputerName")
    if a:
        r.ekle("BİLGİSAYAR", f"Bilgisayar adı     : {a.deger('ComputerName')}")
    a = k.ac(c + r"\Control\TimeZoneInformation")
    if a:
        bias = a.deger("ActiveTimeBias", a.deger("Bias", 0)) or 0
        bias = bias - (1 << 32) if bias >> 31 else bias
        r.ekle("BİLGİSAYAR", f"Saat dilimi        : {a.deger('TimeZoneKeyName') or a.deger('StandardName')} (UTC{-bias / 60:+g})")
    a = k.ac(c + r"\Control\Windows")
    s = a.deger("ShutdownTime") if a else None
    if isinstance(s, bytes) and len(s) == 8:
        r.ekle("BİLGİSAYAR", f"Son kapanış        : {zaman.tr(zaman.filetime(struct.unpack('<Q', s)[0]))}")
    a = k.ac(c + r"\Services\Tcpip\Parameters")
    if a and a.deger("Domain"):
        r.ekle("BİLGİSAYAR", f"Etki alanı (domain): {a.deger('Domain')}")
    a = k.ac(c + r"\Services\Tcpip\Parameters\Interfaces")
    for x in a.altlar() if a else ():
        d = x.degerler()
        ip = [x.deger(q) for q in ("DhcpIPAddress", "IPAddress")]
        ip = [z for q in ip if q for z in (q if isinstance(q, list) else [q]) if z and z != "0.0.0.0"]
        if ip:
            ag = [f"ağ geçidi {z}" for q in (x.deger("DhcpDefaultGateway"), x.deger("DefaultGateway")) if q for z in (q if isinstance(q, list) else [q]) if z]
            dns = x.deger("DhcpNameServer") or x.deger("NameServer") or ""
            r.ekle("BİLGİSAYAR", f"IP adresi          : {', '.join(dict.fromkeys(ip))}" + (f", {', '.join(dict.fromkeys(ag))}" if ag else "") + (f", DNS {dns}" if dns else "") + (f", DHCP {x.deger('DhcpServer')}" if "DhcpServer" in d and x.deger("DhcpServer") else ""))
    usb(k, c, r)
    sup = []
    a = k.ac(c + r"\Services")
    for x in a.altlar() if a else ():
        y = x.deger("ImagePath")
        if not isinstance(y, str) or not y:
            continue
        dll = x.alt("Parameters")
        dll = dll.deger("ServiceDll") if dll else None
        for q in (y, dll):
            if isinstance(q, str) and supheli_yol(q):
                sup.append((x.zaman, f"Servis {x.ad}: {q}"))
    for t, s in sup[:60]:
        r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"{s}   (son değişiklik {zaman.yazi(t)})")
    a = k.ac(c + r"\Control\Terminal Server")
    if a and a.deger("fDenyTSConnections") == 0:
        r.ekle("BİLGİSAYAR", "Uzak masaüstü (RDP): açık")
    a = k.ac(c + r"\Control\Session Manager\AppCompatCache")
    v = a.deger("AppCompatCache") if a else None
    if isinstance(v, bytes):
        for t, y in shimcache(v):
            r.program(y, t, "Shimcache (dosyanın tarihi)", kesin=False)
    a = k.ac(c + r"\Services\bam\State\UserSettings") or k.ac(c + r"\Services\bam\UserSettings")
    for u in a.altlar() if a else ():
        for ad, (t, h) in u.degerler().items():
            if len(h) >= 8 and "\\" in ad:
                r.program(ad, zaman.filetime(struct.unpack("<Q", h[:8])[0]), f"BAM, kullanıcı {u.ad.rsplit('-', 1)[-1]}")
    a = k.ac("MountedDevices")
    for ad, (t, h) in (a.degerler() if a else {}).items():
        y = h.decode("utf-16-le", "replace") if len(h) % 2 == 0 and h[:2] in (b"_\0", b"\\\0") else ""
        if "USBSTOR" in y and ad.startswith("\\DosDevices"):
            m = re.search(r"USBSTOR#(\S+?)#(\S+?)#", y)
            if m:
                r.usb_harf[m.group(2).split("&")[0].upper()] = ad[-2:]


def usb(k, c, r):
    a = k.ac(c + r"\Enum\USBSTOR")
    for t in a.altlar() if a else ():
        m = re.match(r"Disk&Ven_(.*?)&Prod_(.*?)(?:&Rev_(.*))?$", t.ad)
        ad = f"{m.group(1)} {m.group(2)}".replace("_", " ").strip() if m else t.ad
        for s in t.altlar():
            z = {}
            p = s.alt("Properties")
            p = p.alt("{83da6326-97a6-4088-9453-a1923f573b29}") if p else None
            for q, isim in (("0064", "ilk takılma"), ("0065", "ilk takılma"), ("0066", "son takılma"), ("0067", "son çıkarılma")):
                x = p.alt(q) if p else None
                if x is None and p is not None:
                    x = p.alt("0000" + q)
                if x:
                    for _, h in x.degerler().values():
                        if len(h) == 8:
                            z.setdefault(isim, zaman.filetime(struct.unpack("<Q", h)[0]))
                    for y in x.altlar():
                        for _, h in y.degerler().values():
                            if len(h) == 8:
                                z.setdefault(isim, zaman.filetime(struct.unpack("<Q", h)[0]))
            r.usb(ad, s.ad, s.deger("FriendlyName") or "", z, s.zaman)


SUP_YOL = re.compile(r"(?i)\\(?:temp|tmp|appdata|programdata|users\\public|downloads|desktop|perflogs|recycle[^\\]*|music|pictures|videos)\\|powershell|cmd(?:\.exe)?\s+/c|mshta|rundll32\s+\S*(?:javascript|temp)|regsvr32|certutil|bitsadmin|wscript|cscript|\.(?:vbs|js|ps1|bat|hta)\b|^\\\\\d")


def supheli_yol(y):
    return bool(SUP_YOL.search(y)) and not re.search(r"(?i)\\programdata\\microsoft\\windows defender\\|\\microsoft\\(?:onedrive|teams|edgeupdate)|\\dropbox\\|\\google\\(?:update|chrome)|package cache", y)


SISTEM = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "dllhost.exe", "conhost.exe", "taskhost.exe", "taskhostw.exe", "rundll32.exe", "lsm.exe", "ctfmon.exe", "dwm.exe", "sihost.exe", "runtimebroker.exe", "explorer.exe", "searchindexer.exe", "wmiprvse.exe", "cmd.exe", "powershell.exe"}


def taklit(yol):
    """Windows'un kendi programının adını taklit ediyor mu? Nedenini döndürür."""
    y = yol.lower().replace("/", "\\").strip('" ')
    y = re.split(r"(?<=\.exe)[\" ]", y)[0]
    ad = y.rsplit("\\", 1)[-1]
    if ad in SISTEM and "\\" in y and not re.search(r"\\windows\\(?:system32|syswow64|sysnative|servicing|softwaredistribution|\$?winsxs|ccmcache)|^%?(?:systemroot|windir)%?|^system32|\\wbem\\|\\i386\\|\\windowspowershell\\", y) and not (ad == "explorer.exe" and re.search(r"\\windows\\explorer\.exe$", y)) or ad in SISTEM and re.search(r"\\system32\\(?!wbem|windowspowershell|driverstore)[^\\]+\\[^\\]+$", y):
        return f"{ad} Windows'un programıdır ama olması gereken klasörde değil"
    if ad.endswith(".exe") and ad not in SISTEM and len(ad) >= 9:
        a = ad.translate(str.maketrans("01358", "olesb"))
        for s in SISTEM - {"cmd.exe", "dwm.exe", "lsm.exe"}:
            if a == s or len(a) == len(s) and sorted(a) == sorted(s) or a in (s.replace(".exe", "s.exe"), s.replace(".exe", ".exe.exe"), s.replace("ss", "s"), s.replace("vc", "cv")) and a != s:
                return f"adı {s} dosyasına benzetilmiş"
    return ""


def shimcache(v):
    """[(tarih, yol)] Windows 7 (64 bit), 8 ve 10"""
    c = []
    try:
        if v[:4] == b"\xee\x0f\xdc\xba":                # Windows 7
            n = struct.unpack("<I", v[4:8])[0]
            for i in range(min(n, 1024)):
                e = v[128 + 48 * i:176 + 48 * i]
                if len(e) == 48 and e[4:8] == b"\0\0\0\0":
                    uz, _, _, yer, t = struct.unpack("<HHIQQ", e[:24])
                    c.append((zaman.filetime(t), v[yer:yer + uz].decode("utf-16-le", "replace")))
                else:
                    e = v[128 + 32 * i:160 + 32 * i]
                    uz, _, yer, t = struct.unpack("<HHIQ", e[:16])
                    c.append((zaman.filetime(t), v[yer:yer + uz].decode("utf-16-le", "replace")))
        else:
            for m in re.finditer(rb"10ts|00ts", v):     # Windows 8, 10, 11
                k = m.start()
                n = struct.unpack("<H", v[k + 12:k + 14])[0]
                y = v[k + 14:k + 14 + n].decode("utf-16-le", "replace")
                q = k + 14 + n
                if m.group(0) == b"00ts":
                    q += 10
                if ":" in y and q + 8 <= len(v):
                    c.append((zaman.filetime(struct.unpack("<Q", v[q:q + 8])[0]), y))
    except struct.error:
        pass
    return [(t, y.replace("\\??\\", "")) for t, y in c if "\\" in y and y.isprintable()]


def software(k, r):
    a = k.ac(r"Microsoft\Windows NT\CurrentVersion")
    if a:
        n = a.deger("CurrentBuild") or a.deger("CurrentBuildNumber")
        ad = a.deger("ProductName") or "Windows"
        if str(n).isdigit() and int(n) >= 22000:
            ad = ad.replace("Windows 10", "Windows 11")
        r.ekle("BİLGİSAYAR", f"İşletim sistemi    : {ad} {a.deger('DisplayVersion') or a.deger('ReleaseId') or a.deger('CSDVersion') or ''} (derleme {n}" + (f".{a.deger('UBR')}" if a.deger("UBR") else "") + ")")
        t = a.deger("InstallDate")
        if isinstance(t, int):
            r.ekle("BİLGİSAYAR", f"Kurulum tarihi     : {zaman.tr(zaman.unix(t))}")
        if a.deger("RegisteredOwner"):
            r.ekle("BİLGİSAYAR", f"Kayıtlı sahibi     : {a.deger('RegisteredOwner')}" + (f", {a.deger('RegisteredOrganization')}" if a.deger("RegisteredOrganization") else ""))
        if a.deger("ProductId"):
            r.ekle("BİLGİSAYAR", f"Ürün kimliği       : {a.deger('ProductId')}")
    w = k.ac(r"Microsoft\Windows NT\CurrentVersion\Winlogon")
    if w:
        for q, ad in (("DefaultUserName", "Otomatik/son kullanıcı"), ("LastUsedUsername", "Son kullanıcı")):
            if w.deger(q):
                r.ekle("BİLGİSAYAR", f"{ad:19}: {w.deger(q)}")
        if w.deger("DefaultPassword"):
            r.ekle("BULUNAN PAROLALAR", f"Otomatik giriş parolası (Winlogon): {w.deger('DefaultUserName')} : {w.deger('DefaultPassword')}")
        for q, d in (("Shell", "explorer.exe"), ("Userinit", "userinit.exe")):
            y = w.deger(q)
            if isinstance(y, str) and (len(y.strip(", ").split(",")) > 1 or not y.lower().strip(", ").endswith(d)):
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"DİKKAT, Winlogon {q}: {y}")
    a = k.ac(r"Microsoft\Windows\CurrentVersion\Authentication\LogonUI")
    if a and a.deger("LastLoggedOnUser"):
        r.ekle("BİLGİSAYAR", f"Son oturum açan    : {a.deger('LastLoggedOnUser')}")
    for kok in ("", "Wow6432Node\\", "WOW6432Node\\"):
        calisan(k, kok + r"Microsoft\Windows\CurrentVersion", r, "bütün kullanıcılar")
        a = k.ac(kok + r"Microsoft\Windows\CurrentVersion\Uninstall")
        for x in a.altlar() if a else ():
            if x.deger("DisplayName") and not x.deger("SystemComponent"):
                t = x.deger("InstallDate")
                r.ekle("KURULU PROGRAMLAR", f"{x.deger('DisplayName')} {x.deger('DisplayVersion') or ''}   (kuruldu: {t if isinstance(t, str) and t else zaman.yazi(x.zaman)})")
        if kok and a:
            break
    a = k.ac(r"Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
    for x in a.altlar() if a else ():
        if x.deger("Debugger"):
            r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"DİKKAT, {x.ad} açılınca yerine çalışan: {x.deger('Debugger')}   ({zaman.yazi(x.zaman)})")
    a = k.ac(r"Microsoft\Windows NT\CurrentVersion\NetworkList")
    p, g = (a.alt("Profiles"), a.alt("Signatures")) if a else (None, None)
    mac = {}
    for y in yuru(g) if g else ():
        h = y.deger("DefaultGatewayMac")
        if isinstance(h, bytes) and len(h) == 6:
            mac[y.deger("ProfileGuid")] = ":".join(f"{q:02x}" for q in h)
    for x in p.altlar() if p else ():
        t = [_systemtime(x.deger(q)) for q in ("DateCreated", "DateLastConnected")]
        r.ekle("BAĞLANILAN AĞLAR", f"{x.deger('ProfileName')}   ({'Wi-Fi' if x.deger('NameType') == 0x47 else 'kablolu' if x.deger('NameType') == 6 else 'diğer'})   ilk {zaman.yazi(t[0])}, son {zaman.yazi(t[1])} (bilgisayarın yerel saati)" + (f", ağ geçidi MAC {mac[x.ad]}" if x.ad in mac else ""))
    a = k.ac(r"Microsoft\Windows Portable Devices\Devices")
    for x in a.altlar() if a else ():
        m = re.search(r"USBSTOR#\S+?#(\S+?)#", x.ad.upper())
        if m and x.deger("FriendlyName"):
            r.usb_harf[m.group(1).split("&")[0]] = x.deger("FriendlyName")
    a = k.ac(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
    for x in a.altlar() if a else ():
        y = x.deger("ProfileImagePath")
        if y and x.ad.count("-") >= 7:
            r.kullanici(y.rsplit("\\", 1)[-1], sid=x.ad)


def _systemtime(h):
    import datetime
    if isinstance(h, bytes) and len(h) == 16:
        y, a, _, g, s, d, sn, ms = struct.unpack("<8H", h)
        try:
            return datetime.datetime(y, a, g, s, d, sn)
        except ValueError:
            pass
    return None


def calisan(k, kok, r, kim):
    for ad in ("Run", "RunOnce", "RunServices", r"Policies\Explorer\Run"):
        a = k.ac(kok + "\\" + ad)
        for d, (t, h) in (a.degerler() if a else {}).items():
            y = coz(t, h)
            if taklit(str(y)):
                r.supheli(f"Açılışta çalışan {d} = {y}: {taklit(str(y))}")
            r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"{'DİKKAT, ' if supheli_yol(str(y)) else ''}{ad} ({kim}): {d} = {y}   (son değişiklik {zaman.yazi(a.zaman)})")


def ntuser(k, r, kim):
    calisan(k, r"Software\Microsoft\Windows\CurrentVersion", r, kim)
    e = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
    a = k.ac(r"Environment")
    for ad in ("UserInitMprLogonScript",):
        if a and a.deger(ad):
            r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"DİKKAT, giriş betiği ({kim}): {a.deger(ad)}")
    a = k.ac(e + r"\RunMRU")
    if a:
        d = {x: coz(*y) for x, y in a.degerler().items()}
        for h in d.get("MRUList", "") if isinstance(d.get("MRUList"), str) else "":
            if h in d:
                r.komut(kim, "Çalıştır penceresi (Win+R)", str(d[h]).removesuffix("\\1"))
    for yol, ad in ((r"Software\Microsoft\Internet Explorer\TypedURLs", "Adres çubuğuna yazılan adres (IE)"), (e + r"\TypedPaths", "Klasör penceresine yazılan yol")):
        a = k.ac(yol)
        for x, y in (a.degerler() if a else {}).items():
            if x.lower().startswith("url"):
                r.ekle("KULLANICININ YAZDIKLARI VE ARADIKLARI", f"{kim}: {ad}: {coz(*y)}")
    a = k.ac(e + r"\WordWheelQuery")
    if a:
        d = a.degerler()
        for i in _mru(d):
            r.ekle("KULLANICININ YAZDIKLARI VE ARADIKLARI", f"{kim}: Dosya Gezgini araması: {d[str(i)][1].decode('utf-16-le', 'replace').strip(chr(0))}")
    a = k.ac(e + r"\RecentDocs")
    if a:
        d = a.degerler()
        for i in _mru(d)[:150]:
            r.ekle("SON AÇILAN DOSYALAR", f"{kim}: {d[str(i)][1].decode('utf-16-le', 'replace').split(chr(0))[0]}" + (f"   ({zaman.tr(a.zaman)})" if i == _mru(d)[0] else ""))
    for ad in ("OpenSavePidlMRU", "LastVisitedPidlMRU", "OpenSaveMRU"):
        a = k.ac(e + "\\ComDlg32\\" + ad)
        for x in a.altlar() if a else ():
            if x.ad == "*":
                d = x.degerler()
                for i in _mru(d)[:60]:
                    y = "\\".join(idlist(d[str(i)][1])) if str(i) in d else ""
                    if y:
                        r.ekle("SON AÇILAN DOSYALAR", f"{kim}: Aç/Kaydet penceresinden: {y}")
    a = k.ac(e + r"\UserAssist")
    for g in a.altlar() if a else ():
        c = g.alt("Count")
        for ad, (t, h) in (c.degerler() if c else {}).items():
            y = codecs.decode(ad, "rot13")
            if y.startswith("UEME_CTL") or len(h) < 16:
                continue
            n = struct.unpack("<I", h[4:8])[0]
            t = struct.unpack("<Q", h[60:68])[0] if len(h) >= 68 else struct.unpack("<Q", h[8:16])[0]
            if len(h) < 68 and n >= 5:
                n -= 5
            r.program(_klasor(y.replace("UEME_RUNPATH:", "")), zaman.filetime(t), f"UserAssist, {kim}", n)
    a = k.ac(r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2")
    for x in a.altlar() if a else ():
        if x.ad.startswith("##"):
            r.ekle("BAĞLANILAN AĞLAR", f"{kim}: ağ paylaşımı {x.ad.replace('#', chr(92))}   ({zaman.tr(x.zaman)})")
    a = k.ac(r"Software\Microsoft\Terminal Server Client")
    s = a.alt("Servers") if a else None
    for x in s.altlar() if s else ():
        r.ekle("BAĞLANILAN AĞLAR", f"{kim}: uzak masaüstü ile bağlanmış: {x.ad}" + (f" (kullanıcı {x.deger('UsernameHint')})" if x.deger("UsernameHint") else "") + f"   ({zaman.tr(x.zaman)})")
    for yol, ad in ((r"Software\SimonTatham\PuTTY\Sessions", "PuTTY oturumu"), (r"Software\Martin Prikryl\WinSCP 2\Sessions", "WinSCP oturumu")):
        a = k.ac(yol)
        for x in a.altlar() if a else ():
            if x.deger("HostName"):
                p = x.deger("Password")
                r.ekle("BAĞLANILAN AĞLAR", f"{kim}: {ad}: {x.deger('UserName') or ''}@{x.deger('HostName')}")
                if p and "WinSCP" in ad:
                    r.ekle("BULUNAN PAROLALAR", f"WinSCP: {x.deger('UserName')}@{x.deger('HostName')} : {winscp(p, (x.deger('UserName') or '') + x.deger('HostName'))}")
    a = k.ac(r"Software\Microsoft\Office")
    for x in yuru(a) if a else ():
        if x.ad in ("File MRU", "Place MRU"):
            for ad, y in x.degerler().items():
                y = str(coz(*y))
                if ad.startswith("Item ") and "*" in y:
                    m = re.search(r"\[T([0-9A-F]+)\]", y)
                    r.ekle("SON AÇILAN DOSYALAR", f"{kim}: Office: {y.split('*', 1)[1]}" + (f"   ({zaman.tr(zaman.filetime(int(m.group(1), 16)))})" if m else ""))
        elif x.ad == "TrustRecords":
            for ad, (t, h) in x.degerler().items():
                if h[-4:] == b"\xff\xff\xff\x7f":
                    r.ekle("ÇALIŞTIRILAN PROGRAMLAR", f"DİKKAT: {kim} bu belgede makroyu etkinleştirmiş: {ad}   ({zaman.tr(zaman.filetime(struct.unpack('<Q', h[:8])[0]))})")


def winscp(p, anahtar):
    try:
        b = [(~(int(p[i:i + 2], 16) ^ 0xA3)) & 255 for i in range(0, len(p) - 1, 2)]
        if b[0] == 0xFF:
            n, b = b[2], b[3:]
        else:
            n, b = b[0], b[1:]
        b = b[b[0] + 1:][:n]
        return bytes(b).decode("latin-1").removeprefix(anahtar)
    except (ValueError, IndexError):
        return "?"


def _mru(d):
    if "MRUListEx" in d:
        h = d["MRUListEx"][1]
        return [i for i in struct.unpack(f"<{len(h) // 4}I", h[:len(h) // 4 * 4]) if str(i) in d]
    return sorted(int(x) for x in d if x.isdigit())


BILINEN = {"{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "Başlat Menüsü (ortak)", "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "C:\\Windows\\System32", "{6D809377-6AF0-444B-8957-A3773F02200E}": "C:\\Program Files", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "C:\\Program Files (x86)",
           "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "C:\\Windows\\SysWOW64", "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "C:\\Windows", "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "Görev çubuğu", "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "Başlat Menüsü"}


def _klasor(y):
    for g, a in BILINEN.items():
        if y.upper().startswith(g):
            return a + y[len(g):]
    return y


def sam(k, r):
    a = k.ac(r"SAM\Domains\Account\Users")
    adlar = a.alt("Names") if a else None
    kurulus = {}
    for x in adlar.altlar() if adlar else ():
        for t, _ in x.degerler().values():
            kurulus[t] = x.zaman
    for x in a.altlar() if a else ():
        if not re.fullmatch(r"[0-9A-Fa-f]{8}", x.ad):
            continue
        rid, f, v = int(x.ad, 16), x.deger("F"), x.deger("V")
        if not isinstance(v, bytes) or len(v) < 0xCC:
            continue

        def alan(i):
            yer, n = struct.unpack("<II", v[i:i + 8])
            return v[0xCC + yer:0xCC + yer + n].decode("utf-16-le", "replace")
        z = {}
        if isinstance(f, bytes) and len(f) >= 68:
            son, _, pw, _, hata = struct.unpack("<5Q", f[8:48])
            z = {"son giriş": zaman.filetime(son), "parola değişimi": zaman.filetime(pw), "son hatalı deneme": zaman.filetime(hata) if hata < 1 << 62 else None}
            z["giriş sayısı"] = struct.unpack("<H", f[66:68])[0]
            z["kapalı"] = bool(f[56] & 1)
        z["oluşturulma"] = kurulus.get(rid)
        ip = x.deger("UserPasswordHint")
        if isinstance(ip, bytes):
            ip = ip.decode("utf-16-le", "replace").strip("\0")
        r.kullanici(alan(12), rid=rid, tam=alan(24), aciklama=alan(36), ipucu=ip or "", **{"zaman": z})
    a = k.ac(r"SAM\Domains\Builtin\Aliases\00000220")      # Yöneticiler grubu
    c = a.deger("C") if a else None
    if isinstance(c, bytes) and len(c) > 0x34:
        yer, _, n = struct.unpack("<III", c[0x28:0x34])
        b = c[0x34 + yer:]
        for _ in range(min(n, 200)):
            if len(b) < 8:
                break
            u = 8 + 4 * b[1]
            if b[1] >= 5:
                r.yonetici.add(struct.unpack("<I", b[u - 4:u])[0])
            b = b[u:]


def amcache(k, r):
    a = k.ac(r"Root\InventoryApplicationFile")
    for x in a.altlar() if a else ():
        y, h = x.deger("LowerCaseLongPath"), x.deger("FileId") or ""
        if y:
            r.program(y, x.zaman, "Amcache" + (f", SHA1 {h[4:]}" if len(h) == 44 else ""), kesin=False)
    a = k.ac(r"Root\File")
    for x in yuru(a) if a else ():
        y, h = x.deger("15"), x.deger("101") or ""
        if y:
            r.program(y, x.zaman, "Amcache" + (f", SHA1 {h[4:]}" if len(h) == 44 else ""), kesin=False)


# ==================== kabuk öğeleri (LNK, shellbag, MRU) ====================

def idlist(b):
    """Kabuk öğesi listesini klasör adlarına çevirir."""
    c, k = [], 0
    while k + 2 <= len(b):
        n = struct.unpack("<H", b[k:k + 2])[0]
        if n < 3 or k + n > len(b):
            break
        o = b[k:k + n]
        k += n
        t = o[2]
        if t == 0x1F:
            g = o[4:20]
            if len(g) == 16:
                from .imaj import guid
                c.append({"20d04fe0-3aea-1069-a2d8-08002b30309d": "Bu bilgisayar", "645ff040-5081-101b-9f08-00aa002f954e": "Geri Dönüşüm Kutusu", "088e3905-0323-4b02-9826-5d99428e115f": "İndirilenler", "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Masaüstü", "d3162b92-9365-467a-956b-92703aca08af": "Belgeler"}.get(guid(g), ""))
        elif t & 0x70 == 0x20:
            m = re.match(rb"([A-Za-z]:)\\?\0", o[3:])
            c.append(m.group(1).decode() if m else "")
        elif t & 0x70 == 0x30:
            ad = ""
            m = o.rfind(b"\x04\x00\xef\xbe")
            if m > 0:
                sur = struct.unpack("<H", o[m - 2:m])[0]
                yer = m - 4 + {3: 20, 7: 36, 8: 40, 9: 44}.get(sur, 0)
                if sur >= 8:
                    yer = m - 4 + 46
                elif sur == 7:
                    yer = m - 4 + 38
                h = o[yer:]
                ad = h[:len(h) // 2 * 2].decode("utf-16-le", "replace").split("\0")[0]
            if not ad or not ad.isprintable():
                q = o[14:]
                ad = q[:len(q) // 2 * 2].decode("utf-16-le", "replace").split("\0")[0] if t & 4 else q.split(b"\0")[0].decode("latin-1")
            c.append(ad)
        elif t & 0x70 == 0x40:
            c.append(o[5:].split(b"\0")[0].decode("latin-1"))
        elif t == 0x61:
            m = re.search(rb"(?:https?|ftp)://[\x20-\x7e]+", o)
            c.append(m.group(0).decode() if m else "")
    return [x for x in c if x and x.isprintable()]


def shellbags(k, r, kim):
    """Kullanıcının açtığı klasörler"""
    for yol in (r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU", r"Software\Microsoft\Windows\Shell\BagMRU", r"Software\Microsoft\Windows\ShellNoRoam\BagMRU"):
        a = k.ac(yol)

        def in_(a, on, der):
            for ad, (_, h) in a.degerler().items():
                if ad.isdigit():
                    p = on + idlist(h)
                    if len(p) > len(on):
                        x = a.alt(ad)
                        r.ekle("AÇILAN KLASÖRLER (silinmiş veya USB'deki klasörler de görünür)", f"{kim}: {chr(92).join(p)}")
                        if x and der < 20:
                            in_(x, p, der + 1)
        if a:
            in_(a, [], 0)


def incele(v, r, kim="", ad=""):
    """Türünü içindekilere bakarak anlar. (kovan, tür adı)"""
    k = Kovan(v)
    alt = {a.ad.lower() for a in k.kok.altlar()}
    if "select" in alt or any(a.startswith("controlset0") for a in alt):
        system(k, r)
        t = "SYSTEM"
    elif "microsoft" in alt and ("classes" in alt or "policies" in alt or "clients" in alt):
        software(k, r)
        t = "SOFTWARE"
    elif "sam" in alt:
        sam(k, r)
        t = "SAM"
    elif "root" in alt and (k.ac(r"Root\InventoryApplicationFile") or k.ac(r"Root\File")):
        amcache(k, r)
        t = "Amcache"
    elif "software" in alt:
        ntuser(k, r, kim or "kullanıcı")
        shellbags(k, r, kim or "kullanıcı")
        t = "NTUSER.DAT"
    elif "local settings" in alt:
        shellbags(k, r, kim or "kullanıcı")
        t = "UsrClass.dat"
    else:
        t = "registry"
    return k, t
