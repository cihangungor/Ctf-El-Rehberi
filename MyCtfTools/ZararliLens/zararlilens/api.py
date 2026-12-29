"""Sanal işlemcideki programa verilen sahte Windows ve Linux işlevleri: dosya, ağ, işlem, kayıt defteri, hizmet, şifreleme.
Hiçbiri gerçek bilgisayara, ağa veya dosyaya dokunmaz; yalnızca programın ne istediğini kaydeder."""
import hashlib
import re
import struct
import time

from reverselens import kitaplik as K
from reverselens import sifre as S
from reverselens import taklit
from unicorn import UC_PROT_ALL, UcError

from .sanaldisk import Disk, taban

F, W, s32 = K.F, K.W, K.s32
GECERSIZ = (1 << 64) - 1
MODUL_YER, MODUL_BOY = 0x72000000, 0x400000
ISLEMLER = ["explorer.exe", "svchost.exe", "notepad.exe", "winlogon.exe", "lsass.exe", "chrome.exe", "firefox.exe", "msedge.exe", "RuntimeBroker.exe", "spoolsv.exe", "services.exe", "taskhostw.exe", "dllhost.exe", "iexplore.exe", "calc.exe", "cmd.exe", "powershell.exe", "OneDrive.exe", "Discord.exe", "steam.exe"]


def disk(t):
    d = t.kutu.get("disk")
    if d is None:
        o = getattr(t, "disk", None)
        d = t.kutu["disk"] = o.kopya() if o is not None else Disk()
    return d


def olay(t, tur, s):
    if len(t.s.olay) < 6000:
        t.s.olay.append((tur, str(s)[:2000]))


def m(t, i, gen):
    a = t.arg(i)
    return (t.gyazi if gen else t.cyazi)(a).decode("utf-8", "replace") if a > 0xFFFF else ""


def koy_m(t, a, s, gen, n=0):
    b = s.encode("utf-16-le", "replace") + b"\0\0" if gen else s.encode("latin-1", "replace") + b"\0"
    if a:
        t.koy(a, b[:n * (2 if gen else 1)] if n else b)
    return len(s)


def iki(*ad):
    """fn(t, genis) → hem A hem W sürümü"""
    def g(fn):
        for a in ad:
            W[a + "A"] = W[a] = lambda t: fn(t, False)
            W[a + "W"] = lambda t: fn(t, True)
        return fn
    return g


def w(*ad):
    def g(fn):
        for a in ad:
            W[a] = fn
        return fn
    return g


def f(*ad):
    def g(fn):
        for a in ad:
            F[a] = fn
            W.pop(a, None)
        return fn
    return g


# ==================== Windows: dosya ====================

@iki("CreateFile")
def _(t, gen):
    ad, er, dav = m(t, 0, gen), t.arg(1), t.arg(4) & 7
    if re.search(r"(?i)(?:CONIN|CONOUT)\$", ad):
        return 0x10 if "IN" in ad.upper() else 0x11
    if re.match(r"\\\\\.\\pipe", ad):
        olay(t, "adlandırılmış boru", ad)
    d = disk(t)
    yaz = bool(er & 0x40000000 or er & 0x10000000 or er & 2)
    olay(t, "dosya açma", ad + ("  (yazma)" if yaz else ""))
    if d.kendi and taban(ad).lower() == "challenge.exe" and not yaz:
        from .sanaldisk import Kayit
        return d.yeni([Kayit(ad, d.kendi, d.kendi), 0])
    k = d.ac(ad, True, yaz, dav in (2, 5), dav in (1, 2, 4))
    if k is None:
        t.kutu["hata"] = 2
        return GECERSIZ
    return d.yeni([k, 0])


def _dt(t, i=0):
    x = disk(t).tutamac.get(t.arg(i) & 0xFFFFFFFF)
    return x if isinstance(x, list) and hasattr(x[0], "v") else None


_oku = W["ReadFile"]


@w("ReadFile")
def _(t):
    x = _dt(t)
    if x is None:
        return _oku(t) if t.arg(0) in (0x10, 0) else (t.koy_say(t.arg(3), 0, 4) if t.arg(3) else 0, 0)[1]
    v = bytes(x[0].v[x[1]:x[1] + min(t.arg(2) & 0xFFFFFFFF, 48 << 20)])
    x[1] += len(v)
    t.koy(t.arg(1), v)
    if t.arg(3):
        t.koy_say(t.arg(3), len(v), 4)
    return 1


_yaz = W["WriteFile"]


@w("WriteFile")
def _(t):
    x = _dt(t)
    if x is None:
        return _yaz(t)
    v = t.bellek(t.arg(1), min(t.arg(2) & 0xFFFFFFFF, 48 << 20))
    disk(t).yazma(x[0], x[1], v)
    x[1] += len(v)
    if t.arg(3):
        t.koy_say(t.arg(3), len(v), 4)
    return 1


@w("SetFilePointer", "SetFilePointerEx")
def _(t):
    x = _dt(t)
    if x is None:
        return 0
    ex = "SetFilePointerEx" in t.adlar and t.adlar.get("SetFilePointerEx") == t.r("ip")
    if ex:
        i = 1 if t.x64 else 2                       # 32 bitte uzaklık iki kutu kaplar
        n = K.s64(t.arg(1)) if t.x64 else K.s64(t.arg(1) | t.arg(2) << 32)
        kip, cik = t.arg(i + 2) & 3, t.arg(i + 1)
    else:
        n, kip, cik = s32(t.arg(1)), t.arg(3) & 3, 0
    x[1] = max(0, [n, x[1] + n, len(x[0].v) + n, n][kip])
    if cik:
        t.koy_say(cik, x[1], 8)
    return 1 if ex else x[1]


@w("GetFileSize")
def _(t):
    x = _dt(t)
    if t.arg(1):
        t.koy_say(t.arg(1), 0, 4)
    return len(x[0].v) if x else 0xFFFFFFFF


@w("GetFileSizeEx")
def _(t):
    x = _dt(t)
    if x:
        t.koy_say(t.arg(1), len(x[0].v), 8)
    return int(bool(x))


@w("SetEndOfFile")
def _(t):
    x = _dt(t)
    if x:
        del x[0].v[x[1]:]
        x[0].yazildi = True
    return 1


@w("CloseHandle", "FindClose")
def _(t):
    disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    return 1


@iki("GetFileAttributes")
def _(t, gen):
    ad = m(t, 0, gen)
    if re.search(r"[\\/]$|^[A-Za-z]:\\?$|\\(?:Users|Desktop|Documents|Temp|AppData|Windows|Roaming|kali)$", ad):
        return 0x10
    k = disk(t).bul(ad)
    return 0x20 if k else 0xFFFFFFFF


@iki("GetFileAttributesEx")
def _(t, gen):
    k = disk(t).bul(m(t, 0, gen))
    if k:
        t.koy(t.arg(2), struct.pack("<I6III", 0x20, 0, 0, 0, 0, 0, 0, 0, len(k.v)))
    return int(k is not None)


@iki("PathFileExists")
def _(t, gen):
    return int(disk(t).bul(m(t, 0, gen)) is not None)


def _bulgu(t, ad, boy, dizin, gen):
    """WIN32_FIND_DATA"""
    y = struct.pack("<I6I2I2I", 0x10 if dizin else 0x20, 0, 0, 0, 0, 0, 0, 0, boy, 0, 0)
    return y + (ad.encode("utf-16-le")[:518].ljust(520, b"\0") + b"\0" * 28 if gen else ad.encode("latin-1", "replace")[:259].ljust(260, b"\0") + b"\0" * 14)


@iki("FindFirstFile", "FindFirstFileEx")
def _(t, gen):
    yol = m(t, 0, gen)
    d = disk(t)
    ex = t.arg(1) < 16                              # FindFirstFileEx: ikinci argüman bilgi düzeyi
    a = t.arg(2 if ex else 1)
    olay(t, "dosya arama", yol)
    if len(d.tutamac) > 3000:
        return GECERSIZ
    kalip = taban(yol)
    r = re.compile(re.escape(kalip).replace(r"\*\.\*", ".*").replace(r"\*", ".*").replace(r"\?", "."), re.I)
    derin = len(re.findall(r"[\\/]", yol))
    l_ = [(".", 0, 1), ("..", 0, 1)] + [(k.ad, len(k.v), 0) for k in d.d.values() if not k.silindi] if "*" in kalip else [(k.ad, len(k.v), 0) for k in d.d.values() if not k.silindi]
    l_ = [x for x in l_ if r.fullmatch(x[0])]
    if derin > 12 or not l_:
        t.kutu["hata"] = 2
        return GECERSIZ
    t.koy(a, _bulgu(t, *l_[0], gen))
    return d.yeni(("bul", l_[1:]))


@iki("FindNextFile")
def _(t, gen):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if not isinstance(x, tuple) or x[0] != "bul" or not x[1]:
        t.kutu["hata"] = 18
        return 0
    t.koy(t.arg(1), _bulgu(t, *x[1].pop(0), gen))
    return 1


W["GetLastError"] = lambda t: t.kutu.get("hata", 0)
W["SetLastError"] = lambda t: t.kutu.__setitem__("hata", t.arg(0))


@iki("DeleteFile")
def _(t, gen):
    ad = m(t, 0, gen)
    olay(t, "dosya silme", ad)
    return int(disk(t).sil(ad))


@iki("MoveFile", "MoveFileEx", "MoveFileWithProgress")
def _(t, gen):
    a, b = m(t, 0, gen), m(t, 1, gen)
    olay(t, "dosya adını değiştirme" if b else "dosya silme", f"{a}  →  {b}" if b else a)
    return int(disk(t).tasi(a, b) if b else disk(t).sil(a))


@iki("CopyFile", "CopyFileEx")
def _(t, gen):
    a, b = m(t, 0, gen), m(t, 1, gen)
    olay(t, "kendini kopyalama" if a.lower().endswith("challenge.exe") else "dosya kopyalama", b if a.lower().endswith("challenge.exe") else f"{a}  →  {b}")
    disk(t).tasi(a, b, True)
    return 1


@iki("CreateDirectory", "CreateDirectoryEx", "SetCurrentDirectory", "SetFileAttributes")
def _(t, gen):
    olay(t, "klasör veya özellik", m(t, 0, gen))
    return 1


@w("CreateFileMappingA", "CreateFileMappingW")
def _(t):
    x = _dt(t)
    return disk(t).yeni(("harita", x[0] if x else None, t.arg(4)))


@w("MapViewOfFile", "MapViewOfFileEx")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if not isinstance(x, tuple) or x[0] != "harita":
        return 0
    v = bytes(x[1].v) if x[1] else b""
    a = t.ayir(max(len(v), x[2], 16) + 0x1000) + 0xFFF & ~0xFFF
    t.koy(a, v)
    t.kutu.setdefault("harita", {})[a] = (x[1], len(v))
    return a


@w("UnmapViewOfFile", "FlushViewOfFile")
def _(t):
    x = t.kutu.get("harita", {}).get(t.arg(0))
    if x and x[0]:
        y = t.bellek(t.arg(0), x[1])
        if y != bytes(x[0].v):
            x[0].v[:] = y
            x[0].yazildi = True
    return 1


YOL = {0: "C:\\Users\\kali\\Desktop", 5: "C:\\Users\\kali\\Documents", 7: "C:\\Users\\kali\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 16: "C:\\Users\\kali\\Desktop", 26: "C:\\Users\\kali\\AppData\\Roaming", 28: "C:\\Users\\kali\\AppData\\Local", 35: "C:\\ProgramData", 36: "C:\\Windows", 37: "C:\\Windows\\System32", 38: "C:\\Program Files", 39: "C:\\Users\\kali\\Pictures", 40: "C:\\Users\\kali", 24: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"}


@iki("SHGetFolderPath", "SHGetFolderPathAndSubDir")
def _(t, gen):
    y = YOL.get(t.arg(1) & 0xFF, "C:\\Users\\kali")
    if "Startup" in y:
        olay(t, "kalıcılık", f"Başlangıç klasörünü istiyor: {y}")
    koy_m(t, t.arg(4), y, gen)
    return 0


@iki("SHGetSpecialFolderPath")
def _(t, gen):
    y = YOL.get(t.arg(2) & 0xFF, "C:\\Users\\kali")
    if "Startup" in y:
        olay(t, "kalıcılık", f"Başlangıç klasörünü istiyor: {y}")
    koy_m(t, t.arg(1), y, gen)
    return 1


@w("SHGetKnownFolderPath")
def _(t):
    a = t.ayir(200)
    koy_m(t, a, "C:\\Users\\kali\\Documents", True)
    t.koy_say(t.arg(3), a)
    return 0


@iki("GetTempPath")
def _(t, gen):
    return koy_m(t, t.arg(1), "C:\\Users\\kali\\AppData\\Local\\Temp\\", gen)


@iki("GetTempFileName")
def _(t, gen):
    koy_m(t, t.arg(3), m(t, 0, gen).rstrip("\\") + "\\" + m(t, 1, gen)[:3] + "1A2B.tmp", gen)
    return 0x1A2B


W["GetWindowsDirectoryA"] = lambda t: koy_m(t, t.arg(0), "C:\\Windows", False)
W["GetWindowsDirectoryW"] = lambda t: koy_m(t, t.arg(0), "C:\\Windows", True)
W["GetSystemDirectoryA"] = lambda t: koy_m(t, t.arg(0), "C:\\Windows\\System32", False)
W["GetSystemDirectoryW"] = lambda t: koy_m(t, t.arg(0), "C:\\Windows\\System32", True)
W["GetCurrentDirectoryA"] = lambda t: koy_m(t, t.arg(1), "C:\\Users\\kali\\Desktop", False)
W["GetCurrentDirectoryW"] = lambda t: koy_m(t, t.arg(1), "C:\\Users\\kali\\Desktop", True)
W["GetModuleFileNameA"] = lambda t: koy_m(t, t.arg(1), "C:\\Users\\kali\\Desktop\\challenge.exe", False)
W["GetModuleFileNameW"] = lambda t: koy_m(t, t.arg(1), "C:\\Users\\kali\\Desktop\\challenge.exe", True)
W["GetLogicalDrives"] = lambda t: 4
W["GetDriveTypeA"] = W["GetDriveTypeW"] = lambda t: 3
ORTAM = {"temp": "C:\\Users\\kali\\AppData\\Local\\Temp", "tmp": "C:\\Users\\kali\\AppData\\Local\\Temp", "appdata": "C:\\Users\\kali\\AppData\\Roaming", "localappdata": "C:\\Users\\kali\\AppData\\Local", "userprofile": "C:\\Users\\kali", "username": "kali", "computername": "BILGISAYAR", "windir": "C:\\Windows", "systemroot": "C:\\Windows", "programdata": "C:\\ProgramData", "public": "C:\\Users\\Public", "homedrive": "C:", "homepath": "\\Users\\kali", "home": "/home/kali", "user": "kali", "path": "/usr/bin", "allusersprofile": "C:\\ProgramData", "systemdrive": "C:"}


@iki("GetLogicalDriveStrings")
def _(t, gen):
    t.koy(t.arg(1), "C:\\\0\0".encode("utf-16-le" if gen else "latin-1"))
    return 4


@iki("ExpandEnvironmentStrings")
def _(t, gen):
    y = re.sub(r"%(\w+)%", lambda x: ORTAM.get(x.group(1).lower(), x.group(0)), m(t, 0, gen))
    if t.arg(1):
        koy_m(t, t.arg(1), y, gen)
    return len(y) + 1


@iki("GetEnvironmentVariable")
def _(t, gen):
    y = ORTAM.get(m(t, 0, gen).lower())
    olay(t, "ortam değişkeni okuma", m(t, 0, gen))
    return koy_m(t, t.arg(1), y, gen) if y else 0


@f("getenv", "secure_getenv")
def _(t):
    ad = t.cyazi(t.arg(0)).decode("latin-1")
    olay(t, "ortam değişkeni okuma", ad)
    y = ORTAM.get(ad.lower())
    if not y:
        return 0
    a = t.ayir(len(y) + 1)
    t.koy(a, y.encode() + b"\0")
    return a


# yazı işlevlerinin geniş (UTF-16) sürümleri ve yol işlevleri
def _gen_yaz(ad, fn):
    """fn(hedefteki, kaynak) → yeni içerik; dönüş: hedef adresi"""
    def g(t, gen):
        a, b = m(t, 0, gen), m(t, 1, gen)
        koy_m(t, t.arg(0), fn(a, b), gen)
        return t.arg(0)
    W[ad + "W"] = lambda t: g(t, True)
    W[ad + "A"] = W.get(ad + "A") or (lambda t: g(t, False))


_gen_yaz("lstrcpy", lambda a, b: b)
_gen_yaz("lstrcat", lambda a, b: a + b)
_gen_yaz("StrCpy", lambda a, b: b)
_gen_yaz("StrCat", lambda a, b: a + b)
F["wcscpy"] = lambda t: (koy_g(t, t.arg(0), t.gyazi(t.arg(1)).decode("utf-8", "replace")), t.arg(0))[1]
F["wcscat"] = lambda t: (koy_g(t, t.arg(0), (t.gyazi(t.arg(0)) + t.gyazi(t.arg(1))).decode("utf-8", "replace")), t.arg(0))[1]
F["wcscpy_s"] = lambda t: (koy_g(t, t.arg(0), t.gyazi(t.arg(2)).decode("utf-8", "replace")), 0)[1]
F["wcscat_s"] = lambda t: (koy_g(t, t.arg(0), (t.gyazi(t.arg(0)) + t.gyazi(t.arg(2))).decode("utf-8", "replace")), 0)[1]
F["towlower"] = lambda t: ord(chr(t.arg(0) & 0xFFFF).lower()[0])
F["towupper"] = lambda t: ord(chr(t.arg(0) & 0xFFFF).upper()[0])


def koy_g(t, a, s):
    t.koy(a, s.encode("utf-16-le" if t.win else "utf-32-le", "replace") + b"\0" * (2 if t.win else 4))


@w("wsprintfW", "swprintf_", "wnsprintfW_")
def _(t):
    y = K.bicimle(t, t.gyazi(t.arg(1)), 2, genis=True)
    koy_g(t, t.arg(0), y.decode("utf-8", "replace"))
    return len(y)


@f("swprintf", "_snwprintf", "swprintf_s")
def _(t):
    y = K.bicimle(t, t.gyazi(t.arg(2)), 3, genis=True) if t.arg(1) < 1 << 20 else K.bicimle(t, t.gyazi(t.arg(1)), 2, genis=True)
    koy_g(t, t.arg(0), y.decode("utf-8", "replace"))
    return len(y)


@f("mbstowcs")
def _(t):
    y = t.cyazi(t.arg(1)).decode("utf-8", "replace")
    koy_g(t, t.arg(0), y[:t.arg(2)])
    return len(y)


@f("wcstombs")
def _(t):
    y = t.gyazi(t.arg(1))
    t.koy(t.arg(0), y[:t.arg(2)] + b"\0")
    return len(y)


@iki("PathFindExtension")
def _(t, gen):
    s = m(t, 0, gen)
    k = s.rfind(".")
    return t.arg(0) + (k if k > max(s.rfind("\\"), s.rfind("/")) else len(s)) * (2 if gen else 1)


@iki("PathFindFileName")
def _(t, gen):
    s = m(t, 0, gen)
    return t.arg(0) + (max(s.rfind("\\"), s.rfind("/")) + 1) * (2 if gen else 1)


@iki("PathCombine")
def _(t, gen):
    koy_m(t, t.arg(0), m(t, 1, gen).rstrip("\\") + "\\" + m(t, 2, gen), gen)
    return t.arg(0)


@iki("PathAppend")
def _(t, gen):
    koy_m(t, t.arg(0), m(t, 0, gen).rstrip("\\") + "\\" + m(t, 1, gen).lstrip("\\"), gen)
    return 1


@iki("PathRemoveFileSpec")
def _(t, gen):
    s = m(t, 0, gen)
    koy_m(t, t.arg(0), s[:max(s.rfind("\\"), 0)], gen)
    return 1


@iki("PathAddExtension", "PathRenameExtension")
def _(t, gen):
    s = m(t, 0, gen)
    koy_m(t, t.arg(0), re.sub(r"\.[^.\\]*$", "", s) + m(t, 1, gen), gen)
    return 1


# ==================== Windows: mutex, kaynak, zaman ====================

@iki("CreateMutex", "CreateMutexEx")
def _(t, gen):
    s = m(t, 1 if t.arg(1) > 0xFFFF and t.arg(2) < 0xFFFF else 2, gen)
    if s:
        olay(t, "mutex", s)
    return 0x88


@iki("OpenMutex")
def _(t, gen):
    olay(t, "mutex", m(t, 2, gen))
    t.kutu["hata"] = 2
    return 0


@iki("CreateEvent", "OpenEvent", "CreateSemaphore")
def _(t, gen):
    s = m(t, 3, gen) or m(t, 2, gen)
    if s:
        olay(t, "mutex", f"{s}  (event / semafor)")
    return 0x8C


def _kaynak(t):
    """PE kaynaklarının ağacı: {(tür, ad): (rva, boy)}"""
    if "kaynak" in t.kutu:
        return t.kutu["kaynak"]
    c = {}
    b = next((x for x in t.k.bolum if x.ad == ".rsrc"), None)
    if b is not None:
        v = bytes(b.veri)

        def gez(o, yol, d):
            if d > 3 or o + 16 > len(v):
                return
            n = sum(struct.unpack_from("<HH", v, o + 12))
            for i in range(min(n, 500)):
                if o + 24 + 8 * i > len(v):
                    return
                ad, h = struct.unpack_from("<II", v, o + 16 + 8 * i)
                if ad >> 31:
                    q = ad & 0x7FFFFFFF
                    ad = v[q + 2:q + 2 + 2 * struct.unpack_from("<H", v, q)[0]].decode("utf-16-le", "replace").upper()
                if h >> 31:
                    gez(h & 0x7FFFFFFF, yol + (ad,), d + 1)
                elif h + 8 <= len(v):
                    c.setdefault((yol + (ad, 0))[:2], struct.unpack_from("<II", v, h))
        try:
            gez(0, (), 0)
        except (struct.error, IndexError):
            pass
    t.kutu["kaynak"] = c
    return c


@iki("FindResource", "FindResourceEx")
def _(t, gen):
    def al(i):
        a = t.arg(i)
        if a <= 0xFFFF:
            return a
        s = m(t, i, gen).upper()
        return int(s[1:]) if re.fullmatch(r"#\d+", s) else s
    ad, tur = al(1), al(2)
    tur = {"RCDATA": 10}.get(tur, tur)
    c = _kaynak(t)
    x = c.get((tur, ad)) or c.get((ad, tur)) or next((y for (a, b), y in c.items() if b in (ad, tur) and a not in (3, 14, 16, 24)), None)
    olay(t, "içindeki kaynağı okuma", f"{tur} / {ad}")
    return disk(t).yeni(("kaynak", x)) if x else 0


@w("LoadResource")
def _(t):
    x = disk(t).tutamac.get(t.arg(1) & 0xFFFFFFFF)
    return t.k.taban + x[1][0] if isinstance(x, tuple) and x[0] == "kaynak" else 0


W["LockResource"] = lambda t: t.arg(0)
W["FreeResource"] = lambda t: 0


@w("SizeofResource")
def _(t):
    x = disk(t).tutamac.get(t.arg(1) & 0xFFFFFFFF)
    return x[1][1] if isinstance(x, tuple) and x[0] == "kaynak" else 0


@w("GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime")
def _(t):
    t.koy_say(t.arg(0), disk(t).saat * 10 ** 7 + 116444736000000000, 8)
    return 0


@w("GetLocalTime", "GetSystemTime")
def _(t):
    x = time.gmtime(disk(t).saat)
    olay(t, "saate bakıyor", "GetLocalTime")
    t.koy(t.arg(0), struct.pack("<8H", x.tm_year, x.tm_mon, (x.tm_wday + 1) % 7, x.tm_mday, x.tm_hour, x.tm_min, x.tm_sec, 0))
    return 0


@f("time", "_time64", "_time32")
def _(t):
    d = disk(t)
    t.kutu["saate_bakti"] = True
    olay(t, "saate bakıyor", "time()")
    if t.arg(0):
        t.koy_say(t.arg(0), d.saat, 8 if t.x64 else 4)
    return d.saat


@f("GetTickCount", "GetTickCount64", "clock")
def _(t):
    return disk(t).tik or 1000 + t.cagri_say


W.pop("GetTickCount64", None)
F["localtime"] = F["gmtime"] = F["_localtime64"] = F["localtime64"] = lambda t: _tm(t, t.say(t.arg(0), 8 if t.x64 else 4))


def _tm(t, x):
    x = time.gmtime(x if 0 < x < 1 << 33 else disk(t).saat)
    a = t.ayir(64)
    t.koy(a, struct.pack("<9i", x.tm_sec, x.tm_min, x.tm_hour, x.tm_mday, x.tm_mon - 1, x.tm_year - 1900, (x.tm_wday + 1) % 7, x.tm_yday - 1, 0))
    return a


# ==================== Windows: kayıt defteri, hizmet ====================

KOK = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM", 0x80000003: "HKU", 0x80000005: "HKCC"}
KALICI = re.compile(r"(?i)\\(?:Run|RunOnce|RunServices|RunOnceEx)(?:\\|$)|Winlogon|Image File Execution|\\Services\\|AppInit_DLLs|Active Setup|Explorer\\Shell Folders|\\Policies\\Explorer\\Run|UserInitMprLogonScript")


def _anahtar(t, i):
    h = t.arg(i) & 0xFFFFFFFF
    x = disk(t).tutamac.get(h)
    return KOK.get(h) or (x[1] if isinstance(x, tuple) and x[0] == "reg" else "?")


def _reg_ac(cikis, olusur):
    def g(t, gen):
        y = _anahtar(t, 0) + "\\" + m(t, 1, gen)
        olay(t, "kayıt defteri anahtarı oluşturma" if olusur else "kayıt defteri açma", y)
        a = t.arg(cikis)
        if a:
            t.koy_say(a, disk(t).yeni(("reg", y)))
        return 0
    return g


for _a, _c, _o in (("RegOpenKeyEx", 4, 0), ("RegOpenKey", 2, 0), ("RegCreateKeyEx", 7, 1), ("RegCreateKey", 2, 1)):
    iki(_a)(_reg_ac(_c, _o))


def _reg_veri(t, tur, a, n, gen):
    v = t.bellek(a, min(n or 4096, 4096))
    if tur in (1, 2, 7) or tur > 11:
        return v.decode("utf-16-le", "replace").split("\0")[0] if gen else v.split(b"\0")[0].decode("latin-1")
    return str(int.from_bytes(v[:4], "little")) if tur == 4 else v[:64].hex()


@iki("RegSetValueEx")
def _(t, gen):
    k = _anahtar(t, 0)
    y = f"{k}\\{m(t, 1, gen) or '(Varsayılan)'} = {_reg_veri(t, t.arg(3), t.arg(4), t.arg(5), gen)}"
    olay(t, "kayıt defteri yazma", y)
    if KALICI.search(k):
        olay(t, "kalıcılık", f"Kayıt defteri: {y}")
    return 0


@iki("RegSetKeyValue")
def _(t, gen):
    k = _anahtar(t, 0) + "\\" + m(t, 1, gen)
    y = f"{k}\\{m(t, 2, gen)} = {_reg_veri(t, t.arg(3), t.arg(4), t.arg(5), gen)}"
    olay(t, "kayıt defteri yazma", y)
    if KALICI.search(k):
        olay(t, "kalıcılık", f"Kayıt defteri: {y}")
    return 0


@iki("RegQueryValueEx")
def _(t, gen):
    olay(t, "kayıt defteri okuma", f"{_anahtar(t, 0)}\\{m(t, 1, gen)}")
    return 2


@iki("RegDeleteValue", "RegDeleteKey", "RegDeleteTree")
def _(t, gen):
    olay(t, "kayıt defteri silme", f"{_anahtar(t, 0)}\\{m(t, 1, gen)}")
    return 0


W["OpenSCManagerA"] = W["OpenSCManagerW"] = lambda t: 0x90


@iki("CreateService")
def _(t, gen):
    y = f"Windows hizmeti: {m(t, 1, gen)} ({m(t, 2, gen)}), çalıştırdığı: {m(t, 7, gen)}"
    olay(t, "kalıcılık", y)
    return 0x94


@iki("OpenService")
def _(t, gen):
    olay(t, "hizmet", m(t, 1, gen))
    return 0x94


W["StartServiceA"] = W["StartServiceW"] = W["CloseServiceHandle"] = W["DeleteService"] = lambda t: 1


@w("ControlService")
def _(t):
    olay(t, "hizmet", "bir hizmeti durduruyor (ControlService)")
    return 1


# ==================== Windows: başka işlemler ====================

@w("CreateToolhelp32Snapshot")
def _(t):
    olay(t, "işlem listesine bakma", "CreateToolhelp32Snapshot")
    return disk(t).yeni(["surec", list(enumerate(ISLEMLER))])


def _surec(t, gen, ilk):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if not isinstance(x, list) or x[0] != "surec":
        return 0
    if ilk:
        x[1] = list(enumerate(ISLEMLER))
    if not x[1]:
        t.kutu["hata"] = 18
        return 0
    i, ad = x[1].pop(0)
    b = t.arg(1)
    p = struct.pack("<IIQQIIIII" if t.x64 else "<IIIIIIIII", 0, 4000 + 4 * i, 0, 0, 3, 4, 8, 0, 0) if not t.x64 else struct.pack("<IIIIQIIIII", 0, 0, 4000 + 4 * i, 0, 0, 0, 3, 4, 8, 0)
    # x64: cntUsage 4, pid 8, (12 boşluk), heapID 16, modul 24, iş parçacığı 28, üst 32, öncelik 36, bayrak 40, ad 44
    if t.x64:
        t.koy_say(b + 8, 4000 + 4 * i, 4)
        t.koy(b + 16, b"\0" * 28)
        koy_m(t, b + 44, ad, gen)
    else:
        t.koy(b + 4, p[:32])
        koy_m(t, b + 36, ad, gen)
    return 1


W["Process32First"] = lambda t: _surec(t, False, True)
W["Process32FirstW"] = lambda t: _surec(t, True, True)
W["Process32Next"] = lambda t: _surec(t, False, False)
W["Process32NextW"] = lambda t: _surec(t, True, False)


def _pid_ad(p):
    i = (p - 4000) // 4
    return ISLEMLER[i] if 0 <= i < len(ISLEMLER) and p >= 4000 else f"PID {p}"


def _hedef(t, i=0):
    h = t.arg(i) & 0xFFFFFFFF
    x = disk(t).tutamac.get(h)
    return x[1] if isinstance(x, tuple) and x[0] in ("islem", "is") else ("kendisi" if h == 0xFFFFFFFF else "")


@w("OpenProcess")
def _(t):
    ad = _pid_ad(t.arg(2) & 0xFFFFFFFF)
    if t.arg(2) & 0xFFFFFFFF == 1000:
        return 0xFFFFFFFF if not t.x64 else GECERSIZ
    olay(t, "başka işlemi açma", ad)
    return disk(t).yeni(("islem", ad))


@w("EnumProcesses")
def _(t):
    t.koy(t.arg(0), b"".join(struct.pack("<I", 4000 + 4 * i) for i in range(len(ISLEMLER)))[:t.arg(1)])
    t.koy_say(t.arg(2), 4 * len(ISLEMLER), 4)
    return 1


@iki("GetModuleBaseName", "GetProcessImageFileName")
def _(t, gen):
    return koy_m(t, t.arg(2) if t.arg(2) > 0xFFFF else t.arg(1), _hedef(t) or "challenge.exe", gen)


def _gizle(t, s):
    olay(t, "işleme gizlenme", s)


@w("VirtualAllocEx", "VirtualAllocExNuma")
def _(t):
    h = _hedef(t)
    if h and h != "kendisi":
        _gizle(t, f"{h}: içinde bellek ayırıyor (VirtualAllocEx, {t.arg(2)} bayt)")
    return t.ayir(t.arg(2) + 0x1000) + 0xFFF & ~0xFFF


def _uzak_yaz(t, h, v, ad):
    if h and h != "kendisi":
        _gizle(t, f"{h}: içine {len(v)} bayt yazıyor ({ad})")
    if len(v) >= 16 and len(t.kutu.setdefault("enjekte", [])) < 200:
        t.kutu["enjekte"].append((h, t.arg(1), v))
        if hasattr(t, "enjekte"):
            t.enjekte.append((h, t.arg(1), v))
    return 1


@w("WriteProcessMemory")
def _(t):
    v = t.bellek(t.arg(2), min(t.arg(3), 32 << 20))
    t.koy(t.arg(1), v)
    if t.arg(4):
        t.koy_say(t.arg(4), len(v))
    return _uzak_yaz(t, _hedef(t) or "başka işlem", v, "WriteProcessMemory")


W["NtWriteVirtualMemory"] = W["ZwWriteVirtualMemory"] = lambda t: W["WriteProcessMemory"](t) and 0


@w("ReadProcessMemory")
def _(t):
    t.koy(t.arg(2), t.bellek(t.arg(1), min(t.arg(3), 1 << 20)).ljust(min(t.arg(3), 1 << 20), b"\0"))
    if t.arg(4):
        t.koy_say(t.arg(4), t.arg(3))
    return 1


def _teknik(ad, metin, i=0, don=1):
    def g(t):
        _gizle(t, f"{_hedef(t, i) or 'başka işlem'}: {metin} ({ad})")
        return don
    W[ad] = g


_teknik("CreateRemoteThread", "içinde kod başlatıyor", don=0x98)
_teknik("CreateRemoteThreadEx", "içinde kod başlatıyor", don=0x98)
_teknik("RtlCreateUserThread", "içinde kod başlatıyor", don=0)
_teknik("NtUnmapViewOfSection", "asıl kodunu bellekten siliyor, yerine kendininkini koyacak (process hollowing)", don=0)
_teknik("ZwUnmapViewOfSection", "asıl kodunu bellekten siliyor, yerine kendininkini koyacak (process hollowing)", don=0)
_teknik("SetThreadContext", "çalışacağı yeri değiştiriyor (process hollowing / thread hijacking)")
_teknik("Wow64SetThreadContext", "çalışacağı yeri değiştiriyor (process hollowing / thread hijacking)")
_teknik("ResumeThread", "beklettiği işlemi devam ettiriyor")
_teknik("SuspendThread", "çalışan iş parçacığını durduruyor (thread hijacking)", don=0)
W["NtCreateThreadEx"] = lambda t: (_gizle(t, f"{_hedef(t, 3) or 'başka işlem'}: içinde kod başlatıyor (NtCreateThreadEx)"), 0)[1]
W["QueueUserAPC"] = lambda t: (_gizle(t, f"{_hedef(t, 1) or 'başka işlem'}: kuyruğuna kod ekliyor (QueueUserAPC, APC injection)"), 1)[1]
W["NtQueueApcThread"] = lambda t: (_gizle(t, f"{_hedef(t, 0) or 'başka işlem'}: kuyruğuna kod ekliyor (NtQueueApcThread, APC injection)"), 0)[1]
W["NtMapViewOfSection"] = W["ZwMapViewOfSection"] = lambda t: (_gizle(t, f"{_hedef(t, 1) or 'başka işlem'}: belleğine bölüm eşliyor (NtMapViewOfSection)"), 0)[1] if _hedef(t, 1) not in ("", "kendisi") else 0
W["OpenThread"] = lambda t: disk(t).yeni(("is", "başka işlemin iş parçacığı"))
W["TerminateProcess"] = lambda t: (olay(t, "işlem kapatma", _hedef(t) or "?"), 1)[1] if _hedef(t) not in ("", "kendisi") else F["exit"](t)
W["GetThreadContext"] = W["Wow64GetThreadContext"] = lambda t: 1


@iki("CreateProcess", "CreateProcessInternal")
def _(t, gen):
    a, b, bay = m(t, 0, gen), m(t, 1, gen), t.arg(5)
    s = b if a and b.lower().startswith((a.lower(), '"' + a.lower())) else (a + " " + b).strip()
    komut(t, s)
    d = disk(t)
    ad = taban(re.sub(r'^"([^"]+)".*', r"\1", a or b).split(" ")[0]) or "yeni işlem"
    if bay & 4:
        _gizle(t, f"{ad}: askıya alınmış olarak başlatıyor (CREATE_SUSPENDED)")
    p = t.arg(9)
    if p:
        t.koy(p, struct.pack("<QQII" if t.x64 else "<IIII", d.yeni(("islem", ad)), d.yeni(("is", ad)), 5000, 5004))
    return 1


def komut(t, s):
    olay(t, "komut çalıştırma", s)


@iki("ShellExecute")
def _(t, gen):
    f_, a, p = m(t, 1, gen), m(t, 2, gen), m(t, 3, gen)
    komut(t, f"{a} {p}".strip() + (f"   (fiil: {f_})" if f_ and f_ != "open" else ""))
    if f_.lower() == "runas":
        olay(t, "yetki yükseltme", f"Yönetici olarak çalıştırmak istiyor: {a} {p}")
    return 42


@iki("ShellExecuteEx")
def _(t, gen):
    a = t.arg(0)
    o = (24, 32, 40) if t.x64 else (16, 20, 24)
    al = lambda i: (t.gyazi if gen else t.cyazi)(t.say(a + o[i])).decode("utf-8", "replace") if t.say(a + o[i]) else ""
    komut(t, f"{al(1)} {al(2)}".strip())
    return 1


W["WinExec"] = lambda t: (komut(t, m(t, 0, False)), 42)[1]
F["system"] = F["popen"] = F["_popen"] = lambda t: (komut(t, t.cyazi(t.arg(0)).decode("utf-8", "replace")), 0)[1]
F["_wsystem"] = lambda t: (komut(t, t.gyazi(t.arg(0)).decode("utf-8", "replace")), 0)[1]


@f("execve", "execv", "execvp", "execl", "execlp", "execle")
def _(t):
    c = [t.cyazi(t.arg(0)).decode("utf-8", "replace")]
    l_ = "l" in next((a for a, x in t.adlar.items() if x == t.r("ip")), "execv")[4:]
    for i in range(1, 12):
        p = t.arg(i + 1) if l_ else t.say(t.arg(1) + i * t.n)
        if not p:
            break
        c.append(t.cyazi(p).decode("utf-8", "replace"))
    komut(t, " ".join(c))
    return 0xFFFFFFFF


# ---------------------------------------------------------------- casusluk

@iki("SetWindowsHookEx")
def _(t, gen):
    n = s32(t.arg(0))
    olay(t, "tuş kaydı", {2: "klavye tuşlarını dinliyor (WH_KEYBOARD)", 13: "klavye tuşlarını dinliyor (WH_KEYBOARD_LL)", 7: "fareyi dinliyor (WH_MOUSE)", 14: "fareyi dinliyor (WH_MOUSE_LL)"}.get(n, f"pencere mesajlarını dinliyor (SetWindowsHookEx, {n})"))
    return 0xA0


W["GetAsyncKeyState"] = W["GetKeyState"] = lambda t: (olay(t, "tuş kaydı", "basılan tuşlara bakıyor (GetAsyncKeyState)") if t.kutu.setdefault("tus", 0) == 0 else None, t.kutu.__setitem__("tus", 1), 0)[-1]
W["GetClipboardData"] = lambda t: (olay(t, "pano okuma", "GetClipboardData"), 0)[1]
W["SetClipboardData"] = lambda t: (olay(t, "pano değiştirme", "SetClipboardData (cüzdan adresini değiştiriyor olabilir)"), 1)[1]
W["BitBlt"] = lambda t: (olay(t, "ekran görüntüsü", "BitBlt"), 1)[1]
W["GetForegroundWindow"] = lambda t: 0x100
W["CryptUnprotectData"] = lambda t: (olay(t, "parola çalma", "CryptUnprotectData: tarayıcıda kayıtlı parolaları açıyor olabilir"), 0)[1]
W["MiniDumpWriteDump"] = lambda t: (olay(t, "parola çalma", f"{_hedef(t) or 'bir işlem'} belleğini dosyaya döküyor (MiniDumpWriteDump)"), 1)[1]
W["AdjustTokenPrivileges"] = lambda t: (olay(t, "yetki yükseltme", "AdjustTokenPrivileges"), 1)[1]
W["OpenProcessToken"] = lambda t: (t.koy_say(t.arg(2), 0xB0), 1)[1]
W["LookupPrivilegeValueA"] = lambda t: (olay(t, "yetki yükseltme", m(t, 1, False)), 1)[1]
W["LookupPrivilegeValueW"] = lambda t: (olay(t, "yetki yükseltme", m(t, 1, True)), 1)[1]
W["IsUserAnAdmin"] = lambda t: 1
W["SystemParametersInfoA"] = lambda t: (olay(t, "masaüstü resmini değiştirme", m(t, 2, False)) if t.arg(0) == 20 else None, 1)[1]
W["SystemParametersInfoW"] = lambda t: (olay(t, "masaüstü resmini değiştirme", m(t, 2, True)) if t.arg(0) == 20 else None, 1)[1]
W["GlobalMemoryStatusEx"] = lambda t: (t.koy(t.arg(0) + 4, struct.pack("<IQQ", 40, 16 << 30, 8 << 30)), 1)[1]
W["GetSystemInfo"] = W["GetNativeSystemInfo"] = lambda t: (t.koy(t.arg(0), struct.pack("<HHIQQQIIIHH", 9, 0, 4096, 65536, 0x7FFFFFFF0000, 255, 8, 8664, 65536, 6, 0) if t.x64 else struct.pack("<HHIIIIIIIHH", 0, 0, 4096, 65536, 0x7FFE0000, 255, 8, 586, 65536, 6, 0)), 0)[1]
W["WaitForSingleObject"] = lambda t: 0


# ==================== ağ ====================

def _ip(t, ad):
    """Alan adına sahte bir IP ver; sonra bağlanınca adı geri bulunur"""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ad):
        return bytes(int(x) & 255 for x in ad.split("."))
    n = t.kutu.setdefault("dns", {})
    for ip, a in n.items():
        if a == ad:
            return ip
    ip = bytes([198, 18, 0, len(n) + 1])
    n[ip] = ad
    return ip


def _ipad(t, ip):
    return t.kutu.get("dns", {}).get(bytes(ip)) or ".".join(map(str, ip))


F["WSAStartup"] = lambda t: 0
F["WSACleanup"] = F["closesocket"] = F["shutdown"] = F["setsockopt"] = F["ioctlsocket"] = F["WSAGetLastError"] = lambda t: 0
F["socket"] = F["WSASocketA"] = F["WSASocketW"] = lambda t: 5
for _a in ("WSAStartup", "socket", "connect", "send", "recv", "htons", "inet_addr", "gethostbyname", "closesocket", "bind", "listen", "accept", "getaddrinfo"):
    W.pop(_a, None)


@f("gethostbyname")
def _(t):
    ad = t.cyazi(t.arg(0)).decode("latin-1")
    olay(t, "alan adı sorgusu", ad)
    a = t.ayir(128)
    n = t.n
    t.koy(a + 64, _ip(t, ad))
    t.koy(a + 96, ad.encode("latin-1", "replace")[:30] + b"\0")
    t.koy_say(a + 48, a + 64)
    t.koy_say(a + 48 + n, 0)
    t.koy(a, struct.pack("<QQHH4xQ" if t.x64 and t.win else "<QQiiQ" if t.x64 else "<IIHHI" if t.win else "<IIiiI", a + 96, 0, 2, 4, a + 48))
    return a


def _adresler(t, gen):
    ad = m(t, 0, gen)
    sv = m(t, 1, gen)
    olay(t, "alan adı sorgusu", ad + (f":{sv}" if sv else ""))
    a = t.ayir(128)
    port = int(sv) if sv.isdigit() else {"http": 80, "https": 443}.get(sv, 0)
    t.koy(a + 64, struct.pack("<H", 2) + struct.pack(">H", port) + _ip(t, ad) + b"\0" * 8)
    if t.x64:
        t.koy(a, struct.pack("<iiiiQQQQ", 0, 2, 1, 6, 16, *((0, a + 64) if t.win else (a + 64, 0)), 0))
    else:
        t.koy(a, struct.pack("<iiiiIIII", 0, 2, 1, 6, 16, *((0, a + 64) if t.win else (a + 64, 0)), 0))
    t.koy_say(t.arg(3), a)
    return 0


F["getaddrinfo"] = lambda t: _adresler(t, False)
F["GetAddrInfoW"] = lambda t: _adresler(t, True)
F["freeaddrinfo"] = F["FreeAddrInfoW"] = lambda t: 0


@f("inet_addr")
def _(t):
    s = t.cyazi(t.arg(0)).decode("latin-1")
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s):
        return 0xFFFFFFFF
    olay(t, "ağ adresi", s)
    return int.from_bytes(_ip(t, s), "little")


@f("inet_pton", "InetPtonA", "inet_aton")
def _(t):
    aton = t.arg(0) > 0xFFFF
    s = t.cyazi(t.arg(0 if aton else 1)).decode("latin-1")
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s):
        return 0
    olay(t, "ağ adresi", s)
    t.koy(t.arg(1 if aton else 2), _ip(t, s))
    return 1


F["InetPtonW"] = lambda t: (olay(t, "ağ adresi", m(t, 1, True)), t.koy(t.arg(2), _ip(t, m(t, 1, True))), 1)[2]


@f("connect", "WSAConnect")
def _(t):
    v = t.bellek(t.arg(1), 28)
    if len(v) >= 8 and v[0] == 2:
        olay(t, "C2 bağlantısı", f"{_ipad(t, v[4:8])}:{v[2] << 8 | v[3]}")
    elif len(v) >= 24 and v[0] in (10, 23):
        import ipaddress
        olay(t, "C2 bağlantısı", f"[{ipaddress.ip_address(v[8:24])}]:{v[2] << 8 | v[3]}")
    return 0


@f("bind")
def _(t):
    v = t.bellek(t.arg(1), 8)
    if len(v) == 8 and v[0] == 2:
        olay(t, "bağlantı bekleme", f"{v[2] << 8 | v[3]} numaralı portu açıp bağlantı bekliyor")
    return 0


F["listen"] = lambda t: 0
F["accept"] = F["WSAAccept"] = lambda t: 6


@f("send", "sendto", "WSASend")
def _(t):
    v = t.bellek(t.arg(1), min(t.arg(2), 4096))
    if v:
        olay(t, "ağa gönderilen", v.decode("latin-1") if sum(32 <= c < 127 or c in (9, 10, 13) for c in v) > len(v) * 0.8 else v[:200].hex())
    x = t.bellek(t.arg(4), 8) if t.arg(4) > 0xFFFF else b""
    if len(x) == 8 and x[0] == 2:
        olay(t, "C2 bağlantısı", f"{_ipad(t, x[4:8])}:{x[2] << 8 | x[3]}  (UDP)")
    return t.arg(2)


F["recv"] = F["recvfrom"] = F["WSARecv"] = lambda t: 0


@iki("InternetOpen", "WinHttpOpen")
def _(t, gen):
    s = m(t, 0, gen)
    if s:
        olay(t, "user-agent", s)
    return disk(t).yeni(("net", "", 0, False))


W["WinHttpOpen"] = W["WinHttpOpenW"]


def _url(t, u, dosya=""):
    olay(t, "indirme" if dosya else "HTTP isteği", u + (f"  →  {dosya}" if dosya else ""))


@iki("InternetOpenUrl")
def _(t, gen):
    _url(t, m(t, 1, gen))
    return disk(t).yeni(("yanit", m(t, 1, gen)))


def _baglan(t, gen):
    h, p = m(t, 1, gen), t.arg(2) & 0xFFFF
    olay(t, "C2 bağlantısı", f"{h}:{p or 80}")
    ku, pa = (m(t, 3, gen), m(t, 4, gen)) if t.arg(3) > 0xFFFF else ("", "")
    if ku or pa:
        olay(t, "kullanıcı adı ve parola", f"{h}: {ku} / {pa}")
    return disk(t).yeni(("net", h, p))


iki("InternetConnect")(_baglan)
W["WinHttpConnect"] = lambda t: _baglan2(t)


def _baglan2(t):
    h, p = m(t, 1, True), t.arg(2) & 0xFFFF
    olay(t, "C2 bağlantısı", f"{h}:{p or 80}")
    return disk(t).yeni(("net", h, p))


def _istek(t, gen):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    h, p = (x[1], x[2]) if isinstance(x, tuple) and x[0] == "net" else ("", 0)
    fi, yol = m(t, 1, gen) or "GET", m(t, 2, gen)
    u = f"{'https' if p == 443 else 'http'}://{h}{'' if p in (0, 80, 443) else ':' + str(p)}{yol if yol.startswith('/') else '/' + yol}"
    olay(t, "HTTP isteği", f"{fi} {u}")
    return disk(t).yeni(("yanit", u))


iki("HttpOpenRequest")(_istek)
W["WinHttpOpenRequest"] = lambda t: _istek(t, True)


@iki("HttpSendRequest", "HttpAddRequestHeaders")
def _(t, gen):
    s = m(t, 1, gen)
    if s:
        olay(t, "HTTP başlığı", s)
    v = t.bellek(t.arg(3), min(t.arg(4), 2000)) if t.arg(3) > 0xFFFF and t.arg(4) < 1 << 20 else b""
    if v:
        olay(t, "ağa gönderilen", v.decode("latin-1"))
    return 1


W["WinHttpSendRequest"] = W["WinHttpReceiveResponse"] = W["InternetSetOptionA"] = W["InternetSetOptionW"] = W["InternetCloseHandle"] = W["WinHttpCloseHandle"] = W["InternetCheckConnectionA"] = W["InternetCheckConnectionW"] = lambda t: 1


@w("InternetReadFile", "WinHttpReadData")
def _(t):
    h = t.arg(0) & 0xFFFFFFFF
    x = disk(t).tutamac.get(h)
    v = b""
    if isinstance(x, tuple) and x[0] == "yanit" and h not in t.kutu.setdefault("okundu", set()):
        t.kutu["okundu"].add(h)
        v = b"ZararliLens sahte indirme"[:t.arg(2)]
        t.kutu["son_url"] = x[1]
    t.koy(t.arg(1), v)
    if t.arg(3):
        t.koy_say(t.arg(3), len(v), 4)
    return 1


W["WinHttpQueryDataAvailable"] = W["InternetQueryDataAvailable"] = lambda t: (t.koy_say(t.arg(1), 0 if t.arg(0) & 0xFFFFFFFF in t.kutu.get("okundu", ()) else 25, 4), 1)[1]


@iki("URLDownloadToFile", "URLDownloadToCacheFile")
def _(t, gen):
    u, d = m(t, 1, gen), m(t, 2, gen)
    _url(t, u, d or "önbellek")
    if d:
        k = disk(t).ac(d, False, True, True, True)
        k.v[:] = b"ZararliLens sahte indirme"
        k.yazildi = False
    return 0


@iki("FtpGetFile", "FtpPutFile")
def _(t, gen):
    olay(t, "indirme", f"FTP: {m(t, 1, gen)}  →  {m(t, 2, gen)}")
    return 1


@iki("DnsQuery_")
def _(t, gen):
    olay(t, "alan adı sorgusu", m(t, 0, gen))
    return 1


F["curl_easy_init"] = lambda t: 0x5000
F["curl_easy_setopt"] = lambda t: (olay(t, "HTTP isteği", t.cyazi(t.arg(2)).decode("latin-1")) if t.arg(1) == 10002 else None, 0)[1]


# ==================== şifreleme: CryptoAPI ====================

ALG = {0x6610: ("AES", 32), 0x660E: ("AES", 16), 0x660F: ("AES", 24), 0x6611: ("AES", 32), 0x6801: ("RC4", 16), 0x6601: ("DES", 8), 0x6603: ("3DES", 24), 0x6609: ("3DES", 16), 0x6602: ("RC2", 16)}
OZET = {0x8003: "md5", 0x8004: "sha1", 0x800C: "sha256", 0x800D: "sha384", 0x800E: "sha512"}
KIP = {1: "CBC", 2: "ECB", 3: "OFB", 4: "CFB"}


@w("CryptAcquireContextA", "CryptAcquireContextW", "CryptAcquireContext")
def _(t):
    t.koy_say(t.arg(0), 0xC0)
    return 1


W["CryptReleaseContext"] = W["CryptDestroyKey"] = W["CryptDestroyHash"] = W["CryptDuplicateKey"] = lambda t: 1


@w("CryptGenRandom")
def _(t):
    t.koy(t.arg(2), disk(t).rastgele(min(t.arg(1), 1 << 20)))
    return 1


@w("SystemFunction036", "RtlGenRandom", "ProcessPrng")
def _(t):
    t.koy(t.arg(0), disk(t).rastgele(min(t.arg(1), 1 << 20)))
    return 1


F["rand_s"] = lambda t: (t.koy(t.arg(0), disk(t).rastgele(4)), 0)[1]


@w("CryptCreateHash")
def _(t):
    t.koy_say(t.arg(4), disk(t).yeni(["ozet", OZET.get(t.arg(1) & 0xFFFF, "sha1"), bytearray()]))
    return 1


@w("CryptHashData")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if x:
        x[2] += t.bellek(t.arg(1), min(t.arg(2), 32 << 20))
    return 1


def _oz(t, x):
    y = hashlib.new(x[1], bytes(x[2])).digest()
    disk(t).ozet.append((x[1], bytes(x[2][:200]), y))
    return y


@w("CryptGetHashParam")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    y = _oz(t, x) if x else b""
    y = struct.pack("<I", len(y)) if t.arg(1) == 4 else y
    if t.arg(2):
        t.koy(t.arg(2), y)
    t.koy_say(t.arg(3), len(y), 4)
    return 1


@w("CryptDeriveKey")
def _(t):
    d = disk(t)
    x = d.tutamac.get(t.arg(2) & 0xFFFFFFFF)
    ad, n = ALG.get(t.arg(1) & 0xFFFF, ("AES", 32))
    n = (t.arg(3) >> 16) // 8 or n
    h = _oz(t, x) if x else b""
    if len(h) < n or ad in ("AES", "3DES") and x and x[1] in ("md5", "sha1"):
        a = bytes(c ^ 0x36 for c in h.ljust(64, b"\0"))
        b = bytes(c ^ 0x5C for c in h.ljust(64, b"\0"))
        h = hashlib.new(x[1], a).digest() + hashlib.new(x[1], b).digest() if x else h
    t.koy_say(t.arg(4), d.yeni(["anahtar", ad, h[:n], b"", "CBC" if ad != "RC4" else "", b"", True]))
    return 1


@w("CryptImportKey")
def _(t):
    v = t.bellek(t.arg(1), min(t.arg(2), 4096))
    if len(v) < 12:
        return 0
    tip, _, _, alg = struct.unpack("<BBHI", v[:8])
    if tip == 8:
        n = struct.unpack("<I", v[8:12])[0]
        t.koy_say(t.arg(5), disk(t).yeni(["anahtar", ALG.get(alg & 0xFFFF, ("AES", 32))[0], v[12:12 + n], b"", "CBC", b"", True]))
    else:
        olay(t, "RSA anahtarı", f"{'özel' if tip == 7 else 'açık'} anahtar, {v.hex()[:600]}")
        t.koy_say(t.arg(5), disk(t).yeni(["rsa", v]))
    return 1


@w("CryptGenKey")
def _(t):
    d = disk(t)
    ad, n = ALG.get(t.arg(1) & 0xFFFF, ("AES", 32))
    t.koy_say(t.arg(3), d.yeni(["anahtar", ad, d.rastgele(n), b"", "CBC", b"", True]))
    return 1


@w("CryptExportKey")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if not x or x[0] != "anahtar":
        return 0
    v = struct.pack("<BBHII", 8, 2, 0, next((a for a, b in ALG.items() if b[0] == x[1] and b[1] == len(x[2])), 0x6610), len(x[2])) + x[2]
    if t.arg(4):
        t.koy(t.arg(4), v)
    t.koy_say(t.arg(5), len(v), 4)
    return 1


@w("CryptSetKeyParam")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if x and x[0] == "anahtar":
        if t.arg(1) == 1:
            x[3] = t.bellek(t.arg(2), 16)
        elif t.arg(1) == 4:
            x[4] = KIP.get(t.say(t.arg(2), 4), "CBC")
    return 1


def blok(t, ad, kip, k, iv, v, coz, dolgu):
    """Şifreleme işlemini yap ve kaydet"""
    d = disk(t)
    try:
        y = S.rc4(k, v) if ad == "RC4" else S.blok(ad, kip, k, iv, v, coz, dolgu)
    except (ValueError, KeyError):
        y = v
    d.kripto(ad, kip, k, iv, v, y, coz)
    return y


def _capi(coz):
    def g(t):
        x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
        if not x or x[0] != "anahtar":
            return 0
        son = t.arg(2)
        a, na = (t.arg(4), t.arg(5))
        n = t.say(na, 4)
        v = t.bellek(a, min(n, 32 << 20)) if a else b""
        if not a:
            t.koy_say(na, (n // 16 + 1) * 16 if x[1] != "RC4" else n, 4)
            return 1
        ad, kip = x[1], x[4]
        iv = x[5] or x[3]
        bl = 8 if "DES" in ad else 16
        if ad == "RC4":
            onceki = x[5] or b""
            y = S.rc4(x[2], onceki + v)[len(onceki):]
            disk(t).kripto(ad, "", x[2], b"", v, y, coz)
            x[5] = onceki + v
        else:
            y = blok(t, ad, kip, x[2], iv, v, coz, bool(son))
            x[5] = b"" if son else (v[-bl:] if coz else y[-bl:]) if kip == "CBC" else iv
        t.koy(a, y)
        t.koy_say(na, len(y), 4)
        return 1
    return g


W["CryptEncrypt"], W["CryptDecrypt"] = _capi(False), _capi(True)


@iki("CryptStringToBinary")
def _(t, gen):
    import base64
    s = m(t, 0, gen)
    s = s[:t.arg(1)] if t.arg(1) else s
    try:
        y = bytes.fromhex(re.sub(r"\s", "", s)) if t.arg(2) & 0xFF in (4, 8, 12) else base64.b64decode(re.sub(r"-----[^-]+-----|\s", "", s) + "===")
    except ValueError:
        return 0
    if t.arg(3):
        t.koy(t.arg(3), y)
    if t.arg(4):
        t.koy_say(t.arg(4), len(y), 4)
    olay(t, "Base64 çözme", y[:500].decode("latin-1"))
    return 1


@iki("CryptBinaryToString")
def _(t, gen):
    import base64
    y = base64.b64encode(t.bellek(t.arg(0), min(t.arg(1), 1 << 20))).decode()
    if t.arg(3):
        koy_m(t, t.arg(3), y, gen)
    t.koy_say(t.arg(4), len(y) + 1, 4)
    return 1


# ==================== şifreleme: BCrypt (CNG) ====================

@w("BCryptOpenAlgorithmProvider")
def _(t):
    t.koy_say(t.arg(0), disk(t).yeni(["alg", m(t, 1, True), "CBC"]))
    return 0


@w("BCryptSetProperty")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if x and "ChainingMode" in m(t, 1, True):
        x[2 if x[0] == "alg" else 4] = m(t, 2, True).replace("ChainingMode", "")
    return 0


@w("BCryptGetProperty")
def _(t):
    ad = m(t, 1, True)
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    alg = x[1] if x else ""
    n = {"ObjectLength": 654, "BlockLength": 8 if "DES" in alg else 16, "HashDigestLength": {"MD5": 16, "SHA1": 20, "SHA512": 64, "SHA384": 48}.get(alg, 32)}.get(ad, 0)
    if t.arg(2):
        t.koy_say(t.arg(2), n, 4)
    if t.arg(4):
        t.koy_say(t.arg(4), 4, 4)
    return 0


@w("BCryptGenerateSymmetricKey")
def _(t):
    d = disk(t)
    x = d.tutamac.get(t.arg(0) & 0xFFFFFFFF) or ["alg", "AES", "CBC"]
    t.koy_say(t.arg(1), d.yeni(["anahtar", x[1], t.bellek(t.arg(4), t.arg(5) & 0xFF), b"", x[2], b"", True]))
    return 0


def _bc(coz):
    def g(t):
        x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
        if not x or x[0] != "anahtar":
            return 0xC0000008
        n = min(t.arg(2) & 0xFFFFFFFF, 32 << 20)
        v, iv = t.bellek(t.arg(1), n), t.bellek(t.arg(4), min(t.arg(5) & 0xFFFFFFFF, 16)) if t.arg(4) else b""
        dolgu = bool(t.arg(9) & 1)
        bl = 8 if "DES" in x[1] else 16
        if not t.arg(6):
            t.koy_say(t.arg(8), (n // bl + 1) * bl if dolgu and not coz else n, 4)
            return 0
        kip = x[4] if x[4] in ("CBC", "ECB", "CFB") else "CTR"
        if x[4] == "GCM":
            p = t.arg(3)
            na, nn = (t.say(p + 8), t.say(p + 16, 4)) if t.x64 else (t.say(p + 8), t.say(p + 12, 4))
            iv = t.bellek(na, min(nn, 16)) + b"\0\0\0\2"
        y = blok(t, x[1], kip, x[2], iv, v, coz, dolgu)
        if t.arg(4) and kip == "CBC":
            t.koy(t.arg(4), (v if coz else y)[-bl:])
        t.koy(t.arg(6), y)
        t.koy_say(t.arg(8), len(y), 4)
        return 0
    return g


W["BCryptEncrypt"], W["BCryptDecrypt"] = _bc(False), _bc(True)
W["BCryptGenRandom"] = lambda t: (t.koy(t.arg(1), disk(t).rastgele(min(t.arg(2), 1 << 20))), 0)[1]
W["BCryptCloseAlgorithmProvider"] = W["BCryptDestroyKey"] = W["BCryptDestroyHash"] = lambda t: 0
W["BCryptCreateHash"] = lambda t: (t.koy_say(t.arg(1), disk(t).yeni(["ozet", (disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF) or [0, "SHA256"])[1].lower(), bytearray()])), 0)[1]
W["BCryptHashData"] = lambda t: W["CryptHashData"](t) and 0


@w("BCryptFinishHash")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if x:
        t.koy(t.arg(1), _oz(t, x)[:t.arg(2)])
    return 0


@w("BCryptHash")
def _(t):
    x = disk(t).tutamac.get(t.arg(0) & 0xFFFFFFFF)
    if x:
        t.koy(t.arg(5), _oz(t, ["ozet", x[1].lower(), t.bellek(t.arg(3), t.arg(4))])[:t.arg(6)])
    return 0


# ==================== şifreleme: OpenSSL ====================

for _a, _n in (("MD5", 16), ("SHA1", 20), ("SHA256", 32), ("SHA512", 64)):
    def _g(t, a=_a, n=_n):
        y = _oz(t, ["ozet", a.lower(), t.bellek(t.arg(0), min(t.arg(1), 32 << 20))])
        h = t.arg(2) or t.ayir(64)
        t.koy(h, y)
        return h
    F[_a] = _g
    F[_a + "_Init"] = lambda t, a=_a: (t.kutu.setdefault("ozetler", {}).__setitem__(t.arg(0), ["ozet", a.lower(), bytearray()]), 1)[1]
    F[_a + "_Update"] = lambda t: (t.kutu["ozetler"][t.arg(0)][2].extend(t.bellek(t.arg(1), min(t.arg(2), 32 << 20))), 1)[1]
    F[_a + "_Final"] = lambda t: (t.koy(t.arg(0), _oz(t, t.kutu["ozetler"][t.arg(1)])), 1)[1]


@f("RAND_bytes", "RAND_pseudo_bytes")
def _(t):
    t.koy(t.arg(0), disk(t).rastgele(min(t.arg(1), 1 << 20)))
    return 1


F["getrandom"] = lambda t: (t.koy(t.arg(0), disk(t).rastgele(min(t.arg(1), 1 << 20))), t.arg(1))[1]
F["getentropy"] = lambda t: (t.koy(t.arg(0), disk(t).rastgele(min(t.arg(1), 256))), 0)[1]


def _evp_ad(ad):
    x = re.fullmatch(r"EVP_(aes|des|des_ede3?|rc4|chacha20|bf)(?:_(\d+))?(?:_(ecb|cbc|ctr|cfb\d*|ofb|gcm))?", ad)
    if not x:
        return None
    tur = {"aes": "AES", "des": "DES", "des_ede3": "3DES", "des_ede": "3DES", "rc4": "RC4", "chacha20": "CHACHA20"}.get(x.group(1), x.group(1))
    n = int(x.group(2) or 0) // 8 or {"DES": 8, "3DES": 24, "RC4": 16}.get(tur, 32)
    return tur, n, (x.group(3) or "").upper().replace("CFB128", "CFB")


_eski_bul = K.bul


def bul(ad, win, x64):
    a = ad.split("@")[0]
    if a.startswith("EVP_") and a not in F:
        e = _evp_ad(a)
        if e:
            return (lambda t: disk(t).yeni(("evp", e))), 0
        if a in ("EVP_sha256", "EVP_md5", "EVP_sha1", "EVP_sha512"):
            return (lambda t: disk(t).yeni(("evph", a[4:]))), 0
    if win and not (a.startswith("_Z")) and a in F and a not in W:
        g = F[a]
        if not x64:
            _eski_bul(ad, win, x64)                 # STDCALL tablosunu yükler
        return g, 0 if x64 else (K.STDCALL or {}).get(a, 0)
    return _eski_bul(ad, win, x64)


K.bul = bul


def _evp_kur(coz):
    def g(t):
        d = disk(t)
        q = t.kutu.setdefault("evp", {}).setdefault(t.arg(0), {"alg": None, "k": b"", "iv": b"", "tampon": b"", "dolgu": True})
        ex = t.kutu.get("evp_ex", True)
        k, iv = (t.arg(3), t.arg(4)) if ex else (t.arg(2), t.arg(3))
        x = d.tutamac.get(t.arg(1) & 0xFFFFFFFF)
        if x:
            q["alg"] = x[1]
        if q["alg"]:
            if k:
                q["k"] = t.bellek(k, q["alg"][1])
            if iv:
                q["iv"] = t.bellek(iv, 8 if "DES" in q["alg"][0] else 12 if q["alg"][2] == "GCM" else 16)
        q["coz"], q["tampon"], q["ham"], q["verilen"] = coz, b"", b"", 0
        return 1
    return g


def _evp_kurucu(ad, coz):
    g = _evp_kur(coz)
    F[ad + "_ex"] = lambda t: (t.kutu.__setitem__("evp_ex", True), g(t))[1]
    F[ad] = lambda t: (t.kutu.__setitem__("evp_ex", False), g(t))[1]


_evp_kurucu("EVP_EncryptInit", False)
_evp_kurucu("EVP_DecryptInit", True)
F["EVP_CipherInit_ex"] = lambda t: (t.kutu.__setitem__("evp_ex", True), _evp_kur(not t.arg(5) & 1)(t))[1]


def _evp_hesap(t, q, son):
    """Şimdiye kadar gelen verinin tamamını işle, daha önce verilmeyen bölümü döndür"""
    ad, n, kip = q["alg"] or ("AES", 32, "CBC")
    v, bl = q["ham"], 8 if "DES" in ad else 16
    if ad == "RC4":
        y = S.rc4(q["k"], v)
    elif ad == "CHACHA20":
        from .kripto import chacha20
        y = chacha20(q["k"], q["iv"][4:16], v, int.from_bytes(q["iv"][:4], "little"))
    elif kip in ("CTR", "CFB", "OFB", "GCM"):
        y = S.blok(ad, "CTR" if kip == "GCM" else kip, q["k"], q["iv"] + b"\0\0\0\2" if kip == "GCM" else q["iv"], v, q["coz"], False, 128)
    else:
        if not son:
            e = len(v) // bl * bl
            e -= bl if q["coz"] and e and e == len(v) and q["dolgu"] else 0
            y = S.blok(ad, kip or "ECB", q["k"], q["iv"], v[:e], q["coz"], False)
        else:
            try:
                y = S.blok(ad, kip or "ECB", q["k"], q["iv"], v, q["coz"], q["dolgu"])
            except ValueError:
                return b"", False
    c = y[q["verilen"]:]
    q["verilen"] = len(y)
    q["cikan"] = y
    return c, True


@f("EVP_EncryptUpdate", "EVP_DecryptUpdate", "EVP_CipherUpdate")
def _(t):
    q = t.kutu.get("evp", {}).get(t.arg(0))
    if q is None:
        return 0
    if not t.arg(1):                                # GCM: ek veri
        t.koy_say(t.arg(2), t.arg(4), 4)
        return 1
    q["ham"] += t.bellek(t.arg(3), min(t.arg(4) & 0xFFFFFFFF, 32 << 20))
    y, _ = _evp_hesap(t, q, False)
    t.koy(t.arg(1), y)
    t.koy_say(t.arg(2), len(y), 4)
    return 1


@f("EVP_EncryptFinal_ex", "EVP_DecryptFinal_ex", "EVP_EncryptFinal", "EVP_DecryptFinal", "EVP_CipherFinal_ex", "EVP_CipherFinal")
def _(t):
    q = t.kutu.get("evp", {}).get(t.arg(0))
    if q is None:
        return 0
    y, iyi = _evp_hesap(t, q, True)
    t.koy(t.arg(1), y)
    t.koy_say(t.arg(2), len(y), 4)
    ad, n, kip = q["alg"] or ("AES", 32, "CBC")
    disk(t).kripto(ad, kip, q["k"], q["iv"], q["ham"], q.get("cikan", b""), q["coz"])
    return int(iyi)


F["EVP_CIPHER_CTX_new"] = lambda t: t.ayir(256)
F["EVP_CIPHER_CTX_free"] = F["EVP_CIPHER_CTX_init"] = F["EVP_CIPHER_CTX_cleanup"] = F["EVP_CIPHER_CTX_reset"] = lambda t: 1
F["EVP_CIPHER_CTX_set_padding"] = lambda t: (t.kutu.setdefault("evp", {}).setdefault(t.arg(0), {"alg": None, "k": b"", "iv": b"", "tampon": b"", "dolgu": True}).__setitem__("dolgu", bool(t.arg(1))), 1)[1]


@f("EVP_BytesToKey")
def _(t):
    d = disk(t)
    x, h = d.tutamac.get(t.arg(0) & 0xFFFFFFFF), d.tutamac.get(t.arg(1) & 0xFFFFFFFF)
    alg, oz = x[1] if x else ("AES", 32, "CBC"), h[1] if h else "sha256"
    tuz, v = t.bellek(t.arg(2), 8) if t.arg(2) else b"", t.bellek(t.arg(3), min(t.arg(4), 4096))
    from .kripto import evp_anahtar
    k, iv = evp_anahtar(v, tuz, alg[1], 16 if "DES" not in alg[0] else 8, oz, t.arg(5) or 1)
    if t.arg(6):
        t.koy(t.arg(6), k)
    if t.arg(7):
        t.koy(t.arg(7), iv)
    return alg[1]


@f("PKCS5_PBKDF2_HMAC", "PKCS5_PBKDF2_HMAC_SHA1")
def _(t):
    sha1 = "PKCS5_PBKDF2_HMAC_SHA1" in t.adlar and t.adlar["PKCS5_PBKDF2_HMAC_SHA1"] == t.r("ip")
    p = t.bellek(t.arg(0), s32(t.arg(1))) if s32(t.arg(1)) >= 0 else t.cyazi(t.arg(0))
    x = None if sha1 else disk(t).tutamac.get(t.arg(5) & 0xFFFFFFFF)
    n, c = (t.arg(5), t.arg(6)) if sha1 else (t.arg(6), t.arg(7))
    t.koy(c, hashlib.pbkdf2_hmac("sha1" if sha1 else x[1] if x else "sha256", p, t.bellek(t.arg(2), t.arg(3)), max(1, min(t.arg(4), 1_000_000)), n))
    return 1


@f("AES_set_encrypt_key", "AES_set_decrypt_key")
def _(t):
    t.kutu.setdefault("aes", {})[t.arg(2)] = t.bellek(t.arg(0), t.arg(1) // 8)
    return 0


@f("AES_cbc_encrypt")
def _(t):
    k = t.kutu.get("aes", {}).get(t.arg(3), b"\0" * 16)
    n, iv, sif = min(t.arg(2), 32 << 20), t.bellek(t.arg(4), 16), t.arg(5) & 1
    v = t.bellek(t.arg(0), n)
    if sif:
        v = v.ljust(n + 15 & ~15, b"\0")
    y = blok(t, "AES", "CBC", k, iv, v, not sif, False)
    t.koy(t.arg(1), y)
    t.koy(t.arg(4), (y if sif else v)[-16:])
    return 0


def _aes_blok(sif, i):
    def g(t):
        v = t.bellek(t.arg(0), 16)
        t.koy(t.arg(1), blok(t, "AES", "ECB", t.kutu.get("aes", {}).get(t.arg(2), b"\0" * 16), b"", v, not (sif if sif is not None else t.arg(3) & 1), False))
        return 0
    return g


F["AES_encrypt"], F["AES_decrypt"], F["AES_ecb_encrypt"] = _aes_blok(True, 0), _aes_blok(False, 0), _aes_blok(None, 0)
F["RC4_set_key"] = lambda t: (t.kutu.setdefault("rc4", {}).__setitem__(t.arg(0), [t.bellek(t.arg(2), t.arg(1) & 0x1FF), b""]), 0)[1]


@f("RC4")
def _(t):
    x = t.kutu.get("rc4", {}).get(t.arg(0))
    if x:
        v = t.bellek(t.arg(2), min(t.arg(1), 32 << 20))
        y = S.rc4(x[0], x[1] + v)[len(x[1]):]
        disk(t).kripto("RC4", "", x[0], b"", v, y)
        x[1] += v
        t.koy(t.arg(3), y)
    return 0


# ==================== C kitaplığı: dosya ====================

def _fd(t, x):
    d = disk(t).tutamac.get(x & 0xFFFFFFFF if x < 1 << 32 else x)
    if d is None:
        d = t.kutu.get("dosyalar_", {}).get(x)
    return d if isinstance(d, list) and hasattr(d[0], "v") else None


def _fopen(t, ad, kip):
    olay(t, "dosya açma", f"{ad}  ({kip})")
    d = disk(t)
    if ad.startswith(("/dev/urandom", "/dev/random")):
        from .sanaldisk import Kayit
        k = Kayit(ad, b"")
        k.ilk = "rnd"
    elif ad.startswith(("/proc/", "/sys/", "/etc/")):
        return None
    elif d.kendi and taban(ad).lower() in ("challenge", "challenge.exe") and kip[:1] == "r":
        from .sanaldisk import Kayit
        k = Kayit(ad, d.kendi, d.kendi)
    else:
        k = d.ac_kip(ad, kip)
    if k is None:
        if "flag" in ad.lower() and not d.ornek and kip[:1] == "r":
            k = d.ac(ad, True, False, False, True)
            k.v[:] = b"flag.txt iceriginiz burada olur\n"
            k.yazildi = False
        else:
            return None
    return [k, len(k.v) if kip[:1] == "a" else 0]


def _fp(t, x):
    a = t.ayir(256)
    t.kutu.setdefault("dosyalar_", {})[a] = x
    return a


@f("fopen", "fopen64", "freopen", "_fsopen")
def _(t):
    x = _fopen(t, t.cyazi(t.arg(0)).decode("utf-8", "replace"), t.cyazi(t.arg(1), 8).decode("latin-1"))
    return _fp(t, x) if x else 0


@f("_wfopen", "_wfsopen")
def _(t):
    x = _fopen(t, t.gyazi(t.arg(0)).decode("utf-8", "replace"), t.gyazi(t.arg(1), 8).decode("latin-1"))
    return _fp(t, x) if x else 0


@f("fopen_s", "_wfopen_s")
def _(t):
    gen = t.adlar.get("_wfopen_s") == t.r("ip")
    x = _fopen(t, m(t, 1, gen), m(t, 2, gen))
    t.koy_say(t.arg(0), _fp(t, x) if x else 0)
    return 0 if x else 2


@f("open", "open64", "_open", "openat", "creat", "_wopen")
def _(t):
    i = 1 if t.adlar.get("openat") == t.r("ip") else 0
    ad = m(t, i, t.adlar.get("_wopen") == t.r("ip"))
    b = 0x241 if t.adlar.get("creat") == t.r("ip") else t.arg(i + 1)
    olus, bos, ek = (b & 0x100, b & 0x200, b & 8) if t.win else (b & 0o100, b & 0o1000, b & 0o2000)
    kip = ("r" if not b & 3 else "w" if bos else "a" if ek else "r+") if not (olus and b & 3) else "w" if bos or not disk(t).bul(ad) else "r+"
    x = _fopen(t, ad, kip)
    return disk(t).yeni(x) if x else 0xFFFFFFFF


def _oku_n(t, x, n):
    if x[0].ilk == "rnd":
        return disk(t).rastgele(min(n, 1 << 20))
    v = bytes(x[0].v[x[1]:x[1] + n])
    x[1] += len(v)
    return v


def _sar(ad, i, fn):
    """Dosya tutamacı bizimse sanal diske, değilse eski işleve"""
    for a in ad if isinstance(ad, tuple) else (ad,):
        e = F.get(a)
        F[a] = lambda t, e=e: (lambda x: fn(t, x) if x is not None else e(t) if e else 0)(_fd(t, t.arg(i)))


_sar(("read", "_read", "__read"), 0, lambda t, x: (lambda v: (t.koy(t.arg(1), v), len(v))[1])(_oku_n(t, x, min(t.arg(2), 32 << 20))))
_sar(("fread", "fread_unlocked"), 3, lambda t, x: (lambda v: (t.koy(t.arg(0), v), len(v) // max(1, t.arg(1)))[1])(_oku_n(t, x, min(t.arg(1) * t.arg(2), 32 << 20))))


def _yaz_n(t, x, v):
    disk(t).yazma(x[0], x[1], v)
    x[1] += len(v)
    return len(v)


_sar(("write", "_write", "__write"), 0, lambda t, x: _yaz_n(t, x, t.bellek(t.arg(1), min(t.arg(2), 32 << 20))))
_sar(("fwrite", "fwrite_unlocked"), 3, lambda t, x: _yaz_n(t, x, t.bellek(t.arg(0), min(t.arg(1) * t.arg(2), 32 << 20))) // max(1, t.arg(1)))
_sar(("fputs", "fputs_unlocked"), 1, lambda t, x: _yaz_n(t, x, t.cyazi(t.arg(0))))
_sar(("fputc", "putc", "_IO_putc", "fputc_unlocked"), 1, lambda t, x: (_yaz_n(t, x, bytes([t.arg(0) & 255])), t.arg(0) & 255)[1])
_sar(("fgetc", "getc", "_IO_getc", "fgetc_unlocked"), 0, lambda t, x: (lambda v: v[0] if v else (x.append(1) if len(x) < 3 else None, 0xFFFFFFFF)[1])(_oku_n(t, x, 1)))
_sar(("fprintf", "__mingw_fprintf"), 0, lambda t, x: _yaz_n(t, x, K.bicimle(t, t.cyazi(t.arg(1)), 2)))
_sar(("vfprintf", "__mingw_vfprintf"), 0, lambda t, x: _yaz_n(t, x, K.bicimle(t, t.cyazi(t.arg(1)), 0, t.arg(2))))
_sar("__fprintf_chk", 0, lambda t, x: _yaz_n(t, x, K.bicimle(t, t.cyazi(t.arg(2)), 3)))
_sar("feof", 0, lambda t, x: int(x[1] >= len(x[0].v) and x[0].ilk != "rnd" and (len(x) > 2 or len(x[0].v) == 0 or t.win or True)))
_sar(("ftell", "ftello", "ftello64", "_ftelli64"), 0, lambda t, x: x[1])
_sar("rewind", 0, lambda t, x: (x.__setitem__(1, 0), 0)[1])
_sar(("fileno", "_fileno"), 0, lambda t, x: disk(t).yeni(x))
_sar(("ftruncate", "_chsize"), 0, lambda t, x: (x[0].v.__delitem__(slice(t.arg(1), None)), setattr(x[0], "yazildi", True), 0)[2])


def _git(t, x, n, kip):
    x[1] = max(0, [n, x[1] + n, len(x[0].v) + n, n][kip & 3])
    return x[1]


_sar(("fseek", "fseeko", "fseeko64", "_fseeki64"), 0, lambda t, x: (_git(t, x, s32(t.arg(1)), t.arg(2)), 0)[1])
_sar(("lseek", "lseek64", "_lseek", "_lseeki64"), 0, lambda t, x: _git(t, x, s32(t.arg(1)), t.arg(2)))


def _satir(t, x):
    k = x[0].v.find(b"\n", x[1]) + 1 or len(x[0].v)
    v = bytes(x[0].v[x[1]:k])
    return v


def _fgets(t, x):
    v = _satir(t, x)[:max(0, (t.arg(1) & 0xFFFFFFFF) - 1)]
    x[1] += len(v)
    if not v:
        return 0
    t.koy(t.arg(0), v + b"\0")
    return t.arg(0)


_sar(("fgets", "fgets_unlocked"), 2, _fgets)


def _getline(t, x):
    v = _satir(t, x)
    x[1] += len(v)
    if not v:
        return GECERSIZ
    a = t.ayir(len(v) + 1)
    t.koy(a, v + b"\0")
    t.koy_say(t.arg(0), a)
    return len(v)


_sar("getline", 2, _getline)


@f("remove", "unlink", "_unlink", "_remove")
def _(t):
    ad = t.cyazi(t.arg(0)).decode("utf-8", "replace")
    olay(t, "dosya silme", ad)
    return 0 if disk(t).sil(ad) else 0xFFFFFFFF


F["_wremove"] = F["_wunlink"] = lambda t: (olay(t, "dosya silme", m(t, 0, True)), 0 if disk(t).sil(m(t, 0, True)) else 0xFFFFFFFF)[1]


@f("rename", "_wrename")
def _(t):
    g = t.adlar.get("_wrename") == t.r("ip")
    a, b = m(t, 0, g), m(t, 1, g)
    olay(t, "dosya adını değiştirme", f"{a}  →  {b}")
    return 0 if disk(t).tasi(a, b) else 0xFFFFFFFF


@f("access", "_access", "euidaccess")
def _(t):
    return 0 if disk(t).bul(t.cyazi(t.arg(0)).decode("utf-8", "replace")) else 0xFFFFFFFF


def _stat(t, k, a):
    if k is None:
        return 0xFFFFFFFF
    n = len(k.v)
    if t.win:
        t.koy(a, struct.pack("<IHHhhhxxI", 0, 0, 0x8180, 1, 0, 0, 0) + struct.pack("<iqqq" if t.x64 else "<iiii", n, *[disk(t).saat] * 3))
    elif t.x64:
        t.koy(a, struct.pack("<QQQIIIIQqqq", 1, 2, 1, 0o100644, 1000, 1000, 0, 0, n, 4096, n // 512 + 1) + struct.pack("<qqqqqq", *[disk(t).saat, 0] * 3))
    else:
        t.koy(a, struct.pack("<QIIIIIIQIiiI", 1, 0, 2, 0o100644, 1, 1000, 1000, 0, 0, n, 4096, n // 512 + 1))
    return 0


F["stat"] = F["lstat"] = F["stat64"] = F["_stat"] = F["_stat64"] = F["_stat64i32"] = F["_stat32"] = lambda t: _stat(t, disk(t).bul(t.cyazi(t.arg(0)).decode("utf-8", "replace")), t.arg(1))
F["__xstat"] = F["__lxstat"] = lambda t: _stat(t, disk(t).bul(t.cyazi(t.arg(1)).decode("utf-8", "replace")), t.arg(2))
_sar(("fstat", "fstat64", "_fstat64", "_fstat"), 0, lambda t, x: _stat(t, x[0], t.arg(1)))
_sar("__fxstat", 1, lambda t, x: _stat(t, x[0], t.arg(2)))


@f("opendir")
def _(t):
    ad = t.cyazi(t.arg(0)).decode("utf-8", "replace")
    olay(t, "dosya arama", ad)
    n = t.kutu["dizin_say"] = t.kutu.get("dizin_say", 0) + 1
    if n > 200 or ad.count("/") > 12:
        return 0
    a = t.ayir(600)
    t.kutu.setdefault("dizin", {})[a] = disk(t).adlar()
    return a


@f("readdir", "readdir64")
def _(t):
    l_ = t.kutu.get("dizin", {}).get(t.arg(0))
    if not l_:
        return 0
    ad = l_.pop(0)
    a = t.arg(0) + 32
    if t.win:
        t.koy(a, struct.pack("<iHH", 0, 0, len(ad)) + ad.encode() + b"\0")
    elif t.x64:
        t.koy(a, struct.pack("<QQHB", 5, 5, 280, 8) + ad.encode() + b"\0")
    else:
        t.koy(a, struct.pack("<IIHB", 5, 5, 268, 8) + ad.encode() + b"\0")
    return a


F["closedir"] = F["mkdir"] = F["_mkdir"] = F["chmod"] = F["chdir"] = F["_chdir"] = F["fsync"] = F["ferror"] = F["clearerr"] = lambda t: 0
F["fclose"] = F["close"] = F["_close"] = F["fflush"] = lambda t: 0
F["getcwd"] = F["_getcwd"] = lambda t: (lambda a: (t.koy(a, b"C:\\Users\\kali\\Desktop\0" if t.win else b"/home/kali\0"), a)[1])(t.arg(0) or t.ayir(64))
F["fork"] = F["vfork"] = F["setsid"] = F["daemon"] = F["umask"] = lambda t: 0
F["prctl"] = lambda t: (olay(t, "işlem adını değiştirme", t.cyazi(t.arg(1)).decode("latin-1")) if t.arg(0) == 15 else None, 0)[1]


def _findfirst(t, ilk):
    d = disk(t)
    if ilk:
        yol = t.cyazi(t.arg(0)).decode("latin-1")
        olay(t, "dosya arama", yol)
        r = re.compile(re.escape(taban(yol)).replace(r"\*\.\*", ".*").replace(r"\*", ".*").replace(r"\?", "."), re.I)
        l_ = [k for k in d.d.values() if not k.silindi and r.fullmatch(k.ad)]
        h = d.yeni(("bul", l_))
    else:
        h = t.arg(0) & 0xFFFFFFFF
        l_ = (d.tutamac.get(h) or (0, []))[1]
    if not l_:
        return GECERSIZ
    k = l_.pop(0)
    if t.x64:
        t.koy(t.arg(1), struct.pack("<I4xqqqI", 0x20, 0, 0, 0, len(k.v)) + k.ad.encode() + b"\0")
    else:
        t.koy(t.arg(1), struct.pack("<IIIII", 0x20, 0, 0, 0, len(k.v)) + k.ad.encode() + b"\0")
    return h if ilk else 0


F["_findfirst"] = F["_findfirst64i32"] = F["_findfirst32"] = lambda t: _findfirst(t, True)
F["_findnext"] = F["_findnext64i32"] = F["_findnext32"] = lambda t: _findfirst(t, False)
F["_findclose"] = lambda t: 0


# ==================== modüller: gizli API bulma ====================

DLL = {"ntdll.dll": r"Nt|Zw|Rtl|Ldr", "kernel32.dll": "", "kernelbase.dll": "", "user32.dll": "", "advapi32.dll": "", "ws2_32.dll": "", "wininet.dll": "", "urlmon.dll": "", "shell32.dll": "", "bcrypt.dll": "", "winhttp.dll": "", "msvcrt.dll": "", "crypt32.dll": "", "shlwapi.dll": ""}
_ONEMLI = "LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW GetProcAddress GetModuleHandleA GetModuleHandleW VirtualAlloc VirtualAllocEx VirtualProtect VirtualFree WinExec CreateProcessA CreateProcessW ExitProcess ExitThread CreateThread CreateRemoteThread WriteProcessMemory ReadProcessMemory OpenProcess Sleep CreateFileA CreateFileW WriteFile ReadFile CloseHandle GetVersion GetTempPathA GetTempPathW DeleteFileA MoveFileA CopyFileA lstrcatA lstrcpyA lstrlenA GetLastError SetLastError ResumeThread SetThreadContext GetThreadContext GetCurrentProcess GetCurrentProcessId GetCurrentThreadId GetTickCount GetSystemTimeAsFileTime QueryPerformanceCounter IsDebuggerPresent CheckRemoteDebuggerPresent GetModuleFileNameA GetModuleFileNameW FindFirstFileA FindNextFileA FindFirstFileW FindNextFileW SetFilePointer GetFileSize WSAStartup WSASocketA socket connect send recv bind listen accept closesocket gethostbyname inet_addr htons getaddrinfo InternetOpenA InternetOpenW InternetConnectA InternetConnectW InternetOpenUrlA InternetOpenUrlW InternetReadFile HttpOpenRequestA HttpSendRequestA InternetSetOptionA InternetCloseHandle URLDownloadToFileA URLDownloadToFileW ShellExecuteA ShellExecuteW MessageBoxA MessageBoxW FindWindowA RegOpenKeyExA RegSetValueExA RegCloseKey RegCreateKeyExA CryptAcquireContextA CryptCreateHash CryptHashData CryptDeriveKey CryptDecrypt CryptEncrypt CryptGenRandom SetWindowsHookExA GetAsyncKeyState NtUnmapViewOfSection NtWriteVirtualMemory NtAllocateVirtualMemory NtCreateThreadEx NtQueryInformationProcess RtlExitUserThread RtlMoveMemory RtlCreateUserThread CreateToolhelp32Snapshot Process32First Process32Next Process32FirstW Process32NextW CreateMutexA CreateMutexW WaitForSingleObject TerminateProcess system printf malloc free memcpy memset strlen strcmp".split()


def moduller(t):
    """PEB'in modül listesine sahte DLL'ler koyar: API'yi adından veya özetinden arayan kod bunları gezer"""
    uc, n = t.uc, t.n
    try:
        uc.mem_map(MODUL_YER, MODUL_BOY, UC_PROT_ALL)
    except UcError:
        return
    from reverselens.taklit import ORTAM
    if K.STDCALL is None and not t.x64:
        _eski_bul("Sleep", True, False)
    adlar = sorted(_ONEMLI)
    q = "<Q" if t.x64 else "<I"
    t.modul = {}
    yer = {a: t.sahte(a) for a in adlar}
    for i, (dll, sec) in enumerate(DLL.items()):
        b = MODUL_YER + i * 0x10000
        t.modul[dll] = b
        l_ = [a for a in adlar if (re.match(r"Nt|Zw|Rtl|Ldr", a) if dll == "ntdll.dll" else dll == "ws2_32.dll" and re.match(r"WSA|socket|connect|send|recv|bind|listen|accept|closesocket|gethost|inet_|htons|getaddr", a) or dll == "wininet.dll" and re.match(r"Internet|Http", a) or dll == "user32.dll" and re.match(r"MessageBox|FindWindow|SetWindowsHook|GetAsync", a) or dll == "advapi32.dll" and re.match(r"Reg|Crypt", a) or dll == "urlmon.dll" and a.startswith("URL") or dll == "shell32.dll" and a.startswith("Shell") or dll == "msvcrt.dll" and re.match(r"system|printf|malloc|free|mem|str", a) or dll in ("kernel32.dll", "kernelbase.dll") and not re.match(r"Nt|Zw|Rtl|Ldr|WSA|socket|connect|send|recv|bind|listen|accept|closesocket|gethost|inet_|htons|getaddr|Internet|Http|MessageBox|FindWindow|SetWindowsHook|GetAsync|Reg|Crypt|URL|Shell|system|printf|malloc|free|mem|str", a))]
        h = bytearray(0x400)
        h[:2] = b"MZ"
        struct.pack_into("<I", h, 0x3C, 0x80)
        h[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HH", h, 0x84, 0x8664 if t.x64 else 0x14C, 1)
        struct.pack_into("<HH", h, 0x94, 0xF0 if t.x64 else 0xE0, 0x2022)
        struct.pack_into("<H", h, 0x98, 0x20B if t.x64 else 0x10B)
        struct.pack_into("<I", h, 0x98 + 56, 0x10000)
        struct.pack_into("<II", h, 0x98 + (112 if t.x64 else 96), 0x1000, 0x4000)
        uc.mem_write(b, bytes(h))
        N = len(l_)
        fa, na, oa, ya = 0x1040, 0x1040 + 4 * N, 0x1040 + 8 * N, 0x1040 + 10 * N + 8
        y, ad = bytearray(), []
        uc.mem_write(b + ya, dll.encode() + b"\0")
        y += dll.encode() + b"\0"
        for a in l_:
            ad.append(ya + len(y))
            y += a.encode() + b"\0"
        uc.mem_write(b + ya, bytes(y))
        # işlevler modülün içindeki "jmp sahte" kodlarına gider
        jt = 0x8000
        for j, a in enumerate(l_):
            uc.mem_write(b + jt + 16 * j, b"\xe9" + struct.pack("<i", yer[a] - (b + jt + 16 * j) - 5))
        uc.mem_write(b + 0x1000, struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, ya, 1, N, N, fa, na, oa))
        uc.mem_write(b + fa, b"".join(struct.pack("<I", jt + 16 * j) for j in range(N)) + b"".join(struct.pack("<I", x) for x in ad) + b"".join(struct.pack("<H", j) for j in range(N)))
    # LDR listeleri
    o = ORTAM + 0x5000
    g = MODUL_YER + 0x300000
    l_ = [("challenge.exe", t.k.taban)] + [(a, b) for a, b in t.modul.items()]
    boy = 0x120
    L = [g + i * boy for i in range(len(l_))]
    for i, (ad, b) in enumerate(l_):
        s = ("C:\\Windows\\System32\\" + ad).encode("utf-16-le")
        sy = g + 0x8000 + i * 0x100
        uc.mem_write(sy, s + b"\0\0")
        k = 2 * len("C:\\Windows\\System32\\")
        if t.x64:
            uc.mem_write(L[i] + 0x30, struct.pack("<QQQ", b, b + 0x1000, 0x10000))
            uc.mem_write(L[i] + 0x48, struct.pack("<HHIQHHIQ", len(s), len(s) + 2, 0, sy, len(s) - k, len(s) - k + 2, 0, sy + k))
        else:
            uc.mem_write(L[i] + 0x18, struct.pack("<III", b, b + 0x1000, 0x10000))
            uc.mem_write(L[i] + 0x24, struct.pack("<HHIHHI", len(s), len(s) + 2, sy, len(s) - k, len(s) - k + 2, sy + k))
    for j, bas in enumerate((0x10, 0x20, 0x30) if t.x64 else (0x0C, 0x14, 0x1C)):
        d = [o + bas] + [x + 2 * n * j for x in (L if j < 2 else L[1:])]
        for i, a in enumerate(d):
            uc.mem_write(a, struct.pack(q, d[(i + 1) % len(d)]) + struct.pack(q, d[i - 1]))
    t.ortam_ilk = bytes(uc.mem_read(ORTAM, 0x20000))


def _modul_bul(t, s):
    a = taban(s).lower()
    a = a if "." in a else a + ".dll"
    return getattr(t, "modul", {}).get(a)


@iki("LoadLibrary", "LoadLibraryEx")
def _(t, gen):
    s = m(t, 0, gen)
    olay(t, "kitaplık yükleme", s)
    return _modul_bul(t, s) or 0x10000000


@iki("GetModuleHandle")
def _(t, gen):
    return t.k.taban if not t.arg(0) else _modul_bul(t, m(t, 0, gen)) or 0x10000000


@w("GetProcAddress")
def _(t):
    if t.arg(1) <= 0xFFFF:
        dll = next((a for a, b in getattr(t, "modul", {}).items() if b == t.arg(0)), "ws2_32.dll")
        ad = K.sira_no(f"#{t.arg(1)}@{dll}")
    else:
        ad = t.cyazi(t.arg(1), 200).decode("latin-1")
    olay(t, "gizli API", ad)
    if not ad or ad.startswith("#"):
        return 0
    if K.STDCALL is None:
        _eski_bul("Sleep", True, False)
    return t.sahte(ad) if W.get(ad) or F.get(ad) or ad in K.STDCALL else 0


class ZTaklit(taklit.Taklit):
    """Sahte DLL'leri olan ve enjekte edilen veriyi toplayan sanal işlemci"""
    def __init__(self, k):
        self.enjekte = []
        super().__init__(k)
        self.disk = None
        if self.win:
            try:
                moduller(self)
            except (UcError, struct.error):
                pass


    def yazdir(self, b):
        o = self.kutu.get("yon")                    # C++: dosyaya << ile yazılıyor
        if o is not None:
            from .cppakis import ver
            ver(self, o, bytes(b))
        else:
            super().yazdir(b)


taklit.Taklit = ZTaklit
