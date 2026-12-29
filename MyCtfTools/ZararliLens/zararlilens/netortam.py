""".NET programları için sanal ortam: dosya, ağ, işlem, kayıt defteri, rastgele sayı."""
import re

from reverselens import netbcl as B
from reverselens import netvm
from reverselens.netbcl import ba, bd, yz
from reverselens.netvm import Dizi, I8, Nesne

from . import kripto
from .sanaldisk import Disk, taban

ESKI_CAGIR, ESKI_YENI, ESKI_DONUSTUR = B.cagir, B.yeni, B._donustur
MODUL_KIP = {1: "CBC", 2: "ECB", 3: "OFB", 4: "CFB"}
KLASOR = {0: "Desktop", 5: "Documents", 7: "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 16: "Desktop", 26: "AppData\\Roaming", 28: "AppData\\Local", 39: "Pictures", 40: ""}
EV = "C:\\Users\\kali"


def disk(vm):
    if vm.__dict__.get("disk_s") is not vm.s:
        vm.disk_s = vm.s
        o = vm.__dict__.get("disk")
        vm.disk_su = o.kopya() if o is not None else Disk()
    return vm.disk_su


def olay(vm, tur, s):
    if len(vm.s.olay) < 5000:
        vm.s.olay.append((tur, str(s)[:2000]))


def dz(l_, tip="string"):
    d = Dizi(l_)
    d.tip = tip
    return d


def akis(vm, k, tip="System.IO.FileStream", yer=0):
    o = Nesne(tip)
    o.x, o.d["k"], o.d["yol"] = k.v, yer, k.ad
    return o


def _ac(vm, ad, oku=True, yaz=False, bos=False, olus=False, sil=True):
    d = disk(vm)
    k = d.ac(ad, oku, yaz, bos, olus)
    if k is None and d.kendi and taban(ad).lower().startswith("challenge"):
        from .sanaldisk import Kayit
        return Kayit(ad, d.kendi, d.kendi)
    if k is None:
        vm.hata("System.IO.FileNotFoundException", f"Could not find file '{ad}'.")
    return k


def donustur(vm, d, v):
    a = d.d["alg"]
    kip = MODUL_KIP.get(a.d["Mode"], "CBC")
    try:
        y = kripto.blok(a.d["tur"], kip, ba(d.d["Key"]), ba(d.d["IV"]), v, d.d["coz"], a.d["Padding"] == 2, a.d.get("FeedbackSize", 8))
        if d.d["coz"] and a.d["Padding"] == 3:
            y = y.rstrip(b"\0")
    except ValueError as h:
        if not d.d["coz"] and a.d["Padding"] == 3:
            y = kripto.blok(a.d["tur"], kip, ba(d.d["Key"]), ba(d.d["IV"]), v + b"\0" * (-len(v) % 16), False)
        else:
            vm.hata("System.Security.Cryptography.CryptographicException", str(h))
    disk(vm).kripto(a.d["tur"], kip, ba(d.d["Key"]), ba(d.d["IV"]), v, y, d.d["coz"])
    vm.uret(y, vm.s.yer)
    return y


def yeni(vm, tip, a, p):
    k = tip.split("<")[0]
    kisa = k.rsplit(".", 1)[-1]
    if kisa == "FileStream" and a and isinstance(a[0], str):
        kip = a[1] if len(a) > 1 and isinstance(a[1], int) else 3
        olay(vm, "dosya açma", a[0] + ("  (yazma)" if kip in (1, 2, 5, 6) else ""))
        q = _ac(vm, a[0], True, kip in (1, 2, 4, 5, 6), kip in (1, 2, 5), kip in (1, 2, 4, 6))
        return akis(vm, q, yer=len(q.v) if kip == 6 else 0)
    if kisa in ("StreamReader", "BinaryReader", "StreamWriter", "BinaryWriter") and a and isinstance(a[0], str):
        oku = "Reader" in kisa
        olay(vm, "dosya açma", a[0])
        ek = len(a) > 1 and a[1] == 1
        q = _ac(vm, a[0], oku, not oku, not oku and not ek, not oku)
        o = Nesne(k)
        o.d["alt"] = akis(vm, q)
        return o
    if kisa in ("FileInfo", "DirectoryInfo", "DriveInfo"):
        o = Nesne(k)
        o.d["yol"] = a[0] if a and isinstance(a[0], str) else "."
        return o
    if kisa in ("RNGCryptoServiceProvider", "RandomNumberGenerator"):
        return Nesne("RNG")
    if kisa == "RijndaelManaged" or re.match(r"Aes|Rijndael|DES|TripleDES", kisa):
        o = ESKI_YENI(vm, tip, a, p)
        n = 8 if "DES" in o.d.get("tur", "") else 16
        o.d["Key"], o.d["IV"] = bd(disk(vm).rastgele({"DES": 8, "3DES": 24}.get(o.d["tur"], 32))), bd(disk(vm).rastgele(n))
        return o
    if kisa == "TcpClient":
        o = Nesne(k)
        if len(a) > 1 and isinstance(a[0], str):
            olay(vm, "C2 bağlantısı", f"{a[0]}:{a[1]}")
        return o
    if kisa in ("IPEndPoint", "DnsEndPoint"):
        o = Nesne("IPEndPoint")
        h = a[0]
        o.d["h"] = f"{h.d.get('ip', '?') if isinstance(h, Nesne) else h}:{a[1]}"
        return o
    if kisa in ("WebClient", "HttpClient", "SmtpClient", "Mutex", "Process", "ProcessStartInfo", "Socket", "Uri", "MailMessage", "NetworkCredential", "RSACryptoServiceProvider", "UdpClient", "ServicePointManager"):
        o = Nesne(k)
        y = next((x for x in a if isinstance(x, str)), "")
        o.d["u"] = y
        if kisa == "Mutex" and y:
            olay(vm, "mutex", y)
        elif kisa == "ProcessStartInfo":
            o.d["FileName"], o.d["Arguments"] = y, a[1] if len(a) > 1 and isinstance(a[1], str) else ""
        elif kisa == "SmtpClient":
            olay(vm, "C2 bağlantısı", f"{y}{':' + str(a[1]) if len(a) > 1 else ''}  (e-posta sunucusu)")
        elif kisa == "NetworkCredential":
            olay(vm, "kullanıcı adı ve parola", " / ".join(x for x in a if isinstance(x, str)))
        elif kisa == "MailMessage":
            olay(vm, "e-posta", " → ".join(x for x in a if isinstance(x, str)))
        return o
    if kisa in ("Thread", "Task", "Timer") and a:
        o = Nesne("IsParcacigi")
        o.d["f"] = a[0]
        return o
    return ESKI_YENI(vm, tip, a, p)


def _uri(x):
    return x if isinstance(x, str) else x.d.get("u", "") if isinstance(x, Nesne) else ""


def _surec(vm, o):
    olay(vm, "komut çalıştırma", f"{o.d.get('FileName', '')} {o.d.get('Arguments', '')}".strip() + ("   (yönetici olarak)" if o.d.get("Verb") == "runas" else ""))


def cagir(vm, tip, ad, o, a, p, donus):
    k = tip.split("<")[0]
    kisa = k.rsplit(".", 1)[-1]
    D = lambda: disk(vm)
    t = o.tip.rsplit(".", 1)[-1] if isinstance(o, Nesne) else ""
    s = lambda i: a[i] if len(a) > i and isinstance(a[i], str) else ""
    if kisa == "File":
        if ad == "Exists":
            olay(vm, "dosya var mı", s(0))
            return int(D().bul(s(0)) is not None)
        if ad in ("ReadAllBytes", "ReadAllText", "ReadAllLines", "ReadLines"):
            olay(vm, "dosya açma", s(0))
            v = bytes(_ac(vm, s(0)).v)
            return bd(v) if ad == "ReadAllBytes" else v.decode("utf-8", "replace") if ad == "ReadAllText" else dz(v.decode("utf-8", "replace").splitlines())
        if ad.startswith(("WriteAll", "AppendAll")):
            olay(vm, "dosya açma", s(0) + "  (yazma)")
            x = a[1]
            v = ba(x) if isinstance(x, Dizi) and x.tip == "byte" else "\r\n".join(yz(vm, y) for y in B.hep(vm, x)).encode() + b"\r\n" if not isinstance(x, str) else x.encode()
            q = _ac(vm, s(0), False, True, ad.startswith("Write"), True)
            D().yazma(q, len(q.v), v)
            vm.s.yazi.append(v[:200_000])
            return None
        if ad == "Delete":
            olay(vm, "dosya silme", s(0))
            D().sil(s(0))
            return None
        if ad in ("Move", "Copy", "Replace"):
            if ad == "Copy" and "challenge" in s(0).lower():
                olay(vm, "kendini kopyalama", s(1))
                if "startup" in s(1).lower():
                    olay(vm, "kalıcılık", f"Kendini başlangıç klasörüne kopyalıyor: {s(1)}")
            else:
                olay(vm, "dosya adını değiştirme" if ad == "Move" else "dosya kopyalama", f"{s(0)}  →  {s(1)}")
            D().tasi(s(0), s(1), ad == "Copy")
            return None
        if ad in ("OpenRead", "Open", "OpenWrite", "Create", "OpenText", "CreateText"):
            kip = {"OpenRead": 3, "OpenText": 3, "OpenWrite": 4, "Create": 2, "CreateText": 2}.get(ad, a[1] if len(a) > 1 else 3)
            x = yeni(vm, "System.IO.FileStream", [s(0), kip], [])
            if ad.endswith("Text"):
                y = Nesne("System.IO.StreamReader" if ad == "OpenText" else "System.IO.StreamWriter")
                y.d["alt"] = x
                return y
            return x
        if ad.startswith("Set") or ad.startswith("Get"):
            return 32 if donus not in ("void", "string") else None
    if kisa == "Directory":
        if ad in ("GetFiles", "EnumerateFiles"):
            olay(vm, "dosya arama", " | ".join(x for x in a if isinstance(x, str)))
            r = re.escape(s(1) or "*").replace(r"\*\.\*", ".*").replace(r"\*", ".*").replace(r"\?", ".")
            return dz([s(0).rstrip("\\") + "\\" + x for x in D().adlar() if re.fullmatch(r, x, re.I)])
        if ad in ("GetDirectories", "EnumerateDirectories"):
            return dz([])
        if ad == "Exists":
            return 1
        if ad == "GetCurrentDirectory":
            return EV + "\\Desktop"
        if ad in ("CreateDirectory", "GetParent"):
            q = Nesne("System.IO.DirectoryInfo")
            q.d["yol"] = s(0)
            return q
        return None
    if t in ("FileInfo", "DirectoryInfo", "DriveInfo") or kisa == "DriveInfo":
        if ad == "GetDrives":
            q = Nesne("System.IO.DriveInfo")
            q.d["yol"] = "C:\\"
            return dz([q], "object")
        y = o.d["yol"]
        if ad in ("get_Name",):
            return taban(y) or y
        if ad in ("get_FullName", "ToString"):
            return y
        if ad == "get_Extension":
            return "." + taban(y).rsplit(".", 1)[1] if "." in taban(y) else ""
        if ad == "get_Length":
            q = D().bul(y)
            return I8(len(q.v) if q else 0)
        if ad in ("get_Exists", "get_IsReady"):
            return 1 if t != "FileInfo" else int(D().bul(y) is not None)
        if ad == "GetFiles":
            c = []
            olay(vm, "dosya arama", y)
            r = re.escape(s(0) or "*").replace(r"\*\.\*", ".*").replace(r"\*", ".*")
            for x in D().adlar():
                if re.fullmatch(r, x, re.I):
                    q = Nesne("System.IO.FileInfo")
                    q.d["yol"] = y.rstrip("\\") + "\\" + x
                    c.append(q)
            return dz(c, "object")
        if ad == "GetDirectories":
            return dz([], "object")
        if ad == "Delete":
            olay(vm, "dosya silme", y)
            D().sil(y)
            return None
        if ad == "get_RootDirectory":
            q = Nesne("System.IO.DirectoryInfo")
            q.d["yol"] = y
            return q
        return "" if donus == "string" else 3 if donus not in ("void",) else None
    if kisa == "Path":
        y = s(0)
        b = taban(y)
        r = {"GetExtension": lambda: "." + b.rsplit(".", 1)[1] if "." in b else "", "GetFileName": lambda: b, "GetFileNameWithoutExtension": lambda: b.rsplit(".", 1)[0], "GetDirectoryName": lambda: y[:max(y.rfind("\\"), 0)], "ChangeExtension": lambda: re.sub(r"\.[^.\\]*$", "", y) + ("." + s(1).lstrip(".") if s(1) else ""), "GetTempPath": lambda: EV + "\\AppData\\Local\\Temp\\", "GetRandomFileName": lambda: "ab12cd34.xyz", "GetTempFileName": lambda: EV + "\\AppData\\Local\\Temp\\tmp1A2B.tmp", "GetFullPath": lambda: y, "Combine": lambda: re.sub(r"(?<!^)\\\\+", r"\\", "\\".join(yz(vm, x) for q in a for x in (q if isinstance(q, Dizi) else [q])))}.get(ad)
        if r:
            return r()
    if t in ("FileStream",) and isinstance(o.x, bytearray):
        q = o.d["k"]
        if ad in ("Write", "WriteByte"):
            v = (ba(a[0])[a[1]:a[1] + a[2]] if len(a) > 2 else ba(a[0])) if ad == "Write" else bytes([a[0] & 255])
            o.x[q:q + len(v)] = v
            o.d["k"] = q + len(v)
            return None
        if ad == "SetLength":
            del o.x[int(a[0]):]
            return None
        if ad == "Seek":
            o.d["k"] = [int(a[0]), q + int(a[0]), len(o.x) + int(a[0])][a[1] % 3]
            return I8(o.d["k"])
        if ad == "get_Name":
            return o.d.get("yol", "")
    if isinstance(o, Nesne) and "tur" in o.d and ad in ("GenerateKey", "GenerateIV"):
        x = "Key" if ad == "GenerateKey" else "IV"
        o.d[x] = bd(D().rastgele(len(o.d[x] or [0] * 16)))
        return None
    if isinstance(o, Nesne) and "tur" in o.d and ad in ("set_KeySize", "set_BlockSize"):
        if ad == "set_KeySize":
            o.d["Key"] = bd(D().rastgele(a[0] // 8))
        o.d[ad[4:]] = a[0]
        return None
    if t == "RNG" or kisa in ("RandomNumberGenerator", "RNGCryptoServiceProvider"):
        if ad == "Create":
            return Nesne("RNG")
        if ad in ("GetBytes", "GetNonZeroBytes", "Fill"):
            if a and isinstance(a[0], int):
                return bd(D().rastgele(a[0]))
            v = D().rastgele(len(a[0]))
            a[0][:] = list(v)
        return None
    if kisa == "Environment" and ad == "GetFolderPath":
        y = KLASOR.get(a[0], "Documents")
        if "Startup" in y:
            olay(vm, "kalıcılık", "Başlangıç klasörünü istiyor")
        return (EV + "\\" + y).rstrip("\\")
    if kisa == "Environment" and ad == "GetEnvironmentVariable":
        from .pyortam import ORTAM
        olay(vm, "ortam değişkeni okuma", s(0))
        return ORTAM.get(s(0).upper())
    # ---------------- ağ
    if t in ("WebClient", "HttpClient") or kisa in ("WebRequest", "HttpWebRequest"):
        u = _uri(a[0]) if a else ""
        if ad in ("DownloadFile", "DownloadFileAsync", "DownloadFileTaskAsync"):
            olay(vm, "indirme", f"{u}  →  {s(1)}")
            q = D().ac(s(1), False, True, True, True)
            q.v[:], q.yazildi = b"ZararliLens sahte indirme", False
            return None
        if ad.startswith(("Download", "GetString", "GetByte", "GetAsync", "GetStream", "OpenRead")):
            olay(vm, "HTTP isteği", f"GET {u}")
            return bd(b"ZararliLens sahte indirme") if "Data" in ad or "Byte" in ad else "ZararliLens sahte indirme" if donus == "string" else Nesne(donus)
        if ad.startswith(("Upload", "Post", "Send")):
            olay(vm, "HTTP isteği", f"POST {u}")
            y = next((x for x in a[1:][::-1] if isinstance(x, (str, Dizi)) and x), None)
            if y is not None:
                olay(vm, "ağa gönderilen", y if isinstance(y, str) else ba(y).decode("latin-1") if y.tip == "byte" else str(y))
            return bd(b"") if "Data" in ad else "" if donus == "string" else Nesne(donus)
        if ad == "Create":
            olay(vm, "HTTP isteği", u)
            return Nesne("System.Net.HttpWebRequest")
        if ad.startswith("set_") and a and isinstance(a[0], str):
            olay(vm, "user-agent" if "UserAgent" in ad else "HTTP başlığı", a[0])
            return None
    if kisa in ("WebHeaderCollection", "NameValueCollection", "HttpRequestHeaders") and len(a) > 1 and isinstance(a[-1], str):
        olay(vm, "user-agent" if "user-agent" in yz(vm, a[0]).lower() else "HTTP başlığı" if kisa != "NameValueCollection" else "ağa gönderilen", f"{yz(vm, a[0])}: {a[-1]}")
        return None
    if t in ("TcpClient", "Socket", "UdpClient") and ad in ("Connect", "BeginConnect", "ConnectAsync"):
        h = a[0]
        olay(vm, "C2 bağlantısı", h.d["h"] if isinstance(h, Nesne) and "h" in h.d else f"{h.d.get('ip', '?') if isinstance(h, Nesne) else yz(vm, h)}:{a[1] if len(a) > 1 else '?'}")
        return None if donus == "void" else Nesne(donus)
    if t in ("TcpClient", "Socket") and ad in ("get_Connected",):
        return 1
    if t in ("Socket",) and ad in ("Send", "BeginSend"):
        olay(vm, "ağa gönderilen", ba(a[0]).decode("latin-1"))
        return len(a[0])
    if t in ("NetworkStream",) or ad == "GetStream":
        if ad == "Write":
            olay(vm, "ağa gönderilen", ba(a[0]).decode("latin-1").rstrip("\0"))
        return Nesne("System.Net.Sockets.NetworkStream") if ad == "GetStream" else 0 if donus == "int" else None
    if kisa == "IPAddress" and ad == "Parse":
        q = Nesne("IPAddress")
        q.d["ip"] = s(0)
        olay(vm, "ağ adresi", s(0))
        return q
    if kisa == "Dns":
        olay(vm, "alan adı sorgusu", s(0))
        q = Nesne("IPAddress")
        q.d["ip"] = s(0)
        return dz([q], "object") if donus.endswith("[]") else q
    if t == "SmtpClient" and ad.startswith("set_") and ad in ("set_Host", "set_Port"):
        o.d[ad] = a[0]
        if "set_Host" in o.d and "set_Port" in o.d:
            olay(vm, "C2 bağlantısı", f"{o.d['set_Host']}:{o.d['set_Port']}  (e-posta sunucusu)")
        return None
    # ---------------- işlemler
    if kisa == "Process" or t == "Process":
        if ad == "Start":
            if a and isinstance(a[0], str):
                olay(vm, "komut çalıştırma", " ".join(x for x in a if isinstance(x, str)))
            elif a and isinstance(a[0], Nesne):
                _surec(vm, a[0])
            elif isinstance(o, Nesne) and isinstance(o.d.get("StartInfo"), Nesne):
                _surec(vm, o.d["StartInfo"])
            return Nesne("System.Diagnostics.Process") if donus != "bool" else 1
        if ad in ("GetProcessesByName", "GetProcesses"):
            olay(vm, "işlem listesine bakma", s(0) or ad)
            return dz([], "object")
        if ad == "Kill":
            olay(vm, "işlem kapatma", "Process.Kill")
            return None
        if ad == "GetCurrentProcess":
            return Nesne("System.Diagnostics.Process")
        if ad == "get_StartInfo":
            return o.d.setdefault("StartInfo", Nesne("System.Diagnostics.ProcessStartInfo"))
        if ad == "set_StartInfo":
            o.d["StartInfo"] = a[0]
            return None
    if t == "ProcessStartInfo":
        if ad.startswith("set_"):
            o.d[ad[4:]] = a[0]
            return None
        return o.d.get(ad[4:], "")
    if kisa == "Mutex" and ad in ("OpenExisting", "TryOpenExisting"):
        olay(vm, "mutex", s(0))
        return 0
    if kisa in ("Registry", "RegistryKey"):
        y = o.d.get("yol", "HKCU") if isinstance(o, Nesne) else ""
        if ad in ("OpenSubKey", "CreateSubKey"):
            q = Nesne("Microsoft.Win32.RegistryKey")
            q.d["yol"] = y + "\\" + s(0)
            olay(vm, "kayıt defteri açma" if ad[0] == "O" else "kayıt defteri anahtarı oluşturma", q.d["yol"])
            return q
        if ad == "SetValue":
            if o is None:
                y, a = s(0).replace("HKEY_CURRENT_USER", "HKCU").replace("HKEY_LOCAL_MACHINE", "HKLM"), a[1:]
            z = f"{y}\\{yz(vm, a[0])} = {yz(vm, a[1])}"
            olay(vm, "kayıt defteri yazma", z)
            if re.search(r"(?i)\\(?:Run|RunOnce|RunServices)\\?$|Winlogon", y):
                olay(vm, "kalıcılık", f"Kayıt defteri: {z}")
            return None
        if ad == "GetValue":
            olay(vm, "kayıt defteri okuma", y + "\\" + s(0))
            return None
        return None
    if t == "RSACryptoServiceProvider":
        if ad in ("FromXmlString", "ImportFromPem"):
            olay(vm, "RSA anahtarı", s(0))
            o.d["ozel"] = "<D>" in s(0)
        elif ad == "Encrypt":
            olay(vm, "RSA ile şifreleme", f"{len(a[0])} bayt")
            return bd(D().rastgele(256))
        return a[0] if ad == "Decrypt" else None
    if t == "IsParcacigi":
        if ad in ("Start", "RunSynchronously"):
            f = o.d["f"]
            if isinstance(f, netvm.Temsil):
                n = len(vm.M.imza(vm.M.uye(f.u)[4])[2])
                vm.delege(f, (a + [None] * n)[:n])
        return None if donus == "void" else 0
    if kisa == "Task" and ad in ("Run", "StartNew") or kisa == "TaskFactory":
        if a and isinstance(a[0], netvm.Temsil):
            vm.delege(a[0], [])
        return Nesne("IsParcacigi")
    if ad == "CopyFromScreen":
        olay(vm, "ekran görüntüsü", "Graphics.CopyFromScreen")
        return None
    if kisa == "Clipboard":
        olay(vm, "pano değiştirme" if ad.startswith("Set") else "pano okuma", s(0) or ad)
        return "" if donus == "string" else None
    if kisa == "ProtectedData":
        olay(vm, "parola çalma", "ProtectedData.Unprotect: tarayıcıda kayıtlı parolaları açıyor olabilir")
        return a[0]
    if kisa == "Assembly" and ad == "Load" and isinstance(a[0], Dizi):
        v = ba(a[0])
        olay(vm, "bellekte program çalıştırma", f"Assembly.Load ({len(v)} bayt)")
        vm.__dict__.setdefault("enjekte", []).append(("kendi belleği", 0, v))
        return Nesne("Assembly")
    if ad == "GetExecutingAssembly" or ad == "GetEntryAssembly":
        return Nesne("Assembly")
    if t == "Assembly" or kisa == "Assembly":
        if ad in ("get_Location", "get_CodeBase"):
            return EV + "\\Desktop\\challenge.exe"
        if ad == "GetManifestResourceStream":
            olay(vm, "içindeki kaynağı okuma", s(0))
    if kisa == "Application" and ad in ("get_ExecutablePath", "get_StartupPath"):
        return EV + "\\Desktop" + ("\\challenge.exe" if "Exec" in ad else "")
    return ESKI_CAGIR(vm, tip, ad, o, a, p, donus)



def _disari(vm, no, a):
    """DllImport ile çağrılan Windows işlevi"""
    ad = vm.M.s(vm.M.T[6][no - 1][3])
    g = [repr(x)[:80] if not isinstance(x, Dizi) else f"{len(x)} bayt" for x in a]
    olay(vm, "Windows işlevi", f"{ad}({', '.join(g)})")
    if re.search(r"WriteProcessMemory|NtWriteVirtualMemory", ad):
        v = next((ba(x) for x in a if isinstance(x, Dizi) and x.tip == "byte" and len(x) >= 16), b"")
        olay(vm, "işleme gizlenme", f"başka bir işlemin içine {len(v)} bayt yazıyor ({ad})")
        if v:
            vm.__dict__.setdefault("enjekte", []).append(("başka işlem", 0, v))
    elif re.search(r"VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetThreadContext|NtUnmapViewOfSection|ResumeThread|NtCreateThreadEx|RtlCreateUserThread|MapViewOfSection", ad):
        olay(vm, "işleme gizlenme", {"NtUnmapViewOfSection": "hedefin asıl kodunu siliyor (process hollowing)", "SetThreadContext": "çalışacağı yeri değiştiriyor (process hollowing)"}.get(ad, ad))
    elif ad.startswith("CreateProcess"):
        y = " ".join(x for x in a if isinstance(x, str))
        olay(vm, "komut çalıştırma", y)
        if any(isinstance(x, int) and x & 4 and x < 0x10000000 for x in a[4:7]):
            olay(vm, "işleme gizlenme", f"{taban(y.strip().split(' ')[0])}: askıya alınmış olarak başlatıyor (CREATE_SUSPENDED)")
    elif ad.startswith("SetWindowsHookEx") or ad == "GetAsyncKeyState":
        olay(vm, "tuş kaydı", f"klavye tuşlarını dinliyor ({ad})")
    elif ad.startswith("SystemParametersInfo"):
        olay(vm, "masaüstü resmini değiştirme", next((x for x in a if isinstance(x, str)), ""))
    elif ad.startswith("URLDownloadToFile"):
        y = [x for x in a if isinstance(x, str)]
        olay(vm, "indirme", "  →  ".join(y))
    return 1


B.cagir, B.yeni, B._donustur = cagir, yeni, donustur
netvm.NetVm.disari = _disari
