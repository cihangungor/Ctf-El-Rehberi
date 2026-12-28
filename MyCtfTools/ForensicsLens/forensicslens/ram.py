"""RAM imajı: ham tarama, bellekteki dosya kayıtları ve Volatility 3 (kuruluysa, sembolleri varsa)."""
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

from stegolens.araclar import var

from . import disk, imaj, izler, tarama, zaman
from .kayit import supheli_yol, taklit

SEMBOL = "/usr/local/share/forensicslens/semboller"
P, N = "ÇALIŞAN PROGRAMLAR (RAM)", "AĞ BAĞLANTILARI (RAM)"
BANNER = "https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners_plain.json"
WIN = [("bilgi", ["windows.info"]), ("liste", ["windows.pslist"]), ("agac", ["windows.pstree"]), ("tara", ["windows.psscan"]), ("komut", ["windows.cmdline"]), ("ag", ["windows.netscan"]), ("dosya", ["windows.filescan"]), ("ortam", ["windows.envars"]),
       ("hash", ["windows.registry.hashdump", "windows.hashdump"]), ("konsol", ["windows.consoles"]), ("cmdscan", ["windows.cmdscan"]), ("enjekte", ["windows.malware.malfind", "windows.malfind"]), ("ua", ["windows.registry.userassist"]), ("servis", ["windows.svcscan"])]
WIN_DERIN = [("lsa", ["windows.registry.lsadump", "windows.lsadump"]), ("kasa", ["windows.registry.cachedump", "windows.cachedump"]), ("gorev", ["windows.registry.scheduled_tasks", "windows.scheduled_tasks"]), ("oyuk", ["windows.malware.hollowprocesses", "windows.hollowprocesses"]), ("surucu", ["windows.modules"])]
LIN = [("bash", ["linux.bash"]), ("liste", ["linux.pslist"]), ("komut", ["linux.psaux"]), ("ag", ["linux.sockstat"]), ("ortam", ["linux.envars"]), ("dosya", ["linux.pagecache.Files"]), ("modul", ["linux.lsmod"]), ("enjekte", ["linux.malware.malfind", "linux.malfind"]), ("bagli", ["linux.mountinfo"])]
MAC = [("bash", ["mac.bash"]), ("liste", ["mac.pslist"]), ("komut", ["mac.psaux"]), ("ag", ["mac.netstat"])]


class Ram:
    def __init__(self, m, yol, bicim):
        self.m, self.yol, self.bicim, self.r, self.ad = m, yol, bicim, m.r, os.path.basename(yol)
        self.mftler, self.bas = {}, set()

    def incele(self):
        m = self.m
        self.boy = os.path.getsize(self.yol)
        self.r.ekle("DELİL", f"Dosya : {self.yol} (RAM imajı, {format(self.boy, ',').replace(',', '.')} bayt)")
        m.durum(f"{self.yol}: RAM imajı, ham tarama yapılıyor")
        self.d = disk.Imaj(m, self.yol, "RAM", self.yol)
        self.d.b, self.d.isabet, self.d.goruldu = [], 0, set()
        h, _ = tarama.tara(self.yol, m.b, self.d.bulundu, lambda: m.oran() < 0.4)
        for a, x in zip(("MD5", "SHA1", "SHA256"), h):
            self.r.ekle("DELİL", f"        {a:6} : {x}")
        self.yazilar()
        self.vol()
        self.mft()
        if m.oran() < 0.8:
            n = self.d.kazi_bir(self.yol, 0, min(self.boy, (8 << 30) if m.derin else (2 << 30)), "RAM", hiza=16, tur={"png", "jpg", "gif", "zip", "docx", "xlsx", "pdf", "7z", "rar"})
            if n:
                m.durum(f"{self.ad}: RAM'den {n} dosya kurtarıldı")

    # ------------------------------------------------------------ Volatility olmadan
    def yazilar(self):
        """Bellekteki adresler, ortam değişkenleri, komutlar, küçük dosya kayıtları"""
        m = self.m
        u = r"(?:h\x00t\x00t\x00p\x00s?\x00?:\x00/\x00/\x00(?:[\x21-\x7e]\x00){5,200})"
        desen = {"url": rb"https?://[\x21-\x7e]{5,200}", "url16": u.encode(), "ortam16": rb"(?:C\x00O\x00M\x00P\x00U\x00T\x00E\x00R\x00N\x00A\x00M\x00E|U\x00S\x00E\x00R\x00N\x00A\x00M\x00E|U\x00S\x00E\x00R\x00P\x00R\x00O\x00F\x00I\x00L\x00E)\x00=\x00(?:[\x20-\x7e]\x00){1,60}",
                 "komut16": rb"(?i)(?:p\x00o\x00w\x00e\x00r\x00s\x00h\x00e\x00l\x00l\x00|c\x00m\x00d\x00)(?:\.\x00e\x00x\x00e\x00)?(?:\"\x00)? \x00(?:[\x20-\x7e]\x00){6,300}", "komut": rb"(?i)\b(?:powershell|cmd)(?:\.exe)?\"? [/\-][\x20-\x7e]{6,300}", "banner": rb"Linux version \d[\x20-\x7e]{30,300}", "pdb": rb"RSDS[\s\S]{20}ntkr[\w]{2,8}\.pdb"}
        c = {a: {} for a in desen}
        mft = []
        for a, k, b in tarama.desen_tara(self.yol, desen, b"FILE0\0", lambda: m.oran() < 0.6):
            if a == "sabit":
                mft.append(k)
            else:
                c[a][b] = c[a].get(b, 0) + 1
        self.mft_yer = mft
        coz = lambda b: b.decode("utf-16-le", "replace").rstrip("\0")
        self.banner = next((b.decode("latin-1").strip() for b, _ in sorted(c["banner"].items(), key=lambda x: -x[1]) if b"(" in b and b"#" in b), "")
        q = max(c["pdb"].items(), key=lambda x: x[1], default=(b"", 0))[0]
        self.pdb = f"{q[24:].decode('latin-1')} {imaj.guid(q[4:20]).replace('-', '').upper()}-{int.from_bytes(q[20:24], 'little'):X}" if q else ""
        self.sistem = "windows" if self.pdb or c["ortam16"] and not self.banner else "linux" if self.banner else "windows"
        adres = {}
        for b, n in list(c["url"].items()) + [(coz(b).encode("utf-8", "replace"), n) for b, n in c["url16"].items()]:
            s = re.split(rb"[\"'<>\\\x7f`]", b)[0].decode("latin-1")
            adres[s] = adres.get(s, 0) + n
        if adres:
            y = [f"{a}   ({n} kez)" for a, n in sorted(adres.items(), key=lambda x: (bool(SIRADAN.search(x[0])), -x[1]))]
            m.t.cikti("ram_web_adresleri.txt", "\n".join(y))
            for s in [s for s in y if not SIRADAN.search(s)][:150]:
                self.r.ekle("RAM'DE GEÇEN WEB ADRESLERİ", s)
            from .tarayici import arama
            for a in adres:
                s = arama(a)
                if s:
                    self.r.ekle("İNTERNET ARAMALARI", f"{s}   (RAM'de bulundu, {a.split('/')[2]})")
        say = {}
        for b, n in c["ortam16"].items():
            a, _, d = coz(b).partition("=")
            say.setdefault(a, {})[d] = n
        for a, ne in (("COMPUTERNAME", "Bilgisayar adı     "), ("USERPROFILE", "Kullanıcı klasörü  ")):
            for d, n in sorted(say.get(a, {}).items(), key=lambda x: -x[1])[:4]:
                if n > 1 and "%" not in d and not re.search(r"(?i)system32|serviceprofiles|default$", d):
                    self.r.ekle("BİLGİSAYAR", f"{ne}: {d}")
        if self.banner:
            self.r.ekle("BİLGİSAYAR", f"İşletim sistemi    : {self.banner[:250]}")
        km = {}
        for b, n in c["komut"].items():
            km[b.decode("latin-1").strip()] = n
        for b, n in c["komut16"].items():
            km[coz(b).strip()] = n
        for s in sorted(km, key=len)[:400]:
            from .rapor import KOTU
            if len(s) > 12 and any(k.search(s) for k, _ in KOTU):
                self.r.komut("?", "RAM'deki yazı", s[:600])
        m.yazi("\n".join(km), m.sanal(self.yol), "RAM'deki komutlar")

    def mft(self):
        """Bellekte kalan NTFS dosya kayıtları: küçük dosyaların içeriği de burada durur"""
        m, n = self.m, 0
        if not getattr(self, "mft_yer", None):
            return
        kay = {}
        with open(self.yol, "rb") as f:
            for k in self.mft_yer[:400_000]:
                f.seek(k)
                x = izler.mft_kayit(f.read(1024))
                if x and x.ad:
                    kay.setdefault((x.no, x.ad), x)
                n += 1
                if n % 5000 == 0 and m.oran() > 0.75:
                    break
        no = {x.no: x for x in kay.values()}
        sat = ["durum;yol;boy;oluşturma (UTC);değişiklik"]
        for x in kay.values():
            y = izler.mft_yol(no, x)
            sat.append(f"{'SİLİNMİŞ' if x.silik else 'var'};{y};{x.boy};{zaman.yazi((x.si or x.fn or [None])[0])};{zaman.yazi((x.si or x.fn or [None] * 2)[1])}")
            if x.klasor or disk.SISTEM.search(y):
                continue
            for a, d in [("", x.veri)] + [q for q in x.akis.items() if q[0] not in ("Zone.Identifier", "SmartScreen")]:
                ad = y + (":" + a if a else "")
                if d and 3 < len(d.strip(b"\0")) and (disk.KULLANICI.search(y) or os.path.splitext(x.ad.lower())[1].lstrip(".") in disk.ILGINC):
                    m.diskten(d, ad, ad + (" (silinmiş)" if x.silik else ""), self.yol, x.silik, "RAM'deki dosya")
                    self.r.ekle("RAM'DEN ÇIKAN KÜÇÜK DOSYALAR", f"{ad}   {len(d)} bayt" + ("   (silinmiş)" if x.silik else ""))
        if len(sat) > 1:
            m.t.cikti("ram_mft_dosya_listesi.csv", "\n".join(sat))
            self.r.ekle("DELİL", f"RAM'de {len(sat) - 1} NTFS dosya kaydı bulundu, liste: arac_ciktilari/ram_mft_dosya_listesi.csv")

    # ------------------------------------------------------------ Volatility 3
    def vol(self):
        m = self.m
        self.komut_adi = next((x for x in ("vol", "vol3", "volatility3", "vol.py") if var(x)), None) or next((p for p in (os.path.expanduser("~/.local/bin/vol"), "/opt/volatility3/vol.py") if os.path.exists(p)), None)
        if not self.komut_adi:
            m.not_al("Volatility 3 kurulu değil: programlar, ağ bağlantıları ve parola hash'leri çıkarılamadı. Kurmak için: sudo apt install -y pipx; pipx install volatility3")
            return
        self.sem = [d for d in dict.fromkeys((SEMBOL, os.path.join(os.path.dirname(os.path.abspath(self.yol)), "semboller"), os.path.abspath("semboller"), os.path.expanduser("~/.forensicslens/semboller"))) if os.path.isdir(d)]
        o = self.kos(["-h"], 60, ham=True)
        self.var_ = set(re.findall(r"\b((?:windows|linux|mac)\.[\w.]+)", o))
        if self.sistem == "linux" and self.banner:
            self.linux_sembol()
        m.durum(f"{self.ad}: {self.sistem.capitalize()} belleği, Volatility 3 çalışıyor (biraz sürer)")
        if self.sistem == "windows":
            b = self.eklenti(["windows.info"])
            if not b:
                m.not_al(f"Volatility bu Windows sürümünün sembol dosyasını bulamadı ({self.pdb or 'çekirdek sürümü anlaşılamadı'}). İnternet varsa kendisi indirir. İnternetsiz yarışma için önceden: https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip dosyasını indir, açmadan imajın yanında 'semboller' adlı klasöre koy, ForensicsLens'i yeniden çalıştır.")
                return
            self.windows(b)
        elif self.sistem == "linux":
            self.linux()

    def kos(self, arg, sure, ham=False):
        k = [self.komut_adi, "-q"] + (["-r", "json"] if not ham else []) + (["-s", ";".join(self.sem)] if self.sem and not ham else []) + (["-f", os.path.abspath(self.yol)] if not ham else []) + arg
        try:
            p = subprocess.run(k, stdin=subprocess.DEVNULL, capture_output=True, timeout=max(20, sure))
            self.hata = p.stderr.decode("utf-8", "replace")[-600:]
            return p.stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return ""

    def eklenti(self, adlar, *arg):
        """JSON satırları (ağaçlar düzleştirilir)"""
        m = self.m
        ad = next((a for a in adlar if any(v == a or v.startswith(a + ".") for v in self.var_)), None) if self.var_ else adlar[0]
        if not ad or m.oran() > 0.85:
            return []
        o = self.kos([ad, *arg], min(m.kalan(), 420 if not m.derin else 1500))
        try:
            j = json.loads(o[o.index("["):])
        except ValueError:
            return []
        c = []

        def gez(l_, der):
            for x in l_:
                x["_der"] = der
                c.append(x)
                gez(x.get("__children") or [], der + 1)
        gez(j, 0)
        if c and not arg:
            alan = [a for a in c[0] if a not in ("__children", "_der")]
            m.t.cikti(f"vol_{ad}.txt", "\n".join(["\t".join(alan)] + ["\t".join(("  " * x["_der"] if a == alan[0] else "") + str(x.get(a)) for a in alan) for x in c]))
        return c

    def hepsi(self, liste):
        s = {}
        with ThreadPoolExecutor(max(1, min(3, (os.cpu_count() or 2)))) as h:
            isler = {a: h.submit(self.eklenti, p) for a, p in liste}
            for a, f in isler.items():
                s[a] = f.result()
        return s

    # ---- Windows
    def windows(self, bilgi):
        m, r = self.m, self.r
        b = {x.get("Variable"): x.get("Value") for x in bilgi}
        if b.get("NTBuildLab"):
            r.ekle("BİLGİSAYAR", f"İşletim sistemi    : Windows, derleme {b['NTBuildLab']} ({'64' if b.get('Is64Bit') == 'True' else '32'} bit)")
        if b.get("SystemTime"):
            r.ekle("BİLGİSAYAR", f"RAM'in alındığı an : {_z(b['SystemTime'])}")
        s = self.hepsi([x for x in WIN[1:]] + (WIN_DERIN if m.derin else []))
        kmt = {x.get("PID"): x.get("Args") or "" for x in s["komut"]}
        yol = {x.get("PID"): x.get("Path") or "" for x in s["agac"]}
        ad = {x.get("PID"): x.get("ImageFileName") or "" for x in s["liste"] + s["tara"] + s["agac"]}
        for x in s["agac"] or s["liste"]:
            p = x.get("PID")
            r.ekle(P, f"{'  ' * min(x['_der'], 12)}{x.get('ImageFileName')}   PID {p}, açan {ad.get(x.get('PPID'), '?')} ({x.get('PPID')}), {_z(x.get('CreateTime'))}" + (f", kapanmış {_z(x['ExitTime'])}" if x.get("ExitTime") else "") + (f"   {kmt[p]}" if kmt.get(p) else ""))
            r.olay(_t(x.get("CreateTime")), "RAM", f"program başladı: {x.get('ImageFileName')} (PID {p})")
        self.windows_supheli(s, ad, kmt, yol)
        for x in s["komut"]:
            if x.get("Args") and not re.match(r'(?i)"?(?:%systemroot%|c:\\windows|\\systemroot|\\\?\?\\c:\\windows)\\(?:system32|syswow64|servicing)\\(?!cmd|powershell|windowspowershell|notepad|mspaint|net|reg|sc\b|rundll|regsvr|wscript|cscript|mshta)|^Process \d+|^Required memory', x["Args"]):
                r.komut(x.get("Process"), f"RAM, PID {x.get('PID')}", x["Args"])
        for a in ("konsol", "cmdscan"):
            for x in s[a]:
                d, o = str(x.get("Data") or "").strip(), str(x.get("Property") or "")
                if d and re.search(r"_Command_\d+$|^_COMMAND_HISTORY\.CommandBucket_Command_\d+$", o):
                    r.komut(x.get("Process") or "?", f"komut penceresi, PID {x.get('PID')}", d)
                elif len(d) > 3 and re.search(r"(?i)dump$|screen", o) and not d.isdigit() and not re.fullmatch(r"0x[0-9a-f]+", d):
                    r.ekle("KOMUT PENCERESİNİN EKRANI (RAM)", f"PID {x.get('PID')}:\n{d[:6000]}")
        self.ag(s["ag"])
        self.ortam(s["ortam"])
        nt = {}
        for x in s["hash"]:
            u, h = x.get("User"), str(x.get("nthash") or "")
            if u and len(h) == 32:
                nt[u] = h
                r.kullanici(u, rid=x.get("rid"))
                r.ekle("PAROLA HASH'LERİ", f"{u}: NTLM {h}" + ("   (parola boş)" if h.startswith("31d6cfe0d16ae931") else ""))
        if nt:
            m.ntlm = {**getattr(m, "ntlm", {}), **nt}
        for x in s["ua"]:
            if x.get("Name") and x.get("Count") not in (None, "", 0):
                r.program(str(x["Name"]), _t(x.get("Last Updated")), "UserAssist (RAM)", x.get("Count") if isinstance(x.get("Count"), int) else None)
        for x in s["servis"]:
            y = str(x.get("Binary") or "") + " " + str(x.get("Dll") or "")
            if supheli_yol(y):
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"Servis {x.get('Name')}: {y.strip()}   ({x.get('State')}, PID {x.get('PID')})")
        for x in s.get("lsa", ()):
            y = str(x.get("Secret") or "")
            if x.get("Key") and y:
                r.ekle("BULUNAN PAROLALAR", f"LSA {x['Key']}: {y[:300]}")
        for x in s.get("gorev", ()):
            y = f"{x.get('Action') or ''} {x.get('Action Arguments') or ''}"
            if supheli_yol(y):
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"Zamanlanmış görev {x.get('Task Name')}: {y}")
        for x in s.get("oyuk", ()):
            r.supheli(f"İçi değiştirilmiş program (process hollowing) olabilir: {x.get('Process')} PID {x.get('PID')}: {x.get('Notes')}")
        self.dosyalar(s["dosya"])
        self.pencereler(s["liste"])

    def windows_supheli(self, s, ad, kmt, yol):
        r = self.r
        gor = {x.get("PID") for x in s["liste"]}
        for x in s["tara"]:
            if gor and x.get("PID") not in gor and not x.get("ExitTime") and x.get("ImageFileName") and x.get("PID") not in (0, 4):
                r.supheli(f"Program listesinde görünmeyen (gizlenmiş veya yeni kapanmış) program: {x['ImageFileName']} PID {x.get('PID')}, {_z(x.get('CreateTime'))}")
        ANNE = {"svchost.exe": ("services.exe", "msmpeng.exe", "svchost.exe"), "lsass.exe": ("wininit.exe", "winlogon.exe"), "services.exe": ("wininit.exe", "winlogon.exe"), "lsm.exe": ("wininit.exe",), "spoolsv.exe": ("services.exe",), "taskhostw.exe": ("svchost.exe",), "smss.exe": ("system", "smss.exe")}
        say = {}
        for x in s["liste"]:
            p, a, u = x.get("PID"), str(x.get("ImageFileName") or "").lower(), ad.get(x.get("PPID"), "").lower()
            say[a] = say.get(a, 0) + 1
            t = f"{x.get('ImageFileName')} PID {p}"
            if a in ANNE and u and u not in ANNE[a]:
                r.supheli(f"{t}: açan program {u}, normalde {ANNE[a][0]} olmalı")
            y = yol.get(p) or kmt.get(p) or a
            y = re.sub(r"(?i)^\\device\\harddiskvolume\d+", "C:", y)
            n = taklit(y if "\\" in y else a)
            if n:
                r.supheli(f"{t}: {n}   ({y[:200]})")
            elif supheli_yol((re.match(r'(?i)"?([^"]*?\.exe)', y) or ["", ""])[1] + " ") and "\\" in y and not re.search(r"(?i)\\windows\\", y[:14]):
                r.supheli(f"{t}: olağan dışı klasörden çalışıyor: {y[:250]}")
            if u in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe", "mshta.exe") and re.match(r"cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil", a):
                r.supheli(f"{t}: {u} tarafından açılmış, zararlı belge olabilir   {kmt.get(p, '')[:300]}")
        if say.get("lsass.exe", 0) > 1:
            r.supheli(f"Birden çok lsass.exe çalışıyor ({say['lsass.exe']}): biri sahte olabilir")
        en = {}
        for x in s["enjekte"]:
            a = str(x.get("Process") or "")
            if not re.match(r"(?i)msmpeng|smartscreen|searchapp|searchui|onedrive|teams|chrome|msedge|firefox", a):
                h = str(x.get("Hexdump") or "")
                en.setdefault((a, x.get("PID")), []).append(bool(re.match(r"\s*4d 5a", h)))
        for (a, p), l_ in list(en.items())[:20]:
            r.supheli(f"Belleğine sonradan kod yazılmış olabilir (malfind): {a} PID {p}, {len(l_)} bölge" + (", içinde gömülü program (MZ) var" if any(l_) else ""))

    def ag(self, l_):
        r = self.r
        from networklens.analiz import ozel_mi
        for x in l_:
            f, fp = str(x.get("ForeignAddr") or x.get("Destination Addr") or ""), x.get("ForeignPort", x.get("Destination Port"))
            y, yp = x.get("LocalAddr") or x.get("Source Addr"), x.get("LocalPort", x.get("Source Port"))
            if str(x.get("Family", "AF_INET")).startswith("AF_") and not str(x.get("Family", "AF_INET")).startswith("AF_INET"):
                continue
            f, y = f.replace("::ffff:", ""), str(y).replace("::ffff:", "")
            pr = x.get("Owner") or x.get("Process Name") or "?"
            s = f"{x.get('Proto')}  {y}:{yp} → {f}:{fp}  {x.get('State') or ''}  {pr} (PID {x.get('PID')})" + (f"  {_z(x.get('Created'))}" if x.get("Created") else "")
            dis = f not in ("", "*", "0.0.0.0", "::", "None", "-") and fp not in (0, "0", None)
            r.ekle(N, s)
            if dis:
                r.olay(_t(x.get("Created")), "RAM ağ", s)
                ip4 = re.fullmatch(r"[\d.]{7,15}", f)
                if fp in (4444, 4445, 5555, 1337, 31337, 9001, 6666, 6667, 9999, 1234) or re.match(r"(?i)(?:powershell|cmd|rundll32|regsvr32|wscript|cscript|mshta|notepad|calc|nc|ncat)", str(pr)) and ip4 and not ozel_mi(f):
                    r.supheli(f"Şüpheli bağlantı: {s}")

    def ortam(self, l_):
        m, gor = self.m, {}
        for x in l_:
            a, d = str(x.get("Variable") or x.get("KEY") or x.get("Key") or ""), str(x.get("Value") or x.get("VALUE") or "")
            gor.setdefault((a, d), []).append(x.get("Process") or x.get("COMM") or x.get("Name") or "?")
        for (a, d), p in gor.items():
            if a.upper() in ("COMPUTERNAME", "USERNAME", "USERDOMAIN", "HOSTNAME") and d and not d.endswith("$"):
                self.r.ekle("BİLGİSAYAR", f"{a:19}: {d}")
            elif a and a.upper() not in ORTAK and not a.upper().startswith(("PROCESSOR_", "COMMONPROGRAM", "PROGRAM", "XDG_", "LC_", "CHROME_", "DBUS_", "GTK_", "QT_", "SYSTEMD_", "FPS_", "ONEDRIVE")):
                self.r.ekle("SIRA DIŞI ORTAM DEĞİŞKENLERİ (RAM)", f"{a} = {d[:500]}   ({', '.join(dict.fromkeys(map(str, p)))[:80]})")
        m.yazi("\n".join(f"{a}={d}" for a, d in gor), m.sanal(self.yol), "RAM'deki ortam değişkenlerini oku")

    def dosyalar(self, l_):
        """filescan → ilginç dosyaları bellekten çıkar"""
        m, r = self.m, self.r
        c = {}
        for x in l_:
            y = str(x.get("Name") or "").replace("\\", "/")
            y = re.sub(r"(?i)^/?(?:device/harddiskvolume\d+/)?", "", y)
            if y and "/" in y:
                c.setdefault(y, []).append(x.get("Offset"))
        puan = []
        for y, k in c.items():
            d = imaj.Dosya(y, "0", 1, (0, 0, 0, 0), None)
            p = disk.Imaj.puan(self.d, d)
            if disk.KULLANICI.search(y) and not disk.SISTEM.search(y):
                r.ekle("RAM'DE AÇIK OLAN KULLANICI DOSYALARI", f"{y}   (adres {_h(k[0])})")
            if p >= 5 and d.uzanti not in ("lnk", "dll", "ini") and d.uzanti:
                puan.append((-p, y, k))
            if disk.CIFT.search(y):
                r.supheli(f"Çift uzantılı dosya: {y}")
        m.yazi("\n".join(y for y in c if disk.KULLANICI.search(y)), m.sanal(self.yol), "RAM'deki dosya adları")
        g = m.gecici.klasor()
        if puan:
            m.durum(f"{self.ad}: bellekteki {min(len(puan), 150 if m.derin else 25)} kullanıcı dosyası çıkarılıyor")
        for _, y, k in sorted(puan)[:150 if m.derin else 25]:
            if m.oran() > 0.75:
                break
            for a in ("--virtaddr", "--physaddr"):
                self.kos(["-o", g, "windows.dumpfiles", a, str(k[0])], 120)
                if os.listdir(g):
                    break
            for f in sorted(os.listdir(g)):
                with open(os.path.join(g, f), "rb") as h:
                    v = h.read(100_000_000).rstrip(b"\0")
                os.remove(os.path.join(g, f))
                if v and "SharedCacheMap" not in f or v and len(v) < 5_000_000:
                    m.diskten(v, y, f"{y} (RAM'den çıkarıldı)", self.yol, False, "RAM'deki dosya")

    def pencereler(self, l_):
        """Not Defteri'nde açık yazı, Paint'teki resim"""
        m = self.m
        for x in l_:
            a = str(x.get("ImageFileName") or "").lower()
            if a == "mspaint.exe":
                m.not_al(f"Paint açık (PID {x.get('PID')}). Çizimi görmek için: vol -f {self.yol} -o . windows.memmap --dump --pid {x.get('PID')}, çıkan .dmp dosyasının uzantısını .data yap, GIMP ile aç, genişliği ve konumu kaydırarak ara.")
            if a == "notepad.exe" and m.oran() < 0.7:
                g = m.gecici.klasor()
                self.kos(["-o", g, "windows.memmap", "--dump", "--pid", str(x.get("PID"))], 240)
                s = []
                for f in os.listdir(g):
                    with open(os.path.join(g, f), "rb") as h:
                        v = h.read(600_000_000)
                    s = [q.decode("utf-16-le", "replace") for q in dict.fromkeys(re.findall(rb"(?:[\x20-\x7e\r\n\t\xfc\xf6\xe7\xdc\xd6\xc7]\0|[\x1e\x1f\x30\x31\x5e\x5f]\x01){6,}", v))]
                shutil.rmtree(g, ignore_errors=True)
                s = [q for q in s if " " in q or "{" in q or len(q) > 12]
                if s:
                    m.t.cikti(f"notepad_{x.get('PID')}_yazilar.txt", "\n".join(s))
                    m.yazi("\n".join(q for q in s if not re.search(r"(?i)\\windows\\|^[\w.\-]+\.dll|microsoft", q))[:240_000], m.sanal(self.yol), f"Not Defteri'nin belleği (PID {x.get('PID')})")

    # ---- Linux
    def linux_sembol(self):
        """Çekirdeğin sembol dosyası yoksa ve internet varsa indirir."""
        h = os.path.expanduser("~/.forensicslens/semboller")
        k = re.sub(r"\W+", "_", self.banner)[:60]
        if os.path.isdir(os.path.join(h, "linux")) and any(k in a for a in os.listdir(os.path.join(h, "linux"))) or any(os.path.isdir(os.path.join(d, "linux")) and os.listdir(os.path.join(d, "linux")) for d in self.sem if d != h):
            return
        import urllib.request
        try:
            with urllib.request.urlopen(BANNER, timeout=15) as f:
                j = json.loads(f.read())
            u = next((v for b, v in j.items() if b.strip().split(" SMP")[0] == self.banner.split(" SMP")[0]), None)
            if u:
                self.m.durum(f"{self.ad}: çekirdeğin sembol dosyası indiriliyor")
                with urllib.request.urlopen(u[0] if isinstance(u, list) else u, timeout=120) as f:
                    v = f.read()
                os.makedirs(os.path.join(h, "linux"), exist_ok=True)
                with open(os.path.join(h, "linux", f"{k}.json.xz"), "wb") as f:
                    f.write(v)
                if h not in self.sem:
                    self.sem.append(h)
        except (OSError, ValueError):
            pass

    def linux(self):
        m, r = self.m, self.r
        s = {"bash": self.eklenti(["linux.bash"]), "liste": self.eklenti(["linux.pslist"])}
        if not s["liste"]:
            m.not_al(f"Volatility bu Linux çekirdeğinin sembol dosyasını bulamadı. Çekirdek: {self.banner[:120]}. İnternetin varken https://github.com/Abyss-W4tcher/volatility3-symbols sayfasından bu sürümün .json.xz dosyasını indir, imajın yanında 'semboller/linux' klasörüne koy, yeniden çalıştır.")
            return
        s.update(self.hepsi(LIN[2:]))
        kmt = {x.get("PID"): x.get("ARGS") or x.get("Args") or "" for x in s["komut"]}
        ad = {x.get("PID"): x.get("COMM") for x in s["liste"]}
        for x in s["liste"]:
            p, y = x.get("PID"), kmt.get(x.get("PID"), "")
            if y.startswith("[") or x.get("PPID") == 2:
                continue
            r.ekle(P, f"{x.get('COMM')}   PID {p}, açan {ad.get(x.get('PPID'), '?')} ({x.get('PPID')}), {_z(x.get('CREATION TIME'))}   {y}")
            r.olay(_t(x.get("CREATION TIME")), "RAM", f"program başladı: {x.get('COMM')} (PID {p}) {y[:150]}")
            r.komut_bak(y, f"RAM, {x.get('COMM')} PID {p}")
            if re.match(r"\(?/?(?:tmp|dev/shm|var/tmp)/|\./", y) or re.search(r"/\.[^/ .]+/", y.split(" ")[0]):
                r.supheli(f"Olağan dışı klasörden çalışan program: {x.get('COMM')} PID {p}: {y[:200]}")
        for x in s["bash"]:
            r.komut(f"bash (PID {x.get('PID')})", "RAM", str(x.get("Command") or ""), _t(x.get("CommandTime")))
        m.yazi("\n".join(str(x.get("Command") or "") for x in s["bash"]), m.sanal(self.yol), "RAM'deki bash geçmişini oku")
        self.ag(s["ag"])
        self.ortam(s["ortam"])
        for x in s["modul"]:
            if str(x.get("Taints") or "").strip():
                r.supheli(f"İmzasız veya dışarıdan eklenmiş çekirdek modülü (rootkit olabilir): {x.get('Module Name')} ({x.get('Taints')})")
        for x in s["enjekte"]:
            r.supheli(f"Belleğine sonradan kod yazılmış olabilir (malfind): {x.get('Process')} PID {x.get('PID')}")
        c = []
        for x in s["dosya"]:
            y = str(x.get("FilePath") or "").lstrip("/")
            if (x.get("FileType") or x.get("InodeType")) == "REG" and y and not re.match(r"(?:usr|lib|proc|sys|bin|sbin|snap|boot)", y):
                d = imaj.Dosya(y, "0", 1, (0, 0, 0, 0), None)
                r.ekle("RAM'DE AÇIK OLAN KULLANICI DOSYALARI", f"/{y}   {x.get('InodeSize', x.get('FileSize', ''))} bayt, değişiklik {_z(x.get('ModificationTime'))}")
                c.append((-disk.Imaj.puan(self.d, d) - (3 if "/." in "/" + y else 0), y, x.get("InodeAddr")))
        g = m.gecici.klasor()
        for _, y, k in sorted(c, key=lambda q: q[:2])[:150 if m.derin else 40]:
            if m.oran() > 0.75 or not k:
                break
            self.kos(["-o", g, "linux.pagecache.InodePages", "--inode", _h(k), "--dump"], 90)
            for f in os.listdir(g):
                with open(os.path.join(g, f), "rb") as h:
                    v = h.read(100_000_000)
                os.remove(os.path.join(g, f))
                if v.strip(b"\0"):
                    if y.endswith("_history") or y.startswith("etc/"):
                        m.iz(v.rstrip(b"\0"), y, f"/{y} (RAM'den çıkarıldı)", self.yol)
                    else:
                        m.diskten(v.rstrip(b"\0"), y, f"/{y} (RAM'den çıkarıldı)", self.yol, False, "RAM'deki dosya")


SIRADAN = re.compile(r"(?i)https?://(?:[\w\-.]*\.)?(?:microsoft\.com|windowsupdate\.com|w3\.org|verisign\.com|digicert\.com|xmlsoap\.org|adobe\.com|openxmlformats\.org|purl\.org|live\.com|msn\.com|bing\.com/(?!search)|globalsign\.\w+|entrust\.net|symantec\.com|thawte\.com|godaddy\.com|symcb\.com|usertrust\.com|comodoca\.com|sectigo\.com|letsencrypt\.org|mozilla\.org|gnu\.org|apache\.org|ubuntu\.com|launchpad\.net|kernel\.org|debian\.org|googleapis\.com|gstatic\.com|schemas\.|ocsp\.|crl\.|iana\.org|ietf\.org|freedesktop\.org|github\.com/torvalds|visualstudio\.com|vmware\.com|busybox\.net|windows\.net|windows\.com|azure\.\w+|office\.(?:com|net)|skype\.com|akamai\w*\.net|amazontrust\.com|certum\.pl|quovadis\w*\.\w+|example\.(?:com|org))|https?://[^/.]*(?:/|$|\s)|https?://%|https?://[^/]*\$")
ORTAK = {"PATH", "PATHEXT", "TEMP", "TMP", "OS", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "NUMBER_OF_PROCESSORS", "PSMODULEPATH", "PUBLIC", "ALLUSERSPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "SESSIONNAME", "USERPROFILE", "USERDOMAIN_ROAMINGPROFILE", "DRIVERDATA", "FP_NO_HOST_CHECK", "SHLVL", "HOME", "TERM", "PWD", "OLDPWD", "SHELL", "LANG", "LOGNAME", "USER", "MAIL", "_", "HISTFILE", "PS1", "PS2", "DISPLAY", "LS_COLORS", "LESSOPEN", "LESSCLOSE", "INVOCATION_ID", "JOURNAL_STREAM", "NOTIFY_SOCKET", "LISTEN_PID", "LISTEN_FDS", "MAINPID", "SSH_AUTH_SOCK", "WINDOWID", "COLORTERM", "DESKTOP_SESSION", "SESSION_MANAGER", "XAUTHORITY", "WINDOWS_TRACING_FLAGS", "WINDOWS_TRACING_LOGFILE", "CLIENTNAME", "PROMPT", "=C:", "=::", "ASL.LOG", "EFC", "ZES_ENABLE_SYSMAN", "CONFIGSETROOT", "RECOVERY_INITRAMFS", "BOOT_IMAGE", "ROOT"}


def _t(s):
    try:
        return zaman.dt.datetime.fromisoformat(str(s).replace(" UTC", "").replace("Z", "")).replace(tzinfo=None)
    except ValueError:
        return None


def _z(s):
    d = _t(s)
    return zaman.tr(d) if d else str(s or "?")


def _h(k):
    return hex(k) if isinstance(k, int) else str(k)
