"""Ağ analizi raporu: IP, port, MAC, link, dosya adı, hash, saldırı izleri. Yalnızca bilgi verir, flag önermez."""
import bisect
import hashlib
import os
import re
import time
from collections import Counter
from urllib.parse import unquote_plus

import numpy as np

from stegolens import yapi
from stegolens.araclar import calistir, var

from . import http, paket

DOSYA = "ag_analizi.txt"
NOT = """NOT: Bu tür sorularda dosyanın içinde hazır flag olmayabilir. Flag olarak senden
aşağıdaki bilgilerden biri istenebilir: IP, port, MAC, link, dosya adı, hash, saat...
Soruyu dikkatle oku, istenen bilgiyi buradan bul, flag'i yarışmanın istediği biçimde
KENDİN yaz. Bu bölüm flag önermez."""
SERVIS = {20: "FTP veri", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos", 110: "POP3", 135: "RPC", 139: "SMB", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 587: "SMTP", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 6667: "IRC", 8080: "HTTP"}
GIRIS = {21, 22, 23, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985}
SALDIRI = [
    ("SQL injection", re.compile(r"(?i)union\s+(?:all\s+)?select|['\"]\s*(?:or|and)\s+['\"\d(]|\b(?:or|and)\s+\d+\s*=\s*\d+|information_schema|sleep\s*\(|benchmark\s*\(|substr(?:ing)?\s*\(|extractvalue\s*\(|order\s+by\s+\d+\s*(?:--|#|$)|';\s*(?:drop|insert|update)")),
    ("Log4Shell (Log4j)", re.compile(r"(?i)\$\{(?:jndi|lower|upper|::-)")),
    ("Shellshock", re.compile(r"\(\)\s*\{\s*:?;?\s*\}\s*;")),
    ("Dosya okuma (LFI / dizin gezme)", re.compile(r"(?i)\.\./|\.\.\\|/etc/passwd|php://|file://|/proc/self|win\.ini|boot\.ini")),
    ("XXE", re.compile(r"(?i)<!ENTITY|<!DOCTYPE[^>]+SYSTEM")),
    ("XSS", re.compile(r"(?i)<script|onerror\s*=|onload\s*=|javascript:|<svg")),
    ("Komut çalıştırma", re.compile(r"(?i)[;|&`\n]\s*(?:id|ls|cat|whoami|wget|curl|nc|ncat|bash|sh|ping|uname|python3?|powershell)\b(?!\s*[=:.])|\$\((?:id|ls|cat|whoami|wget|curl)|[?&](?:cmd|exec|command|c|komut)=(?:[^&]*[\s/;|])?(?:id|ls|cat|whoami|dir|uname|wget|curl|pwd|net|bash|nc|python3?|ipconfig|ifconfig|type)\b|/bin/(?:ba)?sh")),
    ("SSTI", re.compile(r"\{\{.{1,80}\}\}|\$\{7\*7\}|<%=")),
]
ARACLAR = re.compile(r"(?i)\b(nikto|gobuster|dirbuster|dirb|ffuf|wfuzz|nmap(?: scripting engine)?|nuclei|feroxbuster|hydra|wpscan|sqlmap|masscan|zgrab|zaproxy|burp|acunetix|nessus|openvas|metasploit|commix|patator|medusa|whatweb|python-requests|curl|wget|powershell|certutil|go-http-client)\b[/ ]?([\d.]+)?")
TEHLIKELI = {"exe", "dll", "scr", "com", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "elf", "sh", "py", "pl", "php", "apk", "lnk", "iso", "docm", "xlsm", "pptm", "doc", "xls", "rtf", "bin", "sct", "aspx", "jsp"}
SIRADAN = {"html", "htm", "css", "js", "ico", "svg", "woff", "woff2", "ttf", "map", "json", "xml", "php", "asp", "aspx", ""}
TUR_ADI = {"exe": "Windows programı (EXE/DLL)", "elf": "Linux programı (ELF)", "ole": "eski Office belgesi (doc/xls) veya MSI", "docx": "Word belgesi", "xlsx": "Excel belgesi", "pptx": "PowerPoint belgesi", "apk": "Android uygulaması", "zip": "ZIP arşivi", "pdf": "PDF"}
SAHIP = {"08:00:27": "VirtualBox", "0a:00:27": "VirtualBox", "00:0c:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware", "52:54:00": "QEMU/KVM", "00:15:5d": "Hyper-V", "02:42:ac": "Docker"}
SONUC_KOMUT = re.compile(rb"uid=\d+\(|Microsoft Windows \[|can't access tty|no job control|(?m:^[A-Za-z]:\\[^\r\n>]*>)|(?m:^[^\r\n]{0,60}[#$] ?$)|(?m:^PS [A-Z]:\\)")


def ozel_mi(ip):
    p = ip.split(".")
    if len(p) == 4:
        a, b = int(p[0]), int(p[1])
        return a in (10, 127) or a == 192 and b == 168 or a == 172 and 16 <= b < 32 or a == 169 and b == 254
    return ip.startswith(("fe80", "fc", "fd")) or ip == "::1"


def yayin_mi(ip):
    return ip.endswith(".255") or ip.startswith(("224.", "239.", "ff", "255.", "0.0.0.0")) or ip in ("", "::")


def mac_mi(s):
    return bool(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", s))


def macyaz(b):
    return ":".join(f"{x:02x}" for x in b)


def y8(b, n=300):
    s = b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)
    s = "".join(c if c.isprintable() else "·" for c in s)
    return s[:n] + ("..." if len(s) > n else "")


def cogu(d, n=20):
    d = list(d)
    return ", ".join(map(str, d[:n])) + (f" ve {len(d) - n} tane daha" if len(d) > n else "")


class Dosya:
    def __init__(self, ad, v, yol, link, gonderen, alan, no, ajan="", eksik=""):
        self.eksik = eksik
        self.ad, self.boy, self.yol, self.link, self.gonderen, self.alan, self.no, self.ajan = ad, len(v), yol, link, gonderen, alan, no, ajan
        self.md5, self.sha1, self.sha256 = (hashlib.new(h, v).hexdigest() for h in ("md5", "sha1", "sha256"))
        self.tur = yapi.tur(v) or ""
        self.uzanti = os.path.splitext(ad.lower())[1].lstrip(".")
        self.betik = bool(re.search(rb"(?i)powershell|wscript\.shell|createobject\(|invoke-expression|\biex\b|downloadstring|downloadfile|^#!/|<\?php|eval\(|os\.system|subprocess|frombase64string|/dev/tcp/", v[:200_000])) and not re.search(rb"[\x01-\x08\x0e-\x1a]", v[:5000])
        self.linkler = []
        if self.betik or self.uzanti in TEHLIKELI and len(v) < 5_000_000:
            z = v.replace(b"\0", b"") if b"\0" in v[:2000] else v
            self.linkler = list(dict.fromkeys(y8(x, 300) for x in re.findall(rb"(?:https?|ftp)://[\w.\-]+(?::\d+)?/[^\s\"'<>)\\\x00]{0,250}", z[:5_000_000])))[:15]
        self.uyusmaz = bool(self.tur in ("exe", "elf", "ole", "zip", "pdf") and self.uzanti and self.uzanti not in {"exe": ("exe", "dll", "scr", "sys", "com", "ocx", "cpl"), "elf": ("elf", "so", "bin", "o"), "ole": ("doc", "xls", "ppt", "msi", "ole", "msg"), "zip": ("zip", "jar", "docx", "xlsx", "docm", "xlsm", "apk", "odt"), "pdf": ("pdf",)}[self.tur])

    @property
    def dikkat(self):
        if self.tur in ("exe", "elf", "apk") or self.uyusmaz:
            return 2
        if self.uzanti in TEHLIKELI - {"php", "js", "aspx", "jsp", "py", "pl"} or self.betik and self.uzanti not in ("html", "htm", "js", "css", ""):
            return 2
        if self.tur in ("zip", "7z", "rar", "ole", "docx", "xlsx", "pptx", "pdf", "gz") or self.betik and self.uzanti == "":
            return 1
        return 0

    def tarif(self):
        c = TUR_ADI.get(self.tur) or (self.tur.upper() if self.tur else "") or ("betik (script)" if self.betik else "metin veya bilinmeyen tür")
        return c + (f"  ← DİKKAT: uzantısı .{self.uzanti} ama aslında bu" if self.uyusmaz else "")


class Olay:
    """Bir saldırı izi. yapan ve hedef: IP veya (IP, port)."""

    def __init__(self, ad, yapan, hedef, no, ayrinti=(), port=None):
        self.ad, self.yapan, self.hedef, self.no, self.ayrinti, self.port = ad, yapan, hedef, no, list(ayrinti), port


class Kayit:
    """Tek bir ağ kaydının analizi."""

    def __init__(self, m, yer, k, p, a):
        self.m, self.yer, self.p, self.a = m, yer, p, a
        self.zaman = {x.no: x.zaman for x in p}
        self.mac, self.ad, self.kul, self.isl = {}, {}, {}, {}       # IP → bilgi
        self.portlar, self.pankart = {}, {}
        self.olay, self.dosya, self.web, self.dns, self.tls, self.komut, self.posta = [], [], [], [], [], [], []
        self.ajan, self.sunucu, self.form = {}, {}, []
        self.k = k

    # ------------------------------------------------------------ yardımcılar
    def saat(self, no):
        z = self.zaman.get(no)
        if not z:
            return "?"
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(z)) + " UTC"

    def nerede(self, no):
        return f"paket {no}, {self.saat(no)}" if no else "paket numarası belirlenemedi"

    @staticmethod
    def no_bul(yer, konum):
        """Akıştaki baytın geldiği paket numarası."""
        if not yer:
            return None
        return yer[max(0, bisect.bisect_right([y for y, _ in yer], konum) - 1)][1]

    def kim(self, ip):
        ek = [x for x in (f"MAC {self.mac[ip]}" if ip in self.mac else "", self.ad.get(ip, "")) if x]
        return ip + (f" ({', '.join(ek)})" if ek else "")

    def dosya_ekle(self, ad, v, yol, link, gonderen, alan, no, ajan="", eksik=""):
        if len(v) < 1 or len(self.dosya) >= 1000:
            return
        d = Dosya(ad or "adsız", v, yol, link, gonderen, alan, no, ajan, eksik)
        if not any(x.sha256 == d.sha256 and x.link == d.link and x.alan[0] == d.alan[0] for x in self.dosya):
            self.dosya.append(d)

    def isim(self, ip, ad):
        ad = y8(ad, 60).strip(" .\0")
        if ip and ad and not yayin_mi(ip) and ad not in self.ad.get(ip, ""):
            self.ad[ip] = (self.ad[ip] + ", " if ip in self.ad else "") + ad

    # ------------------------------------------------------------ inceleme
    def incele(self):
        for f in (self.cihazlar, self.isimler, self.tarama, self.arp, self.sel, self.http, self.girisler, self.kabuklar, self.dns_bak, self.duzenli, self.icmp, self.wifi, self.tls_bak, self.ntlm):
            try:
                f()
            except Exception as h:                      # bir bölümdeki sorun raporun kalanını engellemesin
                self.m.not_al(f"Ağ analizi, {f.__name__} bölümü tamamlanamadı ({type(h).__name__})")
                if os.environ.get("STEGOLENS_HATA"):
                    raise

    def cihazlar(self):
        say, arp, self.dis_mac = {}, {}, {}
        for x in self.p:
            if x.proto == "arp" and len(x.veri) >= 28 and x.veri[:6] == b"\0\1\x08\0\6\4":
                ip = ".".join(map(str, x.veri[14:18]))
                if ip != "0.0.0.0":
                    arp.setdefault(ip, Counter())[macyaz(x.veri[8:14])] += 1
            elif x.smac and x.src and not mac_mi(x.src) and x.proto != "arp" and "ttl" in x.alan:
                say.setdefault(x.src, Counter())[macyaz(x.smac)] += 1
        kac = Counter(c.most_common(1)[0][0] for c in say.values())
        for ip, c in say.items():
            mac = c.most_common(1)[0][0]
            if ip in arp:
                self.mac[ip] = arp[ip].most_common(1)[0][0]
            elif ozel_mi(ip) and kac[mac] < 4:
                self.mac[ip] = mac
            elif not ozel_mi(ip):
                self.dis_mac[ip] = mac
        for ip, c in arp.items():
            self.mac.setdefault(ip, c.most_common(1)[0][0])
        self.arp_tablo = arp
        disari = {c.most_common(1)[0][0] for ip, c in say.items() if not ozel_mi(ip) and not yayin_mi(ip)}
        self.gecit = {ip for ip, mac in self.mac.items() if mac in disari and ozel_mi(ip) and sum(1 for q in say if not ozel_mi(q)) >= 1}
        for x in self.p:                                # açık portlar
            if x.proto == "tcp" and x.alan["bayrak"] & 0x12 == 0x12:
                self.portlar.setdefault(x.src, Counter())[x.sport] += 1
        for x in self.a:
            s = x.yon(x.sun)[0][:200]
            if re.match(rb"SSH-|220[ -]|\+OK|\* OK", s):
                self.pankart.setdefault(x.sun, y8(s.split(b"\n")[0].strip(), 100))
            g = x.yon(x.ist)[0][:200]
            if g.startswith(b"SSH-"):
                self.isl.setdefault(x.ist[0], []).append(y8(g.split(b"\n")[0].strip(), 80))

    def isimler(self):
        for x in self.p:
            v = x.veri
            if x.proto == "udp" and {x.sport, x.dport} & {67, 68} and len(v) > 240 and v[236:240] == b"\x63\x82\x53\x63":
                q, s = 240, {}
                while q + 2 <= len(v) and v[q] != 255:
                    if v[q] == 0:
                        q += 1
                        continue
                    s[v[q]] = v[q + 2:q + 2 + v[q + 1]]
                    q += 2 + v[q + 1]
                mac = macyaz(v[28:34])
                ip = ".".join(map(str, v[16:20])) if v[16:20] != b"\0" * 4 else ".".join(map(str, v[12:16])) if v[12:16] != b"\0" * 4 else ".".join(map(str, s[50])) if 50 in s else ""
                if ip:
                    self.mac.setdefault(ip, mac)
                    if 12 in s:
                        self.isim(ip, s[12])
                    if 60 in s and v[0] == 1:
                        self.isl.setdefault(ip, []).append("DHCP: " + y8(s[60], 40))
            elif x.proto == "udp" and x.sport == 137 and len(v) >= 50 and v[2] >> 3 & 15 in (5, 6, 7, 8):       # NetBIOS ad kaydı
                h = v[13:45]
                if len(h) == 32 and all(65 <= c <= 80 for c in h):
                    ad = bytes((h[j] - 65 << 4) | h[j + 1] - 65 for j in range(0, 32, 2))
                    if ad[15] in (0, 0x20) and not v[2] & 0x80:
                        self.isim(x.src, ad[:15].rstrip())
        if var("tshark") and any(88 in (x.sport, x.dport) for x in self.p):
            for s in self._tshark("kerberos.CNameString", "ip.src", "ip.dst", "kerberos.CNameString", "kerberos.msg_type", "tcp.srcport", "udp.srcport"):
                if len(s) < 6 or not s[2]:
                    continue
                ist = s[1] if "88" in (s[4], s[5]) else s[0]
                for ad in s[2].split(","):
                    if ad.endswith("$"):
                        self.isim(ist, ad.rstrip("$"))
                    elif ad and ist:
                        self.kul.setdefault(ist, Counter())[ad + " (Kerberos)"] += 1

    def _tshark(self, suzgec, *alan, sure=60):
        y = self.m.gecici.yaz(self.ham, ".pcap") if not getattr(self, "_y", None) else self._y
        self._y = y
        o = calistir(["tshark", "-r", y, "-Y", suzgec, "-T", "fields", *[z for a in alan for z in ("-e", a)]], sure)[0]
        return [s.split("\t") for s in o.decode("utf-8", "replace").split("\n") if s]

    def tarama(self):
        g, cevap = {}, {}
        for x in self.p:
            if x.proto == "tcp":
                b = x.alan["bayrak"] & 0x3F
                if b in (2, 0, 1, 0x29) or b == 2 | 0:
                    g.setdefault((x.src, x.dst, b), []).append(x)
                elif b & 0x12 == 0x12:
                    cevap.setdefault((x.dst, x.src), set()).add(x.sport)
        kisi = {}
        for (s, d, b), q in g.items():
            port = {x.dport for x in q}
            if len(port) >= 15 and len(port) > len(q) * 0.2:
                kisi.setdefault((s, b), []).append((d, q, port))
            elif b == 2 and len(port) <= 3:
                kisi.setdefault((s, "yatay", min(port)), []).append((d, q, port))
        for an, l_ in kisi.items():
            s, b = an[0], an[1]
            if b == "yatay":
                if len(l_) >= 20 and not all(not ozel_mi(d) for d, _, _ in l_):
                    q = [x for _, z, _ in l_ for x in z]
                    acik = [d for d, _, _ in l_ if an[2] in cevap.get((s, d), ())]
                    self.olay.append(Olay(f"Ağdaki cihazlarda port {an[2]} arama", s, f"{len(l_)} farklı adres", min(x.no for x in q), [f"Portu açık olanlar: {cogu(acik) or 'yok'}"]))
                continue
            for d, q, port in l_:
                acik = sorted(cevap.get((s, d), set()) & port)
                kapi = {(x.sport, x.dport) for x in {x.dport: x for x in reversed(q)}.values() if x.dport in acik}
                tam = len({(x.sport, x.dport) for x in self.p if x.proto == "tcp" and x.src == s and x.dst == d and x.alan["bayrak"] & 0x3F == 0x10} & kapi)
                ad = {0: "NULL taraması (nmap -sN)", 1: "FIN taraması (nmap -sF)", 0x29: "XMAS taraması (nmap -sX)"}.get(b, "Port taraması")
                ay = [f"{len(port)} port denenmiş ({min(port)}-{max(port)}), {self.zaman[q[-1].no] - self.zaman[q[0].no]:.1f} saniye sürmüş"]
                if b == 2:
                    ay.append("AÇIK PORTLAR: " + (", ".join(f"{z}" + (f" ({SERVIS[z]})" if z in SERVIS else "") for z in acik[:60]) or "yok"))
                    ay.append("Türü: " + ("TCP connect (nmap -sT)" if acik and tam >= len(acik) else "SYN, yarım bağlantı (nmap -sS)" if acik else "belirsiz, açık port yok"))
                    if sum(x.alan["win"] in (1024, 2048, 3072, 4096) for x in {x.dport: x for x in reversed(q)}.values()) > len(port) * 0.9:
                        ay.append("Aracı: nmap olabilir (TCP pencere boyu nmap'inkine uyuyor)")
                self.olay.append(Olay(ad, s, d, q[0].no, ay))
        u, acan = {}, set()
        for x in self.p:
            if x.proto == "udp" and not {x.sport, x.dport} & {53, 5353, 443}:
                if (x.dst, x.dport, x.src) not in acan:         # cevap paketleri tarama değildir
                    u.setdefault((x.src, x.dst), {}).setdefault(x.dport, x.no)
                acan.add((x.src, x.sport, x.dst))
        for (s, d), port in u.items():
            if len(port) >= 50 and len(port) > 3 * len(u.get((d, s), ())):
                self.olay.append(Olay("UDP port taraması (nmap -sU)", s, d, min(port.values()), [f"{len(port)} port denenmiş"]))
        ping = {}
        for x in self.p:
            if x.proto == "icmp" and x.alan.get("icmp_tip") == 8:
                ping.setdefault(x.src, {}).setdefault(x.dst, x.no)
        for s, d in ping.items():
            if len(d) >= 15:
                canli = [z for z in d if any(x.proto == "icmp" and x.src == z and x.dst == s and x.alan.get("icmp_tip") == 0 for x in self.p)]
                self.olay.append(Olay("Ping ile ağda cihaz arama", s, f"{len(d)} adres", min(d.values()), [f"Cevap verenler: {cogu(canli) or 'yok'}"]))

    def arp(self):
        soran, sahip = {}, {}
        for x in self.p:
            if x.proto != "arp" or len(x.veri) < 28:
                continue
            islem, smac, sip, tip = x.veri[7], macyaz(x.veri[8:14]), ".".join(map(str, x.veri[14:18])), ".".join(map(str, x.veri[24:28]))
            if islem == 1 and sip != tip:
                soran.setdefault((sip, smac), {}).setdefault(tip, x.no)
            if islem == 2 and sip != "0.0.0.0":
                sahip.setdefault(sip, {}).setdefault(smac, []).append(x.no)
        for (ip, mac), d in soran.items():
            if len(d) >= 30:
                self.olay.append(Olay("ARP ile ağda cihaz arama (arp-scan, netdiscover)", ip, f"{len(d)} adres", min(d.values()), [f"Arayanın MAC adresi: {mac}", f"Cevap verenler: {cogu(z for z in d if z in sahip) or 'yok'}"]))
        cok = {ip: d for ip, d in sahip.items() if len(d) > 1}
        for ip, d in cok.items():
            sirali = sorted(d.items(), key=lambda z: z[1][0])
            kac = Counter(m_ for q in sahip.values() for m_ in q)
            sahte = max(d, key=lambda z: (kac[z], len(d[z])))
            kendi = [q for q in sahip if q != ip and sahte in sahip[q] and len(sahip[q]) == 1]
            self.olay.append(Olay("ARP zehirleme olabilir (ARP spoofing, ortadaki adam)", f"MAC {sahte}", ip, d[sahte][0], [f"{ip} adresi için {len(d)} farklı MAC cevap vermiş: " + ", ".join(f"{a} ({len(n)} cevap, ilki paket {n[0]})" for a, n in sirali)] + ([f"Bu MAC'in kendi IP'si {', '.join(kendi)} olabilir"] if kendi else [])))
        mac = {x.smac for x in self.p if x.smac}
        if len(mac) > 400:
            self.olay.append(Olay("MAC seli (MAC flooding)", "?", "ağ anahtarı", self.p[0].no, [f"{len(mac)} farklı kaynak MAC var"]))

    def sel(self):
        g = {}
        for x in self.p:
            if x.proto == "tcp" and x.alan["bayrak"] & 0x3F == 2:
                g.setdefault((x.dst, x.dport), []).append(x)
        for (d, port), q in g.items():
            if len(q) >= 500:
                s = Counter(x.src for x in q)
                sn = max(0.001, self.zaman[q[-1].no] - self.zaman[q[0].no])
                acan = sum(1 for x in self.a if x.sun == (d, port) and x.yon(x.ist)[0])
                if len(q) / sn > 20 and acan < len(q) * 0.2:
                    self.olay.append(Olay("SYN seli (SYN flood, DoS)", s.most_common(1)[0][0] if len(s) < 5 else f"{len(s)} farklı IP (sahte olabilir)", (d, port), q[0].no, [f"{len(q)} SYN paketi, saniyede {len(q) / sn:.0f}"]))

    # ---- web
    @staticmethod
    def _eksik(x, uc, bas, govde, konum, kod=200):
        """Dosya yarım mı? Yarımsa hash gerçek dosyanınkiyle tutmaz."""
        b, k, u = x.bosluk.get(uc, ()), http._al(bas, "content-encoding").lower(), http._al(bas, "content-length")
        if any(konum < z <= konum + len(govde) + 2000 for z in b) or not k and u.isdigit() and len(govde) < int(u):
            return "EKSİK: kayıtta kayıp paket var, hash gerçek dosyanınkiyle tutmaz"
        if kod == 206:
            return "EKSİK: dosyanın yalnızca bir parçası istenmiş (206), hash gerçek dosyanınkiyle tutmaz"
        if k in (b"br", b"zstd") and yapi.tur(govde) in (None, "", "zstd") and not re.fullmatch(rb"[\t\r\n -~\x80-\xff]*", govde[:300]):
            return f"{k.decode()} ile sıkıştırılmış, açılamadı: hash sıkıştırılmış hâlindir"
        return ""

    def http(self, a=None, sema="http"):
        saldiri, arac, deneme, dogrudan = {}, {}, {}, {}
        for x in self.a if a is None else a:
            v, yv = x.yon(x.ist)
            s, ys = x.yon(x.sun)
            if not http.ISTEK.search(v[:20_000]) and not http.CEVAP.match(s):
                continue
            q, r = x.web()
            if not q:                                   # kayıt ortadan başlamış: yalnızca cevaplar var
                for ce in r:
                    if ce[2] and ce[0] in (200, 206):
                        no = self.no_bul(ys, ce[3])
                        self.dosya_ekle(f"adsiz_paket_{no}", ce[2], "HTTP (isteği kayıtta yok)", "", x.sun, x.ist, no, "", self._eksik(x, x.sun, ce[1], ce[2], ce[3], ce[0]))
            for j, (yon, adres, bas, govde, konum) in enumerate(q):
                ce = r[j] if j < len(r) else None
                ev = y8(http._al(bas, "host"), 200) or f"{x.sun[0]}" + (f":{x.sun[1]}" if x.sun[1] != 80 else "")
                if x.sun[1] != (80 if sema == "http" else 443) and ":" not in ev:
                    ev += f":{x.sun[1]}"
                if v[:1] in (b"\x05", b"\x04") and not http.ISTEK.match(v):
                    ev = ev.removesuffix(f":{x.sun[1]}")   # SOCKS vekili: port vekilindir, sitenin değil
                ad = y8(adres, 2000)
                link = ad if ad.startswith("http") else f"{sema}://{ev}{ad}"
                no = self.no_bul(yv, konum)
                ua = y8(http._al(bas, "user-agent"), 200)
                self.web.append((no, x.ist, x.sun, yon, link, ce[0] if ce else None, ua, len(ce[2]) if ce else 0))
                if ua:
                    self.ajan.setdefault((x.ist[0], ua), [0, no])[0] += 1
                    a = ARACLAR.search(ua)
                    if a:
                        arac.setdefault((x.ist[0], a.group(0).strip()), [0, no, x.sun])[0] += 1
                metin = unquote_plus(unquote_plus(ad)) + " \0 " + unquote_plus(y8(govde[:5000], 5000)) + " \0 " + " \0 ".join(y8(b, 500) for a, b in bas if a.lower() in ("user-agent", "referer", "cookie", "x-forwarded-for", "x-api-version", "content-type", "accept"))
                for tur, k in SALDIRI:
                    if k.search(metin):
                        saldiri.setdefault((tur, x.ist[0], x.sun), []).append((no, yon, link, ce[0] if ce else None, unquote_plus(y8(govde, 300)) if yon != "GET" else ""))
                        break
                km = re.findall(r"[?&](?:cmd|command|exec|komut|c|shell)=([^&]+)", "?" + ad.partition("?")[2]) + (re.findall(r"(?:^|&)(?:cmd|command|exec|komut|c|shell)=([^&]+)", y8(govde[:3000], 3000)) if yon == "POST" else [])
                for z in km:
                    self.komut.append((no, x.ist, x.sun, "web üzerinden", unquote_plus(z)))
                yetki = http._al(bas, "authorization")
                parola = govde if yon == "POST" and re.search(rb"(?i)pass|pwd|parola|sifre|contrase|clave|senha|kennwort|motdepasse|mdp", govde[:3000]) and len(govde) < 3000 else yetki if yetki.lower().startswith(b"basic") else None
                if parola:
                    deneme.setdefault((x.ist[0], x.sun, link.split("?")[0]), []).append((no, parola, (ce[0], len(ce[2]) // 8) if ce else None, y8(http._al(ce[1], "location"), 100) if ce else ""))
                ct = http._al(bas, "content-type").lower()
                if govde and yon == "POST":
                    if b"multipart" in ct:
                        alan = [f"{a_} = {y8(ic, 200)}" if not dosya else f"{a_} = dosya: {dosya} ({len(ic)} bayt)" for a_, dosya, ic in http.coklu(http._al(bas, "content-type"), govde)]
                        self.form.append((no, x.ist, x.sun, link, "\n".join(alan[:25])))
                    elif not re.search(rb"[\0-\x08]", govde[:500]):
                        self.form.append((no, x.ist, x.sun, link, unquote_plus(y8(govde, 600))))
                    if re.fullmatch(r"[\d.]+", ev.split(":")[0]) and not ozel_mi(x.sun[0]) and not yayin_mi(x.sun[0]) and (b"multipart" in ct or not re.search(rb"json|xml|text|soap", ct) and (not ua.startswith("Mozilla") or re.search(rb"[\0-\x08]", govde[:500]))):
                        dogrudan.setdefault((x.ist[0], x.sun), []).append((no, len(govde), ua, link))
                if govde:
                    for _, dosya, ic in http.coklu(http._al(bas, "content-type"), govde):
                        if dosya:
                            self.dosya_ekle(dosya, ic, "HTTP yükleme (upload)", link, x.ist, x.sun, no, ua, self._eksik(x, x.ist, bas, govde, konum))
                            if os.path.splitext(dosya.lower())[1] in (".php", ".phtml", ".php5", ".phar", ".jsp", ".aspx", ".asp"):
                                self.olay.append(Olay("Web shell yükleme olabilir", x.ist, x.sun, no, [f"Yüklenen dosya: {dosya}", f"Link: {link}"]))
                    if yon == "POST" and len(govde) > 3 and (yapi.tur(govde) or not re.search(rb"urlencoded|multipart|json|xml|text/|soap", ct) and re.search(rb"[\0-\x08\x80-\xff]", govde[:500])):
                        self.dosya_ekle(ad.split("?")[0].rsplit("/", 1)[-1] or "gonderilen", govde, "HTTP POST ile gönderilen ham veri", link, x.ist, x.sun, no, ua, self._eksik(x, x.ist, bas, govde, konum))
                    if yon == "PUT" and len(govde) > 3:
                        self.dosya_ekle(ad.split("?")[0].rsplit("/", 1)[-1], govde, "HTTP PUT ile yükleme", link, x.ist, x.sun, no, ua, self._eksik(x, x.ist, bas, govde, konum))
                if ce:
                    sv = y8(http._al(ce[1], "server"), 80)
                    if sv:
                        self.sunucu.setdefault(x.sun, set()).add(sv)
                    if ce[2] and ce[0] in (200, 206):
                        cd = re.search(rb"filename\*?=\"?(?:UTF-8'')?([^\";]+)", http._al(ce[1], "content-disposition"))
                        da = unquote_plus(y8(cd.group(1), 150)) if cd else unquote_plus(ad.split("?")[0].rsplit("/", 1)[-1])[:150]
                        self.dosya_ekle(da or "index.html", ce[2], "HTTP", link, x.sun, x.ist, self.no_bul(ys, ce[3]), ua, self._eksik(x, x.sun, ce[1], ce[2], ce[3], ce[0]))
        for (tur, s, h), d in saldiri.items():
            iyi = [z for z in d if z[3] and 200 <= z[3] < 300]
            ay = [f"{len(d)} istek, {len(iyi)} tanesine 200 dönmüş", f"İlk istek : {d[0][1]} {unquote_plus(d[0][2])[:300]}" + (f"   gövde: {d[0][4][:200]}" if d[0][4] else ""), f"Son istek : (paket {d[-1][0]}) {d[-1][1]} {unquote_plus(d[-1][2])[:300]}" + (f"   gövde: {d[-1][4][:200]}" if d[-1][4] else "")]
            self.olay.append(Olay(f"Web saldırısı: {tur}", s, h, d[0][0], ay if len(d) > 1 else ay[:2]))
        for (s, h), d in dogrudan.items():
            self.olay.append(Olay("Site adı yerine IP adresine veri gönderme (zararlı yazılım olabilir)", s, h, d[0][0], [f"{len(d)} istek, toplam {sum(z[1] for z in d)} bayt", f"İlk link: {d[0][3]}", f"Program (User-Agent): {d[0][2] or 'yazılmamış'}"]))
        for (s, a), (n, no, h) in arac.items():
            if not re.match(r"(?i)curl|wget|python-req|go-http|powershell|certutil", a) or n >= 20:
                self.olay.append(Olay(f"{'Otomatik istek' if re.match('(?i)curl|wget|python-req|go-http|powershell|certutil', a) else 'Araç kullanımı'}: {a}", s, h, no, [f"{n} istek (User-Agent alanından)"]))
        for (s, h, link), d in deneme.items():
            if len(d) >= 6:
                c = Counter((z[2], z[3]) for z in d)
                en = c.most_common(1)[0][0]
                fark = [z for z in d if (z[2], z[3]) != en] if len(c) > 1 else []
                ay = [f"{link} adresinde {len(d)} deneme"]
                for z in fark[:3]:
                    ay.append(f"Farklı cevap alan (başarılı olabilir): paket {z[0]}: {self._giris(z[1])}")
                self.olay.append(Olay("Web girişinde parola denemesi (brute force)", s, h, d[0][0], ay))
        bulunmayan = {}
        for no, ist, sun, _, link, kod, *_ in self.web:
            if kod in (404, 403) and link.startswith(sema + ":"):
                bulunmayan.setdefault((ist[0], sun), []).append(no)
        for (s, h), d in bulunmayan.items():
            if len(d) >= 40:
                d_ = set(d)
                ajan = Counter(z[6] for z in self.web if z[0] in d_).most_common(1)[0][0]
                var_ = [z for z in self.web if z[1][0] == s and z[2] == h and z[5] in (200, 301, 302, 401) and z[6] == ajan and "?" not in z[4] and z[3] != "POST"]
                self.olay.append(Olay("Gizli sayfa / klasör tarama", s, h, d[0], [f"{len(d)} adres bulunamamış (404/403)", "Bulduğu sayfalar: " + cogu(dict.fromkeys(z[4] + f" ({z[5]})" for z in var_), 15)]))

    @staticmethod
    def _giris(b):
        import base64
        if b.lower().startswith(b"basic"):
            try:
                return y8(base64.b64decode(b[6:] + b"=="), 100)
            except ValueError:
                pass
        return unquote_plus(y8(b, 300))

    # ---- giriş denemeleri
    def girisler(self):
        ftp, say = {}, {}
        for x in self.a:
            g, s = x.yon(x.ist)[0], x.yon(x.sun)[0]
            if x.sun[1] == 21 or re.match(rb"220[ -]", s) and re.search(rb"(?im)^USER ", g[:500]) and not re.search(rb"(?im)^(?:EHLO|HELO|MAIL)", g[:500]):
                kul, d = "", ftp.setdefault((x.ist[0], x.sun), [[], [], x.ilk_no])
                cevap = [z[:3] for z in s.split(b"\n") if re.match(rb"\d{3} ", z)]
                for j, z in enumerate(g.split(b"\n")):
                    if z[:5].upper() == b"USER ":
                        kul = y8(z[5:].strip(), 60)
                    elif z[:5].upper() == b"PASS ":
                        p = f"{kul} : {y8(z[5:].strip(), 60)}"
                        d[1 if j + 1 < len(cevap) and cevap[j + 1] == b"230" else 0].append(p)
            if x.sun[1] in GIRIS and g and s:
                say.setdefault((x.ist[0], x.sun), []).append(x)
        for (s, h), (kotu, iyi, no) in ftp.items():
            if len(kotu) >= 5:
                self.olay.append(Olay("FTP'de parola denemesi (brute force)", s, h, no, [f"{len(kotu)} başarısız deneme", "Başarılı giriş: " + (cogu(dict.fromkeys(iyi)) or "yok")]))
            for z in dict.fromkeys(iyi):
                self.kul.setdefault(s, Counter())[z.split(" : ")[0] + f" (FTP, {h[0]})"] += 1
        for (s, h), d in say.items():
            if len(d) >= 8 and h[1] != 21:
                boy = sorted(d, key=lambda x: -len(x.yon(x.sun)[0]) - len(x.yon(x.ist)[0]))
                t = [len(x.yon(x.sun)[0]) + len(x.yon(x.ist)[0]) for x in boy]
                ay = [f"{len(d)} ayrı bağlantı açılmış"]
                if t[0] > 1.5 * np.median(t) + 300:
                    ay.append(f"En uzun konuşma başarılı giriş olabilir: {boy[0].ist[0]}:{boy[0].ist[1]} → {h[0]}:{h[1]} ({t[0]} bayt, paket {boy[0].ilk_no})")
                self.olay.append(Olay(f"{SERVIS.get(h[1], h[1])} için çok sayıda bağlantı (parola denemesi olabilir)", s, h, d[0].ilk_no, ay))

    # ---- komut satırı
    def kabuklar(self):
        for x in self.a:
            g, yg = x.yon(x.ist)
            s, ys = x.yon(x.sun)
            if not g and not s or x.sun[1] in (21, 22, 25, 110, 143, 445, 139, 587) or http.ISTEK.match(g) or http.CEVAP.match(s) or b"\x16\x03" in (g[:2], s[:2]):
                continue
            a, b = SONUC_KOMUT.search(g[:20_000]), SONUC_KOMUT.search(s[:20_000])
            if not a and not b or sum(c > 126 or c < 9 for c in (g + s)[:4000]) > 0.2 * len((g + s)[:4000]):
                continue
            if a and (not b or len(g) >= len(s)):       # sonuçları bağlantıyı açan gönderiyor: ters bağlantı
                ad, sal, kur, km, yer = "Ters bağlantı (reverse shell)", x.sun, x.ist, s, ys
            elif x.sun[1] == 23:
                ad, sal, kur, km, yer = "Telnet oturumu", x.ist, x.sun, g, yg
            else:
                ad, sal, kur, km, yer = "Uzaktan komut satırı (bind shell olabilir)", x.ist, x.sun, g, yg
            kom, k = [], 0
            for z in km.split(b"\n"):
                t = z.strip()
                if t and len(t) < 500 and sum(32 <= c < 127 or c > 160 for c in t) > len(t) * 0.8:
                    kom.append((self.no_bul(yer, k), y8(t, 300)))
                k += len(z) + 1
            for no, t in kom[:300]:
                self.komut.append((no, sal, kur, ad, t))
            self.olay.append(Olay(ad, sal, kur, x.ilk_no, [f"Komutları gönderen: {sal[0]}:{sal[1]}", f"Komutların çalıştığı makine: {kur[0]}:{kur[1]}", f"{len(kom)} komut, listesi ÇALIŞTIRILAN KOMUTLAR bölümünde"]))

    # ---- DNS
    def dns_bak(self):
        d, alt = {}, {}
        for x in self.p:
            if x.proto != "udp" or not {x.sport, x.dport} & {53, 5355}:
                continue
            q = paket.dns(x.veri)
            if not q or not q[1]:
                continue
            ad = b".".join(q[1][0][0]).decode("utf-8", "replace").lower()
            e = d.setdefault(ad, {"soran": Counter(), "cevap": {}, "no": x.no, "yok": False, "sunucu": set()})
            if q[0]:
                e["sunucu"].add(x.src)
                e["yok"] |= x.veri[3] & 15 == 3
                for _, t, y, _ in q[2]:
                    if t in (1, 5, 28, 16):
                        e["cevap"].setdefault(y8(paket._ip6(y), 60) if t == 28 and len(y) == 16 else y8(y, 80), t)
                if not e["soran"]:
                    e["soran"][x.dst] += 0
            else:
                e["soran"][x.src] += 1
                p = ad.split(".")
                n = 3 if len(p[-1]) == 2 and len(p) > 3 and p[-2] in ("com", "org", "net", "gov", "edu", "bel", "k12", "gen", "web", "av", "dr", "co", "ac", "tsk", "pol") else 2
                if len(p) > n:
                    alt.setdefault((x.src, ".".join(p[-n:]), x.dst), {}).setdefault(".".join(p[:-n]), x.no)
        self.dns = sorted(d.items(), key=lambda z: z[1]["no"])
        self.yok = [a for a, e in d.items() if e["yok"]]
        for (s, alan, sun), q in alt.items():
            u = [len(z) for z in q]
            garip = sum(bool(len(z.split(".")[0]) >= 20 or re.search(r"\d.*\d|=", z) or not re.search("[aeiou]", z)) for z in q)
            if len(q) >= 8 and np.mean(u) >= 12 and garip > len(q) / 2 and not re.search(r"\.arpa$|googlevideo|cloudfront|akamai|amazonaws|windowsupdate|microsoft|googleusercontent|fbcdn|azure|cloudflare|gstatic|nflxvideo", alan):
                self.olay.append(Olay("DNS tüneli / DNS ile veri kaçırma olabilir", s, alan, min(q.values()), [f"{len(q)} farklı alt ad sorulmuş, ortalama {np.mean(u):.0f} karakter", f"Sorulan DNS sunucusu: {sun}", f"İlk sorgu: {next(iter(q))[:100]}.{alan}"]))
        if len(self.yok) >= 20:
            self.olay.append(Olay("Var olmayan çok sayıda alan adı sorulmuş (DGA, zararlı yazılım olabilir)", d[self.yok[0]]["soran"].most_common(1)[0][0] if d[self.yok[0]]["soran"] else "?", "DNS", d[self.yok[0]]["no"], [f"{len(self.yok)} alan adı bulunamamış, örneğin {cogu(self.yok, 4)}"]))

    def duzenli(self):
        g = {}
        for x in self.a:
            g.setdefault((x.ist[0], x.sun), []).append(x)
        for (s, h), q in g.items():
            z = sorted(x.ilk for x in q)
            f = np.diff(z)
            if len(z) >= 6 and np.median(f) >= 2 and np.std(f) < np.mean(f) * 0.25:
                self.olay.append(Olay("Eşit aralıklarla bağlantı (C2, komuta sunucusu olabilir)", s, h, q[0].ilk_no, [f"Yaklaşık {np.mean(f):.0f} saniyede bir, {len(z)} kez"]))

    def icmp(self):
        g = {}
        for x in self.p:
            if x.proto == "icmp" and x.alan.get("icmp_tip") == 8:
                g.setdefault((x.src, x.dst), []).append(x)
        for (s, d), q in g.items():
            f = {bytes(x.veri[8:]) for x in q}
            if len(q) >= 5 and len(f) > len(q) * 0.6 and np.mean([len(x.veri) for x in q]) > 100 or sum(len(x.veri) > 1000 for x in q) >= 5:
                self.olay.append(Olay("Ping (ICMP) içinde veri taşınıyor olabilir", s, d, q[0].no, [f"{len(q)} ping, toplam {sum(len(x.veri) for x in q)} bayt"]))

    def wifi(self):
        g = {}
        for x in self.p:
            if x.proto != "wifi":
                continue
            d = x.veri
            if x.sport == 127 and len(d) > 4:
                d = d[int.from_bytes(d[2:4], "little"):]
            if len(d) >= 24 and d[0] in (0xC0, 0xA0):
                g.setdefault((macyaz(d[10:16]), macyaz(d[4:10])), []).append(x.no)
        for (s, d), n in g.items():
            if len(n) >= 10:
                self.olay.append(Olay("Wi-Fi bağlantı koparma saldırısı (deauth)", f"MAC {s}", f"MAC {d}", n[0], [f"{len(n)} koparma paketi"]))

    # ---- şifreli trafik
    def tls_bak(self):
        if not any(x.proto == "tcp" and x.veri[:2] == b"\x16\x03" for x in self.p):
            return
        if not var("tshark"):
            return
        g = {}
        for s in self._tshark("tls.handshake.type==1 || tls.handshake.type==2 || tls.handshake.type==11", "frame.number", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tls.handshake.type", "tls.handshake.extensions_server_name", "tls.handshake.ja3", "tls.handshake.ja3s", "tls.handshake.version",
                              "tls.handshake.extensions.supported_version", "x509sat.printableString", "x509sat.uTF8String", "x509ce.dNSName"):
            s += [""] * (14 - len(s))
            t = s[5].split(",")
            if "1" in t:
                g.setdefault((s[1], s[3], s[4], s[6].split(",")[0], s[7].split(",")[0]), {"no": s[0], "n": 0, "ja3s": "", "sert": ""})["n"] += 1
            else:
                for k, e in g.items():
                    if k[1] == s[1] and k[2] == s[2] and k[0] == s[3]:
                        e["ja3s"] = e["ja3s"] or s[8].split(",")[0]
                        e["surum"] = e.get("surum") or {"0x0304": "TLS 1.3", "0x0303": "TLS 1.2", "0x0302": "TLS 1.1", "0x0301": "TLS 1.0"}.get(s[10].split(",")[0] or s[9].split(",")[0], "")
                        if "11" in t:
                            e["sert"] = e["sert"] or ", ".join(dict.fromkeys(z for z in (s[11] + "," + s[12] + "," + s[13]).split(",") if z))[:300]
        self.tls = list(g.items())

    def ntlm(self):
        """Windows oturum açma: kullanıcı, alan, bilgisayar adı."""
        for x in self.a:
            for uc in (x.ist, x.sun):
                v = x.yon(uc)[0]
                k = v.find(b"NTLMSSP\0\3\0\0\0")
                n = 0
                while k >= 0 and n < 50:
                    al = lambda o: (lambda u, b: v[k + b:k + b + u])(int.from_bytes(v[k + o:k + o + 2], "little"), int.from_bytes(v[k + o + 4:k + o + 8], "little"))
                    kod = "utf-16-le" if int.from_bytes(v[k + 60:k + 64], "little") & 1 else "latin-1"
                    alan, kul, bil = (al(o).decode(kod, "replace") for o in (28, 36, 44))
                    if kul:
                        self.kul.setdefault(uc[0], Counter())[(alan + "\\" if alan else "") + kul + " (Windows)"] += 1
                    if bil:
                        self.isim(uc[0], bil)
                    k = v.find(b"NTLMSSP\0\3\0\0\0", k + 12)
                    n += 1

    # ------------------------------------------------------------ yazdırma
    def roller(self):
        """Yaptıklarına göre kim kimdir? [(ip, saldırgan puanı, kurban puanı, nedenler)]"""
        r = {}

        def ekle(kim, sal, neden, puan=1):
            ip = kim[0] if isinstance(kim, tuple) else kim
            if re.fullmatch(r"[\d.]+|[0-9a-f:.]{3,}", str(ip)) and not mac_mi(str(ip)):
                a = r.setdefault(ip, [0, 0, []])
                a[0 if sal else 1] += puan
                if neden not in a[2]:
                    a[2].append(neden)
        for o in self.olay:
            if o.ad.startswith("Eşit") and ozel_mi(o.hedef[0]) and len(self.olay) == 1 and not self.onemli_dosyalar():
                continue                                # iç ağda düzenli bağlantı tek başına suç değildir
            if o.ad.startswith(("Eşit aralık", "Site adı yerine", "DNS tüneli", "Var olmayan", "Ping (ICMP)")):
                ekle(o.yapan, False, o.ad.split(" (")[0] + " (zararlı bulaşmış olabilir)")
                if o.ad.startswith(("Eşit", "Site adı")):
                    ekle(o.hedef, True, "eşit aralıklarla bağlanılan sunucu" if o.ad[0] == "E" else "verinin gönderildiği sunucu")
            elif o.ad == "Telnet oturumu" or o.ad.startswith("Otomatik"):
                continue
            else:
                p = 3 if "reverse" in o.ad or "bind" in o.ad else 2
                ekle(o.yapan, True, o.ad, p)
                ekle(o.hedef, False, "hedef: " + o.ad, p)
        for d in self.dosya:
            if d.dikkat == 2 and d.yol != "HTTP yükleme (upload)":
                ekle(d.gonderen, True, f"{d.ad} dosyasını gönderdi")
                ekle(d.alan, False, f"{d.ad} dosyasını indirdi")
        return sorted(((ip, a, b, n) for ip, (a, b, n) in r.items()), key=lambda z: -max(z[1], z[2]))

    @staticmethod
    def rol(a, b):
        return "SALDIRGAN olabilir" if a > b else "KURBAN olabilir" if b > a else "belirsiz, iki yönde de iz var"

    def onemli_dosyalar(self):
        return sorted((d for d in self.dosya if d.dikkat), key=lambda d: (-d.dikkat, d.no or 0))

    def bolumler(self):
        """[(başlık, [satırlar])]"""
        c = []
        z = sorted(self.zaman.values())
        s = [f"Paket sayısı : {len(self.p)}"]
        if z:
            tr = lambda t: time.strftime("%d.%m.%Y %H:%M:%S", time.gmtime(t)) + " UTC   (Türkiye: " + time.strftime("%H:%M:%S", time.gmtime(t + 10800)) + ")"
            s += [f"İlk paket    : {tr(z[0])}", f"Son paket    : {tr(z[-1])}", f"Süre         : {z[-1] - z[0]:.1f} saniye"]
        pr = Counter()
        for x in self.p:
            q = min((t for t in (x.sport, x.dport) if t in SERVIS), default=None) if x.proto in ("tcp", "udp") else None
            pr[SERVIS[q] if q else x.proto.upper()] += 1
        s.append("Protokoller  : " + ", ".join(f"{a} ({n})" for a, n in pr.most_common(12)))
        for a_, b_, ad in sorted(self.k.tunel)[:10]:
            s.append(f"Tünel        : {ad}" + (f", {a_} → {b_}" if a_ else "") + " (aşağıdaki bilgiler tünelin içindekilerdir)")
        c.append(("KAYIT", s))

        r = self.roller()
        if r:
            s = ["Yalnızca yaptıklarına bakarak söylenmiştir, yanılabilir. Nedenini oku, Wireshark'ta doğrula.", ""]
            for ip, a, b, n in r[:10]:
                s += [f"{self.kim(ip)}  →  {self.rol(a, b)}"] + [f"    - {t}" for t in n[:8]] + ([f"    - ve {len(n) - 8} iz daha"] if len(n) > 8 else [])
            c.append(("KİM KİMDİR?", s))

        if self.olay:
            s = []
            u = lambda k: f"{self.kim(k[0])}  port {k[1]}" if isinstance(k, tuple) else self.kim(k)
            for n, o in enumerate(sorted(self.olay, key=lambda o: o.no or 0)[:80], 1):
                s += [f"{n}) {o.ad}", f"    Yapan   : {u(o.yapan)}", f"    Hedef   : {u(o.hedef)}", f"    İlk iz  : {self.nerede(o.no)}"] + [f"    {t}" for t in o.ayrinti] + [""]
            c.append(("SALDIRI VE ŞÜPHELİ DAVRANIŞLAR", s[:-1]))

        od = self.onemli_dosyalar()
        if od:
            s = ["Bu dosyaları ÇALIŞTIRMA. İnternet varsa hash'i VirusTotal'de arat, zararlının adı çıkabilir.", ""]
            for d in od[:60]:
                s += self.dosya_yaz(d) + [""]
            c.append(("İNDİRİLEN VE GÖNDERİLEN ÖNEMLİ DOSYALAR", s[:-1]))
        dig = [d for d in self.dosya if not d.dikkat]
        if dig:
            c.append(("DİĞER DOSYALAR", [f"{d.ad}  ({d.boy} bayt)  {d.gonderen[0]}:{d.gonderen[1]} → {d.alan[0]}:{d.alan[1]}  paket {d.no}  MD5 {d.md5}" + ("  (EKSİK)" if d.eksik else "") for d in dig[:60]] + ([f"... {len(dig) - 60} dosya daha"] if len(dig) > 60 else [])))

        if self.komut:
            s, on = [], None
            for no, k, h, yol, t in self.komut[:300]:
                if (k, h) != on:
                    s.append(f"{k[0]}:{k[1]} → {h[0]}:{h[1]}  ({yol})")
                    on = (k, h)
                s.append(f"    paket {no}: {t}")
            c.append(("ÇALIŞTIRILAN KOMUTLAR", s))

        ipler = [ip for ip in dict.fromkeys(q for x in self.p for q in (x.src, x.dst)) if ip and not yayin_mi(ip) and not mac_mi(ip)]
        gon, al = Counter(), Counter()
        for x in self.p:
            gon[x.src] += len(x.veri)
            al[x.dst] += len(x.veri)
        s = []
        sahip = self.uretici()
        for ip in sorted(ipler, key=lambda q: (not ozel_mi(q), -gon[q] - al[q]))[:60]:
            s.append(ip + ("" if ozel_mi(ip) else "   (dış ağ)") + ("   (ağ geçidi, modem/router olabilir)" if ip in self.gecit else ""))
            if ip in self.mac:
                s.append(f"    MAC         : {self.mac[ip]}" + (f"  ({sahip[self.mac[ip]]})" if sahip.get(self.mac[ip]) else ""))
            elif not ozel_mi(ip):
                s.append("    MAC         : gerçek MAC'i görünmez (dış ağ)" + (f". Paketlerde yazan {self.dis_mac[ip]} genellikle ağ geçidinindir" if ip in self.dis_mac else ""))
            if ip in self.ad:
                s.append(f"    Cihaz adı   : {self.ad[ip]}")
            if ip in self.kul:
                s.append(f"    Kullanıcı   : {cogu(self.kul[ip], 6)}")
            p = [q for q, n in self.portlar.get(ip, {}).items()]
            if p:
                s.append("    Açık port   : " + cogu([f"{q}" + (f" ({SERVIS[q]})" if q in SERVIS else "") for q in sorted(p)], 25))
            pk = [f"{q[1]}: {b}" for q, b in self.pankart.items() if q[0] == ip] + [f"{q[1]}: {b}" for q, z_ in self.sunucu.items() if q[0] == ip for b in sorted(z_)]
            if pk:
                s.append(f"    Sunucu yazılımı: {cogu(pk, 6)}")
            ua = [u for (q, u) in self.ajan if q == ip] + self.isl.get(ip, [])
            os_ = isletim(ua)
            if os_:
                s.append(f"    İşletim sis.: {os_} (tarayıcı bilgisinden)")
            if ua:
                s.append(f"    Program     : {cogu([u[:120] for u in dict.fromkeys(ua)], 4)}")
            s.append(f"    Trafik      : {gon[ip]} bayt göndermiş, {al[ip]} bayt almış")
        if len(ipler) > 60:
            s.append(f"... {len(ipler) - 60} adres daha")
        ek = [(mac, ip) for ip, mac in self.mac.items() if ip not in ipler]
        if ek:
            s.append("Yalnızca ARP'ta görünenler: " + cogu([f"{ip} = {mac}" for mac, ip in ek], 20))
        c.append(("CİHAZLAR: IP, MAC, AÇIK PORT, İŞLETİM SİSTEMİ", s))

        if self.web:
            s, g, yok = [], {}, []
            for no, ist, sun, yon, link, kod, ua, boy in self.web:
                if kod == 404:
                    yok.append(link)
                    if len(yok) > 5:
                        continue
                g.setdefault((ist[0], sun, yon, link), []).append((no, kod, boy, ist[1]))
            for (ist, sun, yon, link), q in list(g.items())[:250]:
                s.append(f"{link}\n    {yon}, cevap {q[0][1] or '?'}, {ist}:{q[0][3]} → {sun[0]}:{sun[1]}, paket {q[0][0]}" + (f", {len(q)} kez" if len(q) > 1 else ""))
            if len(g) > 250:
                s.append(f"... {len(g) - 250} link daha: arac_ciktilari/web_istekleri.txt")
            if len(yok) > 5:
                s.append(f"... bulunamayan (404) {len(yok) - 5} adres daha: arac_ciktilari/web_istekleri.txt")
            c.append(("LİNKLER (ziyaret edilen web adresleri)", s))
        if self.form:
            s = [f"{link}\n    paket {no}, {i_[0]} → {h[0]}:{h[1]}\n    " + g.replace("\r", "").replace("\n", "\n    ") for no, i_, h, link, g in self.form[:60]]
            c.append(("SİTELERE GÖNDERİLEN VERİLER (POST)", s + ([f"... {len(self.form) - 60} istek daha"] if len(self.form) > 60 else [])))
        if self.dns:
            s = []
            for ad, e in self.dns[:250]:
                s.append(f"{ad}  →  {cogu(e['cevap'], 5) or ('bulunamadı (NXDOMAIN)' if e['yok'] else 'cevap yok')}   (soran {cogu(e['soran'], 3)}, paket {e['no']})")
            if len(self.dns) > 250:
                s.append(f"... {len(self.dns) - 250} ad daha: arac_ciktilari/dns_adlari.txt")
            c.append(("DNS: SİTE ADLARI VE IP'LERİ", s))
        if self.tls:
            s = ["Şifreli trafikte linkin tamamı görünmez, yalnızca site adı görünür.", ""]
            for (i_, h, port, sni, ja3), e in self.tls[:100]:
                s += [f"{sni or '(site adı yok)'}   {i_} → {h}:{port}   paket {e['no']}, {e['n']} bağlantı" + (f", {e['surum']}" if e.get("surum") else ""), f"    JA3: {ja3}" + (f"   JA3S: {e['ja3s']}" if e["ja3s"] else "")] + ([f"    Sertifika: {e['sert']}"] if e["sert"] else [])
            c.append(("ŞİFRELİ (HTTPS / TLS) BAĞLANTILAR", s))
        if self.posta:
            c.append(("E-POSTALAR", self.posta))
        if self.a:
            s = []
            for x in sorted(self.a, key=lambda x: -len(x.yon(x.ist)[0]) - len(x.yon(x.sun)[0]))[:30]:
                s.append(f"{x.ist[0]}:{x.ist[1]} → {x.sun[0]}:{x.sun[1]}" + (f" ({SERVIS[x.sun[1]]})" if x.sun[1] in SERVIS else "") + f"   giden {len(x.yon(x.ist)[0])}, gelen {len(x.yon(x.sun)[0])} bayt   paket {x.ilk_no}")
            c.append(("EN BÜYÜK 30 TCP BAĞLANTISI (hepsi: arac_ciktilari/tcp_konusmalari.txt)", s))
        return c

    def dosya_yaz(self, d):
        return [f"{d.ad}", f"    Türü     : {d.tarif()}, {d.boy} bayt"] + ([f"    Link     : {d.link}"] if d.link else []) + [f"    Gönderen : {self.kim(d.gonderen[0])}  port {d.gonderen[1]}", f"    Alan     : {self.kim(d.alan[0])}  port {d.alan[1]}", f"    Nasıl    : {d.yol}, {self.nerede(d.no)}"] + ([f"    Program  : {d.ajan}"] if d.ajan else []) + ([f"    DİKKAT   : {d.eksik}"] if d.eksik else []) + \
               [f"    MD5      : {d.md5}", f"    SHA1     : {d.sha1}", f"    SHA256   : {d.sha256}"] + ([f"    İçindeki linkler: {cogu(d.linkler, 10)}"] if d.linkler else [])

    def uretici(self):
        c = {m: SAHIP[m[:8]] for m in self.mac.values() if m[:8] in SAHIP}
        kalan = {m[:8].upper(): m for m in self.mac.values() if m not in c}
        if kalan and var("tshark"):
            for s in calistir(["tshark", "-G", "manuf"], 15)[0].decode("utf-8", "replace").split("\n"):
                p = s.split("\t")
                if len(p) >= 2 and p[0].strip()[:8].upper() in kalan and len(p[0].strip()) == 8:
                    for m in self.mac.values():
                        if m[:8].upper() == p[0].strip().upper():
                            c.setdefault(m, p[-1].strip())
        return c

    def ozet(self):
        """Ekranda gösterilecek birkaç satır."""
        c = []
        for ip, a, b, n in self.roller()[:4]:
            c.append(f"{self.kim(ip)}  {self.rol(a, b)}: {n[0]}" + (f" ve {len(n) - 1} iz daha" if len(n) > 1 else ""))
        for d in self.onemli_dosyalar()[:4]:
            c += [f"Dosya  : {d.ad}   {TUR_ADI.get(d.tur, d.tur.upper() or 'betik')}   paket {d.no}"] + ([f"Link   : {d.link}"] if d.link else []) + [f"         MD5 {d.md5}"]
        ip = Counter()
        for x in self.p:
            for q in (x.src, x.dst):
                if x.proto in ("tcp", "udp", "icmp") and not yayin_mi(q):
                    ip[q] += 1
        if ip and not self.roller():
            c.append("En çok konuşan adresler: " + ", ".join(f"{self.kim(q)}" for q, _ in ip.most_common(4)))
        if not c:
            c.append(f"{len(self.p)} paket, dikkat çeken bir saldırı izi yok")
        return c


def isletim(ua):
    for u in ua:
        for d, ad in ((r"Windows NT 10\.0", "Windows 10/11"), (r"Windows NT 6\.3", "Windows 8.1"), (r"Windows NT 6\.2", "Windows 8"), (r"Windows NT 6\.1", "Windows 7"), (r"Windows NT 6\.0", "Windows Vista"), (r"Windows NT 5", "Windows XP/2003"), (r"Android ([\d.]+)", "Android"), (r"(?:iPhone|iPad).*?OS ([\d_]+)", "iOS"), (r"Mac OS X ([\d_.]+)", "macOS"), (r"Ubuntu", "Linux (Ubuntu)"), (r"Debian", "Linux (Debian)"), (r"X11; Linux|Linux", "Linux")):
            g = re.search(d, u)
            if g:
                return ad + (" " + g.group(1).replace("_", ".") if g.groups() else "")
    return ""


class Analiz:
    """Bütün kayıtların analizi, tek dosyada."""

    def __init__(self):
        self.kayit, self.gunluk = [], []                # Kayit nesneleri; (dosya adı, bölümler, özet)

    def bak(self, m, i, k, p, a):
        x = Kayit(m, i.kisa(), k, p, a)
        x.ham = i.v
        self.kayit.append(x)
        x.incele()
        return x

    def yaz(self, t):
        """ag_analizi.txt yazar; ekrana basılacak satırları döndürür."""
        if not self.kayit and not self.gunluk:
            return []
        c = ["AĞ ANALİZİ RAPORU", "=" * 78, NOT, "", "Paket numarasını doğrulamak için Wireshark'ın üstteki kutusuna yaz:  frame.number == 412", ""]
        o = []
        bolum = [(x.yer, x.bolumler(), x.ozet()) for x in self.kayit] + self.gunluk
        for yer, b, oz in bolum:
            if len(bolum) > 1:
                c += ["#" * 78, f"# DOSYA: {yer}", "#" * 78, ""]
                o.append(f"[{yer}]")
            o += oz
            for ad, s in b:
                c += [ad, "-" * 78] + s + [""]
        for ad, d in t.bilgi:                           # parola, e-posta, USB, Wi-Fi gibi diğer modüllerin bulduğu bilgiler
            c += [ad, "-" * 78] + [f"- {x}" for x in d] + [""]
        if t.notlar:
            c += ["NOTLAR", "-" * 78] + [f"- {x}" for x in t.notlar] + [""]
        with open(t.yol(DOSYA), "w", encoding="utf-8") as f:
            f.write("\n".join(c) + "\n")
        for ad, d in t.bilgi:
            o += [f"{ad}: {x}"[:170] for x in d[:2]]
        t.bilgi = [x for x in t.bilgi if x[0].startswith("GİZLİ YER")] + [("AĞ ANALİZİ", [f"IP, port, MAC, link, dosya adı, hash ve saldırı izleri: {t.klasor}/{DOSYA}"])]
        return o
