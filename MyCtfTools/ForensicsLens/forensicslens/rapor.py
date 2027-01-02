"""İnceleme raporu: diğer modüllerin bulduğu bilgileri tek yerde, bölüm bölüm toplar. Flag önermez."""
import base64
import re

from . import zaman
from .kayit import taklit

DOSYA = "inceleme.txt"
NOT = """NOT: Bu tür sorularda dosyanın içinde hazır flag olmayabilir. Flag olarak senden
aşağıdaki bilgilerden biri istenebilir: kullanıcı adı, IP, dosya adı, link, saat, hash...
Soruyu dikkatle oku, istenen bilgiyi buradan bul, flag'i yarışmanın istediği biçimde
KENDİN yaz. Bu bölüm flag önermez."""
SIRA = ["DELİL", "DİSK BÖLÜMLERİ", "BİLGİSAYAR", "KULLANICILAR", "ŞÜPHELİ BULGULAR", "BULUNAN PAROLALAR", "PAROLA HASH'LERİ", "GÖLGE KOPYALAR (diskin eski hâli)", "CİHAZ YAZILIMI (firmware)", "SİLİNEN DOSYALAR", "KULLANICI DOSYALARI", "YAZILAN KOMUTLAR", "ÇALIŞAN PROGRAMLAR (RAM)", "AĞ BAĞLANTILARI (RAM)", "ÇALIŞTIRILAN PROGRAMLAR", "AÇILIŞTA ÇALIŞANLAR (kalıcılık)", "GİRİŞLER VE ÇIKIŞLAR", "ÖNEMLİ WINDOWS OLAYLARI",
        "TAKILAN USB AYGITLARI", "İNDİRİLEN DOSYALAR", "İNTERNET ARAMALARI", "KULLANICININ YAZDIKLARI VE ARADIKLARI", "ZİYARET EDİLEN SAYFALAR", "KAYITLI HESAPLAR VE FORMLAR", "SON AÇILAN DOSYALAR", "AÇILAN KLASÖRLER (silinmiş veya USB'deki klasörler de görünür)", "BAĞLANILAN AĞLAR", "E-POSTALAR", "MESAJLAR VE ARAMALAR", "KURULU PROGRAMLAR"]
SINIR = 400


KOTU = [(re.compile(p, re.I), ad) for p, ad in (
    (r"mimikatz|sekurlsa|kerberos::|lsadump|rubeus|lazagne|procdump.*lsass|comsvcs(?:\.dll)?[, ]+(?:minidump|#?24)|sharphound|bloodhound|secretsdump", "parola çalma aracı"),
    (r"vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled|wmic.*shadowcopy.*delete", "yedekleri silme (fidye yazılımı davranışı)"),
    (r"wevtutil.*\bcl\b|clear-eventlog|history -c|rm .*bash_history|unset HISTFILE|HISTSIZE=0|shred |sdelete|cipher /w", "iz silme"),
    (r"net1? +user +\S+.*/add|net1? +localgroup +\S+.*/add|new-localuser|\buseradd\b|\badduser\b", "kullanıcı ekleme"),
    (r"schtasks.*/create|register-scheduledtask|crontab +-e|reg +add.*\\run|sc(?:\.exe)? +create|new-service", "kalıcılık sağlama (açılışta çalıştırma)"),
    (r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer|bitsadmin.*/transfer|certutil.*(?:urlcache|decode)|desktopimgdownldr|\b(?:wget|curl)\b.*https?://", "internetten dosya indirme"),
    (r"set-mppreference.*disable|add-mppreference.*exclusion|netsh.*firewall.*(?:off|disable)|ufw disable|setenforce 0", "güvenliği kapatma"),
    (r"powershell.*(?:-e(?:nc|c)?\w*\s+[A-Za-z0-9+/=]{30,})|frombase64string|\biex\b|invoke-expression|-w(?:indowstyle)?\s+hidden|-exec\w*\s+bypass", "gizlenmiş PowerShell"),
    (r"\bnc(?:at|\.exe)?\b.*-e|/dev/tcp/|bash -i +[0-9]?[>&|<]|socat .*exec|new-object +(?:system\.)?net\.sockets\.tcpclient", "ters bağlantı (reverse shell)"),
    (r"psexec|wmic +/node|winrs|enter-pssession|invoke-command +-computername", "başka bilgisayara geçme"),
    (r"mshta +\S*(?:http|javascript|vbscript)|regsvr32.*(?:scrobj|/i:http)|rundll32.*javascript", "Windows aracıyla gizli kod çalıştırma"),
    (r"\b(?:nmap|masscan|hydra|sqlmap|gobuster|nikto|msfconsole|msfvenom|john|hashcat|linpeas|winpeas)\b", "saldırı aracı"),
    (r"\b(?:7z|rar|zip)(?:\.exe)? +a?.*-p\S+|openssl +enc|gpg +(?:-c|--symmetric)|steghide +embed", "dosya şifreleme veya gizleme"),
)]
PAROLA = re.compile(r"(?:^|\s)-[pP]\s?([^\s\-]\S{2,40})|--?pass(?:word|phrase)?[= ](\S{3,40})|\bpass:(\S{3,40})|\bnet1?(?:\.exe)? +user +\S+ +([^\s/*]\S{2,40})|/pass(?:word)?:(\S{3,40})|\bsshpass -p ?(\S{3,40})|\becho +[\"']?\S+?:(\S{3,40}?)[\"']? *\| *chpasswd")
BUYUK = str.maketrans("i", "İ")
ENC = re.compile(r"(?i)-e(?:nc|c|ncodedcommand)?\w*\s+[\"']?([A-Za-z0-9+/=]{24,})")


def ps_coz(s):
    """powershell -enc ... → açık komut"""
    m = ENC.search(s)
    if not m:
        return ""
    try:
        b = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
        y = b.decode("utf-16-le") if b[1::2].count(0) > len(b) * 0.3 else b.decode("utf-8")
        return y if sum(x.isprintable() or x in "\r\n\t" for x in y) > len(y) * 0.95 else ""
    except (ValueError, UnicodeDecodeError):
        return ""


class Rapor:
    def __init__(self):
        self.b, self.kul, self.prog, self.usbler, self.usb_harf, self.yonetici = {}, {}, {}, {}, {}, set()
        self.olaylar = []                               # zaman çizelgesi: (tarih, kaynak, açıklama)
        self.sayac, self.acilan = {}, []
        self.parola = lambda p: None                    # komutlarda geçen parola adayları (motor doldurur)

    def ekle(self, bolum, s, z=None, kaynak=""):
        l_ = self.b.setdefault(bolum, {})
        self.sayac[bolum] = self.sayac.get(bolum, 0) + (s not in l_)
        if len(l_) < SINIR * 5:
            l_.setdefault(" ".join(s.split("\r")) if "\r" in s else s, 1)
        if z:
            self.olay(z, kaynak or bolum, s)

    def olay(self, z, kaynak, s):
        if z and len(self.olaylar) < 300_000:
            self.olaylar.append((z, kaynak, s))

    def supheli(self, s):
        self.ekle("ŞÜPHELİ BULGULAR", s)

    def komut(self, kim, nerede, s, z=None):
        s = s.strip()
        if s:
            self.ekle("YAZILAN KOMUTLAR", f"{kim} | {nerede}" + (f" | {zaman.tr(z)}" if z else "") + f": {s[:1500]}")
            self.olay(z, nerede, f"{kim}: {s[:300]}")
            self.komut_bak(s, f"{nerede}, {kim}", z)

    def komut_bak(self, s, nerede, z=None):
        """Komut tehlikeli mi? Gizlenmişse açar."""
        for p in PAROLA.findall(s):
            p = next(x for x in p if x).strip("\"'")
            self.parola(p)
            if re.search(r"(?i)\b(?:mysql\w*|mariadb|zip|7z\w?|rar|unzip|unrar|sshpass|net1?|openssl|psql|curl|smbclient|xfreerdp|cmdkey|chpasswd|plink|psexec\w*)\b", s) and not re.search(r"\bzip\b.* -p\b", s):
                self.ekle("BULUNAN PAROLALAR", f"Komutta yazılmış: {p}   ({s.strip()[:150]})")
        y = ps_coz(s)
        if y:
            self.ekle("YAZILAN KOMUTLAR", f"    gizlenmiş komutun açık hali: {y.strip()[:2000]}")
            self.acilan.append(y)
        for k, ad in KOTU:
            if k.search(s) or y and k.search(y):
                self.supheli(f"{ad[0].translate(BUYUK).upper() + ad[1:]}: {(y or s).strip()[:300]}   ({nerede}" + (f", {zaman.tr(z)}" if z else "") + ")")
                return

    def kullanici(self, ad, sid="", rid=None, tam="", aciklama="", ipucu="", zaman=None, ek=""):
        u = self.kul.setdefault(ad.lower(), {"ad": ad, "ek": []})
        for k, v in (("sid", sid), ("rid", rid), ("tam", tam), ("aciklama", aciklama), ("ipucu", ipucu), ("zaman", zaman)):
            if v:
                u[k] = v
        if ek and ek not in u["ek"]:
            u["ek"].append(ek)

    def program(self, yol, z, kaynak, sayi=None, kesin=True):
        k = yol.replace("/", "\\").lower()
        k = re.sub(r"^\\device\\harddiskvolume\d+|^[a-z]:|^\\\?\?\\[a-z]:", "", k)
        p = self.prog.setdefault(k, {"yol": yol, "iz": [], "kesin": False})
        p["kesin"] |= kesin
        n = taklit(yol)
        if n:
            self.supheli(f"{yol}: {n} ({kaynak})")
        if len(yol) > len(p["yol"]):
            p["yol"] = yol
        if len(p["iz"]) < 6 and (z, kaynak, sayi) not in p["iz"]:
            p["iz"].append((z, kaynak, sayi))
        if kesin:
            self.olay(z, kaynak, f"çalıştı: {yol}")

    def usb(self, ad, seri, isim, z, son):
        self.usbler[seri] = (ad, isim, z, son)
        for a, t in z.items():
            self.olay(t, "USB", f"{isim or ad} ({seri}) {a}")

    # ------------------------------------------------------------ yazma
    def bolumler(self):
        c = {}
        s = []
        for u in sorted(self.kul.values(), key=lambda u: (u.get("rid") or 0, u["ad"])):
            z = u.get("zaman") or {}
            rid = u.get("rid") or (int(u["sid"].rsplit("-", 1)[-1]) if u.get("sid", "").rsplit("-", 1)[-1].isdigit() else None)
            s.append(u["ad"] + (f" ({u['tam']})" if u.get("tam") else "") + ("   YÖNETİCİ" if rid in self.yonetici else "") + ("   hesap kapalı" if z.get("kapalı") else ""))
            if u.get("sid") or rid:
                s.append("    SID / RID       : " + (u.get("sid") or str(rid)))
            for a in ("oluşturulma", "son giriş", "parola değişimi", "son hatalı deneme"):
                if z.get(a):
                    s.append(f"    {a.capitalize():16}: {zaman.tr(z[a])}")
            if z.get("giriş sayısı"):
                s.append(f"    Giriş sayısı    : {z['giriş sayısı']}")
            if u.get("aciklama"):
                s.append(f"    Açıklama        : {u['aciklama']}")
            if u.get("ipucu"):
                s.append(f"    Parola ipucu    : {u['ipucu']}")
            s += [f"    {e}" for e in u["ek"]]
        if s:
            c["KULLANICILAR"] = s
        if self.usbler:
            s = []
            for seri, (ad, isim, z, son) in self.usbler.items():
                s.append(isim or ad)
                s.append(f"    Seri no : {seri.split('&')[0] if seri.count('&') == 1 and seri[1:2] != '&' else seri}")
                h = self.usb_harf.get(seri.split("&")[0].upper())
                if h:
                    s.append(f"    Harf/ad : {h}")
                s += ["    " + (a[0].replace("i", "İ").upper() + a[1:]).ljust(14) + ": " + zaman.tr(t) for a, t in z.items() if t] or [f"    Kayıt saati   : {zaman.tr(son)}"]
            c["TAKILAN USB AYGITLARI"] = s
        if self.prog:
            s = []
            en = lambda p: max((z for z, _, _ in p["iz"] if z), default=zaman.SIFIR)
            for p in sorted((p for p in self.prog.values() if p["kesin"]), key=en, reverse=True)[:300]:
                n = max((x for _, _, x in p["iz"] if x), default=0)
                s.append(f"{p['yol']}" + (f"   {n} kez" if n else ""))
                for z, k, _ in sorted(p["iz"], key=lambda x: x[0] or zaman.SIFIR, reverse=True)[:4]:
                    s.append(f"    {zaman.tr(z)}   {k}")
            d = [p for p in self.prog.values() if not p["kesin"] and not re.search(r"(?i)\\windows\\|\\program files|\\programdata\\(?:microsoft|package cache)", p["yol"])]
            if d:
                s.append("--- Diskte bulunmuş, çalışmış olabilir (Shimcache, Amcache) ---")
                for p in d[:150]:
                    s.append(p["yol"])
                    s += [f"    {zaman.tr(z)}   {k}" for z, k, _ in p["iz"][:2]]
            if s:
                c["ÇALIŞTIRILAN PROGRAMLAR"] = s
        for ad, l_ in self.b.items():
            s = list(l_)
            if self.sayac.get(ad, 0) > SINIR and ad != "SİLİNEN DOSYALAR":
                s = s[:SINIR] + [f"... {self.sayac[ad] - SINIR} satır daha"]
            c[ad] = c.get(ad, []) + s
        sira = {a: n for n, a in enumerate(SIRA)}
        return sorted(c.items(), key=lambda x: sira.get(x[0], 99))

    def yaz(self, t, not_):
        """inceleme.txt ve zaman_cizelgesi.csv yazar; ekrana basılacak özet satırlarını döndürür."""
        t.adlari_duzelt()
        b = [(ad, [t.duz(x) for x in s]) for ad, s in self.bolumler()]
        for ad, d in t.bilgi:
            if d:
                b.append((ad, [f"- {x}" for x in d]))
        if not b:
            return []
        c = ["İNCELEME RAPORU", "=" * 78, not_, "", "Saatler UTC'dir, yanında Türkiye saati (UTC+3) yazar. Soru hangisini istiyor, dikkat et.", ""]
        c += ["İÇİNDEKİLER (aramak için dosyayı less ile aç, / yaz, bölüm adını yaz)"] if len(b) > 4 else []
        c += ["  " + a for a, _ in b] + [""] if len(b) > 4 else []
        for ad, s in b:
            c += [ad, "-" * 78] + s + [""]
        if t.notlar:
            c += ["NOTLAR", "-" * 78] + [f"- {x}" for x in t.notlar] + [""]
        with open(t.yol(DOSYA), "w", encoding="utf-8", errors="replace") as f:
            f.write("\n".join(c) + "\n")
        if self.olaylar:
            with open(t.yol("zaman_cizelgesi.csv"), "w", encoding="utf-8-sig", errors="replace") as f:
                f.write("UTC;Türkiye;Kaynak;Olay\n")
                for z, k, s in sorted(self.olaylar, key=lambda x: x[0]):
                    s = s.replace(";", ",").replace("\n", " ").replace('"', "'")
                    f.write(f"{zaman.yazi(z)};{zaman.yazi(z + zaman.dt.timedelta(hours=3))};{k};{s}\n")
        return self.ozet(b)

    def ozet(self, b):
        c = []
        n = {"DELİL": 0, "BİLGİSAYAR": 4, "ŞÜPHELİ BULGULAR": 8, "BULUNAN PAROLALAR": 5, "PAROLA HASH'LERİ": 0, "YAZILAN KOMUTLAR": 4, "SİLİNEN DOSYALAR": 4, "GÖLGE KOPYALAR (diskin eski hâli)": 6, "TAKILAN USB AYGITLARI": 2, "DİSK BÖLÜMLERİ": 3, "CİHAZ YAZILIMI (firmware)": 12}
        for ad, s in b:
            k = n.get(ad, 0)
            if ad == "KULLANICILAR":
                c.append("KULLANICILAR: " + ", ".join(x for x in s if not x.startswith(" "))[:200])
            elif k:
                c.append(ad + ":")
                c += ["  " + x.strip()[:160] for x in s[:k]] + ([f"  ... {len(s) - k} satır daha"] if len(s) > k else [])
        diger = [f"{a} ({len(s)})" for a, s in b if not n.get(a, 0) and a not in ("KULLANICILAR", "DELİL")]
        if diger:
            c.append("Raporda ayrıca: " + ", ".join(diger)[:600])
        return c
