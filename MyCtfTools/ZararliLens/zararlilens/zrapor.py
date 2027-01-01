"""Zararlı inceleme raporu: C2, indirilen dosyalar, gizlendiği işlem, kalıcılık... Flag önermez."""
import re

DOSYA = "zararli_raporu.txt"
NOT = """NOT: Zararlı yazılım sorularında flag çoğu zaman dosyanın içinde yazmaz. Soru senden aşağıdaki
bilgilerden birini ister: C2 adresi, port, indirilen dosyanın adı veya bağlantısı, mutex, gizlendiği
işlem, zararlının türü, hash... İstenen bilgiyi buradan bul, flag'i yarışmanın istediği biçimde
KENDİN yaz. Bu rapor flag önermez."""
SIRA = ["KISACA", "SİLİNMİŞ MAKRO (VBA STOMPING)", "FİDYE YAZILIMI", "C2 ADRESİ VE PORT", "İNTERNETTEN İNDİRDİKLERİ", "İÇİNDEN ÇIKARDIĞI DOSYALAR", "DİSKE YAZDIĞI DOSYALAR", "BAŞKA İŞLEME GİZLENME", "ÇALIŞTIRDIĞI KOMUTLAR", "KALICILIK (bilgisayar açılınca yeniden çalışma)", "MUTEX", "KAYIT DEFTERİ", "KULLANICI ADI VE PAROLALAR", "CASUSLUK VE HIRSIZLIK", "AĞA GÖNDERDİKLERİ", "ANALİZDEN KAÇMA", "MAKRO VE BETİK", "DOSYA KİMLİĞİ", "YETENEKLERİ", "MITRE ATT&CK KARŞILIĞI", "VIRUSTOTAL", "DİĞER İPUÇLARI", "ELLE DEVAM ET"]
SINIR = 80

# sanal işlemcideki olay → rapor bölümü
OLAY = {"C2 bağlantısı": "C2 ADRESİ VE PORT", "bağlantı bekleme": "C2 ADRESİ VE PORT", "alan adı sorgusu": "C2 ADRESİ VE PORT", "ağ adresi": "C2 ADRESİ VE PORT", "HTTP isteği": "C2 ADRESİ VE PORT", "user-agent": "C2 ADRESİ VE PORT", "HTTP başlığı": "C2 ADRESİ VE PORT", "ağ bağlantısı": "C2 ADRESİ VE PORT", "adlandırılmış boru": "C2 ADRESİ VE PORT",
        "indirme": "İNTERNETTEN İNDİRDİKLERİ", "dosya indirme": "İNTERNETTEN İNDİRDİKLERİ", "işleme gizlenme": "BAŞKA İŞLEME GİZLENME", "başka işlemi açma": "BAŞKA İŞLEME GİZLENME", "işlem listesine bakma": "BAŞKA İŞLEME GİZLENME", "bellekte kod çalıştırma": "BAŞKA İŞLEME GİZLENME", "bellekte program çalıştırma": "BAŞKA İŞLEME GİZLENME", "işlem adını değiştirme": "BAŞKA İŞLEME GİZLENME",
        "komut çalıştırma": "ÇALIŞTIRDIĞI KOMUTLAR", "kalıcılık": "KALICILIK (bilgisayar açılınca yeniden çalışma)", "kendini kopyalama": "KALICILIK (bilgisayar açılınca yeniden çalışma)", "mutex": "MUTEX", "kayıt defteri yazma": "KAYIT DEFTERİ", "kayıt defteri okuma": "KAYIT DEFTERİ", "kayıt defteri silme": "KAYIT DEFTERİ", "kayıt defteri anahtarı oluşturma": "KAYIT DEFTERİ", "kullanıcı adı ve parola": "KULLANICI ADI VE PAROLALAR", "arşiv parolası": "KULLANICI ADI VE PAROLALAR",
        "tuş kaydı": "CASUSLUK VE HIRSIZLIK", "ekran görüntüsü": "CASUSLUK VE HIRSIZLIK", "pano okuma": "CASUSLUK VE HIRSIZLIK", "pano değiştirme": "CASUSLUK VE HIRSIZLIK", "parola çalma": "CASUSLUK VE HIRSIZLIK", "ağa gönderilen": "AĞA GÖNDERDİKLERİ", "e-posta": "AĞA GÖNDERDİKLERİ", "hata ayıklayıcı kontrolü": "ANALİZDEN KAÇMA", "yetki yükseltme": "YETENEKLERİ", "işlem kapatma": "YETENEKLERİ", "hizmet": "YETENEKLERİ", "masaüstü resmini değiştirme": "YETENEKLERİ", "ters kabuk": "YETENEKLERİ", "kendini silme": "ANALİZDEN KAÇMA",
        "RSA anahtarı": "FİDYE YAZILIMI", "RSA ile şifreleme": "FİDYE YAZILIMI"}
BASLIK = {"C2 bağlantısı": "Bağlandığı adres", "alan adı sorgusu": "Sorduğu alan adı", "ağ adresi": "Adres", "HTTP isteği": "HTTP isteği", "user-agent": "User-Agent", "HTTP başlığı": "HTTP başlığı", "bağlantı bekleme": "Bağlantı bekliyor", "ağ bağlantısı": "Bağlandığı adres", "adlandırılmış boru": "Adlandırılmış boru (named pipe)", "başka işlemi açma": "Açtığı işlem", "işlem listesine bakma": "Çalışan işlemlere bakıyor", "kendini kopyalama": "Kendini buraya kopyalıyor", "yetki yükseltme": "Yetki yükseltme", "işlem kapatma": "Kapattığı işlem", "hizmet": "Hizmet", "masaüstü resmini değiştirme": "Masaüstü resmini değiştiriyor", "ters kabuk": "Ters kabuk (reverse shell)", "RSA anahtarı": "RSA anahtarı", "RSA ile şifreleme": "Anahtarı RSA ile şifreliyor", "arşiv parolası": "Arşiv parolası", "bellekte kod çalıştırma": "Bellekte kod çalıştırıyor", "bellekte program çalıştırma": "Diske yazmadan bellekte çalıştırıyor", "işlem adını değiştirme": "Kendi adını değiştiriyor", "kayıt defteri okuma": "Okuduğu", "kayıt defteri yazma": "Yazdığı", "kayıt defteri silme": "Sildiği", "kayıt defteri anahtarı oluşturma": "Oluşturduğu", "tuş kaydı": "Tuş kaydı (keylogger)", "ekran görüntüsü": "Ekran görüntüsü alıyor", "pano okuma": "Panoyu okuyor", "pano değiştirme": "Panoyu değiştiriyor", "parola çalma": "Parola çalma"}

OLAGAN = re.compile(r"(?i)w3\.org|curl\.(?:se|haxx\.se)|microsoft\.com|schemas\.|openxmlformats|purl\.org|digicert|verisign|symantec|globalsign|sectigo|comodo|usertrust|thawte|entrust|letsencrypt|ocsp|crl\.|gnu\.org|golang\.org|go\.dev|python\.org|pypi\.org|github\.com/(?:golang|python|pyinstaller|rust-lang|pyca)|cryptography\.io|adobe\.com|apple\.com|mozilla\.org|xml\.org|xmlsoap|ietf\.org|iana\.org|mingw|sourceware|openssl\.org|oasis-open|java\.sun\.com|localhost|nuget\.org|aka\.ms|bugs\.|\.xsd|dublincore|gcc\.gnu|launchpad\.net|ubuntu\.com|debian\.org|zlib\.net|jrsoftware|nsis\.sf|7-zip\.org")
UZ = r"(?:com|net|org|info|biz|ru|cn|top|xyz|online|site|club|io|cc|tk|pw|su|in|br|tr|de|uk|fr|nl|eu|us|co|me|tv|onion|local|test|example|invalid|lab|htb|ctf|space|live|store|tech|pro|app|dev|link|ddns\.net|duckdns\.org|no-ip\.org|kr|jp|ir|ua|pl|gov|edu|mil|ws|to|sh|ly|gg|ml|ga|cf|gq|click|icu|buzz|monster|cloud|host|website|fun|vip|shop|work|life|today|world|name|mobi|asia)"
IPR = r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

STATIK = [
    ("C2 ADRESİ VE PORT", "Bağlantı", re.compile(r"(?i)\b(?:h(?:tt|xx)ps?|ftp|tcp|udp|ws|wss)://[^\s\"'<>\\^`{|}\x00-\x1f\x7f-\xff]{4,300}")),
    ("C2 ADRESİ VE PORT", "IP ve port", re.compile(rf"(?<![\d.]){IPR}[:|]\d{{2,5}}\b")),
    ("C2 ADRESİ VE PORT", "Alan adı ve port", re.compile(rf"(?i)\b(?:[a-z0-9-]+\.)+{UZ}:\d{{2,5}}\b")),
    ("C2 ADRESİ VE PORT", "Tor adresi", re.compile(r"(?i)\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b")),
    ("C2 ADRESİ VE PORT", "IP", re.compile(rf"(?<![\d.\w]){IPR}(?![\d.\w:])")),
    ("C2 ADRESİ VE PORT", "Alan adı", re.compile(rf"(?i)(?<![\w@./\\-])(?:[a-z0-9][a-z0-9-]*\.)+{UZ}(?![\w.(-])")),
    ("C2 ADRESİ VE PORT", "User-Agent", re.compile(r"Mozilla/\d\.\d \([^)\x00-\x1f]{5,120}\)[\x20-\x7e]{0,120}")),
    ("C2 ADRESİ VE PORT", "Discord / Telegram / Pastebin", re.compile(r"(?i)\b(?:discord(?:app)?\.com/api/webhooks/[\w/-]+|api\.telegram\.org/bot[\w:-]+|pastebin\.com/(?:raw/)?\w+)")),
    ("C2 ADRESİ VE PORT", "Telegram bot anahtarı (token)", re.compile(r"(?<![\w:-])\d{8,10}:AA[\w-]{32,34}(?![\w-])")),
    ("KULLANICI ADI VE PAROLALAR", "Bearer anahtarı (token)", re.compile(r"(?<=Bearer )[\w.~+/=-]{12,400}")),
    ("KULLANICI ADI VE PAROLALAR", "E-posta", re.compile(rf"(?i)\b[\w.+-]{{2,40}}@(?:[\w-]+\.)+{UZ}\b")),
    ("FİDYE YAZILIMI", "Bitcoin cüzdanı", re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")),
    ("DİĞER İPUÇLARI", "Ethereum cüzdanı", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("DİĞER İPUÇLARI", "Monero cüzdanı", re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
    ("KALICILIK (bilgisayar açılınca yeniden çalışma)", "Kayıt defteri yolu", re.compile(r"(?i)(?:HK\w+\\|HKEY_\w+\\)?Software\\(?:Wow6432Node\\)?Microsoft\\Windows(?: NT)?\\CurrentVersion\\(?:Run\w*|Winlogon|Policies\\Explorer\\Run)[\x20-\x7e]{0,80}")),
    ("KALICILIK (bilgisayar açılınca yeniden çalışma)", "Zamanlanmış görev", re.compile(r"(?i)schtasks(?:\.exe)?[\x20-\x7e]{5,300}|Register-ScheduledTask[\x20-\x7e]{0,200}")),
    ("KALICILIK (bilgisayar açılınca yeniden çalışma)", "Başlangıç klasörü", re.compile(r"(?i)[\x20-\x7e]{0,80}\\Start Menu\\Programs\\Startup[\x20-\x7e]{0,60}")),
    ("KALICILIK (bilgisayar açılınca yeniden çalışma)", "Linux kalıcılığı", re.compile(r"(?:/etc/(?:cron[\w./]*|rc\.local|systemd/system/[\w.-]+|init\.d/[\w.-]+)|crontab[\x20-\x7e]{2,120}|\.bashrc|authorized_keys|@reboot[\x20-\x7e]{2,120})")),
    ("ÇALIŞTIRDIĞI KOMUTLAR", "Komut", re.compile(r"(?i)\b(?:cmd(?:\.exe)? ?/[ck]|powershell(?:\.exe)? -|pwsh -|vssadmin|wmic |bcdedit|wbadmin|netsh |rundll32|regsvr32|mshta|certutil|bitsadmin|taskkill|net (?:user|stop|localgroup)|sc (?:create|stop|config)|icacls|takeown|attrib \+|whoami|/bin/(?:ba)?sh -|(?:wget|curl) (?:-\w|https?:)|nc -|chmod \+x)[\x20-\x7e]{1,400}")),
    ("DİĞER İPUÇLARI", "Derlendiği yer (PDB)", re.compile(r"(?i)[A-Z]:\\[\x20-\x7e]{3,200}\.pdb\b")),
    ("DİĞER İPUÇLARI", "Dosya yolu", re.compile(r"(?i)(?:[A-Z]:\\|%\w+%\\)[\w .()\\~%-]{3,160}\.(?:exe|dll|sys|bat|ps1|vbs|js|txt|dat|tmp|log|lnk|scr|hta|key|bin|png|jpg|bmp|zip)\b")),
]
MITRE = [("BAŞKA İŞLEME GİZLENME", r"hollowing", "T1055.012", "Process Hollowing (içini boşaltıp yerine geçme)"), ("BAŞKA İŞLEME GİZLENME", r"APC", "T1055.004", "APC Injection"), ("BAŞKA İŞLEME GİZLENME", r"hijacking", "T1055.003", "Thread Execution Hijacking"), ("BAŞKA İŞLEME GİZLENME", r"kod başlatıyor|içine \d+ bayt", "T1055", "Process Injection (başka işleme kod yerleştirme)"),
         ("KALICILIK (bilgisayar açılınca yeniden çalışma)", r"(?i)\\Run|startup|başlangıç", "T1547.001", "Registry Run Keys / Startup Folder"), ("KALICILIK (bilgisayar açılınca yeniden çalışma)", r"(?i)schtasks|ScheduledTask|görev", "T1053.005", "Scheduled Task"), ("KALICILIK (bilgisayar açılınca yeniden çalışma)", r"hizmeti", "T1543.003", "Windows Service"), ("KALICILIK (bilgisayar açılınca yeniden çalışma)", r"cron", "T1053.003", "Cron"),
         ("İNTERNETTEN İNDİRDİKLERİ", r".", "T1105", "Ingress Tool Transfer (dosya indirme)"), ("C2 ADRESİ VE PORT", r"(?i)https?:|HTTP", "T1071.001", "Web Protocols (HTTP ile C2)"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)powershell|pwsh", "T1059.001", "PowerShell"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)\bcmd", "T1059.003", "Windows Command Shell"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"/bin/(?:ba)?sh", "T1059.004", "Unix Shell"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)vssadmin|shadowcopy|wbadmin|bcdedit", "T1490", "Inhibit System Recovery (yedekleri silme)"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)mshta", "T1218.005", "Mshta"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)rundll32", "T1218.011", "Rundll32"), ("ÇALIŞTIRDIĞI KOMUTLAR", r"(?i)regsvr32", "T1218.010", "Regsvr32"),
         ("FİDYE YAZILIMI", r"(?i)yöntem|şifreli", "T1486", "Data Encrypted for Impact (dosya şifreleme)"), ("CASUSLUK VE HIRSIZLIK", r"(?i)tuş", "T1056.001", "Keylogging"), ("CASUSLUK VE HIRSIZLIK", r"(?i)ekran", "T1113", "Screen Capture"), ("CASUSLUK VE HIRSIZLIK", r"(?i)pano", "T1115", "Clipboard Data"), ("CASUSLUK VE HIRSIZLIK", r"(?i)parola", "T1555", "Credentials from Password Stores"), ("ANALİZDEN KAÇMA", r"(?i)debugger|ptrace|hata ayık", "T1622", "Debugger Evasion"), ("ANALİZDEN KAÇMA", r"(?i)sanal|vmware|vbox|sandbox", "T1497", "Virtualization/Sandbox Evasion"), ("ANALİZDEN KAÇMA", r"(?i)paketle|UPX", "T1027.002", "Software Packing"), ("MAKRO VE BETİK", r"(?i)makro", "T1059.005", "Visual Basic (makro)"), ("YETENEKLERİ", r"(?i)yönetici|SeDebug", "T1134", "Access Token Manipulation"), ("AĞA GÖNDERDİKLERİ", r".", "T1041", "Exfiltration Over C2 Channel (bilgi gönderme)")]


class ZRapor:
    def __init__(self):
        self.kayit, self.fazla = {}, {}

    def ekle(self, bolum, s, ek=""):
        s = re.sub(r"[\r\n]+", " ⏎ ", str(s).strip())[:700]
        if not s:
            return
        l_ = self.kayit.setdefault(bolum, {})
        if s in l_:
            if ek and not l_[s]:
                l_[s] = ek
        elif len(l_) < SINIR:
            l_[s] = ek
        else:
            self.fazla[bolum] = self.fazla.get(bolum, 0) + 1

    def var(self, bolum, desen="."):
        return next((s for s in self.kayit.get(bolum, ()) if re.search(desen, s)), None)

    def olaylar(self, ol, ne="yürütünce görüldü"):
        """Sanal işlemcide görülenler"""
        for tur, s in ol:
            if "Qw7zKx1" in s or "Jd4pVn2" in s or "sahte indirme" in s:
                continue
            b = OLAY.get(tur)
            if b:
                self.ekle(b, f"{BASLIK[tur]}: {s}" if tur in BASLIK else s, ne)

    def yazi_tara(self, y, kaynak="", ham=False):
        """Yazılardaki adresler, cüzdanlar, komutlar"""
        if len(y) > 5_000_000:
            y = y[:5_000_000]
        gor = set()
        for b, ad, d in STATIK:
            n = 0
            for m in d.finditer(y):
                s = m.group(0).strip().rstrip(".,;)'")
                s = s[:-1] if s.count('"') % 2 and s.endswith('"') else s
                if "://%s" in s or "://{" in s:
                    continue
                if OLAGAN.search(s) and b == "C2 ADRESİ VE PORT" or s in gor:
                    continue
                if ad == "IP" and (s.startswith(("0.", "127.", "255.", "2.5.4.", "2.5.29.", "1.3.6.1", "1.2.840")) or s.endswith(".0") or re.match(r"(?:\d\.){3}\d$", s) or re.search(r"(?i)version|sürüm", y[max(0, m.start() - 25):m.start()])):
                    continue
                if ad == "E-posta" and s.lower().endswith("@example.com"):
                    continue
                if ad in ("IP", "Alan adı") and any(s in g for g in gor):
                    continue
                if ad == "Alan adı" and (re.search(r"(?i)\.(?:py|cs|js|in|sh|so)$", s) or re.match(r"(?i)system\.|microsoft\.|java\.|os\.|sys\.|self\.|this\.|std\.|my\.", s) or s.count(".") == 1 and re.search(r"(?i)\.(?:name|host|link|app|me|to|in|io|cc|us|top|site|store|live|life|work|info|click|space|cloud|pro)$", s) and not re.search(r"\d|-", s)):
                    continue
                if ham and ad == "Alan adı":            # programın ham baytları: rastgele benzerlik çok
                    a = y.rfind("\n", 0, m.start()) + 1
                    e = y.find("\n", m.end())
                    st = y[a:e if e >= 0 else None].strip()
                    if s != s.lower() or len(s) < 7 or len(s.split(".")[-2]) < 3 or not (st == s or re.fullmatch(r"[\w .:/=?&,;'\"()%-]+", st) and len(st) < 200 and re.search(r"[ /=:]", st)):
                        continue
                if ad == "Bitcoin cüzdanı" and not _btc(s):
                    continue
                gor.add(s)
                n += 1
                if n > 40:
                    break
                self.ekle(b, f"{ad}: {s}", kaynak)
                if ad == "Bağlantı":
                    t = re.search(r"/([^/?#]+\.(?:exe|dll|png|jpe?g|gif|bmp|pdf|docx?m?|xlsx?m?|zip|rar|7z|ps1|bat|vbs|js|hta|bin|dat|txt|sh|elf|jar|apk|msi|iso|scr|py))(?:[?#]|$)", s, re.I)
                    if t:
                        self.ekle("İNTERNETTEN İNDİRDİKLERİ", f"Bağlantıdaki dosya adı: {t.group(1)}   ({s})", kaynak)

    def temizle(self):
        """Yürütünce görülen adresin port'suz kopyasını at"""
        l_ = self.kayit.get("C2 ADRESİ VE PORT")
        if not l_:
            return
        tam = [re.sub(r"^[^:]+: (?:[A-Z]+ )?", "", s) for s in l_]
        for s in list(l_):
            ad, _, d = s.partition(": ")
            if ad in ("IP", "Alan adı", "Adres", "Sorduğu alan adı") and any(d != x and re.search(r"(?:^|//|@)" + re.escape(d) + r"[:/]", x) for x in tam):
                del l_[s]

    def mitre(self):
        for b, d, no, ad in MITRE:
            if self.var(b, d):
                self.ekle("MITRE ATT&CK KARŞILIĞI", f"{no}  {ad}")

    def satirlar(self):
        c = []
        for ad in SIRA + [x for x in self.kayit if x not in SIRA]:
            l_ = self.kayit.get(ad)
            if l_:
                c += ["", ad, "-" * 60] + [s + (f"   [{e}]" if e else "") for s, e in l_.items()] + ([f"... {self.fazla[ad]} satır daha var"] if ad in self.fazla else [])
        return c[1:]

    def yaz(self, t):
        c = self.satirlar()
        if not c:
            return []
        with open(t.yol(DOSYA), "w", encoding="utf-8") as f:
            f.write("ZARARLILENS İNCELEME RAPORU\n" + "=" * 60 + "\n" + NOT + "\n\n" + "\n".join(c) + "\n")
        return c


def _btc(s):
    if s.startswith("bc1"):
        return True
    import hashlib
    a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in s:
        n = n * 58 + a.index(c)
    try:
        b = n.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(b[:21]).digest()).digest()[:4] == b[21:]
