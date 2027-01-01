"""Disk imajı incelemesi: bölümler, dosyalar, silinenler, ham tarama, boş alandan dosya kazıma."""
import os
import re
import shutil
import struct
import subprocess

from stegolens import yapi
from stegolens.araclar import var

from . import bitlocker, firmware, golge, imaj, izler, tarama, zaman
from .kayit import taklit

ANAHTAR = re.compile(r"(?i)flag|gizli|secret|sifre|şifre|parola|passw|hint|ipucu|important|önemli|backup|yedek|key|anahtar|todo|not(?:e|lar)?s?\b|readme|private|hidden|ctf|confidential|credential|classified|wallet|seed|token|login|recovery|ransom|decrypt|evidence|diary|plans?\b")
KULLANICI = re.compile(r"(?i)^(?:users|documents and settings|home|root|kullan[ıi]c[ıi]lar)/|^(?:tmp|opt|srv|var/www|var/tmp|dev/shm|perflogs|temp)/|^\$recycle\.bin/|^recycle[rd]/|^data/(?:data|media)|^\.trash")
SISTEM = re.compile(r"(?i)^(?:windows|winnt|program files|programdata/(?:microsoft|package cache)|boot|recovery|system volume information|\$extend|\$orphanfiles/.*\.(?:mui|cat|manifest)|usr|lib\d*|bin|sbin|proc|sys|snap|var/(?:lib|cache)|msocache|system/|vendor/|efi/)|/appdata/(?:local/(?:microsoft|google|packages|temp/\w+\.tmp$)|locallow|roaming/microsoft/(?!word|excel|sticky|windows/(?:recent|powershell)))|/node_modules/|/\.cache/|/site-packages/|/__pycache__/|desktop\.ini$|thumbs\.db$|ntuser\.(?:pol|ini)|\.regtrans-ms$|\.blf$|\.log[12]$|/\.mozilla/.*/(?:cache2|datareporting|storage)/")
ILGINC = {"txt", "md", "rtf", "zip", "7z", "rar", "gz", "tar", "bz2", "xz", "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "csv", "db", "sqlite", "sqlite3", "kdbx", "kdb", "py", "ps1", "bat", "cmd", "vbs", "js", "sh", "c", "cpp", "java", "php", "html", "htm", "xml", "json", "eml", "msg", "mbox", "wav", "mp3", "ogg", "flac", "mp4", "avi", "mkv", "pcap", "pcapng", "cap", "enc", "gpg", "asc", "pem", "key", "img", "dd", "iso", "vhd", "vhdx", "vmdk", "bin", "dat", "log", "conf", "cfg", "ini", "bak", "old", "swp", "exe", "dll", "scr", "lnk", "hta", "apk", "jar", "evtx", "pst", "ost", "svg", "hc", "tc", "plist", "note", "b64", "hex"}
CALISAN = {"exe", "dll", "scr", "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "com", "pif", "msi", "jar", "lnk", "elf", "wsf", "sys"}
CIFT = re.compile(r"(?i)\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|zip|mp4|gif|pptx?)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|pif|hta|lnk|ps1|jar)$")

# Her zaman okunan iz dosyaları (küçük sayı önce)
IZ = [(re.compile(p, re.I), n) for p, n in (
    (r"windows/system32/config/(?:system|software|sam|security)$|winnt/system32/config/(?:system|software|sam|security)$", 1),
    (r"(?:users|documents and settings)/[^/]+/ntuser\.dat$", 1), (r"/usrclass\.dat$", 2), (r"/amcache\.hve$", 2),
    (r"^etc/(?:passwd|shadow|hostname|os-release|timezone|hosts|sudoers|crontab|rc\.local|ld\.so\.preload)$|^usr/lib/os-release$|^etc/(?:cron\.[^/]+|sudoers\.d|systemd/system|profile\.d|networkmanager/system-connections|netplan)/", 1), (r"^var/spool/cron/", 1),
    (r"_history$|/\.(?:bash|zsh|python|mysql|psql|sqlite|node_repl)_history$|consolehost_history\.txt$|/fish_history$|/\.viminfo$|/\.lesshst$|/\.wget-hsts$|/\.selected_editor$", 1), (r"/authorized_keys$|/known_hosts$|/\.gitconfig$|/\.git/config$|/\.ssh/", 1),
    (r"winevt/logs/(?:security|system|application|windows powershell|microsoft-windows-(?:powershell|sysmon|taskscheduler|terminalservices[^/]*|windows defender|bits-client|wmi-activity|remotedesktop[^/]*)%4[^/]+)\.evtx$", 2), (r"\.evtx$", 6), (r"system32/config/\w+\.evt$", 6),
    (r"windows/prefetch/[^/]+\.pf$", 3), (r"/recent/[^/]+\.lnk$|/desktop/[^/]+\.lnk$|/startup/[^/]+$|/automaticdestinations/|/customdestinations/", 3), (r"^\$recycle\.bin/.*/\$i[^/]+$|^recycler/.*/info2$", 2),
    (r"/(?:history|login data|web data|bookmarks|places\.sqlite|formhistory\.sqlite|logins\.json|downloads\.sqlite|history\.db|webcachev01\.dat|index\.dat|plum\.sqlite|stickynotes\.snt)$", 2), (r"/(?:cookies|cookies\.sqlite)$", 5),
    (r"/(?:mmssms|contacts2|calllog|msgstore|wa|sms|imessage_chat|chat|main|telephony)\.db$", 2), (r"^var/log/(?:wtmp|btmp|auth\.log|secure|syslog|messages|cron)(?:[.\-]\d+)?(?:\.gz)?$", 2), (r"^var/log/(?:apache2|nginx|httpd|lighttpd)/.*access.*$|/inetpub/logs/.*\.log$", 2), (r"^var/log/(?:vsftpd|xferlog|mail|dpkg|apt/history).*", 4),
    (r"^windows/system32/tasks/(?!microsoft/)", 3), (r"system32/drivers/etc/hosts$", 2), (r"^\$extend/\$usnjrnl:\$j$", 4), (r"/thunderbird/.*/(?:inbox|sent|drafts|trash)[^/.]*$|\.(?:eml|msg|pst|ost|mbox)$|^var/mail/|/maildir/", 3),
    (r"/sticky notes/|/notepad/tabstate/|windows/panther/unattend\.xml$|/sysprep\.inf$|/filezilla/(?:recentservers|sitemanager)\.xml$|/\.aws/credentials$|/\.docker/config\.json$|/wp-config\.php$|/\.env$|/\.netrc$|/\.pgpass$", 2))]


class Imaj:
    """Bir imajın incelenmesi"""

    def __init__(self, m, yol, bicim, ham=None):
        self.m, self.yol, self.bicim, self.r, self.ham = m, yol, bicim, m.r, ham
        self.ad = os.path.basename(yol)
        self.isim, self.acilan = 0, []

    def yaz(self, ad, s):
        return self.m.t.cikti(ad, s)

    def ekle(self, b, s, z=None):
        self.r.ekle(b, s, z)

    # ------------------------------------------------------------
    def incele(self):
        m, r = self.m, self.r
        self.ekle("DELİL", f"Dosya : {self.yol} ({self.bicim}, {format(os.path.getsize(self.ham or self.yol), ',').replace(',', '.')} bayt)")
        m.durum(f"{self.yol}: disk imajı ({self.bicim})")
        if not var("fls"):
            m.not_al("sleuthkit kurulu değil, diskteki dosyalar listelenemedi. Kurmak için: sudo apt install -y sleuthkit")
        d = m.gecici.klasor()
        try:
            self.ham, ek = (self.ham, []) if self.ham else imaj.ham_yap(self.yol, self.bicim, d, lambda: m.oran() < 0.5)
        except (imaj.ImajHatasi, OSError) as h:
            m.not_al(f"{self.yol}: {h}")
            return
        for x in ek:
            self.ekle("DELİL", "        " + x)
            m.metin(x, m.sanal(self.yol), "İmajın vaka bilgileri")
        self.boy = os.path.getsize(self.ham)
        with open(self.ham, "rb") as f:
            self.b, notlar = imaj.bolumler(f, self.boy)
        for x in notlar:
            r.supheli(x)
        self.onar(d)
        for n, b in enumerate(self.b, 1):
            b.no = n
            h = imaj.listele(self.ham, b, max(20, m.kalan() * 0.3)) if var("fls") else ""
            sil = sum(x.silik for x in b.dosyalar)
            self.ekle("DİSK BÖLÜMLERİ", f"{n}) {b.ad}: {b.fs or 'dosya sistemi tanınmadı'}" + (f", etiket '{b.etiket}'" if b.etiket else "") + f", {b.boy / (1 << 20):,.0f} MB, başlangıç sektörü {b.bas // 512}" + (f", {len(b.dosyalar)} dosya ve klasör ({sil} silinmiş)" if b.dosyalar else ""))
            for x in b.ek:
                if isinstance(x, str):
                    self.ekle("DİSK BÖLÜMLERİ", f"    {x}")
            if b.silik:
                r.supheli(f"Bölüm tablosunda olmayan (silinmiş) bölüm bulundu: {b.fs}, başlangıç sektörü {b.bas // 512}")
            self.sifreli(b)
            if h and h != "desteklenmiyor":
                m.not_al(f"{n}. bölüm okunamadı: {h}")
            elif h and b.fs in ("XFS", "Btrfs", "APFS"):
                m.not_al(f"{n}. bölüm {b.fs}: dosya listesi çıkarılamıyor, yalnızca ham tarama yapıldı. Kali'de bağla: sudo mount -o ro,loop,offset={b.bas} {self.yol} /mnt")
            if b.etiket:
                m.metin(b.etiket, m.sanal(self.yol), "Diskin etiketi (volume label)")
        if not self.b:
            with open(self.ham, "rb") as f:
                v = f.read(700_000_000)
            if not firmware.IMZA.search(v):
                m.not_al(f"{self.yol}: içinde bölüm veya dosya sistemi bulunamadı, sıradan dosya gibi incelendi.")
            m.sirada(v, self.yol, self.ham)
        self.devam()

    def devam(self):
        m = self.m
        self.hepsi = [d for b in self.b for d in b.dosyalar]
        m.durum(f"{self.ad}: {len(self.b)} bölüm, {len(self.hepsi)} dosya ve klasör")
        self.liste()
        self.ham_tara()
        self.izler()
        self.golgeler()
        self.dosyalar()
        self.kazi()
        for ad, bicim, h in self.acilan:
            Imaj(m, ad, bicim, h).incele()

    # ------------------------------------------------------------ gölge kopyalar
    def golgeler(self):
        """Windows'un geri yükleme için sakladığı eski hâller: bugün silinmiş veya değiştirilmiş dosyalar orada durur"""
        m, B = self.m, "GÖLGE KOPYALAR (diskin eski hâli)"
        for b in self.b:
            if b.fs != "NTFS":
                continue
            try:
                g = golge.Golge(self.ham, b.bas, b.boy)
            except (OSError, struct.error):
                continue
            n = len(g.depo)
            if n:
                self.ekle(B, f"{b.no}. bölümde {n} gölge kopya var: " + ", ".join(f"{k}) {zaman.yazi(d.tarih)} UTC" for k, d in enumerate(g.depo, 1)))
            canli = {d.yol.lower(): d for d in b.dosyalar if not d.silik}
            gorulen = set()
            for k in list(range(n))[:: -1][:12 if m.derin else 4]:
                if m.oran() > 0.6:
                    m.not_al("Süre yetmedi, gölge kopyaların bir kısmına bakılamadı." + ("" if m.derin else " deep daha uzun dener."))
                    break
                d = m.gecici.klasor()
                if not golge.yer_var_mi(d, min(b.boy, os.stat(self.ham).st_blocks * 512)):
                    m.not_al(f"Diskte yer olmadığı için gölge kopyalar açılamadı ({b.boy >> 30} GB gerekebilir). Elle bakmak için: sudo apt install -y libvshadow-utils; vshadowmount -o {b.bas} {self.yol} /mnt/golge")
                    break
                m.durum(f"{self.ad}: {k + 1}. gölge kopya açılıyor ({zaman.yazi(g.depo[k].tarih)} UTC)")
                h = os.path.join(d, "golge.raw")
                try:
                    if g.cikar(k, h, lambda: m.oran() < 0.65):
                        self.golge_bak(h, b, k + 1, g.depo[k], canli, gorulen, B)
                except (OSError, struct.error) as x:
                    m.not_al(f"{k + 1}. gölge kopya okunamadı ({type(x).__name__})")
                if os.path.exists(h):
                    os.unlink(h)
            g.kapat()

    def golge_bak(self, h, b, no, depo, canli, gorulen, B):
        m = self.m
        e = imaj.Bolum(0, b.boy, f"gölge kopya {no}", "NTFS")
        e.no = b.no
        imaj.listele(h, e, max(20, m.kalan() * 0.3))
        eski_ham, al = self.ham, []
        for d in e.dosyalar:
            if d.klasor or d.silik or self.sistem_dosyasi(d) and not d.yol.lower().endswith("$usnjrnl:$j") or d.yol.startswith("System Volume Information/"):
                continue
            c = canli.get(d.yol.lower())
            if c and c.no == d.no and c.boy == d.boy and abs(c.oz - d.oz) > 2 and not SISTEM.search(d.yol):
                self.r.supheli(f"Oluşturma tarihi sonradan değiştirilmiş (timestomp): {d.yol}, şimdi {zaman.yazi(zaman.unix(c.oz))}, {no}. gölge kopyada {zaman.yazi(zaman.unix(d.oz))} UTC")
            if d.yol.lower().endswith("$usnjrnl:$j"):
                al.append((99, "günlük", d))
            elif c is None:
                al.append((self.puan(d), "bugün diskte yok", d))
            elif (c.boy, c.dz) != (d.boy, d.dz):
                al.append((self.puan(d), "bugünkünden farklı", d))
        al = [x for x in al if x[0] >= 0 or len(al) < 300]
        al.sort(key=lambda x: (-x[0], x[2].yol))
        self.ham = h
        try:
            for p, ne, d in al[:1500 if m.derin else 250]:
                if m.oran() > 0.68:
                    break
                if p == 99:
                    izler.usn(self.oku(d), self.r, lambda a, s: m.t.cikti(f"golge{no}_{a}", s))
                    continue
                k = (d.yol.lower(), d.boy, d.dz)
                if k in gorulen:
                    continue
                gorulen.add(k)
                self.ekle(B, f"{no}. kopyada: {d.yol}   {d.boy} bayt, {ne}, oluşturma {zaman.yazi(zaman.unix(d.oz))} UTC")
                if d.boy < 300_000_000:
                    v = self.oku(d)
                    if v.strip(b"\0"):
                        m.diskten(v, d.yol, f"{d.yol} ({no}. gölge kopya, {zaman.yazi(depo.tarih)} UTC)", self.yol, True, "Gölge kopyadaki dosya")
        finally:
            self.ham = eski_ham

    def onar(self, d):
        """Önyükleme sektörü bozulmuş bölüm: kopya üzerinde yedeğini yerine yaz"""
        m, k = self.m, [x for b in self.b for x in b.ek if isinstance(x, tuple)]
        if not k:
            return
        if not self.ham.startswith(m.gecici.d):
            y = os.path.join(d, "onarilmis.raw")
            if shutil.disk_usage(d).free < self.boy * 0.5 or subprocess.run(["cp", "--sparse=always", self.ham, y]).returncode:
                return
            self.ham = y
        with open(self.ham, "r+b") as f:
            for bas, s in k:
                f.seek(bas)
                f.write(s)
        with open(self.ham, "rb") as f:
            self.b, _ = imaj.bolumler(f, self.boy)
        self.r.supheli("Bir bölümün önyükleme sektörü (boot sector) bozulmuş. Yedeğinden onarılıp okundu")

    def sifreli(self, b):
        y, n = self.yol, b.bas
        if b.fs == "BitLocker":
            self.r.supheli(f"{b.no}. bölüm BitLocker ile şifreli")
            self.bitlocker(b)
        elif b.fs == "LUKS":
            self.r.supheli(f"{b.no}. bölüm LUKS ile şifreli")
            self.m.not_al(f"{b.no}. bölüm LUKS ile şifreli. Parolayı bul, sonra: sudo losetup -f --show -o {n} {y}; sudo cryptsetup luksOpen /dev/loop0 acik; sudo mount -o ro /dev/mapper/acik /mnt   (loop0 yerine ekranda yazan adı yaz)")

    def bitlocker(self, b):
        m, ad = self.m, f"{b.no}. bölüm BitLocker ile şifreli"
        y = self.yol
        if self.bicim != "ham imaj" or not os.path.exists(y) or y.startswith(m.gecici.d):       # arşivin içinden çıkmıştı: öğrencinin açabileceği bir kopya bırak
            y = os.path.join(m.t.klasor, "cikan_dosyalar", "bitlocker_disk.img")
        try:
            k = bitlocker.Kilit(self.ham, b.bas, b.boy)
        except (ValueError, struct.error, OSError) as h:
            m.not_al(f"{ad}, {h} olduğu için açılamadı")
            return
        r, say = None, 0
        try:
            if k.acik_anahtar():
                r = "koruma askıya alınmış, anahtar diskte açık duruyor"
            else:
                kur = list(dict.fromkeys(x for s in m.yazilar() for x in bitlocker.KURTARMA.findall(s)))[:50]
                m.durum(f"{self.ad}: {ad}, parola deneniyor (her deneme yaklaşık 1 saniye)")
                p, say = k.dene(m.parola_adaylari()[:3000], kur, lambda: m.oran() < (0.5 if m.derin else 0.35))
                r = p and f"{'kurtarma anahtarı' if p in kur else 'parola'}: {p}"
            if r:
                m.r.ekle("BULUNAN PAROLALAR", f"BitLocker, {b.no}. bölüm. {r}")
                h = os.path.join(m.gecici.klasor(), "bitlocker_acik.img")
                m.durum(f"{self.ad}: BitLocker açıldı ({r}), bölüm çözülüyor")
                if shutil.disk_usage(os.path.dirname(h)).free < min(b.boy, os.stat(self.ham).st_blocks * 512) + (1 << 30):
                    m.not_al(f"{ad}. {r}. Diskte yer olmadığı için çözemedim ({b.boy >> 30} GB gerekebilir)")
                elif k.yaz(h, lambda: m.oran() < 0.8):
                    self.acilan.append((f"{self.ad} ▸ {b.no}. bölüm (BitLocker açıldı, {r})", "çözülmüş BitLocker bölümü", h))
                    return
        except (OSError, subprocess.SubprocessError) as h:
            m.not_al(f"{ad}, çözülürken hata: {type(h).__name__}")
        if y != self.yol and os.stat(self.ham).st_blocks * 512 < 3 << 30:
            os.makedirs(os.path.dirname(y), exist_ok=True)
            subprocess.run(["cp", "--sparse=always", self.ham, y], check=False)
        if r:
            return
        m.not_al(f"{ad}. {say} parola denedim, açılmadı. Parolayı veya 48 haneli kurtarma anahtarını bulursan parola.txt dosyasına yaz, imajla aynı klasöre koy, klasörü ver: gerisini ForensicsLens yapar. Parolayı kırmak için: bitlocker2john -i {y} > hash.txt; john --format=bitlocker --wordlist=/usr/share/wordlists/rockyou.txt hash.txt")

    # ------------------------------------------------------------
    def yer(self, d):
        return f"{d.yol}" + (" (silinmiş)" if d.silik else "") + (f", {d.bolum.no}. bölüm" if len([b for b in self.b if b.dosyalar]) > 1 else "")

    def liste(self):
        r, m = self.r, self.m
        c = ["durum;bölüm;yol;boy;değişiklik (UTC);erişim;kayıt değişikliği;oluşturma;numara (icat)"]
        for d in self.hepsi:
            c.append(f"{'SİLİNMİŞ' if d.silik else 'var'};{d.bolum.no};{d.yol}{'/' if d.klasor else ''};{d.boy};{';'.join(zaman.yazi(zaman.unix(x)) if x else '' for x in (d.dz, d.ez, d.cz, d.oz))};{d.no}")
        if len(c) > 1:
            self.yaz(f"{self.ad}_dosya_listesi.csv", "\n".join(c))
        kul = [d for d in self.hepsi if not d.klasor and (KULLANICI.search(d.yol) or len(self.hepsi) < 1500) and not SISTEM.search(d.yol) and not d.ad.startswith("$") and not self.sistem_dosyasi(d)]
        for d in sorted((d for d in kul if not d.silik), key=lambda d: (-self.puan(d), d.yol)):
            self.ekle("KULLANICI DOSYALARI", f"{d.yol}   {d.boy} bayt, son değişiklik {zaman.tr(zaman.unix(d.dz))}")
        for d in sorted((d for d in self.hepsi if d.silik and not d.klasor and not self.sistem_dosyasi(d)), key=lambda d: (bool(SISTEM.search(d.yol)), -self.puan(d), d.yol)):
            self.ekle("SİLİNEN DOSYALAR", f"{d.yol}   {d.boy} bayt, son değişiklik {zaman.tr(zaman.unix(d.dz))}" + ("   (yeri başka dosyaya verilmiş, içeriği değişmiş olabilir)" if d.yeniden else ""))
        for d in kul + [x for x in self.hepsi if x.silik and not x.klasor]:
            for t, ne in ((d.oz, "oluşturuldu"), (d.dz, "değişti"), (d.ez, "açıldı")):
                if t:
                    r.olay(zaman.unix(t), "Dosya", f"{ne}: {self.yer(d)}")
            if d.akis and d.akis not in ("Zone.Identifier", "SmartScreen", "$DSC", "encryptable"):
                r.supheli(f"Gizli veri akışı (ADS): {d.yol}   {d.boy} bayt")
            if CIFT.search(d.ad):
                r.supheli(f"Çift uzantılı dosya: {self.yer(d)}")
            if re.search("[\u202a-\u202e]", d.ad):
                r.supheli(f"Adı ters gösteren özel karakter (RTLO) içeren dosya: {d.yol!r}")
        adlar = [d.yol for d in kul if len(d.yol) < 300][:3000] + [d.yol for d in self.hepsi if d.silik][:2000]
        m.metin("\n".join(dict.fromkeys(adlar)), m.sanal(self.yol), "Diskteki dosya ve klasör adları", sozcuk=len(adlar) < 500)

    @staticmethod
    def sistem_dosyasi(d):
        """Dosya sisteminin kendi dosyaları"""
        return bool(re.match(r"\$(?:MFT|MFTMirr|LogFile|Volume|AttrDef|Bitmap|Boot|BadClus|Secure|UpCase|Extend|FAT[12]|MBR|OrphanFiles|Txf|Repair|ObjId|Quota|Reparse|RmMetadata|TxfLog|Tops|Deleted|CatalogFile|ExtentsFile|AllocationFile|AttributesFile|StartupFile|HFS\+)", d.yol)) or "(Volume Label Entry)" in d.yol or d.yol in ("lost+found", ".journal", ".journal_info_block", "", ".", "..")

    def puan(self, d):
        p, y = 0, d.yol
        if d.akis:
            return -5 if d.akis in ("Zone.Identifier", "SmartScreen") else 12
        if KULLANICI.search(y):
            p += 3
        if re.search(r"(?i)/(?:desktop|masaüstü|documents|belgeler|downloads|indirilenler|pictures|resimler|music|videos)/|^\$recycle\.bin/|^root/|^tmp/|^home/[^/]+/[^/.]", y):
            p += 3
        if SISTEM.search(y):
            p -= 6
        if ANAHTAR.search(d.ad):
            p += 4
        if d.silik:
            p += 0 if d.yeniden else 3
        if d.uzanti in ILGINC:
            p += 2
        if d.boy > 50_000_000:
            p -= 3
        if d.boy == 0 and not d.silik:
            p -= 20
        return p

    # ------------------------------------------------------------ ham tarama
    def ham_tara(self):
        m = self.m
        self.isabet, self.goruldu = 0, set()
        try:
            h, n = tarama.tara(self.ham, m.b, self.bulundu, lambda: m.oran() < 0.6)
        except OSError as e:
            m.not_al(f"Ham tarama yapılamadı: {e.strerror}")
            return
        for ad, x in zip(("MD5", "SHA1", "SHA256"), h):
            self.ekle("DELİL", f"        {ad:6} {'(açılmış diskin) ' if self.ham != self.yol else ''}: {x}")
        if n < self.boy:
            m.not_al(f"Ham tarama süre yetmediği için diskin %{n * 100 // self.boy}'inde durdu.")

    def bulundu(self, k, t, p, bas):
        m, s = self.m, tarama.cevre(t, p, k - bas)
        if len(s) < 6 or s in self.goruldu or self.isabet > 3000:
            return
        self.goruldu.add(s)
        self.isabet += 1
        duz = t in ("düz", "UTF-16")
        g = m.b.desen.search(s)
        if duz and not (g and m.b.guven(g.group(0).strip(), False) == "kesin"):
            return
        if g and g.group(0) in {x.encode() for x in m.t.flagler}:
            return
        yer = self.konum(k)
        m.t.metin(s, yer, () if duz else ("Diskin ham verisinden al",), asil=False)
        if g and duz:
            m.t.flag(g.group(0).decode("utf-8", "replace").strip(), "kesin", yer, ("UTF-16 yazı",) if t == "UTF-16" else ())

    def konum(self, k):
        """Bayt konumu → hangi dosyada?"""
        on = f"{self.yol}, bayt {k}"
        b = next((b for b in self.b if b.bas <= k < b.bas + b.boy), None)
        if b is None:
            return f"{on} (bölümlerin dışındaki alan)" if self.b else on
        if not b.dosyalar or self.isim > 40:
            return on
        self.isim += 1
        d = imaj.dosya_bul(self.ham, b, k)
        if d == "mft":
            with open(self.ham, "rb") as f:
                for bas in (k - (k - b.bas) % 1024, k - (k - b.bas) % 512):
                    f.seek(bas)
                    x = izler.mft_kayit(f.read(1024))
                    if x:
                        ad = next((d.yol + (" (silinmiş)" if d.silik else "") for d in b.dosyalar if d.no.split("-")[0] == str(x.no)), x.ad)
                        return f"{self.yol} ▸ {ad}"
            return on + " ($MFT)"
        if d:
            return f"{self.yol} ▸ {self.yer(d)}"
        return f"{on} (boş alan: silinmiş dosyadan kalan veri)"

    # ------------------------------------------------------------ iz dosyaları
    def izler(self):
        m = self.m
        c = []
        for d in self.hepsi:
            if d.klasor or d.boy == 0 and not d.silik:
                continue
            for k, n in IZ:
                if k.search(d.yol):
                    c.append((n + (2 if d.silik else 0), -d.dz if n == 3 else 0, d))
                    break
        c.sort(key=lambda x: x[:2])
        say = {}
        if c:
            m.durum(f"{self.ad}: {len(c)} iz dosyası okunuyor (kayıt defteri, geçmiş, log...)")
        yol = {d.yol.lower(): d for d in self.hepsi if not d.silik}
        for n, _, d in c:
            say[n] = say.get(n, 0) + 1
            if say[n] > (3000 if m.derin else 400) or m.oran() > 0.75:
                continue
            if d.boy > 1_000_000_000 and "$j" not in d.yol.lower():
                m.not_al(f"{d.yol} çok büyük ({d.boy >> 20} MB), okunmadı")
                continue
            v = self.oku(d)
            if len(v.strip(b"\0")) < 4:
                continue
            w = yol.get(d.yol.lower() + "-wal")
            m.iz(v, d.yol, self.yer(d), self.yol, wal=self.oku(w) if w and w.boy else b"")
            d.klasor = None                             # işlendi

    def oku(self, d, n=300_000_000):
        if d.yol.lower().endswith(":$j"):               # günlük: başı boş, sonu dolu
            try:
                p = subprocess.Popen(["icat", "-o", str(d.bolum.bas // 512), self.ham, d.no], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                son = b""
                while True:
                    x = p.stdout.read(16 << 20)
                    if not x:
                        break
                    if x.count(0) != len(x):
                        son = (son + x)[-80_000_000:]
                p.wait()
                return son
            except OSError:
                return b""
        return imaj.icerik(self.ham, d, 120, n)

    # ------------------------------------------------------------ dosyalar
    def dosyalar(self):
        m, r = self.m, self.r
        c = [d for d in self.hepsi if d.klasor is False and d.boy < 300_000_000 and (d.boy or d.silik) and not self.sistem_dosyasi(d)]
        kucuk = len(c) <= 2500 and sum(d.boy for d in c) < 600_000_000
        c = [d for d in c if kucuk and self.puan(d) > -3 or self.puan(d) >= 2 or d.akis == "Zone.Identifier"]
        c.sort(key=lambda d: (-self.puan(d), d.boy))
        sinir = 4000 if m.derin else 700
        if c:
            m.durum(f"{self.ad}: {min(len(c), sinir)} dosya inceleniyor")
        isaret = [d for d in c if d.akis == "Zone.Identifier"][:600]
        link = {}
        for d in isaret if len(isaret) < 600 else ():   # küçük ve değerli: önce indirme işaretleri
            if m.oran() > 0.5:
                break
            v = self.oku(d, 20_000)
            for u in re.findall(rb"(?:HostUrl|ReferrerUrl)=(\S+)", v):
                link.setdefault(u.decode("utf-8", "replace"), []).append(d.yol.rsplit(":", 1)[0])
        for u, y in link.items():
            m.metin(u, m.sanal(self.yol), f"{y[0]} dosyasının indirildiği adres (Zone.Identifier)")
        if len(isaret) >= 8:
            for u, y in link.items():                   # hepsi aynı yerden, biri başka yerden inmiş
                if len(y) == 1 and max(map(len, link.values())) >= 8 and len(link) < 12:
                    r.supheli(f"Diğerlerinden farklı yerden indirilmiş dosya: {y[0]}   link: {u}")
        for d in c[:sinir]:
            if m.oran() > 0.7:
                m.not_al(f"Süre yetmedi, diskteki {len(c)} ilginç dosyanın bir kısmına bakılamadı." + ("" if m.derin else " deep daha uzun dener."))
                break
            v = self.oku(d)
            if d.akis == "Zone.Identifier":
                u = re.search(rb"HostUrl=(\S+)", v)
                if u:
                    q = re.search(rb"ReferrerUrl=(\S+)", v)
                    r.ekle("İNDİRİLEN DOSYALAR", f"{d.yol.rsplit(':', 1)[0]}   link: {u.group(1).decode('utf-8', 'replace')}" + (f"   sayfa: {q.group(1).decode('utf-8', 'replace')}" if q else "") + "   (Windows'un indirme işareti)")
                continue
            if len(v.strip(b"\0")) < 1:
                continue
            m.diskten(v, d.yol, self.yer(d), self.yol, d.silik)
            self.supheli_mi(d, v)

    def supheli_mi(self, d, v):
        t, u, y = yapi.tur(v), d.uzanti, d.yol.replace("/", "\\")
        uy = {"exe": CALISAN | {"ocx", "cpl", "drv", "efi", "mui", "ax"}, "elf": {"", "so", "elf", "o", "bin", "ko"}, "zip": {"zip", "jar", "apk", "docx", "xlsx", "pptx", "docm", "xlsm", "odt", "xpi", "crx", "epub", "whl", "nupkg", "kmz", "ipa", "vsix"}, "7z": {"7z"}, "rar": {"rar"}, "png": {"png"}, "jpg": {"jpg", "jpeg", "jfif", "thm", "jpe"}, "pdf": {"pdf", "ai"}}
        if t in uy and u and u not in uy[t] and u in ILGINC and not re.search(r"(?i)cache|\.db$|\.dat$|\.bin$|\.bak$|\.old$", d.yol):
            self.r.supheli(f"Uzantısı yanıltıcı dosya: {self.yer(d)}, uzantısı .{u} ama gerçekte {t.upper()}")
        if t in ("exe", "elf") or u in CALISAN - {"js", "lnk", "dll"}:
            n = taklit("C:\\" + y) if t == "exe" else ""
            if n:
                self.r.supheli(f"{self.yer(d)}: {n}")
            if KULLANICI.search(d.yol) or n or d.silik:
                import hashlib
                h = [hashlib.new(a, v).hexdigest() for a in ("md5", "sha1", "sha256")]
                self.r.supheli(f"Kullanıcı klasöründe program: {self.yer(d)}   {len(v)} bayt\n        MD5    : {h[0]}\n        SHA1   : {h[1]}\n        SHA256 : {h[2]}")

    # ------------------------------------------------------------ boş alandan kazıma
    def kazi(self):
        m = self.m
        if m.oran() > 0.75:
            return
        d, say = m.gecici.klasor(), 0
        kaynak = []
        for b in self.b:
            if b.dosyalar and var("blkls"):
                y = os.path.join(d, f"bos{b.no}")
                try:
                    with open(y, "wb") as f:
                        subprocess.run(["blkls", "-o", str(b.bas // 512), self.ham], stdout=f, stderr=subprocess.DEVNULL, timeout=max(10, m.kalan() * 0.3))
                except (OSError, subprocess.SubprocessError):
                    pass
                kaynak.append((y, 0, os.path.getsize(y), f"{b.no}. bölümün boş alanı"))
            elif b.fs not in ("LUKS", "BitLocker"):
                kaynak.append((self.ham, b.bas, b.boy, f"{b.no}. bölüm"))
        if not self.b:
            kaynak.append((self.ham, 0, self.boy, "imaj"))
        else:                                           # bölümler arası
            k = 0
            for b in sorted(self.b, key=lambda b: b.bas):
                if b.bas - k > 4096:
                    kaynak.append((self.ham, k, b.bas - k, "bölümler arasındaki boşluk"))
                k = max(k, b.bas + b.boy)
            if self.boy - k > 4096:
                kaynak.append((self.ham, k, self.boy - k, "diskin sonundaki boşluk"))
        for y, bas, boy, ad in kaynak:
            say += self.kazi_bir(y, bas, min(boy, (8 << 30) if m.derin else (1 << 30)), ad)
            if y != self.ham:
                try:
                    os.remove(y)
                except OSError:
                    pass
        if say:
            m.durum(f"{self.ad}: boş alandan {say} dosya kurtarıldı")

    def kazi_bir(self, y, bas, boy, ad, hiza=512, tur=None, en_cok=400, kucuk=True, al=None):
        m, n, k = self.m, 0, 0
        PEN, BIND = 64 << 20, 24 << 20
        with open(y, "rb") as f:
            while k < boy and m.oran() < 0.85 and n < en_cok:
                f.seek(bas + k)
                v = f.read(min(PEN + BIND, boy - k))
                if not v:
                    break
                if v.count(0) != len(v):
                    for g in yapi.GOMULU.finditer(v[:PEN + 16]):
                        i = g.start()
                        if i % hiza or i >= PEN:
                            continue
                        t = yapi.tur(v[i:i + 70_000])
                        if not t or t in ("mp3",) or tur and t not in tur:
                            continue
                        x = v[i:i + BIND]
                        if not kucuk and t == "png" and min(int.from_bytes(x[16:20], "big"), int.from_bytes(x[20:24], "big")) < 100:
                            continue                        # simge
                        e = yapi.bitis(x, t)
                        if not kucuk and t in ("png", "jpg") and (not e or e < 6000):
                            continue
                        if t == "zip" or t in ("docx", "xlsx", "pptx"):
                            q = x.find(b"PK\5\6")
                            e = q + 22 + int.from_bytes(x[q + 20:q + 22], "little") if q >= 0 else None
                        if t == "pdf":
                            q = x.find(b"%%EOF")
                            while q >= 0 and 0 <= x.find(b"%%EOF", q + 5, q + 200_000) and b"%PDF" not in x[q:x.find(b"%%EOF", q + 5)]:
                                q = x.find(b"%%EOF", q + 5)
                            e = q + 6 if q >= 0 else None
                        if t == "sqlite":
                            e = (int.from_bytes(x[16:18], "big") or 1) * int.from_bytes(x[28:32], "big")
                        x = x[:e] if e and e > 64 else x[:2_000_000].rstrip(b"\0")
                        if len(x) < 64:
                            continue
                        if (al or m.kazinan)(x, self.yol, f"{ad}, bayt {bas + k + i}", t):
                            n += 1
                k += PEN
        return n


class Ad1Imaj(Imaj):
    """FTK Imager'ın AD1 dosyası: disk değil, seçilmiş dosyalar ve klasörler"""

    def incele(self):
        from . import ad1
        m = self.m
        self.ekle("DELİL", f"Dosya : {self.yol} (AD1, {format(sum(os.path.getsize(y) for y in ad1.parcalar(self.yol)), ',').replace(',', '.')} bayt)")
        m.durum(f"{self.yol}: FTK imajı (AD1), açılıyor")
        self.ham = os.path.join(m.gecici.klasor(), "ad1.raw")
        try:
            b, self.yerler, bilgi, notlar = ad1.ac(self.yol, self.ham, lambda: m.oran() < 0.5)
        except (imaj.ImajHatasi, OSError) as h:
            m.not_al(f"{self.yol}: {h}")
            return
        self.b, self.boy = [b], os.path.getsize(self.ham)
        for x in bilgi:
            self.ekle("DELİL", "        " + x)
        for x in notlar:
            m.not_al(f"{self.yol}: {x}")
        self.sirali = sorted((k, n, no) for no, (k, n) in self.yerler.items())
        self.ek = {d.no: d for d in b.dosyalar}
        self.devam()

    def ham_tara(self):
        m, self.isabet, self.goruldu = self.m, 0, set()
        tarama.tara(self.ham, m.b, self.bulundu, lambda: m.oran() < 0.6, hash_=False)

    def konum(self, k):
        d = next((self.ek[no] for b, n, no in self.sirali if b <= k < b + n), None)
        return f"{self.yol} ▸ {d.yol}" if d else f"{self.yol}, bayt {k}"

    def oku(self, d, n=300_000_000):
        k, uz = self.yerler.get(d.no, (0, 0))
        if d.yol.lower().endswith(":$j") and uz > 80_000_000:
            k, uz = k + uz - 80_000_000, 80_000_000
        with open(self.ham, "rb") as f:
            f.seek(k)
            return f.read(min(uz, n))

    def kazi(self):
        """Yalnızca FTK'nın eklediği boş alan (unallocated) parçalarından"""
        bos = [d for d in self.hepsi if re.search(r"(?i)unallocated|\[orphan\]", d.yol) and d.no in self.yerler]
        n = sum(self.kazi_bir(self.ham, *self.yerler[d.no], f"boş alan {d.ad}") for d in bos[:2000] if self.m.oran() < 0.8)
        if n:
            self.m.durum(f"{self.ad}: boş alandan {n} dosya kurtarıldı")
