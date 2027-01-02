"""ForensicsLens motoru: disk ve RAM imajından çıkanları diğer üç aracın motorlarıyla inceler."""
import os
import re
import shutil
import sqlite3
import struct
import time

from networklens import motor as nm
from stegolens import belge
from stegolens import motor as sm
from stegolens import yapi
from stegolens.araclar import ARACLAR, calistir, var

from . import adcrypt, disk, firmware, imaj, izler, kayit, ofis, olaylar, ram, tarama, tarayici, zaman
from .rapor import Rapor

ARACLAR.setdefault("fls", ("sleuthkit", "disk imajındaki dosyalar ve silinenler"))
ARACLAR.setdefault("qemu-img", ("qemu-utils", "VMDK, VDI, QCOW2, VHD açma"))
ARACLAR.setdefault("vol", ("pipx install volatility3", "RAM imajı"))
SONUC = "forensicslens_sonuc"


class Motor(nm.Motor):
    def __init__(self, *a):
        super().__init__(*a)
        self.r, self.imajlar, self.disk_say, self.gosterilen = Rapor(), [], 0, 0
        self.imaj_parolasi = ""
        self.r.parola = lambda p: self.t.sozcukler.__setitem__(p, 0)

    def oran(self):
        """Sürenin ne kadarı geçti (0-1)"""
        return (time.time() - self.bas) / self.sure

    def durum(self, s):
        self.gosterilen += 1
        if self.gosterilen <= 60:
            super().durum(s)

    # ------------------------------------------------------------ girdi
    def _oku(self, yol):
        try:
            if not os.path.isfile(yol) or os.path.getsize(yol) == 0:
                return
            t, b = imaj.tur(yol)
        except OSError as h:
            self.not_al(f"{yol} okunamadı: {h.strerror}")
            return
        kok, son = os.path.splitext(yol)
        if re.fullmatch(r"\.[EeLlSs](?:0[2-9]|[1-9]\d|[A-Za-z]{2})", son) and any(os.path.exists(kok + a) for a in (".E01", ".e01", ".L01", ".s01")) or re.fullmatch(r"\.\d{3}", son) and son not in (".000", ".001") and any(os.path.exists(kok + a) for a in (".000", ".001")):
            return                                      # parçalı imajın devamı
        if re.fullmatch(r"\.[aA][dD](?:[2-9]|[1-9]\d+)", son) and any(os.path.exists(kok + a) for a in (".ad1", ".AD1")):
            return
        if (t == "dosya" or t == "disk" and b == "ham imaj") and self.kaptan_cikar(yol):
            return
        if t == "dosya":
            super()._oku(yol)
        else:
            self.imajlar.append((yol, t, b))

    def kaptan_cikar(self, yol, der=0):
        """OVA, ZIP, 7z, tar, gz içinde disk veya RAM imajı varsa: belleğe almadan diske çıkar, imajları incelemeye ekle"""
        with open(yol, "rb") as f:
            b = f.read(600)
        tar = b[257:262] == b"ustar"
        if der > 2 or not (tar or b[:4] == b"PK\3\4" or b[:6] in (b"7z\xbc\xaf\x27\x1c", b"\xfd7zXZ\0") or b[:4] == b"Rar!" or b[:3] in (b"\x1f\x8b\x08", b"BZh")) or not var("7z"):
            return False
        o, _, _ = calistir(["7z", "l", "-slt", "-p" + (self.imaj_parolasi or "x"), yol], 60)
        o = o.decode("utf-8", "replace").split("----------", 1)[-1]
        c = [(x.group(1), int(x.group(2) or 0)) for x in re.finditer(r"Path = (.+?)\r?\n(?:(?!Path = )[^\n]*\n)*?Size = (\d*)", o)]
        tek = len(c) <= 1 and b[:3] in (b"\x1f\x8b\x08", b"BZh") or b[:6] == b"\xfd7zXZ\0" and len(c) <= 1
        gorunur = [(a, n) for a, n in c if n > 150 << 20 or re.search(r"(?i)\.(?:ova|e01|ex01|ad1|vmdk|vhdx?|vdi|qcow2?|dd|img|raw|iso|mem|vmem|lime|dmp|aff|001|tar|flash|nand)$", a)] or ([(os.path.basename(os.path.splitext(yol)[0]), os.path.getsize(yol) * 3)] if tek and re.search(r"(?i)\.(?:img|dd|raw|e01|mem|vmem|vmdk|qcow2?|iso|bin|tar)\.(?:gz|xz|bz2)$|\.tgz$", yol) else [])
        if not gorunur or len(c) > 2000:
            return False
        d, top = self.gecici.klasor(), sum(n for _, n in c)
        self.t.gercek_ad = {d: self.t.duz(yol), **self.t.gercek_ad}
        if shutil.disk_usage(d).free < top * 1.1 + (1 << 30):
            self.not_al(f"{yol}: içinde imaj var ama açmak için {top >> 30} GB boş yer gerekiyor. Yer aç veya arşivi başka diske kendin çıkar, çıkan klasörü ver")
            return False
        self.durum(f"{yol}: içindeki imaj çıkarılıyor ({', '.join(a for a, _ in gorunur[:3])})")
        for p in [self.imaj_parolasi, "x"] + (self.parolalar(300) if re.search(r"Encrypted = \+", o) else []):
            if p and calistir(["7z", "x", "-y", "-aou", "-p" + p, "-o" + d, yol], 3600)[2] == 0:
                break
        else:
            self.not_al(f"{yol}: arşiv açılamadı (parolalı olabilir). Parolayı parola.txt dosyasına yaz, arşivle aynı klasöre koy, klasörü ver")
            return False
        say = 0
        for kok, _, ds in os.walk(d):
            for a in sorted(ds):
                y = os.path.join(kok, a)
                if os.path.islink(y) or not os.path.isfile(y):
                    continue
                say += 1
                if not self.kaptan_cikar(y, der + 1):
                    self._oku(y)
        self.r.ekle("DELİL", f"Arşiv: {yol}, içinden {say} dosya çıktı: " + ", ".join(f"{a} ({n} bayt)" for a, n in c[:12]))
        return say > 0

    def _calis(self):
        for yol, t, b in self.imajlar:
            try:
                if adcrypt.sifreli_mi(yol):
                    yol, t, b = self.kilit_ac(yol)
                    if not yol:
                        continue
                ((disk.Ad1Imaj if b == "AD1" else disk.Imaj)(self, yol, b) if t == "disk" else ram.Ram(self, yol, b)).incele()
            except (MemoryError, KeyboardInterrupt):
                raise
            except Exception as h:
                self.not_al(f"{yol}: bir adım hata verdi ({type(h).__name__}: {str(h)[:100]})")
                if os.environ.get("STEGOLENS_HATA"):
                    raise
        super()._calis()
        self.son()

    def yazilar(self):
        return [v.decode("utf-8", "replace") for _, v in self.dosyalar if len(v) < 5_000_000 and b"\0" not in v[:4096]]

    def parola_adaylari(self):
        """Parola olabilecek kelimeler, en olasıdan başlayarak: söylenen parola, 'parola' sözünün yanındakiler, yanındaki yazı dosyaları, yaygın parolalar"""
        y, bol = self.yazilar(), r"[\s,;:=\"'()<>`*]+"
        once = [x for s in y for g in re.finditer(r"(?i)(?:passw(?:or)?d|passphrase|parola|[sş]ifre|\bpin\b)[^\n]{0,80}", s) for x in re.split(bol, g.group(0))[1:]]
        aday = [self.imaj_parolasi] + [z for x in reversed(once) for z in (x.rstrip(".!?"), x) if len(x.rstrip(".!?")) > 2] + [x for s in y for x in (*map(str.strip, s.splitlines()), *re.split(bol, s))]
        return list(dict.fromkeys(x for x in aday + self.parolalar(3000) + hazir_kelimeler() if x and len(x) < 100))

    def kilit_ac(self, yol):
        """FTK Imager'ın parolalı imajı: söylenen parola, yanındaki yazı dosyaları ve yaygın parolalar denenir"""
        try:
            k = adcrypt.Kilit(yol)
            if k.sertifika:
                self.not_al(f"{yol}: parolayla değil sertifikayla şifrelenmiş. FTK Imager'da sertifika dosyasını (.pfx, .p12, .pem) seçerek aç, 'Export Files' ile bir klasöre çıkar, klasörü tarat")
                return None, None, None
            self.durum(f"{yol}: parolalı FTK imajı, parola deneniyor")
            for p in self.parola_adaylari():
                if self.oran() > 0.4:
                    break
                a = k.dene(p)
                if a:
                    self.r.ekle("BULUNAN PAROLALAR", f"{yol} imajının parolası: {p}")
                    self.r.parola(p)
                    self.durum(f"{yol}: parola {p}, imaj çözülüyor")
                    y = k.coz(a, os.path.join(self.t.klasor, "cozulen_imaj"))
                    t, b = imaj.tur(y)
                    return (y, t, b) if t != "dosya" else (y, "disk", "ham imaj")
            self.not_al(f"{yol}: parolayla şifrelenmiş, parolası bulunamadı. Parolayı biliyorsan parola.txt dosyasına yaz, imajla aynı klasöre koy ve klasörü tarat")
        except (imaj.ImajHatasi, struct.error) as h:
            self.not_al(f"{yol}: {h}")
        return None, None, None

    # ------------------------------------------------------------ diskten çıkanlar
    def _is(self, v, yol, yer, kaynak, islem, oncelik=0):
        i = sm.Is(v, kaynak, (islem,), 1, os.path.basename(yol), oncelik)
        i.icyol = yol
        return i

    def diskten(self, v, yol, yer, kaynak, silik, on="Diskteki dosya"):
        """İlginç dosya: sonuç klasörüne konur ve incelenir"""
        i = self._is(v, yol, yer, kaynak, f"{on}: {yer}")
        if self.disk_say < 1500 and len(v) < 100_000_000:
            self.disk_say += 1
            i.yol = self.t.yaz(os.path.join("cikan_dosyalar", "silinen_dosyalar" if silik else "dosyalar", sm.guvenli(os.path.basename(yol.replace(":", "_")))), v)
        self.ekle(i)

    def sirada(self, v, yer, yol):
        """Disk sanılan ama olmayan dosya: olağan incelemeye bırak"""
        self.gorulen.discard((len(v), hash(v)))
        self.ekle(sm.Is(v, yer, (), 0, "", yol=yol))

    def kazinan(self, v, kaynak, yer, t):
        k = (len(v), hash(v))
        if k in self.gorulen or t in ("jpg", "png") and not _resim_mi(v):
            return False
        i = self._is(v, f"kurtarilan.{yapi.UZANTI.get(t, t)}", yer, kaynak, f"Boş alandan kurtarılan {t.upper()} dosyası ({yer})", 1)
        i.yol = self.t.yaz(os.path.join("cikan_dosyalar", "kurtarilan", f"kurtarilan.{yapi.UZANTI.get(t, t)}"), v)
        self.ekle(i)
        return True

    def iz(self, v, yol, yer, kaynak, wal=b""):
        """Bilinen iz dosyası: hemen okunur"""
        i = self._is(v, yol, yer, kaynak, f"Diskteki dosya: {yer}")
        i.wal = wal
        self.gorulen.add((len(v), hash(v)))
        try:
            if not self.tani(i):
                self.gorulen.discard((len(v), hash(v)))
                self.ekle(i)
        except (ValueError, struct.error, IndexError, sqlite3.Error, RecursionError, UnicodeError) as h:
            self.not_al(f"{yer}: okunamadı ({type(h).__name__})")
            if os.environ.get("STEGOLENS_HATA"):
                raise

    # ------------------------------------------------------------ türüne göre
    def incele(self, i):
        if self.tani(i):
            return
        v = i.v
        if i.derinlik < 4 and v[:4] in (b"KDMV", b"QFI\xfb") or v[:8] in (b"EVF\x09\x0d\x0a\xff\x00", b"vhdxfile", b"conectix") or v[64:68] == b"\x7f\x10\xda\xbe":
            y = self.gecici.yaz(v, os.path.splitext(i.ad or i.yer)[1] or ".img")
            t, b = imaj.tur(y)
            if t == "disk":
                disk.Imaj(self, y, b).incele()
                return
        if i.derinlik < 4 and len(v) >= 65536 and len(v) % 512 == 0 and (imaj.dosya_sistemi(v[:70_000]) or imaj.mbr(v[:512]) or v[512:520] == b"EFI PART") and yapi.tur(v) is None:
            disk.Imaj(self, i.kisa(), "içinden çıkan imaj", self.gecici.yaz(v, ".img")).incele()
            return
        if i.derinlik < 4 and yapi.tur(v) in (None, "elf") and firmware.bak(self, i):
            return
        super().incele(i)
        t = yapi.tur(v)
        if v[:4] == b"\x03\xd9\xa2\x9a":
            self.r.supheli(f"KeePass parola kasası: {i.kisa()}")
        if v[4:8] == b"Bud1":
            ad = [x for x in belge.ds_store(v) if x != "."]
            for x in ad[:300]:
                self.r.ekle("macOS KLASÖR KAYITLARI (.DS_Store)", f"{x}   ← {i.kisa()}")
        if t is None and len(v) >= 262_144 and len(v) % 512 == 0 and len(set(v[:4096])) > 240 and rastgele_mi(v):
            self.r.supheli(f"Baştan sona rastgele görünen dosya, VeraCrypt kasası olabilir: {i.kisa()} ({len(v)} bayt). Parolayı bul, VeraCrypt ile aç")
        if t == "ole" or i.ad.lower().endswith("vbaproject.bin"):
            self.makro(i)
        if t == "exe":
            for m in dict.fromkeys(re.findall(rb"[A-Za-z]:\\[\x20-\x7e]{3,200}\.pdb", v)):
                self.r.ekle("ŞÜPHELİ BULGULAR", f"Programın derlendiği yol (PDB): {m.decode()}   ({i.kisa()})")

    def makro(self, i):
        for ad, k in ofis.makrolar(i.v):
            y = self.t.cikti(f"makro_{i.guvenli()}_{ad}.vba", k)
            self.metin(k, i, f"Office makrosunu oku ({ad})")
            self.r.supheli(f"Office makrosu: {i.kisa()}, modül {ad}   → {y}")
            if re.search(r"(?i)\b(?:auto_?open|document_open|workbook_open|autoexec)\b", k):
                self.r.supheli(f"Makro belge açılınca kendiliğinden çalışıyor: {i.kisa()}")
            self.r.komut_bak(k, f"makro {i.kisa()}")

    def yazi(self, v, i, *islem):
        """Uzun yazıyı FlagLens'e bütünüyle vermek yavaştır: büyükse yalnızca flag başlangıçlarının çevresini verir."""
        if isinstance(v, str):
            v = v.encode("utf-8", "replace")
        if len(v) <= 250_000:
            self.metin(v, i, *islem, sozcuk=len(v) < 60_000)
            return
        c = []
        for k, t in tarama.igneler(self.b):
            n, s = v.find(k), 0
            while n >= 0 and s < 50:
                c.append(v[max(0, n - 200):n + 600])
                n, s = v.find(k, n + 600), s + 1
        if c:
            self.metin(b"\n".join(c), i, *islem, sozcuk=False)

    def tani(self, i):
        """Adli iz dosyasıysa işler ve True döndürür."""
        v, r = i.v, self.r
        yol = getattr(i, "icyol", "") or i.ad or i.yer
        p, ad = "/" + yol.replace("\\", "/").lower(), os.path.basename(yol.replace("\\", "/"))
        a = ad.lower()
        m = re.search(r"(?i)/(?:users|documents and settings|home)/([^/]+)/", "/" + yol.replace("\\", "/"))
        kim = m.group(1) if m else "root" if p.startswith("/root/") else "?"
        kisa = i.kisa()
        if v[:4] == b"regf":
            self.durum(f"{ad}: kayıt defteri (registry)")
            try:
                k, t = kayit.incele(v, r, kim, ad)
            except ValueError:
                self.not_al(f"{kisa}: kayıt defteri günlüğü veya bozuk dosya, yalnızca içindeki yazılara bakıldı.")
                self.yazi(v, i, "Kayıt defteri dosyasının ham verisi")
                return True
            y = kayit.yazilar(k)
            self.t.cikti(f"registry_{t}_{kim if kim != '?' else ''}.txt", "\n".join(y))
            n = sum(map(len, y))
            if n > 80_000:                              # Windows'un kendi binlerce kaydını şifre çözücüye verme
                self.yazi("\n".join(y).ljust(250_001), i, f"Kayıt defterini oku ({t})")
                y = [x for x in y if not re.match(r"(?i)(?:software\\)?(?:wow6432node\\)?(?:microsoft|classes|policies|wow6432node|google|mozilla|intel|vmware|adobe)\b|controlset|clsid|local settings|hardware|driverdatabase|setup|root\\|control panel|console|appevents|keyboard layout|\.\w+\\", x)][:1500]
            if y:
                self.yazi("\n".join(y)[:120_000], i, f"Kayıt defterini oku ({t})")
            if t in ("SAM", "SYSTEM", "SECURITY"):
                self.kovanlar = {**getattr(self, "kovanlar", {}), t: v}
            return True
        if v[:8] == b"ElfFile\0" or v[:8] == b"ElfChnk\0":
            self.durum(f"{ad}: Windows olay kaydı")
            y = olaylar.incele(v, r, ad, lambda x, s: self.t.cikti(x, s))
            self.yazi("\n".join(y), i, "Windows olay kaydını oku")
            uzun = [s for s in y if len(s) < 200_000 and re.search(r"[A-Za-z0-9+/=]{160,}|(?:(?:0x)?[0-9A-Fa-f]{2}[, ]){40,}", s)][:30]
            if uzun:                                    # gizlenmiş betikler: binlerce satırın arasında kaybolmasın, ayrıca çözülsün
                once, self.t.yeni = self.t.yeni, []
                for s in uzun:
                    self.metin(s, i, "Windows olay kaydını oku", "Olaydaki gizlenmiş betik")
                self.t.tara(30)
                self.t.yeni = once + self.t.yeni
            return True
        if v[:16] == b"SQLite format 3\0":
            return self.sqlite(i, v, yol, kim)
        if v[4:8] == b"SCCA" or v[:4] == b"MAM\x04":
            x = izler.prefetch(v)
            if x:
                yol_ = next((y for y in x[3] if y.upper().endswith("\\" + x[0].upper()[:28]) or x[0].upper() in y.upper().rsplit("\\", 1)[-1]), x[0])
                yol_ = re.sub(r"(?i)^\\(?:device\\harddiskvolume\d+|volume\{[^}]+\})", "", yol_)
                for z in x[2] or [None]:
                    r.program(yol_, z, "Prefetch", x[1])
                self.t.cikti(f"prefetch_{x[0]}.txt", f"{x[0]}   {x[1]} kez\n" + "\n".join(zaman.tr(z) for z in x[2]) + "\n\nKullandığı dosyalar:\n" + "\n".join(x[3]))
                self.metin("\n".join(y for y in x[3] if disk.KULLANICI.search(re.sub(r"^\\[^\\]+(?:\\harddiskvolume\d+)?\\", "", y, flags=re.I).replace("\\", "/"))), i, "Prefetch'i oku", sozcuk=False)
                return True
        if v[:20] == izler.LNK:
            self.metin(izler.lnk_rapor(v, r, kim, ad), i, "Kısayolu (LNK) oku")
            return True
        if a.endswith((".automaticdestinations-ms", ".customdestinations-ms")):
            q = ofis.akislar(v)
            self.metin(izler.jumplist(b"\n".join(q.values()) if q else v, r, kim, ad), i, "Atlama listesini oku")
            return True
        if a.startswith("$i") and izler.cop(v):
            y, n, z = izler.cop(v)
            r.ekle("SİLİNEN DOSYALAR", f"Çöp kutusunda: {y}   {n} bayt, silinme {zaman.tr(z)}   (içeriği: {ad.replace('$I', '$R', 1)})", z, "Çöp kutusu")
            return True
        if v[:4] == b"FILE" and v[4:6] in (b"\x30\0", b"\x2a\0") and len(v) >= 16384 and v[1024:1028] == b"FILE":
            self.durum(f"{ad}: NTFS dosya tablosu ($MFT)")
            y, n = izler.mft_rapor(v, r, lambda x, s: self.t.cikti(x, s))
            r.ekle("DELİL", f"$MFT: {n} dosya ve klasör kaydı, liste: arac_ciktilari/mft_dosya_listesi.csv")
            for x, d in sorted(y, key=lambda q: (bool(disk.SISTEM.search(q[0])), not disk.KULLANICI.search(q[0]) or "/AppData/" in q[0], len(q[1])))[:1500]:
                if yapi.tur(d):
                    self.dosya(d, i, f"$MFT kaydının içindeki küçük dosya: {x}", ad=x)
                else:
                    self.metin(d, i, f"$MFT kaydının içindeki küçük dosya: {x}", sozcuk=len(d) < 400 and not disk.SISTEM.search(x))
            self.yazi("\n".join(s.split(";")[1] for s in open(self.t.yol("arac_ciktilari", "mft_dosya_listesi.csv"), encoding="utf-8", errors="replace").read().split("\n")[1:] if ";" in s), i, "$MFT'deki dosya adları")
            return True
        if p.endswith(("usnjrnl:$j", "usnjrnl.raw", "/$j")) or a in ("$usnjrnl", "$j"):
            izler.usn(v, r, lambda x, s: self.t.cikti(x, s))
            return True
        if re.match(r"(?:wtmp|btmp|utmp)", a) and len(v) % 384 == 0:
            izler.utmp(v, r, a)
            return True
        if a == "webcachev01.dat" or a == "index.dat":
            tarayici.webcache(v, r, kim)
            return True
        if a.endswith((".pst", ".ost")) and v[:4] == b"!BDN":
            return self.pst(i, v)
        if re.search(rb"BITLOCKER|BitLocker", v[:20_000]) or b"B\0i\0t\0L\0o\0c\0k\0e\0r" in v[:20_000]:
            self.kurtarma(v, kisa)
        if b"\0" in v[:2000] and v[:2] not in (b"\xff\xfe", b"\xfe\xff"):
            return False
        # ---- yazı dosyaları
        y = v[:20_000_000].decode("utf-16" if v[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        if a in ("consolehost_history.txt", ".bash_history", ".zsh_history", ".sh_history", ".ash_history", "fish_history", "bash_history", ".history", ".mysql_history", ".psql_history", ".python_history", ".sqlite_history", ".node_repl_history") or re.fullmatch(r"\.?\w*(?:bash|zsh|powershell|psreadline)\w*_history\w*(?:\.txt)?", a):
            izler.komut_gecmisi(y, r, kim, ad)
        elif izler.linux(yol, y, r):
            pass
        elif a == "bookmarks" and '"roots"' in y:
            tarayici.yerimi(y, r, kim)
        elif a == "logins.json":
            tarayici.firefox_logins(y, r, kim)
        elif "/system32/tasks/" in p or "<Task " in y[:2000] and "schemas.microsoft.com/windows" in y[:2000]:
            for c, g in re.findall(r"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", y, re.S):
                r.ekle("AÇILIŞTA ÇALIŞANLAR (kalıcılık)", f"Zamanlanmış görev {ad}: {c} {g}")
                r.komut_bak(f"{c} {g}", f"zamanlanmış görev {ad}")
                if kayit.supheli_yol(f"{c} {g}"):
                    r.supheli(f"Şüpheli zamanlanmış görev {ad}: {c} {g}")
        elif p.endswith("/drivers/etc/hosts"):
            for s in y.split("\n"):
                if s.strip() and not s.strip().startswith("#") and "localhost" not in s:
                    r.supheli(f"hosts dosyasına eklenmiş satır: {s.strip()}")
        elif re.search(r"unattend\.xml$|sitemanager\.xml$|recentservers\.xml$", a):
            import base64
            for u, x in re.findall(r"<User>(.*?)</User>.*?<Pass[^>]*>(.*?)</Pass>", y, re.S):
                try:
                    x = base64.b64decode(x).decode()
                except ValueError:
                    pass
                r.ekle("BULUNAN PAROLALAR", f"{ad}: {u} : {x}")
            for x in re.findall(r"<Password>\s*<Value>(.*?)</Value>", y, re.S):
                r.ekle("BULUNAN PAROLALAR", f"{ad}: {x}")
        elif a in ("wp-config.php", ".env", "credentials", ".netrc", ".pgpass"):
            for s in re.findall(r"(?im)^.*(?:DB_PASSWORD|DB_USER|PASSWORD|SECRET|_KEY|password)\b.*$", y)[:20]:
                r.ekle("BULUNAN PAROLALAR", f"{yol}: {s.strip()[:300]}")
        elif re.search(r"\.(?:eml|mbox)$", a) or re.search(r"/(?:inbox|sent|drafts|trash)$|^/var/mail/", p) or re.match(r"(?:From \S+@|Return-Path:|Received: |Delivered-To:|MIME-Version:)", y):
            self.posta(i, v)
        else:
            return False
        self.t.metin(v, i.yer, i.zincir, asil=True, dosya=i.yol, sozcuk=len(v) < 100_000)
        return True

    def kurtarma(self, v, yer):
        y = v[:200_000].decode("utf-16" if v[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        for k in re.findall(r"\b\d{6}(?:-\d{6}){7}\b", y):
            if all(int(x) % 11 == 0 for x in k.split("-")):
                self.r.ekle("BULUNAN PAROLALAR", f"BitLocker kurtarma anahtarı: {k}   ({yer})")

    def sqlite(self, i, v, yol, kim):
        y = self.gecici.yaz(v, ".db")
        w = getattr(i, "wal", b"")
        if w:
            with open(y + "-wal", "wb") as f:
                f.write(w)
        elif i.yer and os.path.isfile(i.yer + "-wal") and not i.zincir:
            with open(i.yer + "-wal", "rb") as f, open(y + "-wal", "wb") as g:
                g.write(f.read())
        try:
            d = tarayici.Db(y)
        except sqlite3.Error as h:
            self.not_al(f"{i.kisa()}: veritabanı bozuk ({h}). Yalnızca içindeki yazılara bakıldı.")
            return False
        self.durum(f"{os.path.basename(yol)}: veritabanı (SQLite)")
        ne = tarayici.tani(d, self.r, kim, yol)
        m, ek = tarayici.dokum(d)
        ad = sm.guvenli((kim + "_" if kim != "?" else "") + os.path.basename(yol))
        self.t.cikti(f"veritabani_{ad}.txt", m)
        self.yazi(m, i, "Veritabanının tablolarını oku")
        for x, b in ek[:300]:
            if yapi.tur(b):
                self.dosya(b, i, f"Veritabanındaki dosya ({x})", ad=x)
            elif not ne:
                self.metin(b, i, f"Veritabanındaki ikili alan ({x})", sozcuk=False)
        s = [x for x in tarayici.silinmis(v + w, m) if not any(re.search(rf"(?:table|index|trigger|view)\w*{re.escape(t)}", x) for t in d.tablo) and "sqlite_autoindex" not in x]
        if s:
            self.t.cikti(f"veritabani_{ad}_silinmis_olabilir.txt", "\n".join(s))
            self.yazi("\n".join(s), i, "Veritabanındaki silinmiş kayıtları oku")
            u = [x for x in s if re.search(r"https?://[^\s/]+/?\S*", x)]
            for x in u[:60] if ne and "geçmiş" in ne else ():
                x = re.search(r"https?://[\x21-\x7e]+", x).group(0)
                self.r.ekle("ZİYARET EDİLEN SAYFALAR", f"SİLİNMİŞ kayıt olabilir: {x[:400]}   ({ne}, {kim})")
                q = tarayici.arama(x)
                if q:
                    self.r.ekle("İNTERNET ARAMALARI", f"{q}   (silinmiş kayıt, {ne}, {kim})")
        d.c.close()
        return True

    def posta(self, i, v):
        import email
        import email.policy
        import mailbox
        import email.header
        if re.match(rb"From \S+", v) and b"\nFrom " in v[10:] or v[:5] == b"From ":
            y = self.gecici.yaz(v, ".mbox")
            ms = [bytes(x) for _, x in zip(range(2000), mailbox.mbox(y))]
        else:
            ms = [v]
        for b in ms:
            e = email.message_from_bytes(b, policy=email.policy.default)
            al = lambda a: str(e.get(a, "") or "").replace("\n", " ")
            if not e.get("From") and not e.get("Subject") and not e.get("To"):
                self.metin(b[:20_000], i, "Posta kutusundaki kayıt")
                continue
            try:
                z = email.utils.parsedate_to_datetime(al("Date")).astimezone(zaman.dt.timezone.utc).replace(tzinfo=None)
            except (ValueError, TypeError, IndexError):
                z = None
            self.r.ekle("E-POSTALAR", f"Konu: {al('Subject')}\n    Gönderen: {al('From')}   Alan: {al('To')}   {zaman.tr(z) if z else al('Date')}" + (f"\n    Asıl gönderen IP: {al('X-Originating-IP')}" if al("X-Originating-IP") else "") + "".join(f"\n    Yol: {str(x)[:200]}" for x in (e.get_all("Received") or [])[:6]).replace("\r", ""), z, "E-posta")
            for x in e.walk():
                if x.is_multipart():
                    continue
                d = x.get_payload(decode=True) or b""
                ad = x.get_filename()
                if ad or yapi.tur(d):
                    self.r.ekle("E-POSTALAR", f"    Ek: {ad or 'adsız'} ({len(d)} bayt), konu: {al('Subject')}")
                    self.dosya(d, i, f"E-postanın eki: {ad or 'adsız'}", ad=ad or "ek", goster=60)
                elif x.get_content_maintype() == "text":
                    self.metin(re.sub(rb"<[^>]+>", b" ", d) if x.get_content_subtype() == "html" else d, i, "E-postanın metni")

    def pst(self, i, v):
        if not var("readpst"):
            self.not_al(f"{i.kisa()}: Outlook posta dosyası. Açmak için: sudo apt install -y pst-utils; sonra ForensicsLens'i yeniden çalıştır.")
            return True
        d = self.gecici.klasor()
        y = self.gecici.yaz(v, ".pst")
        calistir(["readpst", "-D", "-r", "-e", "-q", "-o", d, y], 120)
        for kok, _, ds in os.walk(d):
            for a in sorted(ds)[:2000]:
                with open(os.path.join(kok, a), "rb") as f:
                    self.posta(i, f.read())
        return True

    # ------------------------------------------------------------ son işler
    def son(self):
        r = self.r
        for ad, b, _ in self.an.gunluk:                 # NetworkLens'in log okuyucusu
            for bolum, s in b:
                for x in [f"[{ad.split(' ▸ ')[-1]}]"] + s:
                    r.b.setdefault(f"LOG: {bolum}", {}).setdefault(x, 1)
            for x in _:
                r.supheli(f"{x}   ({os.path.basename(ad)})")
        self.an.gunluk = []
        if r.acilan:
            self.t.metin("\n".join(r.acilan), "gizlenmiş PowerShell komutları", ("Base64 → UTF-16 çöz",))
        self.parola_hash()
        if self.t.yeni and self.vakit():
            for v, yer, z in self.t.tara(max(10, min(self.kalan(), 60))):
                self.dosya(v, sm.Is(b"", yer, z[:-1], len(z) - 1), z[-1])
        if getattr(self, "antivirus", ""):              # virüs tanımlarındaki "password: %s" gibi satırlar ipucu değildir
            for s in list(self.t.ipuclari):
                if s.strip() in self.antivirus:
                    del self.t.ipuclari[s]

    def parola_hash(self):
        """SAM + SYSTEM: Windows parola hash'leri; shadow: Linux. Kelimelerle dener."""
        k = getattr(self, "kovanlar", {})
        kom = next((x for x in ("impacket-secretsdump", "secretsdump.py") if var(x)), None)
        if "SAM" in k and "SYSTEM" in k:
            if kom:
                a, b = self.gecici.yaz(k["SAM"], ".sam"), self.gecici.yaz(k["SYSTEM"], ".sys")
                o = calistir([kom, "-sam", a, "-system", b, "LOCAL"], 60)[0].decode("utf-8", "replace")
                for u, rid, lm, nt in re.findall(r"^([^:\n]+):(\d+):([0-9a-f]{32}):([0-9a-f]{32}):::", o, re.M):
                    self.r.ekle("PAROLA HASH'LERİ", f"{u}: NTLM {nt}" + ("   (parola boş)" if nt == "31d6cfe0d16ae931b73c59d7e0c089c0" else ""))
                    self.ntlm = {**getattr(self, "ntlm", {}), u: nt}
            else:
                self.not_al("Windows parola hash'leri için: sudo apt install -y python3-impacket; sonra yeniden çalıştır.")
        ntlm = {u: h for u, h in getattr(self, "ntlm", {}).items() if h != "31d6cfe0d16ae931b73c59d7e0c089c0"}
        if ntlm:
            self.john("NT", "\n".join(f"{u}:{h}" for u, h in ntlm.items()), ntlm)
        s = [x for x in self.r.b.get("PAROLA HASH'LERİ", {}) if re.match(r"[^:\s]+:\$", x)]
        if s:
            self.john(None, "\n".join(s), {x.split(":")[0]: x.split(":", 1)[1] for x in s})

    def john(self, tur, metin, ne):
        from flaglens import kabuk
        from stegolens.araclar import rockyou
        for a, p in kabuk.kir({a: h.split(":")[0] for a, h in ne.items()}, self.parolalar(3000) + [k for k in hazir_kelimeler() if len(k) > 3], 20).items():      # john gerekmeden, kısa liste
            self.r.ekle("BULUNAN PAROLALAR", f"{a} kullanıcısının giriş parolası: {p}   (hash kırıldı)")
            self.t.sozcukler[p] = 0
            self.metin(p, self.sanal(a + " parolası"), "Parola hash'ini kır")
            ne = {x: y for x, y in ne.items() if x != a}
        if not ne:
            return
        if not var("john"):
            self.not_al("Parola hash'lerini kırmak için: CrackStation (NTLM) veya john hash.txt --wordlist=/usr/share/wordlists/rockyou.txt")
            return
        y, w = self.gecici.yaz(metin.encode() + b"\n", ".hash"), self.gecici.yaz("\n".join(dict.fromkeys(self.parolalar(3000) + [k for k in hazir_kelimeler() if len(k) > 3])).encode(), ".txt")
        for liste, sure in ((w, 30), (rockyou(self.gecici), 60 if not self.derin else 600)):
            if not liste:
                continue
            ort = dict(os.environ, HOME=self.gecici.d, JOHN=self.gecici.d)
            os.makedirs(os.path.join(self.gecici.d, ".john"), exist_ok=True)
            fm = [f"--format={tur}"] if tur else []
            calistir(["john", *fm, f"--wordlist={liste}", y], sure, env=ort, cwd=self.gecici.d)
            o = calistir(["john", "--show", *fm, y], 20, env=ort, cwd=self.gecici.d)[0].decode("utf-8", "replace")
            for s in o.split("\n"):
                p = s.split(":")
                if len(p) >= 2 and p[0] in ne and p[1]:
                    self.r.ekle("BULUNAN PAROLALAR", f"{p[0]} kullanıcısının giriş parolası: {p[1]}   (hash kırıldı)")
                    self.t.sozcukler[p[1]] = 0
                    self.metin(p[1], self.sanal(p[0] + " parolası"), "Parola hash'ini kır")


def rastgele_mi(v):
    import numpy as np
    n = np.bincount(np.frombuffer(v[:4_000_000], np.uint8), minlength=256)
    b = n.sum() / 256
    return float(((n - b) ** 2 / b).sum()) < 400          # ki-kare: rastgele veride 255 dolayında


def hazir_kelimeler():
    import pkgutil
    y = (pkgutil.get_data("flaglens", "kelimeler.txt") or b"").decode("utf-8", "replace")
    return [k for s in y.split("\n") if not s.startswith("#") for k in s.split()]


def _resim_mi(v):
    from stegolens import resim
    try:
        g = resim.ac(v)
        return g is not None
    except Exception:
        return False
