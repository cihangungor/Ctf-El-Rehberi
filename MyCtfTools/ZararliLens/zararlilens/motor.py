"""ZararliLens motoru: zararlıyı çalıştırmadan inceler, şifrelediği dosyaları geri açar."""
import calendar
import hashlib
import io
import os
import re
import struct
import time
import zipfile

from reverselens import ikili, pykod, python_
from reverselens import motor as rm
from stegolens import yapi
from stegolens.motor import Is

from . import belge, kripto, netortam, pyortam, tur
from .zrapor import ZRapor

try:
    from . import api, cppakis
except ImportError:                                 # python3-unicorn yoksa makine kodu yürütülemez, gerisi çalışır
    api = cppakis = None

SONUC = "zararlilens_sonuc"
PROGRAM = re.compile(r"(?i)\.(?:exe|dll|scr|com|elf|bin|so|py|pyc|pyw|ps1|bat|cmd|vbs|vbe|js|jse|hta|wsf|sh|jar|class|lnk|doc[mx]?|xls[mxb]?|ppt[mx]?|rtf|pdf|sys|msi|php|c|cpp|cs|asm|go|java|rb|pl)$")
KABUK = re.compile(rb"\xfc\xe8.\0\0\0\x60|\xfc\x48\x83\xe4\xf0\xe8|\xfc\x48\x81\xe4\xf0\xff\xff\xff|\xd9\x74\x24\xf4.\x2b\xc9|\x64\xa1\x30\0\0\0|\x65\x48\x8b[\x04\x0c\x14\x34]\x25\x60\0\0\0|\x65\x48\x8b\x52\x60")


class Motor(rm.Motor):
    def __init__(self, *a):
        super().__init__(*a)
        self.zr = ZRapor()
        self.programlar, self.sifreli, self.ekler = [], [], []
        self.toplanan, self.toplam, self.api, self.veriler = {}, 0, {}, {}
        self.zaman, self.acilan, self.kok = {}, [], ""
        self.kilit_not = []
        self.exeler = []                                # başlıkları: derlenme tarihi için
        for k in ("infected", "malware", "virus", "zararli"):       # zararlı örnekleri çoğu zaman bu parolayla ZIP'lenir
            self.t.sozcukler.setdefault(k, 0)

    # ------------------------------------------------------------ dosyaları ayır
    def sifreli_ekle(self, yol):
        """Komutta açıkça verilen şifrelenmiş dosya"""
        with open(yol, "rb") as f:
            v = f.read()
        i = Is(v, os.path.basename(yol), ad=os.path.basename(yol))
        i.zaman = int(os.path.getmtime(yol))
        self.sifreli.append(i)

    def ekle(self, i):
        """Şifrelenmiş dosyaları ayır, gerisi incelensin"""
        ad = i.ad or os.path.basename(i.yer)
        if i.derinlik <= 2 and self.sifreli_mi(i.v, ad):
            i.zaman = self.zaman.get((ad, len(i.v)), 0) or (int(os.path.getmtime(i.yol or i.yer)) if os.path.exists(i.yer) else 0)
            if all(x.v != i.v for x in self.sifreli):
                self.sifreli.append(i)
        if i.derinlik <= 2 and i.v[:4] == b"PK\x03\x04":
            self._zip_zamani(i.v)
        if i.derinlik <= 2 and len(i.v) < 50_000_000:
            self.ekler.append((ad, i.v))
        super().ekle(i)

    def _zip_zamani(self, v):
        try:
            with zipfile.ZipFile(io.BytesIO(v)) as z:
                for u in z.infolist():
                    t = calendar.timegm(u.date_time + (0, 0, 0))
                    e, k = u.extra, 0
                    while k + 4 <= len(e):
                        no, n = struct.unpack("<HH", e[k:k + 4])
                        if no == 0x5455 and n >= 5 and e[k + 4] & 1:
                            t = struct.unpack("<I", e[k + 5:k + 9])[0]
                        elif no == 0x000A and n >= 16:
                            t = struct.unpack("<Q", e[k + 12:k + 20])[0] // 10 ** 7 - 11644473600
                        k += 4 + n
                    self.zaman[os.path.basename(u.filename), u.file_size] = t
        except (zipfile.BadZipFile, ValueError, struct.error, OSError):
            pass

    def sifreli_mi(self, v, ad):
        """Türü tanınmayan, uzantısı yabancı veya içi uzantısına uymayan dosya"""
        if len(v) < 8 or len(v) > 200 << 20:
            return False
        from .kurtar import BILINEN, asil_ad
        t = yapi.tur(v)
        asil, uz, son = asil_ad(ad)
        if v[:2] == b"MZ" or v[:4] in (b"\x7fELF", b"PK\x03\x04", b"\xd4\xc3\xb2\xa1", b"\x0a\x0d\x0d\x0a", b"\xa1\xb2\xc3\xd4", b"\xca\xfe\xba\xbe", b"dex\n") or v[:20] == b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F" or python_.pyc_mi(v):
            return False
        if son and (tur.UZANTI.match(son) or uz) and not (t and t == uz):
            return not (son.lstrip(".").lower() in BILINEN) and (not PROGRAM.search(ad) or t is None and not kripto.metin_mi(v))
        if v[:8] == b"Salted__" or v[:2] in (b"\x8c\x0d", b"\x8c\x0c") or v[:27] == b"-----BEGIN PGP MESSAGE-----":
            return True
        x = ad.rsplit(".", 1)[-1].lower() if "." in ad else ""
        if x in kripto.SAGLAM and x not in kripto.METIN and not t and kripto.basi_iyi(v[:64], x) == 0:
            return True
        if x in kripto.METIN and re.fullmatch(rb"\s*(?:gAAAAA[\w-]{60,}={0,2}|U2FsdGVkX1[A-Za-z0-9+/\s]+={0,2}|(?:[0-9a-fA-F]{2}){24,}|[A-Za-z0-9+/]{48,}={0,2})\s*", v):
            return True
        if x in kripto.METIN and not kripto.metin_mi(v) and x not in ("py", "js", "php", "c", "cpp", "sh", "bat", "ps1"):
            return True
        return False

    # ------------------------------------------------------------ yazıları topla
    def metin(self, v, i, *islem, dosya="", sozcuk=True):
        if isinstance(v, str):
            v = v.encode("utf-8", "replace")
        self._topla(v, i, islem)
        return super().metin(v, i, *islem, dosya=dosya, sozcuk=sozcuk)

    def _topla(self, v, i, islem):
        if 4 <= len(v) <= 3_000_000 and self.toplam < 40_000_000 and v not in self.toplanan:
            self.toplanan[v] = (i.kisa(), " → ".join(islem))
            self.toplam += len(v)

    # ------------------------------------------------------------ türüne göre
    def incele(self, i):
        v = i.v
        ad = i.ad or os.path.basename(i.yer)
        if v[:2] == b"MZ" and len(self.exeler) < 8:
            self.exeler.append(bytes(v[:4096]))
        if any(x.v == v for x in self.sifreli) and yapi.tur(v) is None and b"\0" not in v[:8]:
            pass
        t = yapi.tur(v)
        if i.derinlik <= 4 and (t in ("exe", "elf", "ole", "pdf", "docx", "xlsx", "pptx") or PROGRAM.search(ad) or v[:2] == b"MZ" or v[:4] == b"\x7fELF"):
            if not i.derinlik or t or not ad.endswith(".bin"):
                self.kunye2(i, ad)
        if i.derinlik and (v[:2] == b"MZ" or v[:4] == b"\x7fELF"):
            self.zr.ekle("İÇİNDEN ÇIKARDIĞI DOSYALAR", f"{'Windows programı (EXE/DLL)' if v[:2] == b'MZ' else 'Linux programı (ELF)'}, {len(v)} bayt, {i.yol or ad}   ({i.zincir[-1]})", "")
        elif i.derinlik and t in ("pdf", "png", "jpg", "docx", "xlsx", "zip", "gif", "bmp", "rar", "7z") and i.zincir and len(v) > 200 and not re.search(r"(?i)exif|küçük resim", i.zincir[-1]) and self.kok_program:
            self.zr.ekle("İÇİNDEN ÇIKARDIĞI DOSYALAR", f"{t.upper()} dosyası, {len(v)} bayt, {i.yol or ad}   ({i.zincir[-1]})")
        if v[:20] == b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F":
            belge.kisayol(self, i)
        if v[:5] == b"{\\rtf":
            belge.rtf(self, i)
        if t == "pdf":
            belge.pdf(self, i)
        if t == "ole" or ad.lower().endswith("vbaproject.bin") or v[:4] == b"\xd0\xcf\x11\xe0":
            from forensicslens import ofis
            try:
                for a, k in ofis.makrolar(v):
                    belge.makro(self, i, a, k)
                for a, k in ofis.silinmis(v):
                    belge.silinmis(self, i, a, k)
            except (struct.error, IndexError, ValueError, RecursionError):
                pass
        if ad.endswith(".rels"):
            for x in re.findall(rb'Target="([^"]+)"[^>]*TargetMode="External"|TargetMode="External"[^>]*Target="([^"]+)"', v):
                y = (x[0] or x[1]).decode("utf-8", "replace")
                if re.match(r"(?i)(?:https?|file|mhtml|\\\\)", y) and b"hyperlink" not in v[max(0, v.find(x[0] or x[1]) - 300):v.find(x[0] or x[1]) + 300]:
                    self.zr.ekle("MAKRO VE BETİK", f"Belge dışarıdan şablon veya nesne yüklüyor: {y}")
        super().incele(i)
        if t is None and v[:2] != b"MZ" and v[:4] != b"\x7fELF" and i.derinlik <= 6:
            if b"\0" not in v[:4000]:
                if len(v) < 5_000_000:
                    y = v.decode("utf-8", "replace")
                    self._topla(v, i, ())
                    belge.powershell(self, i, y)
                    self.t.sozcuk_topla(y[:300_000])
                    for x in re.findall(r"(?:-P|-p|--passphrase|-k|pass:|\b\w+\s*=|SecureString)\s*[\"']?([^\s\"',;()]{3,40})", y[:300_000])[:300]:
                        self.t.sozcukler[x] = 0         # betikteki parola: zip -P, 7z -p, sifre=...
            elif len(v) < 2_000_000:
                self.kabuk_kodu_bak(v, i, "")
            if i.derinlik and b"\0" in v or i.derinlik and kripto.metin_mi(v) is False:
                self.gizli_dosya(i)

    @property
    def kok_program(self):
        return bool(self.programlar) or bool(self.zr.kayit.get("DOSYA KİMLİĞİ"))

    def ozel(self, i, t):
        y = super().ozel(i, t)
        if y and t is None and b"\0" not in i.v[:4000]:
            from reverselens import betik
            a = betik.tur(i.v, i.ad or os.path.basename(i.yer))
            if a and a != "py" and i.derinlik <= 3:
                self.zr.ekle("MAKRO VE BETİK", f"{i.kisa()}: {betik.AD.get(a, a)} betiği")
        return y

    def kunye2(self, i, ad):
        """Hash'ler, imphash, tarih, sürüm bilgisi, imza"""
        v, z = i.v, self.zr
        if len(z.kayit.get("DOSYA KİMLİĞİ", ())) > 60:
            return
        z.ekle("DOSYA KİMLİĞİ", f"Dosya: {ad}, {len(v)} bayt" + (f"   ({i.zincir[-1]})" if i.zincir else ""))
        for a in ("md5", "sha1", "sha256"):
            z.ekle("DOSYA KİMLİĞİ", f"  {a.upper():7}: {hashlib.new(a, v).hexdigest()}")
        self.veriler.setdefault(ad, v)
        if v[:2] != b"MZ":
            return
        k = ikili.ac(v)
        if k is None:
            return
        ih = imphash(v)
        if ih:
            z.ekle("DOSYA KİMLİĞİ", f"  IMPHASH: {ih}")
        if k.tarih:
            z.ekle("DOSYA KİMLİĞİ", f"  Derlenme tarihi: {time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(k.tarih))} (UTC)")
        for a in ("OriginalFilename", "InternalName", "ProductName", "CompanyName", "FileDescription", "LegalCopyright"):
            m = re.search(a.encode("utf-16-le") + rb"\0\0(?:\0\0)?((?:[\x20-\xff][\0-\x05]){1,120})", v)
            if m and m.group(1).decode("utf-16-le", "replace").strip():
                z.ekle("DOSYA KİMLİĞİ", f"  {a}: {m.group(1).decode('utf-16-le', 'replace').strip()}")
        for m in list(dict.fromkeys(re.findall(rb"[A-Za-z]:\\[\x20-\x7e]{3,200}\.pdb", v)))[:3]:
            z.ekle("DOSYA KİMLİĞİ", f"  PDB yolu: {m.decode()}")

    def program(self, i, k):
        for a in k.ithal.values():
            self.api.setdefault(a.split("@")[0], i.kisa())
        super().program(i, k)
        n = 0
        for b in k.bolum:                               # kaynaklarda, veride şifreli duran dosyalar
            if not b.calis and 200 < len(b.veri) < 20_000_000 and n < 6 and not b.ad.startswith((".reloc", ".pdata", ".xdata", ".eh_frame", "/", ".debug")):
                n += 1
                self.xor_ara(bytes(b.veri), i, b.ad)

    def kod(self, i, k, dil, paket):
        if paket:
            self.zr.ekle("ANALİZDEN KAÇMA", f"{paket} ile paketlenmiş")
        if k.mimari in ("x86", "x64"):
            i.zaman = getattr(i, "zaman", 0)
            self.programlar.append(("sabit" if any(a in dil for a in ("Go", "Haskell")) else "makine", k, i))
        super().kod(i, k, dil, paket)

    def _yurutme(self, i, c, st, paket):
        super()._yurutme(i, c, st, paket)
        self._olaylar(c)
        for a in ([x for t, x in c.olay if t == "gizli API"]):
            self.api.setdefault(a, i.kisa())
        for s, _ in getattr(c.ilk, "uretilen", {}).items():
            self._topla(s, i, ("programın çalışırken ürettiği yazı",))
        gor = set()
        for h, adr, v in getattr(c.t, "enjekte", [])[:300]:
            if v in gor or len(v) < 32:
                continue
            gor.add(v)
            if len(gor) > 12:
                break
            self.dosya(v, i, f"{h} içine yazılan veriyi al", ad=f"enjekte_{len(gor)}.bin", goster=30)
        for ad, _, v in c.t.kalan_bellek():             # bellekte açılmış program
            if ad == "öbek" and len(v) > 512:
                for m in list(re.finditer(rb"MZ[\x40-\xff].{57}", v, re.S))[:20]:
                    e = struct.unpack("<I", v[m.start() + 60:m.start() + 64])[0]
                    if e < 4096 and v[m.start() + e:m.start() + e + 4] == b"PE\0\0" and v[m.start():m.start() + 400] not in i.v:
                        self.dosya(pe_kes(v[m.start():]), i, "programın bellekte açtığı EXE'yi al", ad="bellekte_acilan.exe", goster=60)
        d = getattr(c.t, "kutu", {}).get("disk") or getattr(c.t, "disk_su", None)
        for ad, v in (d.ciktilar() if d else [])[:20]:
            if v != b"ZararliLens sahte indirme" and "challenge" not in ad:
                self.zr.ekle("DİSKE YAZDIĞI DOSYALAR", f"{ad}   ({len(v)} bayt)", "yürütünce görüldü")
                self.dosya(v, i, f"programın yazdığı dosyayı al ({ad})", ad=ad)

    def _olaylar(self, c):
        """Önce programın kendi yolunda yaptıkları; koşulu ters çevirince görülenler yalnızca yeni bir şey gösteriyorsa"""
        t = c.t
        ek = getattr(t, "enjekte", None)
        try:
            s = t.calis(b"", [], sure=4 if not self.derin else 30, sinir=20_000_000, kip="hizli")
            a = t.calis(b"192.0.2.1\n4444\n", [b"192.0.2.1", b"4444"], sure=2, sinir=5_000_000, kip="hizli")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            self.zr.olaylar(list(c.olay))
            return
        self.zr.olaylar(s.olay)
        if not s.olay:
            self.zr.olaylar(a.olay)
        dolu = {b for b, l_ in self.zr.kayit.items() if any(e == "yürütünce görüldü" for e in l_.values())}
        from .zrapor import OLAY
        self.zr.olaylar([o for o in c.olay if OLAY.get(o[0]) not in dolu], "başka bir koşulda yapıyor")
        if ek is not None and not ek:
            t.enjekte = ek

    # ------------------------------------------------------------ gizli dosya, kabuk kodu
    def gizli_dosya(self, i):
        """Dropper: XOR ile gizlenmiş EXE, resim, belge"""
        if len(i.v) < 200 or len(i.v) > 30_000_000 or not self.vakit() or i.derinlik > 5 or any("gizlenmiş dosyayı aç" in z for z in i.zincir[-1:]):
            return
        from .kurtar import goster
        v = i.v
        for t in ("exe", "elf", "pdf", "png", "docx", "jpg"):
            for b in kripto.BASLIK[t][:1]:
                b = b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0\xb8\0\0\0\0\0\0\0@\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0" if t == "exe" else b
                ks = kripto.xor(v[:len(b)], b)
                p = next((p for p in range(1, len(ks) // 2 + 1) if ks[p:] == ks[:-p]), 0)
                if not p or not any(ks):
                    continue
                w = kripto.xor(v, ks[:p])
                if kripto.gecerli(w, t)[0] >= 3:
                    self.dosya(w, i, f"XOR ile gizlenmiş dosyayı aç (anahtar {goster(ks[:p])})", ad=f"gizli.{t}", goster=60)
                    return
        if v[::-1][:2] == b"MZ" and ikili.ac(v[::-1]):
            self.dosya(v[::-1], i, "ters çevrilmiş EXE'yi düzelt", ad="gizli.exe", goster=60)

    def xor_ara(self, v, i, nerede):
        """Tek baytla XOR'lanmış adres veya EXE"""
        for k in range(1, 256):
            t = bytes(c ^ k for c in range(256))
            for w, ne in ((b"http://", "adres"), (b"https://", "adres"), (b"This program cannot be run", "EXE")):
                j = v.find(w.translate(t))
                if j < 0:
                    continue
                if ne == "adres":
                    d = v[j:j + 300].translate(t)
                    d = re.match(rb"[\x21-\x7e]+", d).group(0)
                    if len(d) > 10:
                        self.metin(d, i, f"{nerede} bölümündeki veri", f"XOR (tek bayt, anahtar 0x{k:02x})")
                else:
                    a = v.rfind(b"MZ".translate(t), max(0, j - 256), j)
                    if a >= 0:
                        self.dosya(pe_kes(v[a:].translate(t)), i, f"{nerede} bölümündeki gizli EXE'yi aç (XOR 0x{k:02x})", ad="gizli.exe", goster=60)

    def kabuk_kodu_bak(self, v, i, nerede):
        """Kabuk kodu (shellcode): sanal işlemcide yürütülüp nereye bağlandığına bakılır"""
        m = KABUK.search(v)
        if not m or (len(v), hash(v)) in self.kirilan:
            return
        self.kirilan.add((len(v), hash(v)))
        bas = 0 if m.start() < 64 else m.start()
        kod = v[bas:bas + 200_000]
        self.zr.ekle("YETENEKLERİ", f"Kabuk kodu (shellcode) var: {i.kisa()}{', ' + nerede if nerede else ''}, bayt {bas}")
        # Metasploit: push IP; push port|AF_INET
        for x in re.finditer(rb"\x68(....)\x68\x02\0(..)\x89", kod, re.S):
            self.zr.ekle("C2 ADRESİ VE PORT", f"Bağlandığı adres: {'.'.join(map(str, x.group(1)))}:{int.from_bytes(x.group(2), 'big')}", "kabuk kodunda")
        for x in re.finditer(rb"\x49\xbc\x02\0(..)(....)\x41\x54", kod, re.S):
            self.zr.ekle("C2 ADRESİ VE PORT", f"Bağlandığı adres: {'.'.join(map(str, x.group(2)))}:{int.from_bytes(x.group(1), 'big')}", "kabuk kodunda")
        self.metin(b"\n".join(re.findall(rb"[\x20-\x7e]{5,}", kod)), i, "Kabuk kodundaki yazılar", sozcuk=False)
        try:
            for bit in ((64, 32) if b"\x48\x83\xe4" in kod[:16] or b"\x65\x48\x8b" in kod[:200] else (32, 64)):
                k = ikili.ac(mini_pe(kod, bit))
                t = api.ZTaklit(k)
                s = t.calis(b"", [], sure=4)
                ol = [o for o in s.olay if o[0] not in ("gizli API",)]
                if ol:
                    self.zr.olaylar(ol)
                    self.durum(f"{i.kisa()}: kabuk kodu sanal işlemcide yürütüldü")
                    break
        except (ImportError, ValueError, struct.error, AttributeError):
            pass

    # ------------------------------------------------------------ son aşama
    def son(self):
        super().son()
        self.python_kodlari()
        z = self.zr
        yazi = []
        for v, (yer, islem) in list(self.toplanan.items()):
            y = v.decode("utf-8", "replace")
            yazi.append(y)
            if islem.startswith("sanal işlemcide yürüt"):    # olaylardan zaten alındı
                continue
            z.yazi_tara(y, "" if not islem or "içindeki yazılar" in islem else islem[:90], ham="içindeki yazılar" in islem or "bölümündeki veri" in islem)
        for ad, v in list(self.veriler.items())[:12]:
            for gen in (False, True):
                if len(v) < 40_000_000:
                    y = "\n".join(x.decode("utf-16-le" if gen else "latin-1") for x in re.findall(rb"(?:[\x20-\x7e]\0){5,}" if gen else rb"[\x20-\x7e]{5,}", v))
                    z.yazi_tara(y, ham=True)
                    yazi.append(y)
                    self._gizli_yazilar(y)
        self.yazi = "\n".join(yazi)
        for a, ne in (("IsDebuggerPresent", "hata ayıklayıcı var mı diye bakıyor"), ("CheckRemoteDebuggerPresent", "hata ayıklayıcı var mı diye bakıyor")):
            if a in self.api and not z.var("ANALİZDEN KAÇMA", a):
                z.ekle("ANALİZDEN KAÇMA", f"{a}: {ne}")
        for d, ne in ((r"(?i)\b(?:vmware|virtualbox|vboxservice|vboxguest|qemu|xenservice|vmtoolsd|sandboxie|sbiedll|cuckoo)\b", "sanal makine veya sandbox adı arıyor"), (r"(?i)\b(?:wireshark|procmon|ollydbg|x64dbg|x32dbg|idaq?64|processhacker|fiddler|dnspy|immunitydebugger)\b", "analiz araçlarının adını arıyor")):
            s = list(dict.fromkeys(x.lower() for x in re.findall(d, self.yazi)))[:10]
            if s:
                z.ekle("ANALİZDEN KAÇMA", f"{ne}: {', '.join(s)}")
        m = tur.FIDYE_NOT.search(self.yazi)
        if m:
            a = self.yazi.rfind("\n", 0, m.start()) + 1
            z.ekle("FİDYE YAZILIMI", f"Fidye notu: {self.yazi[a:a + 500]}")
        z.temizle()
        self.kurtarma()
        self.turler = tur.bul(z, self.veriler, self.yazi, self.api)
        self.aileler = tur.aile(list(self.veriler.values())[:12] + [self.yazi.encode("utf-8", "replace")[:5_000_000]])
        self.ozet_yaz()
        z.mitre()

    def _gizli_yazilar(self, y):
        """Base64, hex veya ters yazılmış adresler"""
        import base64
        for s in dict.fromkeys(re.findall(r"[A-Za-z0-9+/]{12,}={0,2}|(?:[0-9a-fA-F]{2}){8,}", y)):
            for ad, f in (("Base64", lambda x: base64.b64decode(x, validate=True)), ("Hex", bytes.fromhex)):
                try:
                    d = f(s)
                except ValueError:
                    continue
                w = d.decode("utf-16-le", "ignore") if d.count(0) > len(d) * 0.3 else d.decode("latin-1")
                if len(w) >= 6 and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in w):
                    self._topla_son(w, f"{ad} çözüldü")
        for s in re.findall(r"[^\s\"']{4,200}//:(?:ptth|sptth)", y):
            self._topla_son(s[::-1], "ters yazılmış")

    def _topla_son(self, w, ad):
        self.zr.yazi_tara(w, ad)
        self.toplanan.setdefault(w.encode("utf-8", "replace"), ("", ad))

    def python_kodlari(self):
        for t, k, i in self.programlar:
            if t == "python":
                for q in k.hepsi():
                    for x in q.sabit:
                        if isinstance(x, (str, bytes)) and 4 <= len(x) <= 200_000:
                            self._topla(x if isinstance(x, bytes) else x.encode("utf-8", "surrogatepass"), i, ())

    # ------------------------------------------------------------ fidye: dosyayı geri aç
    def fidye_mi(self):
        """Program dosya şifreliyor gibi mi? (şifreli dosya verilmediyse sormak için)"""
        y = getattr(self, "yazi", "")
        return bool(tur.FIDYE_NOT.search(y)) or any(x in self.api for x in ("CryptEncrypt", "BCryptEncrypt")) and any(a.startswith("FindFirstFile") for a in self.api) or bool(re.search(r"(?im)^\.?(?:locked|encrypted|kilitli|sifreli|crypted)$|\.(?:locked|encrypted|kilitli|sifreli)\b", y))

    def anahtarlar(self):
        """Programlardan ve verilen diğer dosyalardan anahtar olabilecek değerler"""
        ya, di = {}, []
        for _, k, i in self.programlar:
            if _ in ("makine", "sabit"):
                for w in kod_yazilari(k):
                    ya.setdefault(w, 1)
                for b in k.bolum:
                    if not b.calis and b.ad in (".data", ".rdata", ".rodata", "DATA") and len(b.veri) <= 200_000:
                        d = bytes(b.veri)
                        for m in re.finditer(rb"[^\0]{4,64}", d[:60_000]):
                            ya.setdefault(m.group(0), 1)
                        if len(d) <= 16384:
                            for n in (16, 32, 24):
                                for a in range(0, len(d) - n, 4 if n == 16 else 8):
                                    w = d[a:a + n]
                                    if len(set(w)) >= n * 0.6:
                                        di.append((f"{b.ad} bölümünde bayt {a}, {n} bayt", w))
        for v, (yer, islem) in self.toplanan.items():
            if len(v) <= 64:
                ya.setdefault(v.strip(), 1)
            for s in re.findall(rb"[^\s\"'`,;()<>\[\]{}|]{4,64}", v[:300_000]):
                if len(ya) < 6000:
                    ya.setdefault(s, 1)
            for s in re.findall(rb"\"([^\"\n]{4,64})\"|'([^'\n]{4,64})'", v[:300_000]):
                ya.setdefault(s[0] or s[1], 1)
        for ad, v in self.ekler:
            if len(v) <= 64 and all(v != s.v for s in self.sifreli):
                di.insert(0, (f"{ad} dosyası", v))
            elif v[:4] in (b"\xd4\xc3\xb2\xa1", b"\x0a\x0d\x0d\x0a") and len(v) < 50_000_000:       # ağa gönderilmiş anahtar
                for s in re.findall(rb"[A-Za-z0-9+/=_-]{16,64}", v)[:3000]:
                    ya.setdefault(s, 1)
        for ad, k in getattr(self, "ek_anahtar", []):
            di.insert(0, (ad, k))
        return kripto.adaylar(ya, di, 8000)

    def kurtarma(self):
        from .kurtar import Kurtarici, asil_ad
        if not self.sifreli:
            return
        from stegolens.araclar import Gecici
        self.gecici = Gecici()                          # ilk turun geçici klasörü silindi
        an = None
        for h in sorted(self.sifreli, key=lambda x: len(x.v))[:12]:
            if not self.vakit():
                break
            self.durum(f"{h.ad or h.yer}: şifrelenmiş dosya geri açılmaya çalışılıyor")
            an = an if an is not None else self.anahtarlar()
            ek = [(a, v) for a, v in self.ekler if v != h.v]
            q = Kurtarici(self, h, self.programlar, an, ek)
            try:
                q.coz()
            except (ValueError, IndexError, KeyError, struct.error, TypeError, OverflowError, MemoryError) as e:
                self.not_al(f"{h.ad}: geri açma yarıda kaldı ({type(e).__name__})")
            if q.bulundu:
                w, yontem, ay, tr = q.bulundu
                ad = asil_ad(h.ad or os.path.basename(h.yer))[0]
                if tr and tr not in ("yazı", ad.rsplit(".", 1)[-1].lower()) and not asil_ad(h.ad or h.yer)[1]:
                    ad = ad.rsplit(".", 1)[0] + "." + tr
                y = self.t.yaz(os.path.join("kurtarilan_dosyalar", ad), w)
                self.acilan.append((h.ad or h.yer, y, yontem, ay))
                self.zr.ekle("FİDYE YAZILIMI", f"{h.ad or h.yer} GERİ AÇILDI: {y}")
                self.zr.ekle("FİDYE YAZILIMI", f"  Yöntem: {yontem}")
                for a in ay:
                    self.zr.ekle("FİDYE YAZILIMI", f"  {a}")
                self.durum(f"GERİ AÇILDI: {y}   ({yontem})")
                i = Is(w, h.yer, h.zincir + (f"şifresini çöz: {yontem}",), h.derinlik + 1, ad, 0, y)
                self.gorulen.discard((len(w), hash(w)))
                self.ikinci_tur(i)
            else:
                self.zr.ekle("FİDYE YAZILIMI", f"{h.ad or h.yer} açılamadı")
                self.kilit_not += q.notlar
            for s in q.notlar:
                self.zr.ekle("FİDYE YAZILIMI", f"  {s}")
        self.gecici.sil()

    def ikinci_tur(self, i):
        """Geri açılan dosyanın içinde flag ara"""
        sif, self.sifreli = self.sifreli, []
        sakla, self.sure = self.sure, self.sure + 60
        from stegolens.araclar import Gecici
        self.gecici.sil()
        self.gecici = Gecici()
        self.ekle(i)
        self.calis()
        self.gecici = Gecici()
        self.sure = sakla
        self.sifreli = sif

    def ozet_yaz(self):
        z = self.zr
        b = {}
        yeni = lambda ad, s: b.setdefault(ad, s) if s else None
        if self.turler:
            t, p, ne = self.turler[0]
            yeni("Türü", f"{t}   (neden: {', '.join(dict.fromkeys(ne))})")
            if len(self.turler) > 1:
                yeni("Ayrıca", ", ".join(x[0] for x in self.turler[1:4]))
        if self.aileler:
            yeni("Benzediği aile", ", ".join(self.aileler[:4]))
        al = lambda bo, d, g=0: next((m.group(g) for s in z.kayit.get(bo, ()) for m in [re.search(d, s)] if m), "")
        c2 = al("C2 ADRESİ VE PORT", r"Bağlandığı adres: (\S+)", 1) or al("C2 ADRESİ VE PORT", r"(?i)((?:https?://)?(?:api\.telegram\.org/bot|(?:\w+\.)?discord(?:app)?\.com/api/webhooks/)\S*)", 1) or al("C2 ADRESİ VE PORT", r"HTTP isteği: (?:[A-Z]+ )?(\S+)", 1) or al("İNTERNETTEN İNDİRDİKLERİ", r"((?:https?|ftp)://\S+?)\)?(?:\s|$)", 1)
        kesin = bool(c2) and (bool(self.turler) or bool(al("C2 ADRESİ VE PORT", r"Bağlandığı adres")))
        c2 = c2 or al("C2 ADRESİ VE PORT", r"IP ve port: (\S+)", 1) or al("C2 ADRESİ VE PORT", r"(?:Bağlantı|Alan adı ve port|Tor adresi|Alan adı|Sorduğu alan adı|IP|Adres): (\S+)", 1)
        if c2:
            yeni("C2 adresi" if kesin or self.turler else "İçinde geçen adres (C2 olabilir)", c2)
            p = re.search(r":(\d{2,5})(?:/|$)", c2)
            yeni("Port", p.group(1) if p else "443 (https)" if c2.startswith("https") else "80 (http)" if c2.startswith("http") else "")
        yeni("İndirdiği dosya", al("İNTERNETTEN İNDİRDİKLERİ", r".+"))
        yeni("İçinden çıkan", al("İÇİNDEN ÇIKARDIĞI DOSYALAR", r".+"))
        yeni("Gizlendiği işlem", al("BAŞKA İŞLEME GİZLENME", r"^([\w .-]+\.exe): (?=askıya|asıl|içine|içinde)", 1))
        yeni("Mutex", al("MUTEX", r"^.+"))
        yeni("Kalıcılık", al("KALICILIK (bilgisayar açılınca yeniden çalışma)", r".+"))
        for h, y, yo, ay in self.acilan[:5]:
            yeni(f"Geri açılan dosya ({h})", f"{y}   ({yo})")
        for ad, s in b.items():
            z.ekle("KISACA", f"{ad}: {s}")

    def virustotal(self):
        from . import vt
        if not self.veriler:
            return
        ad, v = next(iter(self.veriler.items()))
        h = hashlib.sha256(v).hexdigest()
        c, hata = vt.sor(h)
        for s in c:
            self.zr.ekle("VIRUSTOTAL", s)
        self.zr.ekle("VIRUSTOTAL", f"Sayfası: https://www.virustotal.com/gui/file/{h}")
        if hata == "anahtar yok":
            self.zr.ekle("VIRUSTOTAL", "İnternetin varsa bu adresi tarayıcıda aç. Sonuç buraya gelsin istiyorsan API anahtarı gerekir, README'ye bak.")
        elif hata:
            self.zr.ekle("VIRUSTOTAL", hata)


def kod_yazilari(k):
    """Go ve Rust: yazılar bitişik durur, boyları kodda yazar (lea adres + mov boy). 16 baytlık sabitler de alınır."""
    c = {}
    asil = [(x.adres, x.boy) for x in k.sembol if x.tur == "fonk" and x.boy and (re.match(r"main\.|main$|_main$", x.ad) or re.search(r"\d+main\b|::main", x.ad))]
    par = [(b.adres, bytes(b.veri)) for b in k.bolum if b.calis and len(b.veri) <= 12_000_000]
    par = [(a, v[a - ta:a - ta + n]) for a, n in asil for ta, v in par if ta <= a < ta + len(v)] + par     # önce programcının kendi kodu
    for ta, d in par:
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)", d, re.S):
            a = ta + m.end() + struct.unpack("<i", m.group(1))[0]
            if ta <= a < ta + len(d):
                continue
            for n in re.findall(rb"(?:[\xb8-\xbf]|\x41[\xb8-\xbf]|[\x48\x49]\xc7[\xc0-\xc7]|\x48\xc7\x44\x24.)([\x04-\x40])\0\0\0", d[max(0, m.start() - 24):m.end() + 24], re.S):
                w = k.oku(a, n[0])
                if len(w) == n[0] and all(32 <= x < 127 for x in w) and len(c) < 60_000:
                    c[w] = 1
            if re.match(rb".{0,6}[\x44\x45]?\x0f\x10", d[m.end():m.end() + 10], re.S):
                for n in (16, 32):
                    w = k.oku(a, n)
                    if len(w) == n and len(set(w)) > 5:
                        c[w] = 1
        on = []                                         # mov reg, 8 baytlık sabit (arka arkaya)
        for m in re.finditer(rb"[\x48\x49][\xb8-\xbf](.{8})", d, re.S):
            on = [x for x in on if m.start() - x[0] < 60][-3:] + [(m.start(), m.group(1))]
            for i in range(len(on)):
                w = b"".join(x[1] for x in on[i:])
                if len(w) in (16, 32, 24) and len(c) < 60_000 and w.count(b"\0") < 3 or len(w) == 8 and all(32 <= x < 127 for x in w):
                    c[w] = 1
        for m in re.finditer(rb"(?:\x0f\x10|\x0f\x28|\xf3\x0f\x6f|\xf2\x0f\x10|\xf3\x44\x0f\x6f)[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)", d, re.S):
            a = ta + m.end() + struct.unpack("<i", m.group(1))[0]
            for n in (16, 32):
                w = k.oku(a, n)
                if len(w) == n and len(set(w)) > 5 and len(c) < 60_000:
                    c[w] = 1
    return c


def pe_kes(v):
    """Belleğin devamını at: PE'nin gerçek boyu"""
    try:
        e = struct.unpack("<I", v[60:64])[0]
        n, o = struct.unpack("<H", v[e + 6:e + 8])[0], struct.unpack("<H", v[e + 20:e + 22])[0]
        son = 0
        for i in range(n):
            b = v[e + 24 + o + 40 * i:][:40]
            boy, yer = struct.unpack("<II", b[16:24])
            son = max(son, boy + yer)
        return v[:son] if 512 <= son <= len(v) else v[:30_000_000]
    except struct.error:
        return v[:30_000_000]


def mini_pe(kod, bit):
    """Kabuk kodunu yürütebilmek için en küçük EXE"""
    kod = kod + b"\0" * (-len(kod) % 512)
    x = bit == 64
    h = bytearray(0x200)
    h[:2] = b"MZ"
    struct.pack_into("<I", h, 60, 64)
    h[64:68] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", h, 68, 0x8664 if x else 0x14C, 1, 0, 0, 0, 0xF0 if x else 0xE0, 0x22 if x else 0x102)
    struct.pack_into("<HBBIIIII", h, 88, 0x20B if x else 0x10B, 14, 0, len(kod), 0, 0, 0x1000, 0x1000)
    if x:
        struct.pack_into("<QII", h, 112, 0x140000000, 0x1000, 0x200)
    else:
        struct.pack_into("<IIII", h, 112, 0, 0x400000, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", h, 128, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", h, 140, 0, 0x1000 + (len(kod) + 0xFFF & ~0xFFF), 0x200, 0)
    struct.pack_into("<HH", h, 156, 3, 0)
    struct.pack_into("<I", h, 88 + (108 if x else 92), 16)
    b = 88 + (0xF0 if x else 0xE0)
    h[b:b + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", h, b + 8, len(kod), 0x1000, len(kod), 0x200)
    struct.pack_into("<I", h, b + 36, 0xE0000020)
    return bytes(h) + kod


def imphash(v):
    """pefile ile aynı hesap"""
    try:
        e = struct.unpack("<I", v[60:64])[0]
        n, o = struct.unpack("<H", v[e + 6:e + 8])[0], struct.unpack("<H", v[e + 20:e + 22])[0]
        x = struct.unpack("<H", v[e + 24:e + 26])[0] == 0x20B
        bol = [struct.unpack("<IIII", v[e + 24 + o + 40 * i + 8:e + 24 + o + 40 * i + 24]) for i in range(n)]

        def yer(a):
            for vb, va, rb, ra in bol:
                if va <= a < va + max(vb, rb):
                    return a - va + ra
            return a
        ia = struct.unpack("<I", v[e + 24 + (120 if x else 104):][:4])[0]
        if not ia:
            return ""
        c, p = [], yer(ia)
        for _ in range(500):
            ot, _, _, ad, ft = struct.unpack("<IIIII", v[p:p + 20])
            if not ad:
                break
            dll = v[yer(ad):yer(ad) + 200].split(b"\0")[0].decode("latin-1").lower()
            dll = re.sub(r"\.(?:dll|ocx|sys)$", "", dll)
            q = yer(ot or ft)
            for _ in range(5000):
                a = struct.unpack("<Q" if x else "<I", v[q:q + (8 if x else 4)])[0]
                if not a:
                    break
                if a >> (63 if x else 31):
                    c.append(f"{dll}.ord{a & 0xFFFF}")
                else:
                    c.append(f"{dll}.{v[yer(a) + 2:yer(a) + 300].split(bytes(1))[0].decode('latin-1').lower()}")
                q += 8 if x else 4
            p += 20
        return hashlib.md5(",".join(c).encode()).hexdigest() if c else ""
    except (struct.error, IndexError):
        return ""


# ---------------------------------------------------------------- Python ve .NET programlarını da kaydet
_yurut = pykod.yurut


def _yurut_z(m, i, k, *islem):
    if isinstance(m, Motor) and (k.surum[0] == 2 or k.surum >= (3, 6)):
        m.programlar.append(("python", k, i))
    return _yurut(m, i, k, *islem)


pykod.yurut = _yurut_z
_vm_coz = pykod.vm_coz


def _vm_coz_z(m, i, vm):
    if isinstance(m, Motor) and hasattr(vm, "M") and hasattr(vm, "giris"):
        m.programlar.append(("net", (vm.M, vm.giris), i))
    return _vm_coz(m, i, vm)


pykod.vm_coz = _vm_coz_z
