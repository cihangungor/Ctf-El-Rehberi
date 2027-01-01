"""StegoLens motoru: dosyaları türüne göre inceler, içinden çıkan her şeyi yeniden inceler."""
import heapq
import io
import os
import re
import time

from PIL import Image

from flaglens import depo
from flaglens.bicim import sahte as fr_sahte

from . import belge, birlestir, mantik, teletext, resim, ses, video, yapi
from .araclar import ARACLAR, Gecici, calistir, var
from .bitler import Arayici
from .toplayici import Toplayici, guvenli

ATLA = {".git", "node_modules", "__pycache__"}
SONUC = "stegolens_sonuc"


class Is:
    def __init__(self, v, yer, zincir=(), derinlik=0, ad="", oncelik=0, yol=""):
        self.v, self.yer, self.zincir, self.derinlik, self.ad, self.oncelik, self.yol = v, yer, tuple(zincir), derinlik, ad, oncelik, yol

    def kisa(self):
        return self.yer + (" ▸ " + (self.ad or self.zincir[-1]) if self.zincir else "")

    def guvenli(self):
        return guvenli(os.path.basename(self.ad or self.yer))


class Motor:
    def __init__(self, bicim, derin, sure, klasor):
        self.b, self.derin, self.sure, self.klasor = bicim, derin, sure, klasor
        self.t = Toplayici(bicim, derin, klasor)
        self.ara = Arayici(bicim)
        self.gecici = Gecici()
        self.bas = time.time()
        self.kuyruk, self.no, self.gorulen = [], 0, set()
        self.dosyalar, self.bekleyen, self.kokler = [], [], []
        self.saatler = {}                               # arşivden çıkan dosyaların saatleri: parçaları sıraya dizmek için
        self.steg_bekle = []                            # steghide parolası bulunamayan resimler: (iş, geçici dosya, denenenler)
        self.not_al, self.parolalar, self.yaz = self.t.not_al, self.t.parolalar, self.t.yaz
        self.kirilan = set()
        self.sakli, self._dil, self.son_durum = {}, None, ""
        self.resimler = []                              # arşivden çıkan resimler (birbiriyle karşılaştırılır)
        self.sirali = {}                                # aynı işlemle her dosyadan çıkan kısa metinler (bölünmüş flag)

    # ------------------------------------------------------------ alt modüllerin kullandıkları
    def vakit(self):
        return time.time() - self.bas < self.sure

    def kalan(self):
        return max(1, self.sure - (time.time() - self.bas))

    def durum(self, s):
        if s != self.son_durum:
            self.son_durum = s
            print("  " + s, flush=True)

    def eksik(self, ad):
        self.t.eksik.setdefault(ad, ARACLAR[ad][1])

    def bilgi(self, baslik, s):
        for ad, d in self.t.bilgi:
            if ad == baslik:
                if s not in d and len(d) < 100:
                    d.append(s)
                return
        self.t.bilgi.append((baslik, [s]))

    def sanal(self, yer):
        return Is(b"", yer)

    def metin(self, v, i, *islem, dosya="", sozcuk=True):
        if isinstance(v, str):
            v = v.encode("utf-8", "replace")
        z = i.zincir + islem
        if v.strip() and len(v) <= 400:
            self.sirali.setdefault(z, {}).setdefault(i.yer, v.strip())
        return self.t.metin(v, i.yer, z, dosya=dosya, sozcuk=sozcuk)

    def dosya(self, v, i, *islem, ad="", goster=0, onarim=False):
        """Bir işlemin sonucunda çıkan dosya: yeniden incelenir ve sonuç klasörüne konur."""
        if len(v) < 4 or i.derinlik >= 12:
            return
        if len(v) > 5_000_000 and v.count(b"\0") > len(v) * 0.9:   # boşlukları sıfırla doldurulmuş dev dosya
            v = re.sub(rb"\0{4096,}", b"\0" * 64, v)
        t = yapi.tur(v)
        z = i.zincir + tuple(p for x in islem for p in x.split(" → "))
        if t is None and len(v) < 2_000_000 and self.b.desen.search(v):
            goster = max(goster, 50)
        y = Is(v, i.yer, z, i.derinlik + 1, os.path.basename(ad) or f"{t or 'veri'}", -3 if onarim else 0)
        k = (len(v), hash(v))
        if k in self.gorulen:
            return
        if len(self.t.cikan) < 400 and (t or goster or len(v) < 5_000_000):
            a, son = os.path.splitext(guvenli(ad)) if ad else (i.guvenli().split(".")[0] + ("_onarilmis" if onarim else "_icinden"), "")
            y.yol = self.t.yaz(os.path.join("cikan_dosyalar", a + (son if son.lower() in (".dll", ".sys", ".scr", ".ocx", ".drv", ".jar", ".apk", ".docx", ".xlsx", ".pptx") and t in ("exe", "zip") else "." + yapi.UZANTI.get(t, t) if t else son or ".bin")), v)
            if self.saatler.get(y.ad) and y.yol and os.path.exists(y.yol):
                os.utime(y.yol, (self.saatler[y.ad],) * 2)
            self.t.cikan.append((y.yol, i.yer, z))
            if t in yapi.RESIM and (goster or onarim):
                self.t.bak(y.yol, z[-1], goster or 96)
        self.ekle(y)

    def sakla(self, g, i, ad, puan):
        """Gözle bakılacak resmi kaydeder, yolunu döndürür."""
        k = (i.kisa(), ad)
        if k in self.sakli:
            return self.sakli[k]
        if len(self.sakli) > 150:
            return ""
        im = Image.fromarray(g)
        if min(im.size) < 200:
            n = min(8, 400 // max(1, min(im.size)))
            im = im.resize((im.width * n, im.height * n), Image.NEAREST)
        b = io.BytesIO()
        im.save(b, "PNG")
        y = self.t.yaz(os.path.join("gozle_bak", f"{i.guvenli().rsplit('.', 1)[0]}_{guvenli(ad.split('(')[0])}.png"), b.getvalue())
        self.sakli[k] = y
        self.t.bak(y, f"{i.kisa()}: {ad}", puan)
        return y

    def ocr_dil(self):
        if self._dil is None:
            d = calistir(["tesseract", "--list-langs"], 10)[0].decode("utf-8", "replace").split()
            self._dil = "eng"
            if "eng" not in d and d:
                self._dil = d[-1]
        return self._dil

    def ocr_metni(self, t, i, on, kaydet):
        """OCR harfleri karıştırabilir: '{' yerine '(' veya 'STMCTE' gibi. Gevşek arar, resmi de gösterir."""
        dogru = self.b.desen.search(t.encode())
        yol = ""
        for a in self.b.parantezli:
            harf = "".join(f"[{re.escape(h.lower() + h.upper())}{KARISAN.get(h.upper(), '')}]" for h in a)
            for x in re.finditer(harf + r"\s?[{(\[|<fI1l]\s?([^\n{}]{2,80}?)\s?(?:[})\]>]|$)", t, re.M):
                yol = yol or kaydet()
                f = f"{a.upper() if t[x.start()].isupper() else a}{{{x.group(1).strip().replace(' ', '_') if ' ' in x.group(1).strip() else x.group(1).strip()}}}"
                f = hash_gibi(f)
                if fr_sahte(f):                         # resimdeki tuzak: SKYSEC{f4k3_fl4g}
                    self.not_al(f"{i.kisa()}: resimde sahte flag var ({f})")
                    continue
                self.t.flag(f, "kesin" if dogru and " " not in x.group(1).strip() else "olasi", i.yer, i.zincir + on + ("Resimdeki yazıyı oku (OCR)",), dosya=yol, kontrol="OCR harfleri karıştırabilir, flag'i resimden kendin oku")
        if not yol:
            self.metin(t, i, *on, "Resimdeki yazıyı oku (OCR)", dosya="", sozcuk=len(t) < 300)

    def bekle(self, i, t, adlar, ac):
        self.bekleyen.append((i, t, adlar, ac, set()))

    # ------------------------------------------------------------ kuyruk
    def ekle(self, i):
        k = (len(i.v), hash(i.v))
        if k in self.gorulen:
            return
        self.gorulen.add(k)
        self.no += 1
        heapq.heappush(self.kuyruk, (i.oncelik + i.derinlik, self.no, i))

    def yol_ekle(self, yol):
        if os.path.isdir(yol):
            git = depo.bul(yol)
            for y in git:
                d = depo.Depo(y)
                self.t.depolar.append(d)
                self.dosyalar += d.dosyalar()
            for kok, alt, ds in os.walk(yol) if git != [yol] else ():
                alt[:] = sorted(a for a in alt if a not in ATLA and os.path.join(kok, a) not in git and not a.startswith((SONUC, "flaglens_sonuc", "networklens_sonuc")))
                for d in sorted(ds):
                    self._oku(os.path.join(kok, d))
        else:
            self._oku(yol)

    def _oku(self, yol):
        try:
            if not os.path.isfile(yol):
                return
            with open(yol, "rb") as f:
                v = f.read(1_000_000_000)
        except OSError as h:
            self.not_al(f"{yol} okunamadı: {h.strerror}")
            return
        if not v:
            return
        self.dosyalar.append((yol, v))

    def calis(self):
        try:
            self._calis()
        except KeyboardInterrupt:
            print("\nDurduruldu, bulunanlar kaydediliyor.")
            self.not_al("Taramayı sen durdurdun, bitmedi.")
        finally:
            self.gecici.sil()

    def _calis(self):
        for ad, v, ne, p in birlestir.bul(self.dosyalar):
            self.dosya(v, Is(b"", p[0], (), 0, ""), ne, ad=ad)
            self.dosyalar = [x for x in self.dosyalar if x[0] not in p]
        for yol, v in self.dosyalar:
            for k in re.findall(r"[^\W_]{3,30}", os.path.splitext(os.path.basename(yol))[0]):
                self.t.sozcukler.setdefault(k, 1)
            self.ekle(Is(v, yol, (), 0, "", yol=yol))
        self.t.metin("\n".join(y for y, _ in self.dosyalar), "dosya adları", sozcuk=False)
        if len(self.dosyalar) >= 4:
            d = dict(self.dosyalar)
            p = resim.parcali(self, Is(b"", os.path.commonpath([os.path.dirname(os.path.abspath(y)) for y in d]), (), 0, ""), d.get, list(d))
            if p and not self.derin:
                self.kuyruk = [x for x in self.kuyruk if x[2].yol not in p]
                heapq.heapify(self.kuyruk)
        for tur in range(6):
            while self.kuyruk and self.vakit():
                i = heapq.heappop(self.kuyruk)[2]
                try:
                    self.incele(i)
                except (MemoryError, KeyboardInterrupt):
                    raise
                except Exception as h:                      # bir dosyadaki sorun diğerlerini durdurmasın
                    self.not_al(f"{i.kisa()}: bir adım hata verdi ({type(h).__name__}: {str(h)[:80]})")
                    if os.environ.get("STEGOLENS_HATA"):
                        raise
                if self.derin and not self.kuyruk or len(self.t.yeni) > 400:
                    break
            if tur == 0:
                r = [(y, v) for y, v in self.dosyalar if yapi.tur(v) in yapi.RESIM] + self.resimler
                if 2 <= len(r) <= 60 and self.vakit():
                    resim.karsilastir(self, r)
            sure = max(12, min(self.kalan(), 240 if self.derin else 30))
            for v, yer, z in self.t.tara(sure, self.gruplar()):
                self.dosya(v, Is(b"", yer, z[:-1], len(z) - 1), z[-1])
            if self.steg_bekle and not self.t.ayir()[0]:
                belge.steghide_yeniden(self)
            for b in self.bekleyen:
                if self.vakit() and belge.parola_dene(self, *b):
                    b[4].add(None)
            self.bekleyen = [b for b in self.bekleyen if None not in b[4]]
            if self.bekleyen and not self.kuyruk and not self.t.yeni and not self.t.ayir()[0]:
                for b in self.bekleyen:                     # son çare: rockyou
                    if b[0].v[:64] in self.kirilan or not self.vakit():
                        continue
                    self.kirilan.add(b[0].v[:64])
                    p = belge.kir(self, *b[:4], min(self.kalan(), 1200 if self.derin else 60))
                    if p:
                        self.t.sozcukler[p] = -1
                        if belge.parola_dene(self, *b):
                            b[4].add(None)
                self.bekleyen = [b for b in self.bekleyen if None not in b[4]]
            if not self.kuyruk and not self.t.yeni or not self.vakit():
                break
        if not self.t.ayir()[0] and tur > 0 and self.vakit():
            self.t.yeniden()
            self.t.tara(max(12, min(self.kalan(), 120 if self.derin else 20)), self.gruplar())
        for i, t, adlar, ac, _ in self.bekleyen:
            y = i.yol or i.yer
            self.not_al(f"{y}: {'KeePass parola kasası' if t == 'kdbx' else 'parolalı ' + ('belge' if t in ('odf', 'pdf') else 'arşiv')}{' (' + ', '.join(adlar[:3]) + ')' if adlar else ''}. Dosyalardaki kelimeler ve en yaygın parolalar denendi, açılmadı. {belge.kirma(t, y)}")
        if not self.vakit():
            self.not_al(f"Süre doldu ({self.sure} sn), bazı adımlar yapılmadı." + ("" if self.derin else " deep daha uzun dener."))

    def gruplar(self):
        """Birkaç dosyaya bölünmüş flag: aynı işlem her dosyadan kısa bir parça verdiyse sırayla birleştir."""
        from flaglens.parcalar import dogal
        for z, d in list(self.sirali.items()):
            if 2 <= len(d) <= 200 and not any(self.b.desen.search(x) for x in d.values()):
                p = sorted(d.items(), key=lambda x: dogal(x[0]))
                yield "Her dosyadan çıkan parçaları sırayla birleştir" + (f" ({' → '.join(z)})" if z else ""), p

    # ------------------------------------------------------------ bir dosya
    def incele(self, i):
        v, t = i.v, yapi.tur(i.v)
        if t in (None, "zip") and i.derinlik < 6 and (mantik.bak(self, i) or t is None and teletext.bak(self, i)):
            return
        if t is None and v[:4] == b"\x04\0\0\0" and belge.asar(self, i):
            return
        if t is None:
            metin_mi = b"\0" not in v[:4000] and sum(c < 9 or 13 < c < 32 and c != 27 for c in v[:4000]) < len(v[:4000]) * 0.02
            if not metin_mi or len(v) < 200_000 and i.derinlik == 0:
                for ad, d in yapi.onar(v):
                    self.dosya(d, i, ad, onarim=True, goster=97)
        if t in ("pcap", "pcapng") and self.ag_bilir:
            self.ag(i)
            return
        self.t.metin(v if len(v) <= 60_000_000 else v[:60_000_000], i.yer, i.zincir, asil=True, dosya=i.yol if i.zincir else "", sozcuk=t is None)
        self.ust_veri(i, t)
        if t is None:
            if metin_mi:
                self.durum(f"{i.kisa()}: metin")
                self.gunluk(i)
                belge.stegsnow(self, i)
                for d in re.finditer(rb"data:[\w/+.\-]+;base64,([A-Za-z0-9+/=\s%]{40,})", v):
                    import base64
                    try:
                        self.dosya(base64.b64decode(re.sub(rb"[^A-Za-z0-9+/=]", b"", d.group(1))), i, "Sayfadaki data: base64 verisini aç")
                    except ValueError:
                        pass
            elif v[:4] == b"\x03\xd9\xa2\x9a":
                belge.keepass(self, i)
                return
            elif v[4:8] == b"Bud1":
                self.durum(f"{i.kisa()}: macOS klasör kaydı (.DS_Store)")
                belge.ds_store_bak(self, i)
                return
            else:
                self.durum(f"{i.kisa()}: türü bilinmeyen dosya")
        # sonuna ve içine eklenmiş dosyalar
        self.sonrasi(i, t)
        if t in yapi.RESIM:
            if i.derinlik and re.search("gömülü|sonuna eklenmiş", i.zincir[-1]) and len(self.resimler) < 30:
                self.resimler.append((i.kisa() + " " + i.zincir[-1], v))
            if i.derinlik and " içindeki " in " " + i.zincir[-1] and "APK içindeki res/" not in i.zincir[-1] and len(self.resimler) < 60:
                self.resimler.append((i.kisa(), v))
            resim.incele(self, i, t)
        elif t in yapi.SES:
            ses.incele(self, i, t)
        elif t in yapi.VIDEO:
            video.incele(self, i, t)
        elif t == "pdf":
            belge.pdf(self, i)
        elif t in ("zip", "docx", "xlsx", "pptx", "odt", "apk"):
            belge.zip_ac(self, i, t)
        elif t in ("7z", "rar", "gz", "bz2", "xz", "lzma", "tar"):
            belge.yedi_zip(self, i, t)
        elif t == "ole":
            belge.ole(self, i)
        elif t in ("pcap", "pcapng"):
            self.ag(i)
        if t in ("jpg", "wav", "bmp", "au") and self.vakit():
            belge.steghide(self, i, t)
        if t == "jpg" and self.vakit():
            belge.outguess(self, i)
        if t in ("png", "bmp"):
            if var("zsteg"):
                y = self.gecici.yaz(v, "." + t)
                o = calistir(["zsteg", *(["-a"] if self.derin else []), y], 120 if self.derin else 30)[0]
                o = b"\n".join(s for s in o.split(b"\n") if b"text:" in s or b"file:" in s and b"OpenPGP" not in s)
                self.t.cikti(i.guvenli() + "_zsteg.txt", o)
                self.metin(o, i, "zsteg çıktısı", sozcuk=False)

    ag_bilir = False

    def ag(self, i):
        self.not_al(f"{i.yol or i.yer}: ağ kaydı. Bunu networklens ile incele.")

    def gunluk(self, i):
        pass

    def ust_veri(self, i, t):
        if t is None or t in ("zip", "gz", "7z", "xz", "lzma", "bz2", "tar", "sqlite", "pcap", "pcapng"):
            return
        if not var("exiftool"):
            self.eksik("exiftool")
            return
        y = self.gecici.yaz(i.v, "." + t)
        o = calistir(["exiftool", "-a", "-u", "-G1", "-s", "-charset", "filename=utf8", y], 30)[0].decode("utf-8", "replace")
        s = [x for x in o.split("\n") if not re.match(r"\[(?:System|ExifTool)\]", x)]
        self.t.cikti(i.guvenli() + "_exiftool.txt", "\n".join(s))
        for x in s:
            p = re.match(r"\[([^\]]+)\]\s+(\S+)\s*:\s(.*)", x)
            if p and len(p.group(3).strip()) >= 4 and p.group(2) not in SIRADAN and not re.fullmatch(r"[\d.:x\-+/ ]+(?: ?(?:MB|kB|bytes|s|Hz|kHz|kbps|mm|EV|%))?", p.group(3).strip()):
                self.metin(p.group(3).strip(), i, f"EXIF bilgisi: {p.group(2)} (exiftool)")
        ozel = re.findall(r"\]\s+(ThumbnailImage|PreviewImage|JpgFromRaw|Picture|CoverArt|OtherImage|PhotoshopThumbnail|MPImage\d)\s*:", o)
        for a in dict.fromkeys(ozel):
            d = calistir(["exiftool", "-b", "-" + a, y], 30)[0]
            if yapi.tur(d):
                self.dosya(d, i, f"İçindeki küçük resmi çıkar ({a})", goster=60)

    def sonrasi(self, i, t):
        v = i.v
        b = yapi.bitis(v, t) if t else None
        if b and 0 < len(v) - b and v[b:].strip(b"\0\r\n "):
            k = v[b:]
            ad = f"Dosyanın sonuna eklenmiş veri (bayt {b})"
            d = k.lstrip(b"\0\r\n ")
            if yapi.tur(d) or len(d) >= 4:
                if yapi.tur(d):
                    self.dosya(d, i, ad, goster=97 if yapi.tur(d) in yapi.RESIM else 0)
                else:
                    self.bilgi("DOSYANIN SONUNDA FAZLADAN VERİ VAR", f"{i.kisa()}: bayt {b} ({len(k)} bayt)")
                    if not yapi.gomulu(b"\0" + d, None) or len(d) < 5000:
                        self.dosya(k, i, ad)
        elif t in ("zip",) and v[:4] != b"PK\x03\x04":
            pass
        if t in ("zip", "docx", "xlsx", "pptx", "odt", "apk", "gz", "7z", "xz", "lzma", "bz2", "rar", "tar") or t in yapi.VIDEO and not self.derin:
            return
        if t not in ("png", "pdf") and len(v) < 60_000_000:
            for k, d in yapi.gomulu_zlib(v):
                self.dosya(d, i, f"İçindeki sıkıştırılmış veriyi aç (Zlib, bayt {k})")
        for k, x, d in yapi.gomulu(v, t):
            if t == "jpg" and x == "jpg" and k < 70_000 and (b is None or k < b):
                continue                                    # EXIF küçük resmi: ust_veri çıkarır
            if t == "pdf" and x == "jpg":
                continue
            if x in ("jpg", "png"):                         # gürültüde rastgele çıkan başlıkları ele
                try:
                    resim.ac(d)
                except Exception:
                    continue
            self.dosya(d, i, f"İçine gömülü {x.upper()} dosyası (bayt {k})", goster=97 if t in yapi.RESIM and x in yapi.RESIM else 0)


def hash_gibi(f):
    """flag{Odb031...F}: içi 32, 40, 64 haneli hex olan flag'de OCR'ın karıştırdığı harfleri düzelt"""
    a, _, b = f.partition("{")
    b = b.rstrip("}")
    if len(b) not in (32, 40, 64) or sum(h in "0123456789abcdef" for h in b) < len(b) * 0.8:
        return f
    y = b.translate(str.maketrans("OoQDIl|iSsZzGgqBACEF", "00001111552269984" + "cef"))
    return f"{a}{{{y}}}" if re.fullmatch(r"[0-9a-f]+", y) else f


KARISAN = {"S": "5$", "T": "7I1", "M": "N", "C": "G(", "F": "EP", "O": "0Q", "I": "1l|", "L": "1I", "E": "F", "B": "8", "A": "4", "G": "6C", "H": "N", "P": "F"}
SIRADAN = {"FileType", "FileTypeExtension", "MIMEType", "ColorType", "Compression", "Filter", "Interlace", "EncodingProcess", "ColorComponents", "YCbCrSubSampling", "ExifByteOrder", "ResolutionUnit", "YCbCrPositioning", "MajorBrand", "MinorVersion", "CompatibleBrands",
           "HandlerType", "Encoding", "ByteOrder", "ColorSpace", "ProfileDescription", "ProfileCopyright", "DeviceModelDesc", "TrackLayerVolume", "MatrixStructure", "GraphicsMode", "CompressorID", "FileSize", "ImageSize", "PDFVersion", "Linearized", "BMPVersion", "ExifVersion",
           "ComponentsConfiguration", "FlashpixVersion", "ThumbnailImage", "PreviewImage", "Picture", "ProfileCMMType", "ProfileClass", "ColorSpaceData", "ProfileConnectionSpace", "ProfileFileSignature", "PrimaryPlatform", "RenderingIntent", "Duration", "ChannelMode", "MPEGAudioVersion", "Warning"}
