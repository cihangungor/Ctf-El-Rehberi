"""CodingLens motoru: verilen kaynak kodu düzeltir, sanal makinede yürütür, şifrelemeyi tersine çevirir."""
import ast
import marshal
import os
import re
import sys
import time

from reverselens import motor as rm
from reverselens import pykod, python_
from stegolens import yapi
from stegolens.araclar import Gecici
from stegolens.motor import Is

from . import duzelt, kaynak
from .cevir import YERTUT, Cevirici
from .rapor import KRapor

SONUC = "codinglens_sonuc"
YURUR = ("py", "c", "cpp", "java", "cs", "asm")

SAGE = re.compile(r"\b(?:EllipticCurve|GF)\s*\(")


class Motor(rm.Motor):
    def __init__(self, *a):
        super().__init__(*a)
        self.kr = KRapor()
        self.kaynaklar, self.digerleri, self.cagri = [], [], []
        self.cozulen = False

    # ------------------------------------------------------------ dosyaları ayır
    def incele(self, i):
        v = i.v
        ad = i.ad or os.path.basename(i.yer)
        if i.derinlik <= 3 and len(v) < 2_000_000 and b"\0" not in v[:4000] and yapi.tur(v) is None:
            t = kaynak.dil(v, ad)
            if t and t not in ("html", "php", "vbs", "bat", "sh", "ps1", "lua", "rb", "au3", "wat"):
                self.kaynaklar.append((i, t))
                return
        if i.derinlik <= 3 and len(v) <= 2_000_000:
            self.digerleri.append((ad, v))
        super().incele(i)

    # ------------------------------------------------------------ ana akış
    def isle(self):
        self.gecici = Gecici()
        try:
            for i, t in sorted(self.kaynaklar, key=lambda x: len(x[0].v))[:12]:
                if not self.vakit():
                    break
                self.kaynak_isle(i, t)
        finally:
            self.gecici.sil()
        self.gecici = Gecici()
        self.calis()                                    # çıkan yazılara FlagLens, dosyalara StegoLens baksın

    def kesin_var(self):
        return any(b.guven == "kesin" for b in self.t.flagler.values())

    def bak(self, y, i, nasil, yer, kaynak_="", kesin=True):
        """Çıktıda, kaynakta bulunmayan flag var mı?"""
        c = False
        for m in self.b.desen.finditer(y):
            f = m.group(0).strip()
            g = f[f.find(b"{") + 1:-1].decode("utf-8", "replace")
            if f in kaynak_.encode("utf-8", "replace") and YERTUT.search(g) or len(g) < 3:
                continue
            if self.b.guven(f, True) == "kesin":
                self.t.flag(f.decode("utf-8", "replace"), "kesin" if kesin else "olasi", f"{i.kisa()}, {yer}", i.zincir + (nasil,))
                c = True
        return c

    def kaynak_isle(self, i, t):
        s = i.v.decode("utf-8", "replace") if i.v[:2] not in (b"\xff\xfe", b"\xfe\xff") else i.v.decode("utf-16", "replace")
        s = s.replace("\r\n", "\n").lstrip("\ufeff")
        ad = kaynak.AD.get(t, t)
        self.durum(f"{i.kisa()}: {ad} kodu, {s.count(chr(10)) + 1} satır")
        self.kr.ekle("KOD", f"{i.kisa()}: {ad}, {s.count(chr(10)) + 1} satır")
        for m in self.b.desen.finditer(s.encode("utf-8", "replace")):
            f = m.group(0).strip()
            g = f[f.find(b"{") + 1:-1].decode("utf-8", "replace")
            if self.b.guven(f, False) == "kesin" and not re.search(r"[\"'`]\s*[+,]|\n|%\w|\{", g):
                self.t.flag(f.decode("utf-8", "replace"), "olasi" if YERTUT.search(g) or len(g) < 4 else "kesin", f"{i.kisa()}, {s.encode('utf-8', 'replace').count(10, 0, m.start()) + 1}. satır", i.zincir)
        from reverselens import betik
        if t == "py" and SAGE.search(s) and not re.search(r"(?m)^\s*(?:def|class)\s+(?:EllipticCurve|GF)\b", s):
            from flaglens import egri
            r = egri.coz(s, self.derin)                 # SageMath kodu yürütülmez, eğri doğrudan çözülür
            if r:
                for nasil, c in r["acik"]:
                    self.metin(c, i, nasil)
                self.t.egri_ekle(i.kisa(), r)
            return
        if t not in YURUR:
            self.not_al(f"{i.kisa()}: {ad} kodu yürütülemez, yalnızca içindeki yazılara ve dizilere bakıldı.")
            betik.temizle(self, i, i.v, t)
            betik.sayi_listeleri(self, i, i.v)
            return
        D = kaynak.Derleyici(self.gecici)
        q, h = D.yap(s, t)
        asil = s
        if q is None:
            if "kurulu değil" in h:
                self.not_al(f"{ad} derleyicisi yok: {h}. Kurmak için README'deki kurulumu yap.")
                betik.temizle(self, i, i.v, t)
                return
            self.durum(f"{i.kisa()}: kod derlenmiyor, hatası düzeltiliyor")
            q, s, ac = self.yazim_duzelt(D, s, t, h)
            for a in ac:
                self.kr.ekle("DÜZELTİLEN HATALAR", a)
            if q is None:
                self.kr.ekle("ELLE DEVAM ET", f"Kod derlenmedi. Derleyicinin ilk iletisi: {h.strip()[:400]}")
                betik.temizle(self, i, i.v, t)
                betik.sayi_listeleri(self, i, i.v)
                return
        if t == "py" and re.search(r"\bpow\s*\(|\*\*", s) and self.denklemler(i, s):
            return
        self.fonksiyonlar(q, t, s)
        for c in self.cagri:
            self.cagir(q, D, s, t, c)
        y, ds, r = self._kos(q)
        if t == "py" and r.neden == "hata":
            q, s, y, ds, r = self.calisma_duzelt(D, q, s, y, ds, r)
        if s != asil:
            z = self.t.yaz("duzeltilen_kod" + kaynak.UZ.get(t, ".txt"), s.encode("utf-8", "replace"))
            self.kr.ekle("DÜZELTİLEN HATALAR", f"Düzeltilmiş kod: {z}")
            self.durum(f"{i.kisa()}: düzeltilmiş kod: {z}")
        ek = "kodu düzelt → " if s != asil else ""
        if y.strip():
            self.kr.ekle("PROGRAMIN ÇIKTISI", y[:3000].decode("utf-8", "replace"))
            self.metin(y, i, ek + "kodu sanal makinede yürüt")
        for a, v in ds[:20]:
            self.dosya(v, i, ek + f"kodun yazdığı dosyayı al ({a})", ad=a)
        nasil = ek + "kodu sanal makinede yürüt"
        if self.bak(y + b"\n" + b"\n".join(v for _, v in ds), i, nasil, "programın çıktısı", s):
            return
        if r.neden in ("süre", "adım sınırı") and not r.okunan:
            self.kr.ekle("PROGRAMIN ÇIKTISI", "Program bitmiyor: sonsuz döngü olabilir (sayaç artırılmıyor mu?).")
            self.mantik_duzelt(i, D, q, s, t, y)
            if self.kesin_var():
                return
        son = time.time() + self.kalan() * 0.55
        c = Cevirici(self, i, s, t, D, self.digerleri, son)
        hd = c.hedefler()
        if not hd or r.okunan and not any(not a.startswith("kodda") for a, _ in hd):
            self.cozucu(i, q, s, t)                     # parola soran program
            if self.kesin_var():
                return
        if hd and self.vakit():
            self.durum(f"{i.kisa()}: şifreleme tersine çevriliyor")
            for f, nas, tek in c.coz(q):
                fb = f.encode("utf-8", "replace")
                uy = self.b.desen.fullmatch(fb) is not None
                self.kr.ekle("ŞİFRELEME", f"Çözülen girdi: {f}   ({nas})")
                self.t.flag(f, "kesin" if uy and tek else "olasi", f"{i.kisa()}, kodun girdisi", i.zincir + (ek + nas,))
                self.cozulen = True
                if not uy:
                    self.metin(f, i, nas)
            for n in c.notlar:
                self.not_al(f"{i.kisa()}: {n}")
        if not self.kesin_var() and self.vakit() and hd:
            self.cozucu(i, q, s, t)
        if not self.kesin_var() and self.vakit():
            self.yorumlari_ac(i, D, s, t)
        if not self.kesin_var() and self.vakit() and not self.cozulen:
            self.mantik_duzelt(i, D, q, s, t, y)
        if not self.kesin_var():
            if t in ("c", "cpp") and not hd:            # şifreleme değil de pwn sorusunun kaynağı olabilir
                from reverselens import pwn
                pwn.kaynak(self, i, s.encode("utf-8", "replace"))
            betik.temizle(self, i, s.encode("utf-8", "replace"), t)
            betik.sayi_listeleri(self, i, s.encode("utf-8", "replace"))

    def denklemler(self, i, s):
        """RSA: yazdırılan ek değerlerden (p+q, C*n + 2*k...) anahtarı bul"""
        from flaglens import denklem
        y = "\n".join(v.decode("utf-8", "replace") for _, v in self.digerleri if len(v) < 300_000 and b"\0" not in v[:4000])
        y += "\n" + "\n".join(re.findall(r"(?m)#\s?(.*)$", s)) + "\n" + "\n".join(x for z in re.findall(r"\"\"\"([\s\S]*?)\"\"\"|\'\'\'([\s\S]*?)\'\'\'", s) for x in z)
        try:
            r = denklem.coz(s, y)
        except Exception as h:
            self.not_al(f"{i.kisa()}: denklem çözücü yarıda kaldı ({type(h).__name__})")
            return False
        for ad, m, nas in r:
            self.kr.ekle("ŞİFRELEME", f"{ad} = {m.decode('utf-8', 'replace')}   ({nas})")
            self.metin(m, i, nas)
        if len(r) > 1 and not any(self.b.desen.search(m) for _, m, _ in r):
            self.metin(b"".join(m for _, m, _ in r), i, *dict.fromkeys(n for *_, n in r), "parçaları birleştir")
        self.cozulen = self.cozulen or bool(r)
        return any(self.b.desen.search(x) for x in [m for _, m, _ in r] + [b"".join(m for _, m, _ in r)])

    def _kos(self, q, sure=None, **ek):
        try:
            return q.kos(ek.pop("girdi", b""), ek.pop("arg", ()), sure=sure, **ek)
        except Exception as h:                          # sanal makinenin desteklemediği kod
            from reverselens.sanal import Sonuc
            r = Sonuc()
            r.neden = f"desteklenmeyen işlem ({type(h).__name__})"
            return b"", [], r

    # ------------------------------------------------------------ yazım hataları
    def yazim_duzelt(self, D, s, t, h):
        if t == "py":
            y, ac = duzelt.py_yazim(s)
            if y is None:
                return None, s, ac
            q, _ = D.yap(y, t)
            return q, y, ac
        ac = []
        bas = time.time()
        if t in ("c", "cpp"):                           # eksik #include
            on = kaynak.ORTAK_C if t == "c" else kaynak.ORTAK_CPP
            q, h2 = D.yap(on + s, t)
            if q:
                return q, on + s, ["Eksik #include satırları eklendi"]
        tp = duzelt.yazim_toplu(s)
        if tp:
            q, h2 = D.yap(tp[0], t)
            if q:
                return q, tp[0], [tp[1]]
            if len(re.findall(r"\berror\b", h2)) <= len(re.findall(r"\berror\b", h)):
                s, h = tp[0], h2
                ac.append(tp[1])
        for _ in range(12):
            if time.time() - bas > 90 or not self.vakit():
                break
            no = duzelt.hata_satiri(h, t)
            yeni = None
            if t in ("c", "cpp"):
                h3 = D.elf(s, t, "-O0", ["-fdiagnostics-parseable-fixits"])[1]
                yeni = duzelt.fixit(s, h3, t)
                yeni = yeni if yeni[0] and yeni[0] != s else None
            ad = [(yeni[1], yeni[0])] if yeni else []
            ad += duzelt.derlenen_aday(s, no[0] if no else 0, no[1] if no else 0, no[2] if no else h)
            iyi = None
            for n, (a, y) in enumerate(ad[:140]):
                if iyi and (n == 6 or n == 40):        # derleyicinin gösterdiği düzeltme işe yaradı: sıradaki hataya geç
                    break
                q, h2 = D.yap(y, t)
                if q:
                    return q, y, ac + [a]
                n2 = duzelt.hata_satiri(h2, t)
                say = len(re.findall(r"\berror\b", h2))
                p = ((n2[0] if n2 else 10 ** 6), -say)
                if no and p[0] > no[0] and (iyi is None or p > iyi[0]) or not no and say < len(re.findall(r"\berror\b", h)):
                    iyi = (p, a, y, h2)
                    if yeni and a == yeni[1]:
                        break
                if time.time() - bas > 90:
                    break
            if iyi is None:
                break
            ac.append(iyi[1])
            s, h = iyi[2], iyi[3]
        return None, s, ac

    def calisma_duzelt(self, D, q, s, y, ds, r):
        """Python: çalışırken çıkan hata (yanlış ad, eksik import)"""
        ac = []
        for _ in range(8):
            h = y.decode("utf-8", "replace").strip().split("\n")[-1]
            en = None
            for a, z in duzelt.py_calisma(s, h, ()):
                q2, _ = D.yap(z, "py")
                if q2 is None:
                    continue
                y2, d2, r2 = self._kos(q2)
                h2 = y2.decode("utf-8", "replace").strip().split("\n")[-1]
                if r2.neden != "hata":
                    en = (a, z, q2, y2, d2, r2)
                    break
                if h2 != h and en is None:
                    en = (a, z, q2, y2, d2, r2)
            if en is None:
                break
            ac.append(en[0])
            _, s, q, y, ds, r = en
            if r.neden != "hata":
                break
        for a in ac:
            self.kr.ekle("DÜZELTİLEN HATALAR", a)
        if r.neden == "hata":
            self.kr.ekle("PROGRAMIN ÇIKTISI", "Program hatayla durdu: " + y.decode("utf-8", "replace").strip().split("\n")[-1][:300])
        return q, s, y, ds, r

    # ------------------------------------------------------------ parola soran program
    def cozucu(self, i, q, s, t):
        """ReverseLens'in çözücüsü: karşılaştırılan parola, PIN, çağrılmayan fonksiyon"""
        from reverselens import cozum
        self.durum(f"{i.kisa()}: programın istediği girdi aranıyor")
        q.t.disk = None
        try:
            if q.tur == "makine":
                from reverselens import statik
                k = q.k
                st = statik.Statik(k, 1_500_000)
                c = cozum.Cozucu(self, Is(k.v, i.yer, i.zincir, i.derinlik, i.ad), k, st, q.t)
            else:
                st = q.t.statik()
                c = cozum.Cozucu(self, i, pykod.Veri(i.v), st, q.t)
            c.coz()
            self._yurutme(i, c, st, "")
        except Exception as h:
            self.not_al(f"{i.kisa()}: çözücü yarıda kaldı ({type(h).__name__})")

    # ------------------------------------------------------------ yorum satırı yapılmış kod
    def yorumlari_ac(self, i, D, s, t):
        for a, y in duzelt.yorum_ac(s, "py" if t == "py" else "c")[:40]:
            if not self.vakit():
                return
            q, _ = D.yap(y, t, 2.0)
            if q is None:
                continue
            z, ds, _ = self._kos(q, 2.0)
            if self.bak(z + b"\n" + b"\n".join(v for _, v in ds), i, a, "programın çıktısı", s):
                self.kr.ekle("DÜZELTİLEN HATALAR", a)
                return

    # ------------------------------------------------------------ mantık hatası
    def mantik_duzelt(self, i, D, q, s, t, y0):
        """Tek bir işareti, sayıyı veya satırı değiştirerek flag'i çıkaran düzeltmeyi ara"""
        self.durum(f"{i.kisa()}: küçük bir mantık hatası aranıyor (işaret, sayı, sıra)")
        son = min(time.time() + (60 if not self.derin else 900), time.time() + self.kalan() * 0.8)
        kay = s.encode("utf-8", "replace")
        en = []

        def dene(q2, ad, yk):
            z, ds, r = self._kos(q2, 1.0)
            u = z + b"\n" + b"\n".join(v for _, v in ds) + b"\n" + b"\n".join(x for x in list(getattr(r, "uretilen", {}))[-3000:])
            for m in self.b.desen.finditer(u):
                f = m.group(0).strip()
                g = f[f.find(b"{") + 1:-1]
                if f in kay or f.lower() in kay.lower() or YERTUT.search(g.decode("utf-8", "replace")) or len(g) < 4 or not re.fullmatch(rb"[\w!?@$.,\-+ :*#&'/\\]+|[\w\xc3-\xc5\x80-\xbf !?.-]+", g) or self.b.guven(f, True) != "kesin":
                    continue
                en.append((f, ad, f in z, yk))
                return True
            return False
        if t == "py":
            from .kaynak import Calisan
            y = duzelt.py_mutasyon(s)
            if not y:
                return
            a0, L = y
            v = sys.version_info[:2]
            for ad, no, fn in L:
                if time.time() > son:
                    break
                try:
                    ag = duzelt.uygula(a0, no, fn)
                    k = python_.coz(marshal.dumps(compile(ag, "challenge.py", "exec", dont_inherit=True)), v)
                    q2 = Calisan("python", k, 1.0)
                except (SyntaxError, ValueError, TypeError, AttributeError, IndexError, RecursionError, KeyError):
                    continue
                if dene(q2, ad, lambda ag=ag: ast.unparse(ag)):
                    break
        elif t in ("c", "cpp", "java", "cs"):
            from concurrent.futures import ThreadPoolExecutor
            L = duzelt.c_mutasyon(s)
            with ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as p:
                for bas in range(0, len(L), 16):
                    if time.time() > son or en:
                        break
                    for (ad, z), (k, _) in zip(L[bas:bas + 16], p.map(lambda x: getattr(D, "_" + t)(x[1].encode("utf-8", "replace"), {}), L[bas:bas + 16])):
                        if k is None or en:
                            continue
                        try:
                            dene(kaynak.Calisan(*k, 1.0), ad, lambda z=z: z)
                        except (ValueError, KeyError, IndexError):
                            continue
        for f, ad, ekran, yk in en[:1]:
            self.kr.ekle("DÜZELTİLEN HATALAR", f"Mantık hatası: {ad}")
            try:
                self.kr.ekle("DÜZELTİLEN HATALAR", f"Düzeltilmiş kod: {self.t.yaz('duzeltilen_kod' + kaynak.UZ.get(t, '.txt'), yk().encode('utf-8', 'replace'))}")
            except (ValueError, RecursionError):
                pass
            self.t.flag(f.decode("utf-8", "replace"), "kesin", f"{i.kisa()}, düzeltilen programın {'çıktısı' if ekran else 'ürettiği yazı'}", i.zincir + (f"mantık hatasını düzelt ({ad})", "kodu sanal makinede yürüt"))

    # ------------------------------------------------------------ fonksiyonlar
    def fonksiyonlar(self, q, t, s):
        if t == "asm":
            ad = [x.ad for x in q.k.sembol if x.tur in ("fonk", "") and not x.dis and not re.match(r"_|part_|\.L|deregister|register_tm|frame_dummy|main$|data_start|edata|end$|completed", x.ad)]
        else:
            ad = re.findall(r"(?m)^\s*def\s+(\w+)\s*\(([^)]*)\)", s) if t == "py" else re.findall(r"(?m)^[ \t]*(?:(?:static|public|private|unsigned|const|inline)\s+)*[\w:<>\[\]]+[\s*&]+(\w+)\s*\(([^;{}]*)\)\s*\{", s)
            ad = [f"{a}({b.strip()})" for a, b in ad if a not in ("if", "for", "while", "switch", "main", "Main")]
        for x in list(dict.fromkeys(ad))[:30]:
            self.kr.ekle("FONKSİYONLAR", x)

    def cagir(self, q, D, s, t, c):
        """codinglens quick kod.s 'asm1(0x2e0)'"""
        ad, ar = c
        try:
            if t == "asm" or t in ("c", "cpp"):
                from .assembly import islev
                r = islev(q, ad, ar)
                n = q.k.bit
            elif t == "py":
                q2, _ = D.yap(s + f"\nprint('\\n@@', repr({ad}({', '.join(repr(x) for x in ar)})), sep='')\n", "py")
                y = self._kos(q2)[0].decode("utf-8", "replace") if q2 else ""
                r, n = (y.rsplit("@@", 1)[1].strip() if "@@" in y else None), 0
            else:
                r, n = None, 0
        except Exception:
            r, n = None, 0
        yz = f"{ad}({', '.join(hex(x) if isinstance(x, int) else repr(x) for x in ar)})"
        if r is None:
            self.kr.ekle("FONKSİYONUN SONUCU", f"{yz}: çağrılamadı. Fonksiyonun adını ve parametre sayısını denetle.")
            return
        if isinstance(r, int):
            d = r & 0xFFFFFFFF
            m = f"{yz} = {hex(d)}   (onluk {d}" + (f", işaretli {d - (1 << 32)}" if d >> 31 else "") + (f", {chr(d)!r}" if 32 <= d < 127 else "") + ")"
            if n == 64 and r != d and r >> 32 != 0xFFFFFFFF:
                m += f"   64 bit: {hex(r)}"
        else:
            m = f"{yz} = {r}"
        self.kr.ekle("FONKSİYONUN SONUCU", m)
        print("  " + m, flush=True)
