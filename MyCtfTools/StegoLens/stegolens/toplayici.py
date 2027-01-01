"""Bulunan bütün metinleri FlagLens motorundan geçirir, sonuçları tek raporda toplar. (StegoLens ve NetworkLens ortak kullanır)"""
import os
import re
import sys
import time

from flaglens import depo, egri, parola, sonraki
from flaglens import rapor as fr
from flaglens.bicim import BILINEN, KALIP, govde_puani, sahte, tek_uyan, yazdirilabilir
from flaglens import fernet, ortakxor
from flaglens.motor import IPUCU, SOZCUK, Motor, format_ornegi

boya = fr.boya


def guvenli(ad):
    ad = str(ad).translate(str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU"))
    return re.sub(r"[^A-Za-z0-9_.\-]+", "_", ad).strip("._")[:80] or "dosya"


LINK = re.compile(r"https?://[^\s\"'<>\\]{4,300}")
BILDIK = re.compile(r"(?i)^https?://(?:[\w-]+\.)*(?:w3|adobe|microsoft|purl|openxmlformats|iptc|inkscape|apache|mozilla|gnu|digicert|verisign|symantec|xmlsoap|android|googleapis|gstatic|videolan|ffmpeg|useplus|attribution|pdf-tools|cairographics|gimp|canva|cipa)\.\w+(?:[/:]|$)")
GIZLI = re.compile(r"exiftool|DTMF|QR|barkod|parçası|yorum|Mors|steghide|bitini|bitlerini|spektrogram|OCR")


def _eksik(a, b):
    """a, b'nin bazı harfleri silinmiş hali mi? (süslü parantezin içine bakılır)"""
    a, _, x = a.partition("{")
    b, _, y = b.partition("{")
    k = iter(y)
    return a.lower() == b.lower() and all(h in k for h in x)


class Bulunan:
    def __init__(self, flag, guven, yer, zincir, sifreli=b"", dosya="", kontrol="", parcalar=()):
        self.flag, self.guven, self.yer, self.zincir, self.sifreli = flag, guven, yer, tuple(zincir), sifreli
        self.dosya, self.kontrol, self.parcalar, self.ayrica = dosya, kontrol, list(parcalar), []


def _cozulmus(k):
    """Base64, Base32 veya Hex yazılmış kelimenin açık hali (okunuyorsa)"""
    from flaglens.cozuculer import b32, b64, hexa
    c = []
    for f in (b64, b32, hexa) if re.fullmatch(r"[A-Za-z0-9+/_=-]+", k) else ():
        for _, v in f(k.encode()):
            y = v.decode("utf-8", "replace").strip()
            if 3 <= len(y) <= 60 and y.isprintable() and "\ufffd" not in y and y != k and re.fullmatch(r"[\w .,!?@#$%&*+=:/-]+", y):
                c.append(y)
    return c[:2]


class Toplayici:
    def __init__(self, bicim, derin, klasor, sessiz=False):
        self.b, self.derin, self.klasor, self.sessiz = bicim, derin, klasor, sessiz
        self.belgeler, self.yeni, self.gorulen = {}, [], set()      # ad → (yer, zincir, içerik, asıl dosya mı, kayıtlı dosya)
        self.flagler, self.sozcukler, self.ipuclari = {}, {}, {}
        self.gozle, self.cikan, self.notlar, self.hashler = [], [], [], {}
        self.eksik, self.bilgi = {}, []
        self.tek_neden = ""                            # çok sayıda flag içinden yalnızca biri kurala uyuyorsa nedeni
        self.kesik = []                                 # onarılan resimlerin ortaya çıkan bölümü: (dosya, okunan yazı)
        self.bozuk_qr, self.okunan, self.egriler, self.kirilan, self.depolar, self.jwtler, self.gizliler = [], {}, [], {}, [], {}, {}
        self.yem = set()                                # programın kendisinin reddettiği flag'ler
        self.fernetler, self.betikler, self.ortak_bakilan = set(), {}, 0
        self.gercek_ad = {}                             # geçici klasör → içinden çıktığı arşiv (ekranda /tmp/... görünmesin)
        self.adim = []                                  # modüllerin önerdiği sıradaki adımlar (sonraki.Durum)
        self.parcalar = {}                              # tamamlanmamış flag parçaları
        self.bas = time.time()
        self.desen = bicim.desen

    # ------------------------------------------------------------ kayıt
    def yol(self, *p):
        y = os.path.join(self.klasor, *p)
        os.makedirs(os.path.dirname(y), exist_ok=True)
        return y

    def yaz(self, ad, v):
        """Sonuç klasörüne dosya yazar, aynı ad varsa numara ekler."""
        y = self.yol(ad)
        kok, son = os.path.splitext(y)
        n = 1
        while os.path.exists(y):
            n += 1
            y = f"{kok}_{n}{son}"
        with open(y, "wb") as f:
            f.write(v if isinstance(v, bytes) else v.encode("utf-8", "replace"))
        return y

    def cikti(self, ad, v):
        """Araç çıktısı: arac_ciktilari/ klasörüne."""
        if v and v.strip():
            return self.yaz(os.path.join("arac_ciktilari", guvenli(ad)), v)

    def duz(self, s):
        for k, a in self.gercek_ad.items():
            s = s.replace(k + os.sep, a + " ▸ ") if isinstance(s, str) else s
        return s

    def adlari_duzelt(self):
        if self.gercek_ad:
            for b in self.flagler.values():
                b.yer, b.ayrica, b.zincir = self.duz(b.yer), [self.duz(x) for x in b.ayrica], tuple(self.duz(x) for x in b.zincir)
            self.notlar = [self.duz(x) for x in self.notlar]
            self.bilgi = [(a, [self.duz(x) for x in d]) for a, d in self.bilgi]
            self.gozle = [tuple(self.duz(x) for x in g) for g in self.gozle]
            self.cikan = [(self.duz(d), self.duz(y), tuple(self.duz(x) for x in z)) for d, y, z in self.cikan]
            self.okunan = {y: (self.duz(a), tuple(self.duz(x) for x in z)) for y, (a, z) in self.okunan.items()}

    def not_al(self, s):
        if s not in self.notlar and len(self.notlar) < 60:
            self.notlar.append(s)

    def bak(self, dosya, aciklama, puan=0):
        self.gozle.append((puan, dosya, aciklama))

    def metin(self, v, yer, zincir=(), asil=False, dosya="", sozcuk=True):
        """Bir metni (veya dosyanın kendisini) aranacaklara ekler. Açık yazılmış flag varsa hemen söyler."""
        if isinstance(v, str):
            v = v.encode("utf-8", "replace")
        if len(v) < 3:
            return False
        if zincir and len(v) > 20_000_000:
            v = v[:20_000_000]
        k = (len(v), hash(v))
        if k in self.gorulen:
            return False
        self.gorulen.add(k)
        ad = f"{yer} ▸ {' → '.join(zincir)}" if zincir else str(yer)
        n = 1
        while ad in self.belgeler:
            n += 1
            ad = f"{yer} ▸ {' → '.join(zincir)} ({n})"
        self.belgeler[ad] = (yer, tuple(zincir), v, asil, dosya)
        if zincir and len(v) < 5000 and b"http" in v and GIZLI.search(zincir[-1]):
            self.link(v.decode("utf-8", "replace"), yer, zincir)
        self.yeni.append(ad)
        if sozcuk and len(v) < 200_000:
            self.sozcuk_topla(v.decode("utf-8", "replace"))
        buldu = False
        for m in self.desen.finditer(v):
            if self.b.guven(m.group(0).strip(), bool(zincir)) == "kesin" and not (asil and not zincir and format_ornegi(v[v.rfind(b"\n", 0, m.start()) + 1:m.end()], m.group(0))):
                self.flag(m.group(0).decode("utf-8", "replace").strip(), "kesin", self._yer(yer, v, m.start(), asil, zincir, dosya), zincir, dosya=dosya)
                buldu = True
        return buldu

    def link(self, y, yer, zincir):
        """Gizlenmiş yerden çıkan link: sorunun devamı orada olabilir"""
        ad = "GİZLİ YERDEN ÇIKAN LİNKLER (sorunun devamı orada olabilir, tarayıcıda aç)"
        b = next((d for a, d in self.bilgi if a == ad), None)
        for x in LINK.findall(y):
            x = x.rstrip(".,;)")
            if BILDIK.match(x) or b and (len(b) >= 40 or any(z.startswith(x + "   ") for z in b)):
                continue
            if b is None:
                self.bilgi.insert(0, (ad, b := []))
            b.append(f"{x}   <- {fr.islem(zincir)[-90:]}")

    @staticmethod
    def _yer(yer, v, konum, asil, zincir=(), dosya="", satir=None):
        if not asil:
            return yer
        from flaglens.konum import satir_bul
        s = fr.satir_yaz(satir if satir is not None else satir_bul(v, konum))
        if zincir:                                      # satır, içinden çıkan dosyanın satırıdır
            return f"{yer} (içinden çıkan {os.path.basename(dosya) or 'dosya'}, {s})"
        return f"{yer}, {s}"

    def sozcuk_topla(self, y):
        """Parola olabilecek kelimeler: önce 'parola: xx' satırları."""
        for s in y.split("\n")[:3000]:
            m = IPUCU.search(s[:400]) if len(s) < 2000 else None
            if m:
                d = m.group(1).strip().strip("\"'`.,;")
                self.ipuclari.setdefault(s.strip()[:160], 1)
                for k in [d, d.split(":")[-1].strip()] + d.split()[:6]:
                    if 1 < len(k) <= 40:
                        self.sozcukler[k] = 0
        for k in re.findall(r"[^\s\"'`,;=()<>\[\]{}|]{4,40}", y[:100_000]):     # "Karabuk1995" gibi harf ve rakam karışık sözler
            if re.search(r"\d", k) and re.search(r"[^\W\d_]", k) and "/" not in k and len(self.sozcukler) < 3000:
                self.sozcukler.setdefault(k.strip(".:"), 1)
                if ":" in k.strip(":"):
                    self.sozcukler.setdefault(k.strip(".:").rsplit(":", 1)[-1], 1)
        for k in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+\w", y[:100_000])[:200]:
            self.sozcukler.setdefault(k, 1)
        for k in SOZCUK.findall(y[:100_000]):
            if len(self.sozcukler) < 5000:
                self.sozcukler.setdefault(k, 1)

    def parolalar(self, n):
        c = [k for k, _ in sorted(self.sozcukler.items(), key=lambda x: x[1])]
        c = [k for k in c if k.isprintable()]
        for j in range(min(len(c), 1500) - 1, -1, -1):  # parola yorumda Base64 ile yazılmış olabilir: b3RhZ2lodW1heXVu
            if len(c[j]) >= 8:
                c[j + 1:j + 1] = _cozulmus(c[j])
        c += [k.lower() for k in c[:200]]
        return list(dict.fromkeys(c))[:n]

    # ------------------------------------------------------------ flag
    def flag(self, flag, guven, yer, zincir=(), sifreli=b"", dosya="", kontrol="", parcalar=()):
        if zincir and "{" in flag and re.search(r"\{\W{0,3}\}$|\{\w+=[^{}]*, ?\w+=[^{}]*\}$", flag):
            return                                      # CTF{|]}, ActivityResult{resultCode=1, data=null}: gürültü
        if guven == "kesin" and "{" in flag and KALIP.fullmatch(flag[flag.find("{") + 1:-1].strip()):
            guven = "olasi"                             # flag{password}: "bulduğunu buraya yaz" kalıbı olabilir
        x = re.match(r"[a-z]{4,}(?=([A-Z]{3,8})\{)", flag)   # "enabledSTMCTF{...": yanındaki yazıya yapışmış
        if x and x.group(1).lower() in BILINEN and flag[:x.end() + len(x.group(1))].lower() not in BILINEN:
            flag = flag[x.end():]
        if flag in self.yem:
            guven, kontrol = "olasi", "Programın içinde yazıyor ama program bunu kabul etmiyor: yem (sahte flag)"
        if guven == "kesin" and sahte(flag):
            guven, kontrol = "olasi", kontrol or "Yanıltmak için konmuş sahte flag'e benziyor, asıl flag başka yerde olabilir"
        y = Bulunan(flag, guven, yer, zincir, sifreli, dosya, kontrol, parcalar)
        e = self.flagler.get(flag)
        sira = {"kesin": 0, "olasi": 1}
        if e is None and guven in sira:                 # asıl flag'in harfleri eksilmiş kopyası (yalnızca büyük harfler gibi)
            for f, x in list(self.flagler.items()):
                if zincir and x.guven == "kesin" and len(flag) < len(f) and _eksik(flag, f):
                    return
                if x.zincir and guven == "kesin" and len(f) < len(flag) and len(x.zincir) > len(zincir) and _eksik(f, flag):
                    del self.flagler[f]
        if guven not in sira:
            return
        if e is None:
            self.flagler[flag] = y
            if guven == "kesin" and not self.sessiz and self._say():
                print(boya("1;32", f"\n[+] FLAG: {flag}"))
                for s in self.satirlar(y, "    "):
                    print(s)
                sys.stdout.flush()
        elif (sira[guven], len(y.zincir)) < (sira[e.guven], len(e.zincir)):
            y.ayrica = e.ayrica + ([e.yer] if e.yer != y.yer else [])
            self.flagler[flag] = y
            if guven == "kesin" and e.guven != "kesin" and not self.sessiz:
                print(boya("1;32", f"\n[+] FLAG: {flag}") + f"   <- {yer}", flush=True)
        elif yer != e.yer and yer not in e.ayrica:
            e.ayrica.append(yer)

    @staticmethod
    def _ham_ad(y):
        return re.sub(r", \d+(?:-\d+)?\. satır(?:lar)?\)?$", "", str(y))

    def _say(self):
        """Yüzlerce sahte flag'i tek tek ekrana basma"""
        self.basilan = getattr(self, "basilan", 0) + 1
        if self.basilan == 16:
            print("\n... çok sayıda flag çıkıyor, hepsini sonunda özetleyeceğim", flush=True)
        return self.basilan < 16

    def egri_ekle(self, yer, r):
        ad = f"{egri.BASLIK}: {yer}"
        if ad not in [x for x, _ in self.bilgi]:
            self.bilgi.append((ad, egri.anlat(r, self.klasor)))
            self.egriler.append(r)

    def tara(self, sure, grupla=()):
        """Yeni eklenen metinleri FlagLens ile çözer. Metinlerin içinden çıkan dosyaları döndürür: [(içerik, yer, zincir)]"""
        if not self.yeni:
            return []
        for a, b, k, y, t in fernet.coz([(a, q[2]) for a, q in self.belgeler.items()], self.fernetler):       # anahtar bir dosyada, şifreli yazı ötekinde
            self.fernetler.add(t)
            q, n = self.belgeler[a], self.belgeler[b]
            ad = f"Fernet ile çöz (anahtar {k}" + (")" if a == b else f", şurada: {(n[1][-1] if n[1] else os.path.basename(str(n[0])))[-90:]})")
            self.metin(y, q[0], q[1] + (ad,))
            z = y.decode("utf-8", "replace").strip()
            if z.isprintable() and 3 < len(z) < 3000:
                self.okunan.setdefault(z, (q[0], q[1] + (ad,)))
        ortak = self._ortak_xor()
        if ortak:
            return ortak + self.tara(sure, grupla)
        if len(self.yeni) > 60:                         # çok belge: kısa yazılar büyük dosyaların arkasında beklemesin
            kisa = [a for a in self.yeni if len(self.belgeler[a][2]) < 4000]
            if kisa and len(kisa) < len(self.yeni):
                kalan = [a for a in self.yeni if len(self.belgeler[a][2]) >= 4000]
                self.yeni = kisa
                c = self.tara(max(8, sure * 0.4))
                self.yeni = kalan + self.yeni
                return c + self.tara(sure * 0.6, grupla)
        gec = self.yol(".flaglens", "x")
        m = Motor(self.b, derin=self.derin, sure=sure, klasor=os.path.dirname(gec), haber=lambda b: None)
        m.ortak = False
        for k in list(self.sozcukler)[:500]:
            m.onemli.setdefault(k, 1)
        for ad in self.yeni:
            m.metin_ekle(self.belgeler[ad][2], ad, grupla=False)
        for ad, p in grupla:                            # birden çok dosyaya bölünmüş flag
            m.parca_ekle(ad, p)
        self.yeni = []
        m.calis()
        for b in m.flagler.values():
            if b.guven not in ("kesin", "olasi"):
                continue
            m.konumla(b)
            self._aktar(m, b)
        k = [b for b in m.flagler.values() if b.guven == "kesin"]
        for s in fr.parca_listesi(m, k):
            self.parcalar.setdefault(s, 1)
        for y, r in m.gizliler.items() if not k else ():
            if y not in self.gizliler:
                self.gizliler[y] = r
                self.bilgi.append(("GÖRÜNMEZ KARAKTERLERDEN ÇIKAN YAZI", [f"{y[:600]}   <- {self.belgeler.get(str(r[0]), (r[0],))[0]}"]))
                for x in [y] + re.split(r"[\s:=,;]+", y)[:20]:
                    self.sozcukler.setdefault(x, 0)
        for t, r in m.jwtler.items() if not k else ():
            q = self.jwtler.setdefault(t, [*r[:3], self.belgeler.get(str(r[3]), (r[3],))[0], None])
            q[2] = q[2] if q[2] is not None else r[2]
        if self.jwtler and not k:
            self.bilgi = [x for x in self.bilgi if x[0] != parola.BASLIK_JWT] + [(parola.BASLIK_JWT, parola.jwt_anlat(self.jwtler))]
        for y, r in m.egriler if not k else ():
            self.egri_ekle(self.belgeler.get(str(y), (y,))[0], r)
        zor = [x for x in m.rsalar if x[1]]             # RSA: FlagLens çözemediyse RsaCtfTool'a yönlendir
        if zor and not k:
            for s in fr.rsa_mesaji(self.klasor, [(self.belgeler.get(str(y), (y,))[0], x) for y, x in zor]):
                b = next((d for ad, d in self.bilgi if ad == fr.RSA_BASLIK), None)
                if b is None:
                    self.bilgi.append((fr.RSA_BASLIK, b := []))
                if s not in b:
                    b.append(s)
        for y, (ad, _, z) in m.okunanlar.items():
            if len(y) <= 60 and "\n" not in y and len(self.sozcukler) < 5000:      # çözülen kısa cümle, yandaki resmin parolası olabilir
                self.sozcukler.setdefault(y, 0)
            if "http" in y:
                yer, on = self.belgeler.get(str(ad), (str(ad), ()))[:2]
                self.link(y, yer, tuple(on) + tuple(z))
            q = self.belgeler.get(str(ad))
            if q and q[3] and b"\0" not in q[2][:4000] and len(q[2]) < 100_000 and not k and len(self.okunan) < 8:
                self.okunan.setdefault(y, (q[0], tuple(z)))
        for y, (ad, z) in m.betikler.items():
            q = self.belgeler.get(str(ad), (str(ad), ()))
            self.betikler.setdefault(y, (q[0], tuple(q[1]) + tuple(z)))
        for s in m.ipuclari:
            self.ipuclari.setdefault(s, 1)
        for h, t in m.hashler.items():
            self.hashler.setdefault(h, t)
        for h, (p, t) in m.kirilan.items():             # kırılan parola, yanındaki kilitli dosyayı açabilir
            self.kirilan[h] = (p, t)
            self.sozcukler[p] = -1
        c = []
        for ad, d, _, z in m.cikanlar:
            y = os.path.join(m.klasor, ad)
            with open(y, "rb") as f:
                v = f.read()
            os.remove(y)
            yer, on = self.belgeler.get(str(d), (str(d), ()))[:2]
            c.append((v, yer, tuple(on) + tuple(z)))
        try:
            os.rmdir(m.klasor)
        except OSError:
            pass
        return c

    def _ortak_xor(self):
        """Aynı uzun anahtarla XOR'lanmış dosyalar veya ağ konuşmaları"""
        b = [(a, q[2]) for a, q in self.belgeler.items() if len(q[2]) >= 24 and (q[3] or not q[1] or q[1][-1].endswith("veri") and q[1][-1].startswith("TCP k"))]
        if len(b) <= self.ortak_bakilan or len(b) < 3:
            return []
        self.ortak_bakilan = len(b)
        s = ortakxor.coz(b)
        if s is None:
            return []
        self.ortak_bakilan = 1 << 60
        kisa = lambda a: os.path.basename(self.duz(str(self.belgeler[a][0]))).split(" ▸ ")[-1]
        c, satir = [], [f"Anahtar ({len(s.anahtar)} bayt{'' if s.tam else ', yalnızca başı'}): {s.anahtar.hex()}", f"Nasıl    : {s.nasil}"]
        for a, y in s.acik.items():
            q = self.belgeler[a]
            ad = "aynı anahtarla şifrelenmiş dosyaları XOR ile çöz" + (f" (anahtar {s.anahtar.hex()})" if len(s.anahtar) <= 64 else "")
            sup, y = s.supheli(y, self.b.desen)
            for f, g in sup:
                self.adim.append(sonraki.siklik_durum(f.decode("utf-8", "replace"), g, "Öteki çözülen yazılar raporda: AYNI ANAHTARLA XOR'LANMIŞ DOSYALAR"))
                self.flag(f.decode("utf-8", "replace"), "olasi", self._yer(q[0], y, 0, False), q[1] + (ad,), dosya=q[4], kontrol=f"Harf sıklığıyla bulundu, ? olan harfler yanlış olabilir: {g}. Cümleye bakıp düzelt")
            if s.tam and not ortakxor.yazi(y[:4000]):
                c.append((y, q[0], q[1] + (ad,)))
            else:
                self.metin(y, q[0], q[1] + (ad,))
            satir.append(f"{kisa(a)}: {' '.join(y[:110].decode('utf-8', 'replace').split()) if ortakxor.yazi(y[:160]) else ortakxor.tur(y)}")
        self.bilgi.append(("AYNI ANAHTARLA XOR'LANMIŞ DOSYALAR", satir))
        if not s.tam:
            self.adim.append(sonraki.Durum(sonraki.SON + 0.25, f"{len(s.acik)} dosyanın aynı anahtarla XOR'landığını buldum, her dosyanın ilk {len(s.anahtar)} baytını çözdüm", "Anahtar daha uzun. Kalanını bulmak için dosyalardan birinin şifresiz hali gerekli", "Hangi dosyalar olduğunu raporda oku: AYNI ANAHTARLA XOR'LANMIŞ DOSYALAR", "Birinin aslını bul: yarışmanın logosu, internette duran bir resim veya belge olabilir. Boyutu baytı baytına aynı olmalı", "O dosyayı şifreli dosyaların yanına koy, aracı yeniden çalıştır: kalanları kendisi çözer", uzun=False))
        return c

    def yeniden(self):
        """Ayrı turlarda çıkan kısa yazıları bir arada yeniden arar: flag parçaları farklı yerlerden gelmiş olabilir."""
        self.yeni = [a for a, (_, z, v, asil, _) in self.belgeler.items() if len(v) <= 100_000 and (z or not asil or len(v) < 20_000)]

    def yazilari_kaydet(self):
        """Bulunan bütün yazılar tek dosyada: öğrenci okuyabilsin, FlagLens tarayabilsin."""
        c, n = [], 0
        for yer, z, v, asil, _ in self.belgeler.values():
            if asil and not z or len(v) > 20_000 or yazdirilabilir(v) < 0.9 or n > 3_000_000:
                continue
            y = v.decode("utf-8", "replace").strip()
            if y:
                c.append(f"## {yer}" + (f": {fr.islem(z)}" if z else "") + f"\n{y}\n")
                n += len(v)
        if c:
            with open(self.yol("arac_ciktilari", "bulunan_yazilar.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(c))

    def _tarif(self, ad):
        ad = str(ad)
        ic = ""
        if ad not in self.belgeler:
            for d in self.belgeler:
                g = re.match(r"(?: \([^()]*arşivin\))? içindeki (.*)", ad[len(d):], re.S) if ad.startswith(d) else None
                if g:
                    ic, ad = g.group(1), d
                    break
        if ad not in self.belgeler:
            return ad, (), False, "", b""
        yer, z, v, asil, dosya = self.belgeler[ad]
        return yer, z + ((f"Çıkan arşivin içindeki {ic}",) if ic else ()), asil and not ic, dosya, v

    def _aktar(self, m, b):
        yer, on, asil, dosya, v = self._tarif(b.yer_adi or b.dosya)
        if b.guven == "olasi" and yazdirilabilir(v[:5000]) < 0.9 and b.zincir:
            return                                      # ikili gürültüden tahminle çıkanlar
        if b.guven == "olasi" and not asil and any("Büyük harf = 1" in z for z in b.zincir or ()):
            return                                      # program yazılarındaki rastlantı
        g = b.flag.split("{", 1)[-1][:-1]
        if b.guven == "olasi" and b.zincir and (not re.fullmatch(r"[\w!?@.\- ]+", g) or govde_puani(g) < 0.4):
            return
        if asil and b.satir is not None:
            yer = self._yer(yer, b"", 0, True, on, dosya, b.satir)
        p = []
        for d, s, x in b.parcalar:
            y, z, a, _, _ = self._tarif(d)
            p.append((y + (f", {fr.satir_yaz(s)}" if a and s is not None else ""), z, x))
        z = tuple(b.zincir) if b.zincir else ()
        self.flag(b.flag, b.guven, yer, tuple(on) + z, b.sifreli or b.girdi if z else b"", dosya, parcalar=p if len({q[0] for q in p}) > 1 or len(p) > 1 else ())

    # ------------------------------------------------------------ rapor
    def satirlar(self, b, g="   ", hepsi=False):
        c = [f"{g}Nerede   : {b.yer}"]
        if b.ayrica:
            n = 20 if hepsi else 2
            c.append(f"{g}Ayrıca   : " + "; ".join(b.ayrica[:n]) + (f" ve {len(b.ayrica) - n} yerde daha" if len(b.ayrica) > n else ""))
        n = 200 if hepsi else 8
        for k, (y, z, x) in enumerate(b.parcalar[:n], 1):
            c.append(f"{g}  parça {k}: {fr._yazi(x, 60)}   <- {y}" + (f" ({fr.islem(z)})" if z else ""))
        if len(b.parcalar) > n:
            c.append(f"{g}  ... {len(b.parcalar) - n} parça daha, hepsi raporda")
        c.append(f"{g}Zincir   : {fr.islem(b.zincir)}")
        if b.sifreli and fr._yazi(b.sifreli, 90) != b.flag:
            c.append(f"{g}Şifreli  : {fr._yazi(b.sifreli, 90)}")
        if b.dosya:
            c.append(f"{g}Dosya    : {b.dosya}")
        if b.kontrol:
            c.append(f"{g}Dikkat   : {b.kontrol}")
        return c

    def ayir(self):
        k = [b for b in self.flagler.values() if b.guven == "kesin"]
        if len(k) > 14 and not self.tek_neden:          # yüzlerce sahte flag arasında kurala uyan tek flag
            cikti = [b.flag for b in k if b.yer.endswith(("programın çıktısında", "programın kabul ettiği girdi"))]
            tek, self.tek_neden = (cikti, "Programı yürütünce ekrana bu yazılıyor") if 0 < len(cikti) < 4 else tek_uyan([b.flag for b in k if not b.zincir] or [b.flag for b in k])
            for b in k:
                if tek and b.flag not in tek:
                    b.guven = "tuzak"
            k = [b for b in k if b.guven == "kesin"]
        o = [b for b in self.flagler.values() if b.guven == "olasi"]
        net = [b for b in k if re.search(r"\{(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\}$", b.flag)]
        for b in [b for b in k if b.kontrol.startswith("OCR") and b not in net]:       # aynı flag'in yanlış okunmuş hâli
            if any(len(n.flag) == len(b.flag) and sum(x != y for x, y in zip(n.flag, b.flag)) <= 4 for n in net):
                k.remove(b)
        return sorted(k, key=lambda b: len(b.zincir)), sorted(o, key=lambda b: (not b.kontrol, len(b.zincir)))

    def kapat(self, arac, surum, mod, dosya_bilgi, format_yazi, devam, durum=None):
        """rapor.txt yazar, ekrana özet basar. durum(): flag yoksa nerede kalındığı ve sıradaki adım"""
        k, o = self.ayir()
        y = [b for b in k if re.search(r"(?i)(?:^|[/\\ _])flag(?:\.txt)?$", " ".join([self._ham_ad(b.yer), *b.zincir[-1:]]).split(" → ")[-1].strip())]
        if y and any(re.search(rb"(?m)^FROM [\w./:-]+", q[2][:3000]) and re.search(rb"(?m)^(?:COPY|RUN|CMD|ENTRYPOINT|EXPOSE|ADD) ", q[2][:20000]) for q in self.belgeler.values()):
            self.not_al(f"{y[0].flag}: bu flag, bir sunucu kurulumunun (Dockerfile) yanındaki flag.txt dosyasında yazıyor. Çoğu zaman deneme flag'idir, asıl flag sunucudadır: soruda adres veya 'nc' varsa bunu gönderme.")
        depo.yaz(self.depolar, self.klasor)
        self.adim += sonraki.betik_durum(self.betikler, self.klasor) if not k else []
        try:
            dr = durum() if durum and not k else None
        except Exception as h:                          # kutu yazılamasa da rapor kaybolmasın
            dr = None
            self.not_al(f"Sıradaki adım kutusu hazırlanamadı ({type(h).__name__})")
        ocr = [b for b in o if b.kontrol.startswith("OCR")] if not k else []
        o = [b for b in o if b not in ocr]
        self.yazilari_kaydet()
        eksik = [] if k else list(self.parcalar)
        gz = [x[1:] for x in sorted(self.gozle, key=lambda x: -x[0])]
        baslik = lambda s: [s, "-" * 60]
        c = [f"{arac.upper()} RAPORU", "=" * 60, f"Tarih   : {time.strftime('%d.%m.%Y %H:%M')}", f"Sürüm   : {surum}", f"Mod     : {mod}", f"Format  : {format_yazi}", f"Dosya   : {dosya_bilgi}", f"Süre    : {time.time() - self.bas:.0f} saniye", ""]
        c += baslik(f"BULUNAN FLAG'LER ({len(k)})")
        for n, b in enumerate(k, 1):
            c += [f"{n}) {b.flag}"] + self.satirlar(b, hepsi=True) + [""]
        c += [] if k else ["Yok.", ""]
        if dr:
            c += baslik(dr.baslik()) + [s[2:] for s in dr.satirlar()] + [""]
        if self.okunan and not k:
            c += baslik("ÇÖZÜLEN YAZILAR (flag değil ama ipucu olabilir)") + [f"- {' '.join(y.split())}   <- {ad}: {fr.islem(z)}" for y, (ad, z) in self.okunan.items()] + [""]
        if ocr:
            c += baslik("RESİMDEN OKUYABİLDİĞİM KADARI (harfler yanlış veya eksik olabilir, resme bakıp düzelt)")
            for b in ocr[:20]:
                c += [f"- {b.flag}"] + self.satirlar(b, hepsi=True) + [""]
        if o:
            c += baslik(f"OLABİLİR, GÖZLE KONTROL ET ({len(o)})")
            for b in o[:100]:
                c += [f"- {b.flag}"] + self.satirlar(b, hepsi=True) + [""]
        if eksik:
            c += baslik("FLAG PARÇALARI (eksik flag, kalanını diğer dosyalarda ara)") + [f"- {x}" for x in eksik] + [""]
        if gz:
            c += baslik("GÖZLE BAK (resimleri aç, içinde yazı veya QR var mı?)") + [f"- {d}   {a}" for d, a in gz] + [""]
        if self.cikan:
            c += baslik("DOSYANIN İÇİNDEN ÇIKANLAR") + [f"- {d}   <- {y}: {fr.islem(z)}" for d, y, z in self.cikan] + [""]
        for ad, d in self.bilgi:
            c += baslik(ad) + [f"- {x}" for x in d] + [""]
        if self.ipuclari:
            c += baslik("PAROLA, ANAHTAR, İPUCU SATIRLARI") + [f"- {s}" for s in list(self.ipuclari)[:100]] + [""]
        if self.hashler:
            c += baslik("HASH'LER") + [f"- {h}   ({t})" + (f"   KIRILDI: {self.kirilan[h][0]}" if h in self.kirilan else "") for h, t in list(self.hashler.items())[:100]] + [""]
        if self.notlar or self.eksik:
            c += baslik("NOTLAR") + [f"- {n}" for n in self.notlar] + [f"- {a} kurulu değil: {n} yapılamadı." for a, n in self.eksik.items()] + [""]
        with open(self.yol("rapor.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(c) + "\n")

        print("\n" + "=" * 60)
        if k:
            print(boya("1;32", f"{len(k)} FLAG BULUNDU"))
            for b in k[:20]:
                print(boya("1;32", f"  {b.flag}") + f"   <- {b.yer}")
            if len(k) > 20:
                print(f"  ... {len(k) - 20} tane daha, hepsi raporda")
            if self.tek_neden:
                print(f"  Neden bu: {self.tek_neden}. Diğerlerini tuzak saydım.")
            elif 3 <= len(k) <= 14:
                print("  Birden çok flag var: çoğu tuzak olabilir. Nereden çıktıklarına bak, sorunun anlattığı yerdekini gönder.")
            elif len(k) > 14:
                print("  Bu kadar çok flag varsa biri dışında hepsi sahtedir. Doğru olanı program seçiyordur: kabul ettiği girdiye bak.")
        elif dr:
            print(boya("1;36" if dr.seviye < 3 else "1;33", ("Flag'e yaklaştım. " if dr.seviye == 1 else "Flag bulunamadı. ") + dr.baslik()))
            print("\n".join(dr.satirlar()))
        else:
            print(boya("1;33", "Flag bulunamadı."))
        if self.okunan and not k:
            print("\nÇÖZÜLEN YAZILAR (flag değil ama ipucu olabilir):")
            for y, (ad, z) in self.okunan.items():
                print(f"  {' '.join(y.split())[:600]}   <- {ad}: {fr.islem(z)[:90]}")
        if ocr:
            print("\nRESİMDEN OKUYABİLDİĞİM KADARI (harfler yanlış veya eksik olabilir, resme bakıp düzelt):")
            for b in ocr[:3]:
                print(f"  {b.flag}   <- {b.dosya or b.yer}")
        if o and (not k or any(b.kontrol for b in o)):
            print(f"\nOLABİLİR, gözle kontrol et ({len(o)}):")
            for b in o[:4 if k else 8]:
                print(f"  {b.flag}   <- {b.yer}, {fr.islem(b.zincir)[:80]}")
        if eksik:
            print("\nFLAG PARÇALARI (eksik flag, kalanını diğer dosyalarda ara):")
            for x in eksik[:8]:
                print("  " + x[:170])
        if gz and not k:
            print("\nGÖZLE BAK (en şüpheliler önce):")
            for d, a in gz[:6]:
                print(f"  {d}   {a}")
            if len(gz) > 6:
                print(f"  ... {len(gz) - 6} resim daha: {self.klasor}/gozle_bak/")
        if self.cikan and not k:
            print("\nDOSYANIN İÇİNDEN ÇIKANLAR:")
            for d, y, z in self.cikan[:6]:
                print(f"  {d}   <- {y}")
                try:
                    if d.endswith(".txt") and os.path.getsize(d) <= 1500:     # kısa not: hemen göster
                        with open(d, encoding="utf-8", errors="replace") as f:
                            for s in [s.strip() for s in f if s.strip()][:8]:
                                print(f"      | {s[:150]}")
                except OSError:
                    pass
            if len(self.cikan) > 6:
                print(f"  ... {len(self.cikan) - 6} dosya daha, hepsi raporda")
        if not k:
            for ad, d in self.bilgi:
                if d:
                    print(f"\n{ad}:")
                    for x in d[:6]:
                        print("  " + x[:150])
                    if len(d) > 6:
                        print(f"  ... {len(d) - 6} tane daha, hepsi raporda")
            if self.ipuclari:
                print("\nİŞE YARAYABİLİR:")
                for s in list(self.ipuclari)[:5]:
                    print(f"  {s[:110]}")
        for n in self.notlar[:4 if k else 8]:
            print(f"\nNot: {sonraki.duz(n)}")
        if self.eksik:
            print(f"\nKurulu olmayan araçlar: {', '.join(self.eksik)}. Kurmak için: bash kur.sh")
        for s in devam(k):
            print(s)
        if dr and dr.simdi:                             # uzun raporda üstteki kutu yukarıda kalır: ilk adımı sonda da yaz
            print(boya("1;36", f"\nŞimdi: {sonraki.simdi(dr.simdi[0])}") + ("   (diğer adımlar yukarıda)" if len(dr.simdi) > 1 else ""))
        print(f"\nRapor: {self.klasor}/rapor.txt")
