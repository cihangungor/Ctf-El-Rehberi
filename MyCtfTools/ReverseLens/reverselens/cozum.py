"""Çözücü: programı sanal işlemcide tekrar tekrar yürüterek flag'i veya doğru girdiyi arar."""
import re
import time

from flaglens.bicim import sahte

from . import koru

BOS_GOVDE = re.compile(rb"(?i)\{(?:.{0,2}|null|none|true|false|nan|undefined|-?\d{0,3}(?:\.0)?|.*(?:Qw7zKx1|Jd4pVn2|Hm9tRb3|Gs6fLc5).*)\}$")    # "flag{" + değişken + "}": değişken henüz boş
ISARET = [b"Qw7zKx1", b"Jd4pVn2", b"Hm9tRb3", b"Gs6fLc5"]           # programa yazılan, birbirinden farklı deneme satırları
SAYI = [73519462, 61840297, 58276134, 49317582]
HARF = bytes(b"_{}abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!?@-+=.,:;#$%&*()/ <>[]^~|'\"\\`")
AYRI = HARF[6:65] + HARF[3:6] + b"!?@-+=.,:;#$&*()/<>[]^~|"
OLUMLU = re.compile(rb"(?i)congrat|correct|tebrik|do[gG\xc4][\x9f\xf0r]?r?u|success|ba[sS\xc5][\x9f\xfe]?ar|granted|welcome|well done|good job|nice|you (?:win|got|did|made|solved)|kazand|accept|valid|unlock|perfect|bravo|w00t|woohoo|hooray|nailed|solved|authenticated|(?:that's|is) (?:right|it)|here'?s? (?:is |are )?(?:your|the) (?:flag|prize|reward)|a[cC\xc3][\xa7]?ild|aferin|bravo|helal|\bbulundu\b|(?:c|\xc3\xa7|\xe7)(?:o|\xc3\xb6|\xf6)z(?:u|\xc3\xbc|\xfc)ld(?:u|\xc3\xbc|\xfc)|defused|next (?:stage|level|phase)")
OLUMSUZ = re.compile(rb"(?i)wrong|incorrect|yanl|hatal|fail|invalid|denied|tekrar|try again|yeniden|nope|olmad|ba[sS\xc5][\x9f\xfe]?ar[iI\xc4][\xb1]?s|bad |error|de[gG\xc4][\x9f]?il|reddedil|not |sorry|maalesef|denied|reject|\blocked|try harder|lose\b|lost\b|nah\b|\bno[!.]|who are you|go away|too (?:short|long|bad)|unknown command|bilinmeyen|unrecognized|desteklenm|falsch|mauvais|errado|ge[cC\xc3][\xa7]?ersiz")


TERS = re.compile(rb"(?i)\b(?:in|un|not |isn't |yanl\w* |de[g\xc4]\S* )(?:correct|valid|accept|success|solved|authenticated|right)\w*")     # "Incorrect" içindeki "correct"


class Cozucu:
    def __init__(self, m, i, k, st, t=None):
        from . import denet                         # izleme kancaları işlemci kurulmadan önce yüklensin
        self.denet = denet
        self.m, self.i, self.k, self.st = m, i, k, st
        if t is None:
            from . import taklit
            t = taklit.Taklit(k)
        self.t, self.vm = t, getattr(t, "vm", False)
        t.dosyalar = {**getattr(t, "dosyalar", {}), **m.yan_dosyalar(i)}
        self.bulunan, self.gorulen, self.kosu = set(), set(), 0
        self.tek = False                            # denklemlerin tek çözümü mü?
        self.kabul = []                             # (girdi türü, girdi, çıktı)
        self.not_, self.zayif = [], []
        self.olay, self.kiyas, self.cikti0 = {}, {}, b""
        self.kod_adi = self.eksik_cumle = ""
        self.uzun = m.derin
        self.narg = 4
        self.on, self.agir = (), False              # menüde seçilen satırlar; programın yürütülmesi uzun mu
        from . import sifre
        self.sifre, self.gorulen_yazi = sifre, {}
        sifre.KULLANILAN.clear()
        self.yavas = denet.hiz()
        self.son = time.time() + min(m.kalan() * (0.6 if self.yavas < 1.5 else 0.8), 900 if m.derin else 90 * self.yavas)

    def vakit(self):
        return time.time() < self.son and self.m.vakit()

    # ------------------------------------------------------------ tek yürütme
    def kos(self, satir=(), arg=None, izle=False, **ek):
        self.kosu += 1
        self.son_is = (tuple(satir), list(arg or []))
        g = b"\n".join(satir) + b"\n" if satir else b""
        if self.agir and "basla" not in ek:
            ek["kip"], ek["sure"] = "hizli", max(self.agir * 3, 0.5)
        s = self.t.calis(g, arg if arg is not None else [], sure=ek.pop("sure", 2.0 * self.yavas if not self.uzun else 6.0), sinir=ek.pop("sinir", 1_500_000 if not self.uzun else 8_000_000), izle=izle, **ek)
        for o in s.olay:
            self.olay.setdefault(o, 1)
        if self.sifre.KULLANILAN and len(self.gorulen_yazi) < 3000:
            for x in s.kiyas[:200]:
                self.gorulen_yazi[x[1]] = self.gorulen_yazi[x[2]] = 1
        return s

    def bak(self, s, nasil, girdi=(), bellek=True):
        """Çıktıda veya bellekte flag oluşmuş mu?"""
        b, y = self.m.b, False
        c = bytes(s.cikti)
        giren = b"\0".join(girdi)
        for v, yer in [(c, "programın çıktısında"), (re.sub(rb"[\r\n\t\0\b]+", b"", c), "programın çıktısında (satırlar birleştirilince)")] + [(x, "programın dosyaya yazdığı veride") for x in s.yazi[:200]]:
            y |= self._ara(v, nasil, yer, giren)
        if y:
            return y
        for ad, a_, b_, _ in s.kiyas:
            for x in (a_, b_):
                y |= self._ara(x, nasil, f"{ad} ile karşılaştırılan yazıda", giren)
        for tur, x in s.olay:
            y |= self._ara(x.encode("utf-8", "replace"), nasil, f"{tur} işleminde", giren)
        for x, a_ in s.uretilen.items():
            y |= self._ara(x, nasil, f"{self.yer_ad(a_)} üretilen yazıda", giren)
        if bellek:
            for ad, _, v in self.t.kalan_bellek():
                y |= self._ara(v, nasil, f"{ad} belleğinde", giren)
        return y

    def _ara(self, v, nasil, yer, giren):
        if len(v) < 6 or b"{" not in v and not self.m.b.parantezsiz:
            return False
        y = False
        for w in (v, v[::2] if v.count(0) > len(v) * 0.3 else b""):
            acik = list(self.m.b.acikca(w))
            for x in [*self.m.b.desen.finditer(w), *acik]:
                f = x.group(0)
                if b"  " in f or f in giren or self.statik(f) and "karşılaştırılan" not in yer or BOS_GOVDE.search(f):
                    continue
                f = re.sub(rb"(?i)^\d(?=(?:flag|[a-z]{0,8}ctf)\{)", b"", f)      # "1" + satır sonu + "flag{...}"
                if sahte(f.decode("utf-8", "replace")):     # yem: göster ama aramayı sürdür
                    self.m.flag_bul(f, self.i, nasil, yer)
                    continue
                y = True
                if (f, nasil) in self.gorulen:
                    continue
                self.gorulen.add((f, nasil))
                if f not in self.bulunan:
                    self.bulunan.add(f)
                    self.m.flag_bul(f, self.i, nasil, yer, zorla=x in acik)
                    if re.search(rb"\{-\d{6,}\}$", f):
                        self.m.not_al(f"{f.decode()}: sayı eksi çıktı, çünkü programdaki çarpım 32 bite sığmadı. Kabul edilmezse aynı hesabı Python'da yap (Python'da taşma olmaz), çıkan sayıyı dene.")
        return y

    def _yazdi(self, y, nasil):
        """Değiştirilmiş programın yazdığı yeni yazı"""
        y = b"\n".join(x for x in dict.fromkeys(y.split(b"\n")) if not BOS_GOVDE.search(x.strip()))
        if len(y.strip()) >= 4:
            self.m.metin(y[-20_000:], self.i, nasil + ", programın yazdığı")

    def statik(self, f):
        """Zaten dosyada açık duruyorsa yazı aramasının işi"""
        return f in self.i.v

    # ------------------------------------------------------------ ana akış
    def coz(self):
        m, t = self.m, self.t
        m.durum(f"{self.i.kisa()}: sanal işlemcide yürütülüyor (bilgisayarında çalıştırılmaz)")
        if not koru.adim(self.k, "ilk"):
            self.not_.append("sanal işlemci bu programda çöktü, yürütmeden inceledim")
            return
        s = self.kos(ISARET, [ISARET[0]], kip="yaz")
        if s.neden in ("adım sınırı", "süre"):          # uzun hesap: kancasız, hızlı yürüt
            h = self.t.calis(b"\n".join(ISARET) + b"\n", [ISARET[0]], sure=20 if not self.uzun else 90, kip="hizli")
            self.kosu += 1
            if h.neden != "süre":
                self.agir = h.sure
                self.bak(s, "programı sanal işlemcide yürüt", ISARET, bellek=False)
                h.blok = s.blok
                s = h
        self.ilk = s
        self.cikti0 = bytes(s.cikti)
        self.okur = s.okunan > 0
        self.ana = getattr(t, "ana", 0) or self.st.main
        if self.ana and self.ana in self.st.fonk and not self.st.main:
            self.st.main = self.ana
            self.st.adlar[self.ana] = self.st.fonk[self.ana].ad = "main"
            self.st._kitaplik_isaretle()
        if not self.vm and "fork" in t.kutu:            # çocuk süreç yalnızca hata ayıklayıcı kontrolüyse ana süreci izle
            t.ana_surec = True
            y = self.kos(ISARET, [ISARET[0]], kip="yaz")
            if len(y.blok) > len(s.blok):
                s = y
            else:
                t.ana_surec = False
        self.nasil0 = "programı sanal işlemcide yürüt"
        self.bak(s, self.nasil0, ISARET)
        if not self.vm and getattr(t, "kimlik_izi", None) and not self.bulunan:
            self.kimlik_coz()
        if s.neden.startswith(("geçersiz", "durdu")):
            self.not_.append(f"yürütme yarıda kaldı: {s.neden}, {self.yer_ad(s.yer)}")
        a = self.kos((), [], izle=True)                 # girdisiz
        self.bak(a, self.nasil0)
        self.argli = (bytes(a.cikti) != self.cikti0 or a.blok != s.blok and not self.agir) and not self.okur
        if self.argli:                                  # kaç argüman istiyor?
            for n in range(1, 4):
                x = self.kos((), ISARET[:n], izle=True)
                if x.blok != a.blok or x.cikti != a.cikti:
                    self.narg, self.ilk, self.cikti0 = n, x, bytes(x.cikti)
                    break
        sonsuz = self.ilk.neden in ("adım sınırı", "süre", "çok fazla çıktı") and a.neden == self.ilk.neden
        if sonsuz and not self.bulunan:                 # hiç bitmeyen döngü: büyük olasılıkla oyun
            self.adim("deger_yaz")
        if (self.okur or self.argli) and not (sonsuz and self.bulunan):
            self.adim("_ara_girdi")
            if not self.kabul and not self.bulunan and self.okur and re.search(rb"(?m)^\W*1\W+\S[^\n]*(?:\n.*)*?^\W*2\W+\S", self.cikti0 + bytes(a.cikti)):
                ilk, c0 = self.ilk, self.cikti0         # menü: her seçeneğe gir
                for x in b"123456789":
                    if not self.vakit() or self.kabul or self.bulunan:
                        break
                    self.on = (bytes([x]),)
                    s = self.kos(self.on + tuple(ISARET), izle=True)
                    self.bak(s, self.nasil0, ISARET)
                    if s.blok - ilk.blok:
                        self.ilk, self.cikti0 = s, bytes(s.cikti)
                        self._ara_girdi()
                self.on, self.ilk, self.cikti0 = (), ilk, c0
            elif not self.bulunan and not self.kabul and self.vakit():
                self.adim("pin_dene")
            if not self.kabul and not self.bulunan and self.vakit():
                self.adim("satir_satir")
            if self.okur and not self.vm and not self.bulunan:
                self._rastgele_mi()
                if self.kabul:
                    self._asamalar()
        if not self.bulunan and not self.kabul:
            self.adim("sifre_dene")
        if (not self.bulunan or self.uzun) and self.vakit():
            self.adim("fonksiyonlar")
        if not self.bulunan and self.vakit() and hasattr(self.t, "yazi_isteyen") and koru.adim(self.k, "yaziver"):
            from . import yaziver
            yaziver.anahtar_ara(self)
            if not self.bulunan and not self.kabul:
                yaziver.yazi_degistir(self)
            if not self.bulunan and not self.kabul:
                yaziver.yazi_ver(self)
        if not self.bulunan and self.vakit() and not sonsuz:
            self.adim("deger_yaz")
        if not self.bulunan and self.vakit():
            self.adim("ters_cevir")

    def adim(self, ad):
        """Çözücünün bir adımı: sanal işlemci daha önce burada çöktüyse atla"""
        if koru.adim(self.k, ad):
            getattr(self, ad)()
            koru.adim(self.k, "ara")

    KIM = {"seri": "disk seri numarası", "kullanici": "Windows kullanıcı adı", "bilgisayar": "bilgisayar adı"}

    def kimlik_coz(self):
        """Program yalnızca belli bir bilgisayarda çalışıyor (HWID): beklenen seri numarasını, kullanıcı adını karşılaştırmalardan bul"""
        t, asil = self.t, dict(self.t.kimlik)
        deg = set()
        for _ in range(80):
            if not self.vakit():
                break
            s = self.kos(ISARET, [ISARET[0]], izle=True)
            seri = t.kimlik["seri"]
            yeni = None
            for _, a, b, _ in s.kiyas[::-1]:            # strcmp(kullanıcı, "beklenen")
                for x, y in ((a, b), (b, a)):
                    x, y = x.replace(b"\0", b""), y.replace(b"\0", b"")
                    if x != y:
                        yeni = next(((k, y) for k in ("kullanici", "bilgisayar") if x.lower() == t.kimlik[k].lower() and 1 <= len(y) <= 60), None) or next((("seri", int(y, 16)) for f in ("%08x", "%x") if x.lower() == (f % seri).encode() and re.fullmatch(rb"[0-9a-fA-F]{1,8}", y)), None)
                    if yeni:
                        break
                if yeni:
                    break
            for _, a, b, n in s.cmp[::-1] if not yeni else ():
                if a == b:
                    continue
                for x, y in ((a, b), (b, a)):
                    if x == seri and n == 32:
                        yeni = ("seri", y)
                    elif 32 < x < 127 and 32 < y < 127:
                        h = "%08x" % seri
                        c = chr(x).lower()
                        if "seri" in t.kimlik_izi and h.count(c) >= 1 and chr(y).lower() in "0123456789abcdef":
                            j = next((j for j in range(8) if h[j] == c and ("seri", j) not in deg), -1)
                            if j >= 0:
                                deg.add(("seri", j))
                                yeni = ("seri", int(h[:j] + chr(y).lower() + h[j + 1:], 16))
                        for k in ("kullanici", "bilgisayar") if not yeni else ():
                            w = t.kimlik[k]
                            j = next((j for j in range(len(w)) if w[j] == x and (k, j) not in deg), -1)
                            if k in t.kimlik_izi and j >= 0:
                                deg.add((k, j))
                                yeni = (k, w[:j] + bytes([y]) + w[j + 1:])
                                break
                    if yeni:
                        break
                if yeni:
                    break
            if not yeni:
                break
            t.kimlik[yeni[0]] = yeni[1]
            nasil = "programı beklediği bilgisayardaymış gibi yürüt (" + ", ".join(f"{self.KIM[k]} {'%08X' % t.kimlik[k] if k == 'seri' else t.kimlik[k].decode('latin-1')}" for k in t.kimlik if t.kimlik[k] != asil[k]) + ")"
            if self.bak(self.kos(ISARET, [ISARET[0]]), nasil, ISARET):
                self.m.r.ekle("BEKLENEN BİLGİSAYAR", f"{self.i.kisa()}: " + nasil[nasil.index("(") + 1:-1])
                return
        if deg or t.kimlik != asil:
            t.kimlik = asil

    def _sansa_bagli(self, yeni):
        """rand() ile seçilen denetimlerden yalnızca biri mi geçildi?"""
        satir, arg = self.son_is
        y = 0
        try:
            for i in range(10):
                self.t.rand_sabit = 7 * i + 3
                y += yeni.strip() not in bytes(self.kos(satir, arg).cikti)
        finally:
            self.t.rand_sabit = None
        self.son_is = (satir, arg)
        return y > 2

    def _rastgele_mi(self):
        """Program her çalışmada rastgele başka bir denetim yapıyorsa bulunan girdi yalnızca birinden geçer"""
        if not any(a.startswith("saat") or "tohum" in a or "rastgele" in a for a, _ in self.olay) and "rand" not in self.t.kutu:
            return
        if not self.kabul:
            y = set()
            try:
                for i in range(10):
                    self.t.rand_sabit = 7 * i + 3
                    y.add(frozenset(self.kos(*self._girdi(ISARET), izle=True).blok))
            finally:
                self.t.rand_sabit = None
            if len(y) > 5:
                self.not_.append("program her çalıştığında rastgele başka bir denetim yapıyor (rand). Doğru girdi hepsinden birden geçmeli: denetimleri Ghidra'da tek tek oku, Z3 ile birlikte çöz")
            return

    def _asamalar(self):
        """Bomba soruları: ilk parola kabul edilince program yenisini soruyor"""
        while self.vakit() and len(self.kabul) < 10 and (not self.bulunan or self.uzun):
            once, on = list(self.kabul), self.on
            yeni = tuple(self.kabul[-1][1])
            s = self.kos(yeni + tuple(ISARET), izle=True)
            if self.t.gk <= len(b"\n".join(yeni)) + 1 or yeni == on:
                break
            c0, ilk = self.cikti0, self.ilk
            self.bak(s, self.nasil0, ISARET)
            self.on, self.ilk, self.cikti0, self.kabul, self.asama = yeni, s, bytes(s.cikti), [], len(once) + 1
            self._ara_girdi()
            if not self.kabul:
                self.not_.append(f"program aşama aşama parola soruyor. {len(once)}. aşama geçildi, {len(once) + 1}. aşama çözülemedi")
                self.on, self.ilk, self.cikti0, self.kabul = on, ilk, c0, once
                break
            self.kabul = once + self.kabul[:1]
            self.on = on

    asama = 0

    def satir_satir(self):
        """Program satır satır başka şeyler istiyor (bomba soruları): yazı, "4 7 19 3" gibi sayılar... Her satırı sırayla öğren"""
        if not self.okur or self.vm or self.agir:
            return
        on, s = [], None
        kos = lambda y: self.kos(self.on + tuple(on) + (y,) + tuple(ISARET[1:]), izle=True)
        A = [81647, 53921, 97283, 60413, 74869, 38197]
        for _ in range(12):
            if not self.vakit():
                return
            bulundu = None
            s = kos(ISARET[0])
            if self.t.gk <= len(b"\n".join(self.on + tuple(on))) + bool(on or self.on):       # başka satır okumuyor
                break
            for ad, x, y, _ in s.kiyas:                 # yazı istiyor
                for p, q in ((x, y), (y, x)):
                    if p.rstrip(b"\r\n") == ISARET[0] and 0 < len(q.strip()) < 200 and b"\n" not in q.strip():
                        bulundu = bulundu or q.rstrip(b"\r\n\0")
            if bulundu is None:                         # yazı, ama strcmp ile değil
                for n in sorted({q for _, x, y, _ in s.cmp for p, q in ((x, y), (y, x)) if p == len(ISARET[0]) and 2 < q < 100})[:4]:
                    bulundu = bulundu or self._parcali(n, kos)
            if bulundu is None:                         # sayılar istiyor
                for ayrac in (b" ", b",", b"-"):
                    d, hic = list(A), 0
                    for _ in range(12):
                        t = kos(ayrac.join(b"%d" % x for x in d))
                        z = next(((j, q - (1 << n) if q >> n - 1 else q) for _, x, y, n in t.cmp if n >= 32 for p, q in ((x, y), (y, x)) for j, w in enumerate(d) if p == w and q != w and w == A[j]), None)
                        if z is None or not self.vakit():
                            break
                        d[z[0]], hic = z[1], hic + 1
                    if hic:
                        k = max(j for j in range(len(A)) if d[j] != A[j]) + 1
                        bulundu = ayrac.join(b"%d" % x for x in d[:k])
                        break
            if bulundu is None:
                break
            on.append(bulundu)
        if len(on) < 2 or len(on) >= 4 and any(on[k:] == on[:-k] for k in range(1, len(on) // 2 + 1)):      # 1, 256, 1, 256...: menüye dönüp duruyor, parola değil
            return
        s = self.kos(self.on + tuple(on), izle=True)
        nasil = f"programın sırayla istediği {len(on)} satırı karşılaştırmalardan öğren"
        if not (self.bak(s, nasil, on) or self.kabul):
            self.kabul_mu(s, on, "yazı", nasil)
        if not self.kabul and len(s.blok - self.ilk.blok) > 3:
            self.kabul.append(("yazı", on, bytes(s.cikti).strip()[-300:]))

    def _ara_girdi(self):
        for f in (self.yazi_ogren, self.sayi_ogren, self.cizge_dene, self.harf_harf) if not getattr(self.m, "rust", False) else (self.yazi_ogren, self.sayi_ogren, self.harf_harf, self.cizge_dene):
            if self.bulunan and not self.uzun or not self.vakit() or self.kabul or self.agir > 0.3 and f != self.yazi_ogren:
                break
            f()

    def sifre_dene(self):
        """Program girdiyi AES gibi bir şifreyle şifreleyip sabitle karşılaştırıyorsa: aynı anahtarla sabiti geri çöz"""
        import base64
        import binascii
        for ad, kip, k, iv, dolgu in list(self.sifre.KULLANILAN)[:60]:
            for v in list(self.gorulen_yazi)[:1500]:
                hal = [("", v)]
                if re.fullmatch(rb"[0-9a-fA-F]{16,}\s*", v) and len(v.strip()) % 2 == 0:
                    hal.append(("Hex", binascii.unhexlify(v.strip())))
                if re.fullmatch(rb"[\w+/\-\s]{8,}={0,2}\s*", v):
                    try:
                        hal.append(("Base64", base64.b64decode(b"".join(v.split()).replace(b"-", b"+").replace(b"_", b"/") + b"==")))
                    except (binascii.Error, ValueError):
                        pass
                for kod, w in hal:
                    if len(w) < 8 or ad != "RC4" and kip in ("ECB", "CBC") and len(w) % (16 if ad == "AES" else 8):
                        continue
                    try:
                        y = self.sifre.rc4(k, w) if ad == "RC4" else self.sifre.blok(ad, kip, k, iv, w, True, dolgu, 128)
                    except (ValueError, KeyError, IndexError):
                        continue
                    y = y.rstrip(b"\0")
                    if len(y) < 4 or not all(32 <= c < 127 or c >= 0xC3 for c in y):
                        continue
                    a = k.decode() if all(32 <= c < 127 for c in k) else k.hex()
                    nasil = f"programın karşılaştırdığı şifreli yazıyı programın kendi anahtarıyla çöz ({ad}{'-' + kip if kip else ''}, anahtar {a}" + (f", IV {iv.hex()}" if iv and kip != "ECB" else "") + (f", önce {kod}" if kod else "") + ")"
                    s = self.kos(*self._girdi([y] + list(ISARET[1:4])))
                    if self.bak(s, nasil, []) | self.kabul_mu(s, [y], "yazı", nasil):
                        return
                    self.m.metin(y, self.i, nasil)

    def cizge_dene(self):
        """Girdiyi blok blok şifreleyip karşılaştıran denetimler (TEA, Feistel, S-kutusu): denklemleri kaydet, geriye çöz"""
        from flaglens.bicim import govde_puani

        def kos(p):
            a, b = self._girdi([p] + list(ISARET[1:4]))
            self.kosu += 1
            self.t.calis(b"\n".join(a) + b"\n" if a else b"", b, sure=2.0 * self.yavas, sinir=2_000_000)

        def puan(p):
            y = p.decode("latin-1")
            return govde_puani(y) + sum(c.isalnum() or c in "_{}" for c in y) / max(1, len(y))
        nasil = "denetimdeki her işlemi kaydet, karşılaştırmalardan geriye doğru çöz"
        on = [x.encode() + b"{" for x in self.m.b.parantezli[:2]] if self.m.b.verildi else []
        bic = re.search(b"(?i)" + re.escape(on[0]), self.i.v) if on else None
        bic = bic.group(0) if bic else on[0] if on else b""
        on = list(dict.fromkeys([bic] + on)) if bic else on      # programdaki yazılışı: hiCTF{
        uz = self._uzunluk(lambda v: self.kos(*self._girdi([v] * 4), izle=True, sinir=400_000, sure=1.0)) or ()
        for y, self.tek in self.denet.coz(kos, [b""] + on, min(self.son, time.time() + (45 * self.yavas if not self.uzun else 200)), puan, bicim=bic, ipucu=uz, yavas=self.yavas):
            s = self.kos(*self._girdi([y] + list(ISARET[1:4])))
            v = self.bak(s, f"{nasil} ({y.decode('latin-1')})", [y])
            if self.kabul_mu(s, [y], "yazı", f"{nasil} ({y.decode('latin-1')})") or v:
                return

    def pin_dene(self):
        """Program sayı bekliyorsa ve küçük bir sayıysa: 0000-9999 dene"""
        a, b = self.kos(*self._girdi([b"73519462"] * 4)), self.kos(*self._girdi([b"Qw7zKx1"] * 4))
        if a.blok == b.blok or self.agir or a.neden in ("süre", "adım sınırı"):
            return
        t, taban = time.time(), {bytes(a.cikti), bytes(b.cikti)}
        gor = set(a.blok | b.blok)
        for n in range(100_000 if self.uzun else 10_000):
            if n == 200 and (time.time() - t) * (50 if not self.uzun else 5) > (25 if not self.uzun else 300) or n % 256 == 0 and not self.vakit():
                return
            for g in dict.fromkeys((b"%d" % n, b"%04d" % n)):
                s = self.kos(*self._girdi([g] * 4))
                c = bytes(s.cikti)
                if c in taban and not s.blok - gor:
                    continue
                gor |= s.blok
                nasil = f"0000-9999 arasındaki sayıları dene ({g.decode()})"
                if self.bak(s, nasil, [g]):
                    self.kabul_mu(s, [g], "sayı", nasil)
                    return
                if self.kabul_mu(s, [g], "sayı", nasil):
                    return
                if len(taban) < 200:
                    taban.add(c)

    def _onek(self, nasil):
        if self.asama:
            return f"{self.asama}. aşama, önce {b' / '.join(self.on).decode('utf-8', 'replace')} yaz, " + nasil
        return nasil if not self.on else f"menüde {b', '.join(self.on).decode('latin-1')} seç, " + nasil

    def cikti_iyi(self, s):
        c = bytes(s.cikti)
        return bool(OLUMLU.search(c.replace(self.cikti0, b""))) and not OLUMSUZ.search(self._yeni(c))

    def _yeni(self, c):
        """İlk yürütmedekinden farklı olan son bölüm"""
        n = 0
        while n < min(len(c), len(self.cikti0)) and c[n] == self.cikti0[n]:
            n += 1
        while 0 < n < len(c) and c[n - 1:n].isalpha():      # kelimenin ortasından başlama ("Te|krar", "Te|brikler")
            n -= 1
        return c[n:]

    def kabul_mu(self, s, girdi, tur, nasil):
        """Girdi doğru bulunduysa kaydet"""
        nasil = self._onek(nasil)
        c = bytes(s.cikti)
        if c == self.cikti0 and s.blok <= self.ilk.blok:
            return False
        yeni = self._yeni(c)
        ters0 = [x.span() for x in TERS.finditer(self.cikti0)]
        eski = {x.group(0).lower() for r in (OLUMLU, OLUMSUZ) for x in r.finditer(self.cikti0) if r is OLUMSUZ or not any(a <= x.start() < b for a, b in ters0)}
        kotu = {x.group(0).lower() for x in OLUMSUZ.finditer(yeni)}
        ters = [x.span() for x in TERS.finditer(yeni)]
        iyi = {x.group(0).lower() for x in OLUMLU.finditer(yeni) if not any(a <= x.start() < b for a, b in ters)} - eski | {x.group(0) for x in self.m.b.desen.finditer(yeni) if x.group(0) not in self.cikti0}
        if not yeni.strip() or kotu and not iyi or kotu & eski and not self.m.b.desen.search(yeni):
            return False
        if not iyi and self._tek_dogru(s, girdi):
            iyi = {yeni}
        if not iyi:                     # farklı yanıt verdi ama "doğru" demedi
            if (tur, girdi) not in [x[:2] for x in self.zayif]:
                self.zayif.append((tur, girdi, list(self.on), yeni.strip()[:300]))
            return False
        if "rand" in getattr(self.t, "kutu", ()) and not self.vm and self._sansa_bagli(yeni):
            return False
        k = c.rfind(yeni)                                # "granted" değil "Access granted": satırın başından göster
        if k > 0:
            yeni = c[c.rfind(b"\n", 0, k) + 1:]
        self.kabul.append((tur, list(self.on) + girdi, yeni.strip()[:300]))
        for g in girdi:
            g = g.strip()
            if self.m.b.desen.fullmatch(g):             # kabul edilen parola flag'in kendisi
                self.bulunan.add(g)
                self.m.flag_bul(g, self.i, nasil, "programın kabul ettiği girdi", zorla=self.tek)
        return True

    def _tek_dogru(self, s, girdi):
        """Mesajın dilini bilmeden: girdinin tek harfi değişince program hep aynı "yanlış" yanıtına dönüyor mu?"""
        satir, arg = self.son_is
        g = girdi[-1] if girdi else b""
        c = bytes(s.cikti)
        if len(g) < 3 or not (g in satir or g in arg):
            return False
        if g.isdigit():
            d = [b"%d" % (int(g) + k) for k in (1, -1, 11)]
        else:
            d = [g[:k] + (b"Q" if g[k:k + 1] != b"Q" else b"W") + g[k + 1:] for k in (0, len(g) // 2, len(g) - 1)]
        e = set()
        for x in d:
            y = self.kos(tuple(x if z == g else z for z in satir), [x if z == g else z for z in arg])
            e.add(bytes(y.cikti))
            if y.neden not in ("bitti", s.neden) and "çıkış" not in y.neden:
                return False
        self.son_is = (satir, arg)
        if c in e or len({z.strip()[-12:] for z in e}) != 1:
            return False
        yanlis = next(iter(e)).strip().split(b"\n")[-1]
        return not c.strip().endswith(yanlis[-12:]) or bool(OLUMSUZ.search(yanlis)) and not OLUMSUZ.search(c.strip().split(b"\n")[-1]) if yanlis else True

    # ------------------------------------------------------------ 1) strcmp ile karşılaştırılan yazı
    def _girdi(self, l_):
        return (self.on + tuple(l_), [l_[0]]) if self.okur else ((), list(l_)[:self.narg])

    def yazi_ogren(self):
        l_ = list(ISARET)
        denenen = set()
        for tur in range(40):
            g, a = self._girdi(l_)
            s = self.kos(g, a, izle=True)
            if self.bak(s, self._nasil(l_), l_) and tur:
                self.kabul_mu(s, self._degisen(l_), "yazı", self._nasil(l_))
                return
            if tur and self.kabul_mu(s, self._degisen(l_), "yazı", self._nasil(l_)):
                return
            degisti = False
            for ad, x, y, _ in s.kiyas:
                x, y = x.rstrip(b"\r\n"), y.rstrip(b"\r\n")
                for a_, b_ in ((x, y), (y, x)):
                    for j, e in enumerate(l_):
                        n = len(a_)
                        esit = a_ == e or ad in ("strncmp", "memcmp") and n >= 3 and (e[:n] == a_ or a_.rstrip(b"\0") == e) or ad in ("strstr", "std::string find") and a_ == e
                        yeni = b_.rstrip(b"\0") if ad in ("memcmp", "strncmp") else b_
                        if esit and yeni and yeni != a_ and yeni != e[:len(yeni)] and b"\n" not in yeni and (j, yeni) not in denenen and e in ISARET:
                            denenen.add((j, yeni))
                            self.kiyas.setdefault((ad, yeni), 1)
                            l_[j] = yeni if ad not in ("strstr", "std::string find") else yeni
                            degisti = True
                            break
                    if degisti:
                        break
                if degisti:
                    break
            if not degisti:
                degisti = self._parca(s, l_, denenen)
            if not degisti:
                break
        self.l_ = l_
        if l_ != ISARET:
            self.not_.append("programın yazdığın girdiyle karşılaştırdığı yazılar: " + ", ".join(repr(x.decode("utf-8", "replace")) for x in self._degisen(l_)))

    def _parca(self, s, l_, denenen):
        """Derleyici strcmp yerine 2-8 baytlık sayılarla karşılaştırmışsa: girdinin o parçasını karşısındakiyle değiştir"""
        for a, x, y, n in s.cmp:
            w = n // 8
            if w < 2 or x == y:
                continue
            for p, q in ((x, y), (y, x)):
                b, c = p.to_bytes(w, "little"), q.to_bytes(w, "little")
                g = c.rstrip(b"\0")
                if not g or not all(32 <= z < 127 or z >= 0xC3 for z in g) or len(g) < 2 and len(c) > 2 and b.count(0):
                    continue
                for j, e in enumerate(l_):
                    e0 = e + b"\0" * 8
                    k = e0.find(b)
                    if k < 0 or k >= max(len(e), 1) or (j, k, c) in denenen or w == 2 and e0.count(b) > 1 or sum(z in e for z in b) < 2:
                        continue
                    denenen.add((j, k, c))
                    yeni = bytearray(e[:k] + c)
                    if 0 in yeni:
                        yeni = yeni[:yeni.index(0)]
                    elif len(e) > k + w:
                        yeni += e[k + w:]
                    else:
                        yeni += b"Wv8Yq2Zr"             # devamı da öğrenilsin
                    l_[j] = bytes(yeni)
                    return True
        return False

    def _degisen(self, l_):
        return [x for x, y in zip(l_, ISARET) if x != y]

    def _nasil(self, l_):
        d = self._degisen(l_)
        return self.nasil0 if not d else "karşılaştırılan parolayı öğren (" + ", ".join(x.decode("utf-8", "replace") for x in d) + "), programa yaz"

    # ------------------------------------------------------------ 2) sayıyla karşılaştırma (PIN)
    def sayi_ogren(self):
        o_ = getattr(self, "l_", ISARET)
        sab = {j: x for j, x in enumerate(o_) if x != ISARET[j]}
        yz = lambda d: [sab.get(j, b"%d" % x) for j, x in enumerate(d)]
        l_ = yz(SAYI)
        ilk = self.kos(*self._girdi(l_), izle=True)
        self.bak(ilk, self.nasil0, l_)
        taban, denenen = ilk, set()
        deger = list(SAYI)
        for _ in range(40):
            aday = []
            for a, x, y, n in taban.cmp:
                for p, q in ((x, y), (y, x)):
                    for j, d in enumerate(deger):
                        if p == d & (1 << n) - 1 and n >= 16 and q != p and (j, q) not in denenen:
                            z = q - (1 << n) if q >> n - 1 and n >= 32 else q
                            aday.append((j, q, z))
            if not aday:
                aday = self._dogrusal(taban, deger, yz, denenen)
            aday = list(dict.fromkeys(aday))[:30]
            if not aday or not self.vakit():
                break
            ilerledi = False
            for j, q, z in aday:
                denenen.add((j, q))
                for w in (z, z + 1, z - 1):
                    yd = deger[:j] + [w] + deger[j + 1:]
                    g = yz(yd)
                    s = self.kos(*self._girdi(g), izle=True)
                    nasil = f"karşılaştırılan sayıyı öğren ({', '.join(str(x) for x, y in zip(yd, SAYI) if x != y)}), programa yaz"
                    degisen = [x for x, y in zip(g, l_) if x != y or x in sab.values()]
                    if self.bak(s, nasil, g):
                        self.kabul_mu(s, degisen, "sayı", nasil)
                        return
                    if self.kabul_mu(s, degisen, "sayı", nasil):
                        return
                    if len(s.blok - taban.blok) and w == z:
                        deger, taban, ilerledi = yd, s, True
                        break
                if ilerledi:
                    break
            if not ilerledi:
                break

    def _dogrusal(self, taban, deger, yz, denenen):
        """Girdi a×n+b biçiminde işlenip karşılaştırılıyorsa: iki yürütmeden a ve b'yi bul, denklemi çöz"""
        c = []
        t0 = {}
        for a, x, y, n in taban.cmp:
            t0.setdefault(a, []).append((x, y, n))
        for j in range(len(deger)):
            yd = list(deger)
            yd[j] += 1
            s = self.kos(*self._girdi(yz(yd)), izle=True)
            say = {}
            for a, x, y, n in s.cmp:
                k = say[a] = say.get(a, -1) + 1
                if a not in t0 or k >= len(t0[a]):
                    continue
                x0, y0, _ = t0[a][k]
                for p, p0, q, q0 in ((x, x0, y, y0), (y, y0, x, x0)):
                    if p == p0 or q != q0:
                        continue
                    M = 1 << n
                    e = p - p0 & M - 1
                    e = e - M if e >> n - 1 else e
                    f = q - p0 & M - 1
                    f = f - M if f >> n - 1 else f
                    if e and f % e == 0:
                        z = deger[j] + f // e
                    elif e % 2:
                        z = (deger[j] + f * pow(e, -1, M)) % M
                    else:
                        continue
                    if (j, z) not in denenen and abs(z) < 1 << 63:
                        c.append((j, z, z))
        return c

    # ------------------------------------------------------------ 3) harf harf bulma
    def _puan(self, s, uzunluk):
        """Kaç karşılaştırma tutmuş? Doğru harf bu sayıyı artırır."""
        p = 0
        for a, x, y, n in s.cmp:
            if a not in self.ilgisiz and x == y:
                p += 1
        for ad, x, y, _ in s.kiyas:
            p += sum(q == r for q, r in zip(x, y)) * 2
            k = 0                                       # her harf bir öncekine bağlıysa (zincir) sonraki eşitlikler rastlantıdır: baştan tutan kısım önemli
            while k < min(len(x), len(y)) and x[k] == y[k]:
                k += 1
            p += 10 * k
        return p

    def harf_harf(self):
        """Girdinin her karakterini, karşılaştırmaların tutmasına bakarak bul"""
        o_ = getattr(self, "l_", ISARET)
        sab = {j: x for j, x in enumerate(o_) if x != ISARET[j]}
        g = lambda v: self._girdi([sab.get(j, v) for j in range(4)])
        kos = lambda v: self.kos(*g(v), izle=True, sinir=400_000, sure=1.0)
        # hangi karşılaştırmalar girdiye bağlı?
        A, B = bytes(range(65, 91)) + bytes(range(97, 123)), bytes(range(66, 91)) + bytes(range(97, 123)) + b"A"
        uz = self._uzunluk(kos)
        self.kesin_uz = []
        d = self._dongu(A, B, kos)
        uz = list(dict.fromkeys([x for x in self.kesin_uz if 3 < x < 200] + (uz or []) + d))
        if not uz:
            uz = [40]
        for n in uz[:4 if not self.uzun else 12]:
            if not self.vakit() or self.bulunan and not self.uzun or self.kabul:
                return
            a, b = kos((A * 5)[:n]), kos((B * 5)[:n])
            x, y = {}, {}
            for s, d in ((a, x), (b, y)):
                for q in s.cmp:
                    d.setdefault(q[0], []).append(q[1:3])
            self.ilgi = {q for q in x if x[q] != y.get(q)} | {q for q in y if y[q] != x.get(q)}
            self.ilgisiz = x.keys() | y.keys()
            self.ilgisiz -= self.ilgi
            if n >= 4:
                v = self._parcali(n, kos)
                if v and self._son_dene(v, kos):
                    return
            if not self.ilgi and not any(q[1:3] != r[1:3] for q, r in zip(a.kiyas, b.kiyas)):
                continue
            self._doldur(n, kos)
        if not self.kabul and not self.bulunan and self.vakit():
            self._demet(kos, A, B)

    def _demet(self, kos, A, B):
        """Girdi önce kodlanıp (Base64 gibi) sonra karşılaştırılıyorsa: karşılaştırılan yazıyı baştan uzatan harfleri ara"""
        hedef = yer = None
        for n in [24] + self._katli(kos)[:5]:
            x, y = kos((A * 5)[:n]), kos((B * 5)[:n])
            for q, r in zip(x.kiyas, y.kiyas):
                for j in (1, 2):
                    if hedef is None and q[j] == r[j] and q[3 - j] != r[3 - j] and 6 <= len(q[j]) < 600:
                        hedef, yer = q[j], q[3]
            if hedef:
                break
        if hedef is None:
            return

        def bak(v):
            s = kos(v)
            for k in s.kiyas:
                if k[3] == yer and hedef in k[1:3]:
                    z = k[2] if k[1] == hedef else k[1]
                    n = 0
                    while n < min(len(z), len(hedef)) and z[n] == hedef[n]:
                        n += 1
                    return n, len(z)
            return 0, -1
        uz = [n for n in range(3, max(100, n + 3)) if bak((A * 5)[:n])[1] == len(hedef)]

        def kodla(v):
            for k in kos(v).kiyas:
                if k[3] == yer and hedef in k[1:3]:
                    return k[2] if k[1] == hedef else k[1]
        for v, ad in self._taban_coz(hedef, kodla, uz):
            self.kod_adi = ad
            if self._son_dene(v, kos) or self.kabul:
                return
            self.kod_adi = ""
        for n in uz[-1:] + uz[:-1][::-1][:3]:
            demet, en, bos = [b""], 0, 0
            for i in range(n):
                puan = {}
                for d in demet:
                    if not self.vakit():
                        return
                    for h in HARF:
                        v = d + bytes([h])
                        puan[v] = bak(v + b"~" * (n - i - 1))[0]
                m = max(puan.values())
                bos = bos + 1 if m <= en else 0
                en = max(en, m)
                demet = [v for v, p in puan.items() if p == m][:128]
                if bos > 3 or len(demet) == 128 and i > 2:
                    break
            else:
                for v in demet[:20]:
                    if bak(v)[0] == len(hedef) and (self._son_dene(v, kos) or self.kabul):
                        return

    def _uzunluk(self, kos):
        """Programın beklediği uzunluk: girdi uzayınca değişen, sabit bir sayıyla yapılan karşılaştırma"""
        c = {}
        for n in (5, 6, 9):
            s = kos((b"Qw7zKx1Jd4pVn2")[:n])
            for a, x, y, b in s.cmp:
                for p, q in ((x, y), (y, x)):
                    if p in (n, n + 1) and 2 < q < 200:
                        c.setdefault((a, q, p - n), set()).add(n)
        u = list(dict.fromkeys(q - ek for (a, q, ek), s in c.items() if len(s) == 3))
        if len(u) > 3:                                  # çok aday var (Rust, C++): programı yeni bir yere götüren boy önce
            r = {n: kos((b"Qw7zKx1Jd4pVn2Hm9tRb3Gs6fLc5" * 8)[:n]) for n in u[:40] if n > 0}
            say = {}
            for s in r.values():
                for b in s.blok:
                    say[b] = say.get(b, 0) + 1
            en = min((len(s.kiyas) for s in r.values()), default=0)
            u = sorted(r, key=lambda n: (-(len(r[n].kiyas) > en), -sum(say[b] == 1 for b in r[n].blok)))
        return u or None

    def _katli(self, kos):
        """Girdi önce kodlanıyorsa (Base64, Base32, hex) karşılaştırılan boy girdiyle orantılı büyür: doğru boyu oranla bul"""
        if self.vm:
            return []
        c, M = {}, b"Qw7zKx1Jd4pVn2Hm9tRb3Gs6fLc5" * 8
        for n in (12, 30, 60):
            for a, x, y, b in kos(M[:n]).cmp:
                c.setdefault((a, 0, y), {})[n] = x
                c.setdefault((a, 1, x), {})[n] = y
        u = []
        for (a, j, q), d in c.items():
            if len(d) == 3 and 8 <= q < 600 and d[60] > d[30] > d[12] >= 12 and d[60] > 66 and abs((d[60] - d[30]) / 30 - (d[30] - d[12]) / 18) < 0.35:
                n = round(q * 60 / d[60])
                u += [x for x in (n, n - 1, n + 1, n - 2, n + 2) if x > 2]
        iyi = []
        for n in list(dict.fromkeys(u))[:15]:
            s = kos(M[:n])
            if any(x == y and (a, 0, y) in c and len(c[a, 0, y]) == 3 and c[a, 0, y][60] != y or x == y and (a, 1, x) in c and len(c[a, 1, x]) == 3 and c[a, 1, x][60] != x for a, x, y, _ in s.cmp):
                iyi.append(n)
        return iyi

    def _taban_coz(self, hedef, kodla, boylar):
        """Girdiyi Base64, Base32 veya hex gibi (alfabesi değiştirilmiş de olabilir) kodlayan program: harf tablosunu deneyerek öğren, hedefi geri çöz"""
        for n in boylar:
            for bit in (6, 5, 4):
                if abs(len(hedef.rstrip(b"=")) - -(-n * 8 // bit)) > 1:
                    continue
                tablo, ters = {}, {}
                for t in range(14):
                    v = bytes(HARF[(k * k * 7 + t * 31 + k * (t + 3)) % len(HARF)] for k in range(n))
                    z = kodla(v)
                    if z is None:
                        break
                    b = "".join(f"{x:08b}" for x in v)
                    b += "0" * (-len(b) % bit)
                    for k in range(0, len(b), bit):
                        h = z[k // bit] if k // bit < len(z) else None
                        if h is None or tablo.setdefault(b[k:k + bit], h) != h or ters.setdefault(h, b[k:k + bit]) != b[k:k + bit]:
                            break
                    else:
                        continue
                    break
                else:
                    b = "".join(ters.get(h, "x" * bit) for h in hedef.rstrip(b"="))[:n * 8]
                    y = [b[k:k + 8] for k in range(0, len(b), 8)]
                    if sum("x" in h for h in y) <= 2:
                        yield bytes(63 if "x" in h else int(h, 2) for h in y), {6: "Base64", 5: "Base32", 4: "Base16"}[bit]
                    break

    def _dongu(self, A, B, kos):
        """Uzunluk denetimi yoksa: girdiye bağlı karşılaştırma kaç kez yapılıyor, sayaç kaça kadar gidiyor?"""
        a, b = kos((A * 5)[:70]), kos((B * 5)[:70])
        x, y = {}, {}
        for s, d in ((a, x), (b, y)):
            for q in s.cmp:
                d.setdefault(q[0], []).append(q[1:3])
        c = [len(x[q]) for q in x if x[q] != y.get(q)]
        for q in x.values():
            for j in (0, 1):
                t, u = {z[j] for z in q}, [z[1 - j] for z in q]
                if len(t) == 1 and len(u) > 3 and all(v - w == 1 for v, w in zip(u[1:], u)):
                    c.append(len(u) if u[-1] != next(iter(t)) or u[0] else len(u) - 1)
        for q, r in zip(a.kiyas, b.kiyas):              # strcmp'in sabit kalan tarafı
            for j in (1, 2):
                if q[j] == r[j] and q[3 - j] != r[3 - j]:
                    self.kesin_uz.append(len(q[j].rstrip(b"\r\n")))
        c = [n for n in c if 4 <= n < 70]
        return sorted(set(c), key=lambda n: -c.count(n))

    def _parcali(self, n, kos):
        """Yazı 8, 4, 2 harflik parçalar hâlinde sayı gibi karşılaştırılıyorsa (Go, Rust, -O2): parçaları sırayla öğren"""
        v = bytearray(AYRI[j % len(AYRI)] for j in range(n))
        belli = bytearray(n)
        for _ in range(n // 2 + 3):
            yeni = False
            for a, x, y, b in kos(bytes(v)).cmp:
                if b < 8 or x == y:
                    continue
                for p, q in ((x, y), (y, x)):
                    w, u = p.to_bytes(b // 8, "little"), q.to_bytes(b // 8, "little")
                    yer = [k for k in range(n - len(w) + 1) if not any(belli[k:k + len(w)]) and v[k:k + len(w)] == w]
                    k = yer[0] if len(yer) == 1 else -1
                    if k >= 0 and all(32 <= c < 127 or c >= 0xC2 for c in u) and (b > 8 or sum(belli) * 2 >= n - 1):
                        v[k:k + b // 8], belli[k:k + b // 8], yeni = u, b"\1" * (b // 8), True
                        break
                if yeni:
                    break
            if not yeni:
                break
        return bytes(v) if all(belli) else None

    def _doldur(self, n, kos):
        on = next((x for x in self.m.b.ipler if self.m.b.verildi), b"")
        dogru = bytearray(b"\x01" * n)
        belli = [False] * n
        en = self._puan(kos(bytes(dogru).replace(b"\x01", b"~")), n)
        # 3a) doğrudan karşılaştırma: girdi[i] == sabit
        for _ in range(n + 4):
            if not self.vakit():
                return
            v = bytearray(dogru)
            bos = [i for i in range(n) if not belli[i]]
            if not bos:
                break
            isaret = {}
            for j, i in enumerate(bos):
                v[i] = AYRI[j % len(AYRI)]
                isaret.setdefault(v[i], []).append(i)
            s = kos(bytes(v))
            yeni = False
            sayac, gur = {}, {}
            for a, x, y, b in s.cmp:                    # girdiyi okuyan kitaplık kodu her harfi aynı sayıyla karşılaştırır
                for p, q in ((x, y), (y, x)):
                    if p in isaret and p != q:
                        gur.setdefault((a, q), set()).add(p)
            for a, x, y, b in s.cmp:
                if a in self.ilgisiz or x == y:
                    continue
                for p, q in ((x, y), (y, x)):
                    if p in isaret and len(isaret[p]) == 1 and 32 <= q < 127 and len(gur[a, q]) < 4:
                        i = isaret[p][0]
                        w = bytearray(v)
                        w[i] = q
                        if not belli[i] and (i, q) not in sayac:
                            sayac[(i, q)] = 1
                            z = kos(bytes(w))
                            if len(z.kiyas) < len(s.kiyas) or q == 32 and i in (0, n - 1):
                                continue                # baştaki ve sondaki boşluğu silen kod (trim): harf denetimi değil
                            if self._puan(z, n) > self._puan(s, n) or len(z.blok) > len(s.blok):
                                dogru[i], belli[i], yeni = q, True, True
            if not yeni:
                break
        bas = next((i for i, x in enumerate(belli) if not x), n)
        if 4 <= bas < n and sum(belli) == bas and self._son_dene(bytes(dogru[:bas]), kos):
            return
        # 3b) harf harf deneme: puanı artıran tek harf
        say = 0
        for tur in range(2):
            ilerledi = False
            for i in range(n):
                if belli[i]:
                    continue
                if not self.vakit():
                    break
                v = bytearray(x if belli[j] else 126 for j, x in enumerate(dogru))
                puan = {}
                for h in ([on[i]] if i < len(on) else []) + list(HARF):
                    v[i] = h
                    s = kos(bytes(v))
                    puan[h] = (self._puan(s, n), len(s.blok))
                    if i < len(on) and h == on[i] and len(puan) == 1:
                        v[i] = 127
                        s2 = kos(bytes(v))
                        if puan[h] > (self._puan(s2, n), len(s2.blok)):
                            break
                en = max(puan.values())
                iyi = [h for h, p in puan.items() if p == en]
                if len(iyi) == 1 and (len(puan) == 1 or en > min(puan.values())):
                    dogru[i], belli[i], ilerledi = iyi[0], True, True
                    say += 1
                elif i < 3 and say == 0 and tur == 0 and i == 2 or i == bas and bas > 3:
                    break
            if not ilerledi or all(belli):
                break
        bas = next((i for i, x in enumerate(belli) if not x), n)
        if 4 <= bas < n and sum(belli) == bas:              # uzunluk bilinmiyordu: baştan kesintisiz bulunan kadarı
            n, dogru, belli = bas, dogru[:bas], belli[:bas]
        if sum(belli) < max(2, n * 0.3):
            return
        v = bytes(x if b else 63 for x, b in zip(dogru, belli))
        nasil = f"girdiyi harf harf bul ({v.decode('latin-1')})"
        if self._son_dene(v, kos, all(belli), [j for j, x in enumerate(belli) if not x]):
            return
        if self.m.b.desen.fullmatch(v) and all(belli):
            self.bulunan.add(v)
            self.m.flag_bul(v, self.i, nasil, "programın beklediği girdi")
        elif sum(belli) >= max(3, n * 0.5) and len({x for x, b in zip(dogru, belli) if b}) >= min(4, n // 2):
            self.not_.append(f"girdinin bulunan harfleri ({n} karakter, bulunamayanlar ?): {v.decode('latin-1')}")

    def _son_dene(self, v, kos, tam=True, bos=()):
        """Bulunan girdiyle yürüt: kabul ediliyor mu, flag çıkıyor mu?"""
        if bos:                                         # denetlenmeyen harfler var: flag onlara göre değişiyorsa cümleyi insan tamamlamalı
            y = []
            for h in b"?x":
                w = bytearray(v)
                for j in bos:
                    w[j] = h
                y.append(self.m.b.desen.findall(bytes(kos(bytes(w)).cikti)))
            if y[0] and y[1] and y[0] != y[1]:
                self.eksik_cumle = v.decode("latin-1")
                self.not_.append(f"girdinin bulunan harfleri ({len(v)} karakter, bulunamayanlar ?): {self.eksik_cumle}")
                return True
        nasil = (f"programın karşılaştırdığı {self.kod_adi} yazıyı geri çöz" if self.kod_adi else "girdiyi harf harf bul") + f" ({v.decode('latin-1')})"
        s = kos(v)
        y = self.bak(s, nasil, [v])
        return tam and (self.kabul_mu(s, [v], "yazı", nasil) or y)

    # ------------------------------------------------------------ 4) çağrılmayan fonksiyonlar
    def fonksiyonlar(self):
        """Hiç çağrılmayan veya parça üreten fonksiyonları doğrudan yürüt"""
        f_ = [f for f in self.st.kullanici() if f.adet >= 5 and f.adres != self.ana][:400 if self.uzun else 80]
        parca = []
        OBEK = 0x60000000
        for f in f_:
            if not self.vakit():
                break
            nasil = f"{f.ad} fonksiyonunu doğrudan yürüt" + ("" if self.vm else f" (adres 0x{f.adres:x})")
            tampon = OBEK + 0x2000000
            for arg in ((0, 0, 0, 0), (tampon, tampon + 0x1000, 64, tampon + 0x2000)):
                s = self.kos(ISARET, [], basla=f.adres, basla_arg=arg, sure=1.0, sinir=300_000, kip="yaz")
                if self.bak(s, nasil, ISARET):
                    break
                g = list(ISARET)                        # çağrılmayan fonksiyon parola soruyorsa: karşılaştırdığı yazıyı ver
                for _ in range(4):
                    z = next(((g.index(p), q) for _, x, y, _ in s.kiyas for p, q in ((x, y), (y, x)) if p in g and p in ISARET and q.strip() and q not in ISARET and b"\n" not in q), None)
                    if z is None:
                        break
                    g[z[0]] = z[1]
                    s = self.kos(g, [], basla=f.adres, basla_arg=arg, sure=1.0, sinir=300_000, kip="yaz")
                    y = b", ".join(x for x in g if x not in ISARET)
                    if self.bak(s, nasil + f", istediği parolayı ({y.decode('utf-8', 'replace')}) yaz", g):
                        self.kabul.append(("yazı", [x for x in g if x not in ISARET], bytes(s.cikti).strip()[-200:]))
                        break
                if self.bulunan:
                    break
                c = bytes(s.cikti).strip()
                for y in ([c] if c and c not in self.cikti0 and arg[0] == 0 else []) + list(s.uretilen)[:200]:
                    y = y.rstrip(b"\0")
                    if len(y) >= 3 and all(32 <= q < 127 or q >= 0xC3 for q in y) and len(set(y)) > 2 and y not in self.k.v and (f, y) not in parca and not any(z in y for z in ISARET):
                        parca.append((f, y))
            if self.bulunan and not self.uzun:
                return
        self.parcalar = parca
        self._birlestir(parca)

    def _birlestir(self, parca):
        """Fonksiyonların ürettiği parçalar yan yana gelince flag oluyor mu?"""
        d = {}
        for f, y in parca:
            d.setdefault(f, [])
            if y not in d[f]:
                d[f].append(y)
        for f, y in parca:
            self.m.metin(y, self.i, f"{f.ad} fonksiyonunun ürettiği yazı", sozcuk=False)
        temiz = re.compile(rb"[\w!?@.+\-\xc3-\xc5\x80-\xbf]{3,60}")
        bas, orta, son = [], [], []
        for f, y in parca:
            q = next((y.find(x) for x in self.m.b.ipler if x in y), -1)
            if q >= 0 and b"}" not in y:
                bas.append((f, y[q:]))
            elif y.endswith(b"}") and temiz.fullmatch(y[:-1]):
                son.append((f, y))
            elif temiz.fullmatch(y):
                orta.append((f, y))
        orta = list({y: (f, y) for f, y in orta[::-1]}.values())[::-1]
        if len(bas) != 1 or not 1 <= len(son) <= 2:
            return
        import itertools
        orta = [x for x in orta if x[0] not in (bas[0][0], son[0][0])]
        if len(orta) > 4:
            return
        hal = [(p, e) for e in son for p in itertools.permutations(orta)]
        for p, e in hal[:24]:
            l_ = [bas[0], *p, e]
            z = b"".join(y for _, y in l_)
            if self.m.b.desen.fullmatch(z):
                self.bulunan.add(z)
                self.m.flag_bul(z, self.i, "çağrılmayan fonksiyonları tek tek yürüt, ürettikleri parçaları birleştir: " + " + ".join(f.ad for f, _ in l_), "fonksiyonların belleğinde", kesin=len(hal) == 1)

    # ------------------------------------------------------------ 5) değişkeni değiştir (oyunlarda Cheat Engine'in yaptığı)
    def deger_yaz(self):
        """Skor, can, süre: sabitle karşılaştırılan değişkeni bellekte istenen değere getirip yürüt"""
        jcc = sorted({a for f in self.st.kullanici()[:400] for a in f.jcc})
        import bisect

        if not self.vm:
            self.t.kesir_bul([(f.adres, f.son) for f in self.st.kullanici()[:400]])

        oz = getattr(self.t, "oz", None)

        def adaylar(s, yeni=None):
            g = {}
            for a, x, y, n in s.cmp + [(*q, 0) for q in s.kesir]:
                if yeni is not None and a in yeni:
                    continue
                k = bisect.bisect_left(jcc, a)
                if not self.vm and (k == len(jcc) or jcc[k] - a > 40):
                    continue
                if oz and a >> 20 < len(self.t.Y) and not oz(self.t.Y[a >> 20][0].ad):
                    continue                            # uygulamanın içine gömülü kitaplığın değişkeni
                v = g.setdefault(a, [set(), set(), n])
                v[0].add(x)
                v[1].add(y)
            c = []
            for a, (X, Y, n) in g.items():
                for D, S in ((X, Y), (Y, X)):           # D değişen, S sabit taraf
                    if len(S) != 1:
                        continue
                    q = next(iter(S))
                    if not n:                           # kesirli sayı (float, double)
                        c += [(abs(e), -min(abs(q), 1 << 31) if q == q else 0, a, q, q + e) for e in (0.0, 1.0, -1.0) if q == q and D != {q + e}]
                        continue
                    z = q - (1 << n) if q >> n - 1 else q
                    d = {w - (1 << n) if w >> n - 1 else w for w in D}
                    for ek in (0, 1, -1):
                        if d != {z + ek}:
                            c.append((abs(ek), -min(abs(z), 1 << 31), a, z, z + ek))
            c = [x[2:] for x in sorted(c, key=lambda x: x[:2])]
            tek = list(dict.fromkeys(x[0] for x in c))
            return c + [(a, None, 0) for a in tek if a in g]
        girdi = ISARET if self.okur or not self.argli else ()
        kok = [(None, "")]
        gecen = self.ilk.blok
        for f in self.st.kullanici()[:300 if self.uzun else 80]:        # oyun motorunun çağırdığı (Update gibi) fonksiyonlar
            if f.adres != self.ana and f.jcc and not any(f.adres <= b < f.adres + 40 for b in gecen):
                kok.append((f.adres, f"{f.ad} fonksiyonunu doğrudan yürüt, "))
        son = min(self.son, time.time() + (25 if not self.uzun else 300))
        n = 0
        for basla, on_ in kok:
            ek = {"basla": basla} if basla is not None else {}
            ilk = self.kos(girdi, [ISARET[0]], izle=True, sure=1.0, sinir=300_000, **ek)
            kuyruk = [((), a) for a in adaylar(ilk)[:600]]
            gor, tek = {bytes(ilk.cikti)}, 0
            while kuyruk and time.time() < son and n < (6000 if self.uzun else 1200) and tek < (400 if basla is None else 60):
                on, (a, c, v) = kuyruk.pop(0)
                n += 1
                tek += 1
                yama = {x: (y, z) for x, y, z in on}
                yama[a] = (c, v)
                s = self.kos(girdi, [ISARET[0]], izle=True, yama=yama, sure=0.7, sinir=300_000, **ek)
                if self._girdiye_bagli(s, girdi, yama=yama, sure=0.7, sinir=300_000, **ek):
                    continue
                nasil = on_ + "değişkenin değerini değiştir (Cheat Engine gibi): " + " ve ".join((f"{self.yer_ad(x)} {y} ile karşılaştırılan değişken → {z}" if y is not None else f"{self.yer_ad(x)} değişkeni her seferinde karşılaştırıldığı sayıya eşitle") for x, y, z in on + ((a, c, v),))
                if self.bak(s, nasil, ISARET):
                    return
                o = bytes(s.cikti)
                fark = s.blok - ilk.blok
                if o not in gor or fark and len(on) < 3:
                    y = self._yeni(o).strip() if basla is None else o.strip()
                    if o not in gor and y and y not in self.k.v and len(y) >= 4 and y not in self.cikti0:
                        self._yazdi(y, nasil)
                    gor.add(o)
                    if len(on) < 3 and fark:
                        bilinen = {x[0] for x in ilk.cmp + ilk.kesir} | set(yama)
                        kuyruk[:0] = [(on + ((a, c, v),), z) for z in adaylar(s, bilinen)[:60]]

    def _girdiye_bagli(self, s, girdi, **ek):
        """Denetim atlatılınca çıkan flag yazılan girdiden hesaplanıyorsa (md5(parola) gibi) yanlıştır: başka girdiyle dene"""
        f = {x for x in self.m.b.desen.findall(bytes(s.cikti)) if x not in self.i.v}
        if not f or not girdi and not self.argli:
            return False
        z = self.kos(tuple(x[::-1] for x in girdi), [ISARET[0][::-1]], izle=True, **ek)
        g = set(self.m.b.desen.findall(bytes(z.cikti)))
        if g and not f & g:
            y = "denetimi atlatınca çıkan flag, yazdığın girdiden hesaplanıyor: atlatmak yetmez, doğru girdiyi bulmak gerekir"
            if y not in self.not_:
                self.not_.append(y)
            return True
        return False

    # ------------------------------------------------------------ 6) kontrolü ters çevir
    def ters_cevir(self):
        """Dallanmaları (JE ↔ JNE) tek tek ters çevirip yürüt"""
        hedef = []
        for f in self.st.kullanici()[:300]:
            hedef += [(f, a) for a in f.jcc]
        if not hedef:
            for f in self.st.fonk.values():
                hedef += [(f, a) for a in f.jcc]
        gecen = self.ilk.blok
        yakin = lambda a: any(b <= a < b + 400 for b in gecen)
        hedef = [(f, a) for f, a in hedef if yakin(a)] or hedef
        once = [min((x for _, x in hedef if x >= a), default=0) for _, _, _, a in self.ilk.kiyas[-20:]]
        hedef.sort(key=lambda x: x[1] not in once)      # strcmp'ten hemen sonraki kontroller önce
        gor = {bytes(self.cikti0)}
        kuyruk = [((), f, a) for f, a in hedef[:1500 if self.uzun else 300]]
        n = 0
        while kuyruk and self.vakit() and n < (4000 if self.uzun else 500):
            on, f, a = kuyruk.pop(0)
            y = self._ters(a)
            if not y:
                continue
            n += 1
            yama = {x: self._ters(x) for x in on}
            yama[a] = y
            s = self.kos(ISARET if self.okur or not self.argli else (), [ISARET[0]], yama=yama, sure=1.0, sinir=400_000)
            if self._girdiye_bagli(s, ISARET if self.okur or not self.argli else (), yama=yama, sure=1.0, sinir=400_000):
                continue
            ad = f"{self.yer_ad(a)}ki kontrolü ters çevir ({self._ad(a)})"
            nasil = " ve ".join([f"{self.yer_ad(x)}ki kontrolü ters çevir ({self._ad(x)})" for x in on] + [ad])
            if self.bak(s, nasil, ISARET):
                return
            c = bytes(s.cikti)
            if c not in gor:
                gor.add(c)
                yeni = self._yeni(c).strip()
                if yeni and yeni not in self.k.v and len(yeni) >= 4 and yeni not in self.cikti0:
                    self._yazdi(yeni, nasil)
                if len(on) < (2 if self.uzun else 1) and s.blok - gecen and OLUMLU.search(c):
                    for g, b in hedef[:200]:
                        if b != a:
                            kuyruk.append((on + (a,), g, b))

    def yer_ad(self, a):
        return self.t.yer_ad(a) if self.vm else f"0x{a:x} adresinde"

    def _ters(self, a):
        if self.vm:
            return b"ters"
        q = self.k.oku(a, 6)
        if len(q) < 2:
            return b""
        if 0x70 <= q[0] <= 0x7F:
            return bytes([q[0] ^ 1])
        if q[0] == 0x0F and 0x80 <= q[1] <= 0x8F:
            return bytes([0x0F, q[1] ^ 1])
        return b""

    def _ad(self, a):
        if self.vm:
            return "doğru ↔ yanlış"
        q = self.k.oku(a, 2)
        n = (q[0] & 15) if 0x70 <= q[0] <= 0x7F else q[1] & 15
        d = ["JO", "JNO", "JB", "JAE", "JE", "JNE", "JBE", "JA", "JS", "JNS", "JP", "JNP", "JL", "JGE", "JLE", "JG"]
        return f"{d[n]} → {d[n ^ 1]}"
