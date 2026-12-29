"""Çözücü: programı sanal işlemcide tekrar tekrar yürüterek flag'i veya doğru girdiyi arar."""
import re
import time

ISARET = [b"Qw7zKx1", b"Jd4pVn2", b"Hm9tRb3", b"Gs6fLc5"]           # programa yazılan, birbirinden farklı deneme satırları
SAYI = [73519462, 61840297, 58276134, 49317582]
HARF = bytes(b"_{}abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!?@-+=.,:;#$%&*()/ <>[]^~|'\"\\`")
AYRI = HARF[6:65] + HARF[3:6] + b"!?@-+=.,:;#$&*()/<>[]^~|"
OLUMLU = re.compile(rb"(?i)congrat|correct|tebrik|do[gG\xc4][\x9f\xf0r]?r?u|success|ba[sS\xc5][\x9f\xfe]?ar|granted|welcome|well done|good job|nice|you (?:win|got|did|made|solved)|kazand|accept|valid|unlock|perfect|bravo|w00t|woohoo|hooray|nailed|solved|authenticated|(?:that's|is) (?:right|it)|here'?s? (?:is |are )?(?:your|the) (?:flag|prize|reward)|a[cC\xc3][\xa7]?ild|aferin|bravo|helal")
OLUMSUZ = re.compile(rb"(?i)wrong|incorrect|yanl|hatal|fail|invalid|denied|tekrar|try again|yeniden|nope|olmad|ba[sS\xc5][\x9f\xfe]?ar[iI\xc4][\xb1]?s|bad |error|de[gG\xc4][\x9f]?il|reddedil|not |sorry|maalesef|denied|reject|\blocked|try harder|lose\b|lost\b|nah\b|\bno[!.]|who are you|go away|too (?:short|long|bad)|falsch|mauvais|errado|ge[cC\xc3][\xa7]?ersiz")


class Cozucu:
    def __init__(self, m, i, k, st, t=None):
        self.m, self.i, self.k, self.st = m, i, k, st
        if t is None:
            from . import taklit
            t = taklit.Taklit(k)
        self.t, self.vm = t, getattr(t, "vm", False)
        self.bulunan, self.gorulen, self.kosu = set(), set(), 0
        self.kabul = []                             # (girdi türü, girdi, çıktı)
        self.not_, self.zayif = [], []
        self.olay, self.kiyas, self.cikti0 = {}, {}, b""
        self.uzun = m.derin
        self.narg = 4
        self.on, self.agir = (), False              # menüde seçilen satırlar; programın yürütülmesi uzun mu
        self.son = time.time() + min(m.kalan() * 0.6, 900 if m.derin else 60)

    def vakit(self):
        return time.time() < self.son and self.m.vakit()

    # ------------------------------------------------------------ tek yürütme
    def kos(self, satir=(), arg=None, izle=False, **ek):
        self.kosu += 1
        self.son_is = (tuple(satir), list(arg or []))
        g = b"\n".join(satir) + b"\n" if satir else b""
        if self.agir and "basla" not in ek:
            ek["kip"], ek["sure"] = "hizli", max(self.agir * 3, 0.5)
        s = self.t.calis(g, arg if arg is not None else [], sure=ek.pop("sure", 2.0 if not self.uzun else 6.0), sinir=ek.pop("sinir", 1_500_000 if not self.uzun else 8_000_000), izle=izle, **ek)
        for o in s.olay:
            self.olay.setdefault(o, 1)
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
            for x in self.m.b.desen.finditer(w):
                f = x.group(0)
                if b"  " in f or f in giren or self.statik(f) and "karşılaştırılan" not in yer:
                    continue
                y = True
                if (f, nasil) in self.gorulen:
                    continue
                self.gorulen.add((f, nasil))
                if f not in self.bulunan:
                    self.bulunan.add(f)
                    self.m.flag_bul(f, self.i, nasil, yer)
        return y

    def statik(self, f):
        """Zaten dosyada açık duruyorsa yazı aramasının işi"""
        return f in self.i.v

    # ------------------------------------------------------------ ana akış
    def coz(self):
        m, t = self.m, self.t
        m.durum(f"{self.i.kisa()}: sanal işlemcide yürütülüyor (bilgisayarında çalıştırılmaz)")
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
        self.nasil0 = "programı sanal işlemcide yürüt"
        self.bak(s, self.nasil0, ISARET)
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
        if self.okur or self.argli:
            self._ara_girdi()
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
                self.pin_dene()
        if (not self.bulunan or self.uzun) and self.vakit():
            self.fonksiyonlar()
        if not self.bulunan and self.vakit():
            self.ters_cevir()

    def _ara_girdi(self):
        for f in (self.yazi_ogren, self.sayi_ogren, self.harf_harf):
            if self.bulunan and not self.uzun or not self.vakit() or self.kabul or self.agir > 0.3 and f != self.yazi_ogren:
                break
            f()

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
        eski = {x.group(0).lower() for r in (OLUMLU, OLUMSUZ) for x in r.finditer(self.cikti0)}
        kotu = {x.group(0).lower() for x in OLUMSUZ.finditer(yeni)}
        iyi = {x.group(0).lower() for x in OLUMLU.finditer(yeni)} - eski | {x.group(0) for x in self.m.b.desen.finditer(yeni) if x.group(0) not in self.cikti0}
        if not yeni.strip() or kotu and not iyi or kotu & eski and not self.m.b.desen.search(yeni):
            return False
        if not iyi and self._tek_dogru(s, girdi):
            iyi = {yeni}
        if not iyi:                     # farklı yanıt verdi ama "doğru" demedi
            if (tur, girdi) not in [x[:2] for x in self.zayif]:
                self.zayif.append((tur, girdi, list(self.on), yeni.strip()[:300]))
            return False
        k = c.rfind(yeni)                                # "granted" değil "Access granted": satırın başından göster
        if k > 0:
            yeni = c[c.rfind(b"\n", 0, k) + 1:]
        self.kabul.append((tur, list(self.on) + girdi, yeni.strip()[:300]))
        for g in girdi:
            g = g.strip()
            if self.m.b.desen.fullmatch(g):             # kabul edilen parola flag'in kendisi
                self.bulunan.add(g)
                self.m.flag_bul(g, self.i, nasil, "programın kabul ettiği girdi")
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
        return not c.strip().endswith(yanlis[-12:]) if yanlis else True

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
            if not self.ilgi and not any(q[1:3] != r[1:3] for q, r in zip(a.kiyas, b.kiyas)):
                continue
            self._doldur(n, kos)
        if not self.kabul and not self.bulunan and self.vakit():
            self._demet(kos, A, B)

    def _demet(self, kos, A, B):
        """Girdi önce kodlanıp (Base64 gibi) sonra karşılaştırılıyorsa: karşılaştırılan yazıyı baştan uzatan harfleri ara"""
        x, y = kos((A * 5)[:24]), kos((B * 5)[:24])
        hedef = yer = None
        for q, r in zip(x.kiyas, y.kiyas):
            for j in (1, 2):
                if hedef is None and q[j] == r[j] and q[3 - j] != r[3 - j] and 6 <= len(q[j]) < 400:
                    hedef, yer = q[j], q[3]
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
        uz = [n for n in range(3, 100) if bak((A * 5)[:n])[1] == len(hedef)]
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
        u = [q - ek for (a, q, ek), s in c.items() if len(s) == 3]
        return list(dict.fromkeys(u)) or None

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
                            if self._puan(kos(bytes(w)), n) > self._puan(s, n) or len(kos(bytes(w)).blok) > len(s.blok):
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
        if self._son_dene(v, kos, all(belli)):
            return
        if self.m.b.desen.fullmatch(v) and all(belli):
            self.bulunan.add(v)
            self.m.flag_bul(v, self.i, nasil, "programın beklediği girdi")
        elif sum(belli) >= max(3, n * 0.5):
            self.not_.append(f"girdinin bulunan harfleri ({n} karakter, bulunamayanlar ?): {v.decode('latin-1')}")

    def _son_dene(self, v, kos, tam=True):
        """Bulunan girdiyle yürüt: kabul ediliyor mu, flag çıkıyor mu?"""
        nasil = f"girdiyi harf harf bul ({v.decode('latin-1')})"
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

    # ------------------------------------------------------------ 5) kontrolü ters çevir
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
            ad = f"{self.yer_ad(a)}ki kontrolü ters çevir ({self._ad(a)})"
            nasil = " ve ".join([f"{self.yer_ad(x)}ki kontrolü ters çevir ({self._ad(x)})" for x in on] + [ad])
            if self.bak(s, nasil, ISARET):
                return
            c = bytes(s.cikti)
            if c not in gor:
                gor.add(c)
                yeni = self._yeni(c).strip()
                if yeni and yeni not in self.k.v and len(yeni) >= 4 and yeni not in self.cikti0:
                    self.m.metin(yeni, self.i, nasil + ", programın yazdığı")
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
