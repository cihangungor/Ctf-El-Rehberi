"""Ayrı dosyalara, ayrı araç raporlarına dağıtılmış flag parçalarını toplar ve birleştirmeyi dener."""
import itertools
import os
import re

from . import cozuculer as C
from . import sifreler as S
from .bicim import govde_puani, metin_mi, yazdirilabilir
from .konum import Yer
from .parcalar import dogal

AD = r"par[cç]a|part|piece|chunk|fragment|b[oö]l[uü]m|k[ıi]s[ıi]m|flag"
DEGER = r"[\"'`*)\]]*\s*(?:[:=|]|->|=>|→)\s*[\"'`]?([^\s\"'`|<,;]{1,200})"
ETIKET = [re.compile(r"(?i)(?<![a-zçğıöşü])(" + AD + r")[ _\-#.]*(?:no)?[ _\-#.:]*(\d{1,2})(?:\s*/\s*\d{1,2})?" + DEGER),
          re.compile(r"(?i)(?<!\d)(\d{1,2})\.?[ _]?(" + AD + r")" + DEGER)]
SON = re.compile(rb"(?<![\w!?@$.\-{}])[\w!?@$.\-]{2,80}\}(?![\w}])")


def coz(t):
    """Tek bir parçanın olası halleri: [(işlemler, yazı)]. İlki her zaman kendisi."""
    c = [((), t)]
    for ad, g in (("", t), ("Ters çevir", t[::-1])):
        for f in (C.b64, C.b32, C.hexa, C.b58_62):
            for a, d in f(g):
                if d and yazdirilabilir(d) == 1 and re.fullmatch(rb"[^\s\x00-\x1f]+", d):
                    if a.startswith(("Base62", "Base36")) or ad and a == "Base58":
                        continue
                    c.append((((ad,) if ad else ()) + (a,), d))
    if b"%" in t:
        c += [((a,), d) for a, d in C.tum_metin(t) if a.startswith("URL")]
    return c[:6]


def ad_kalibi(yol):
    """parca1.txt, parca2.txt → aynı kalıp. xaa, xab ve .aa, .ab (split komutu) da."""
    ad = os.path.basename(yol)
    if re.fullmatch(r"x[a-z]{2}", ad) or re.search(r"[._]a[a-z]$", ad):
        return ad[:-2] + "##"
    return re.sub(r"\d+", "#", ad) if re.search(r"\d", ad) else None


def dosya_gruplari(dosyalar):
    """Adı aynı, numarası farklı dosyalar. dosyalar: [(ad, boy)]"""
    ic, genel = {}, {}
    for ad, boy in dosyalar:
        k = ad_kalibi(ad)
        if k and 0 < boy <= 50_000_000:
            ic.setdefault((os.path.dirname(ad), k), []).append(ad)
            genel.setdefault(k, []).append(ad)
    gorulen = set()
    for g in list(ic.values()) + list(genel.values()):
        g = sorted(g, key=lambda a: dogal(os.path.basename(a)))
        if 2 <= len(g) <= 2000 and tuple(g) not in gorulen:
            gorulen.add(tuple(g))
            yield g


def grup_adi(g):
    a = [os.path.basename(x) for x in g]
    return Yer(" + ".join(a) if len(a) <= 3 else f"{a[0]} ... {a[-1]} ({len(a)} dosya)")


class Dagitik:
    def __init__(self, bicim):
        self.b = bicim
        self.bulunan = []
        self.bas, self.etiketli, self.son = {}, {}, {}     # parça → (dosya, satır, zincir, dosyadaki hali)

    @staticmethod
    def temiz_bas(t, bosluk=False):
        """'stmctf{abc' parçasını çevresindeki tırnak ve etiketlerden ayırır; parçaya benzemiyorsa None."""
        t = re.split(rb"[\"'`<]", t.strip())[0].rstrip(b" ,;|")
        g = t.split(b"{", 1)[-1]
        if b"%s" in t or b"%d" in t:
            return None
        if b"{" in t and len(g) >= 2 and (bosluk or b" " not in g) and yazdirilabilir(t) == 1 and re.match(rb"[\w!?@$.]", g) and re.search(rb"[A-Za-z0-9]", g):
            return t
        return None

    def topla(self, v, i, satir_no, girdi=b""):
        """Bir metindeki baş (stmctf{abc), numaralı (parça 2: xx) ve son (xx}) parçaları not alır."""
        if len(v) > 5_000_000:
            return
        if self.b.yarim:
            for m in self.b.yarim.finditer(v):
                t = self.temiz_bas(m.group(0), not i.zincir)
                if t and len(self.bas) < 50:
                    self.bas.setdefault(t, (i.dosya, satir_no(v, m.start(), i), i.zincir, girdi or i.girdi))
        if len(self.son) < 300 and b"}" in v and metin_mi(v):
            for m in SON.finditer(v):
                if re.search(rb"[A-Za-z0-9]", m.group(0)):
                    self.son.setdefault(m.group(0), (i.dosya, satir_no(v, m.start(), i), i.zincir, girdi or i.girdi))
                    if len(self.son) >= 300:
                        break
        if len(self.etiketli) < 500:
            y = v.decode("utf-8", "replace")
            for n, d in enumerate(ETIKET):
                for m in d.finditer(y):
                    ad, no = (m.group(1), m.group(2)) if n == 0 else (m.group(2), m.group(1))
                    k = (sade_ad(ad), int(no), m.group(3).encode())
                    self.etiketli.setdefault(k, (i.dosya, satir_no(v, len(y[:m.start(3)].encode()), i), i.zincir, girdi or i.girdi))
                    if len(self.etiketli) >= 500:
                        break

    # her parça: (dosya, satır, dosyadaki hali, işlemler, çözülmüş hali)
    def _parca(self, t, bilgi, islem=(), acik=None):
        dosya, satir, zincir, girdi = bilgi
        return (dosya, satir, (getattr(dosya, "kok", b"") or girdi) if zincir else t, tuple(zincir) + tuple(islem), acik if acik is not None else t)

    def acik_baslar(self):
        """Bulunmuş bir flag'in başı olmayanlar."""
        return [(t, x) for t, x in self.bas.items() if not any(t in b or t.startswith(b.rstrip(b"}")) for b in self.bulunan)]

    def anlamli_son(self):
        """'xQ}' gibi rastlantıları eler; toplam son sayısı azsa hepsi kalır."""
        c = [(t, x) for t, x in self.son.items() if not any(t in b for b in self.bulunan)]
        if len(c) <= 4:
            return c
        return [(t, x) for t, x in c if len(t) >= 5 and (b"_" in t or govde_puani(t[:-1].decode("utf-8", "replace")) >= 0.45)]

    def sonlar(self, bas_bilgi):
        """Baş parça ROT13 gibi bir harf şifresiyle yazılmışsa son parça da öyledir."""
        ad = bas_bilgi[2][-1] if bas_bilgi[2] else ""
        if ad in S.HARF_AD:
            t = S.HARF_AD[ad]
            return [self._parca(z, y, (ad,), z.translate(t)) for z, y in self.anlamli_son()]
        return [self._parca(z, y) for z, y in self.anlamli_son()]

    def _tam(self, t):
        m = self.b.desen.fullmatch(t)
        return m is not None and t.count(b"{") == 1 and t.count(b"}") == 1

    def birlestir(self):
        """(flag, güven, parçalar, not) üretir."""
        # 1) numaralı parçalar: parça 1: ... , parça 2: ...
        grup = {}
        for (ad, no, t), bilgi in self.etiketli.items():
            grup.setdefault(ad, {}).setdefault(no, []).append((t, bilgi))
        for ad, d in grup.items():
            nolar = sorted(d)
            if len(nolar) < 2 or nolar[0] > 1 or nolar != list(range(nolar[0], nolar[0] + len(nolar))):
                continue
            secenek = [[self._parca(t, bilgi, z, c) for t, bilgi in d[no][:4] for z, c in coz(t)] for no in nolar]
            tam = list(self._dene(secenek, "Numaralı parçaları sıraya dizip birleştir", None))
            yield from tam
            if tam:
                continue
            basi = [[self._parca(t, b)] for t, b in self.acik_baslar()[:3]]
            sonu = [[self._parca(t, b)] for t, b in self.anlamli_son()[:8]]
            for x in basi or [None]:
                for y in [None] + sonu:
                    if x or y:
                        yield from self._dene(([x] if x else []) + secenek + ([y] if y else []), "Baş, numaralı ve son parçaları birleştir", "olasi")
        # 2) yalnızca baş ve son
        if len(self.anlamli_son()) <= 6:
            for a, x in self.acik_baslar()[:5]:
                for y in self.sonlar(x):
                    yield from self._dene([[self._parca(a, x)], [y]], "Baş ve son parçayı birleştir (arada eksik parça olabilir)", "olasi")

    def _dene(self, secenek, ad, guven, sinir=3000):
        n, c = 0, []
        for s in itertools.product(*secenek):
            n += 1
            if n > sinir:
                break
            t = b"".join(p[4] for p in s)
            if self._tam(t):
                c.append((t, s, ad))
            elif self._tam(t[::-1]):
                c.append((t[::-1], s[::-1], ad + ", ters çevir"))
        if c:                                           # çözülmemiş parça (aXpsaQ==) kalmayan, en anlamlısı
            govde = lambda x: x[0].split(b"{", 1)[1][:-1]
            t, s, ad = max(c, key=lambda x: S._dogal(govde(x)) + govde_puani(govde(x).decode("utf-8", "replace")) - (b"=" in govde(x)))
            yield t, guven, s, ad

    def kucuk_dosyalar(self, d):
        """Az sayıda, sırası bilinmeyen kısa dosya. d: [(ad, satır, içerik)]"""
        d = [x for x in d if 0 < len(x[2]) <= 200 and b"\n" not in x[2]]
        if not 2 <= len(d) <= 7:
            return []
        secenek = [[(a, s, t, z, c) for z, c in coz(t)][:3] for a, s, t in d]
        c, say = {}, 0
        for sec in itertools.product(*secenek):
            basi = [p for p in sec if re.match(rb"(?i)(?:" + b"|".join(re.escape(x) for x in self.b.kucuk_ipler) + b")", p[4])]
            sonu = [p for p in sec if p[4].endswith(b"}") and p not in basi]
            if len(basi) != 1 or len(sonu) != 1:
                continue
            orta = [p for p in sec if p is not basi[0] and p is not sonu[0]]
            for o in itertools.permutations(orta):
                say += 1
                if say > 5000:
                    return list(c.values())
                s = (basi[0], *o, sonu[0])
                t = b"".join(p[4] for p in s)
                if self._tam(t):
                    c.setdefault(t, (t, None if len(orta) == 0 else "olasi", s, "Küçük dosyaları baştan sona uygun sırayla birleştir" + ("" if len(orta) < 2 else " (ortadaki sıra tahmin)")))
        return list(c.values())

    def liste(self, bulunan):
        """Elle birleştirmek için parça listesi. Tamamlanmış flag'lerin parçaları yazılmaz."""
        self.bulunan = bulunan
        b = b"\n".join(bulunan)
        bas = [("baş", self._parca(t, x)) for t, x in self.acik_baslar()]
        if not bas and (bulunan or not any(b"{" in k[2] or b"}" in k[2] for k in self.etiketli)):
            return []
        orta = [(f"{k[0]} {k[1]}", self._parca(k[2], x)) for k, x in sorted(self.etiketli.items(), key=lambda x: x[0][:2]) if k[2] not in b]
        son = [("son", self._parca(t, x)) for t, x in self.anlamli_son()[:10]]
        ham = {p[2] for _, p in bas + son if p[3]}          # çözülmüş hali zaten listede
        c = bas[:10] + [x for x in orta if x[1][2] not in ham][:20] + son
        nolar = {}
        for ad, no, _ in self.etiketli:
            nolar.setdefault(ad, set()).add(no)
        for ad, n in nolar.items():
            yok = [str(x) for x in range(1, max(n)) if x not in n]
            if len(n) > 1 and 0 < len(yok) <= 5 and max(n) <= 20:
                c.append((f"EKSİK: {ad} {', '.join(yok)}", None))
        return c


def sade_ad(ad):
    ad = ad.lower().replace("ç", "c").replace("ı", "i").replace("ö", "o").replace("ü", "u")
    return {"parca": "parça", "part": "parça", "piece": "parça", "chunk": "parça", "fragment": "parça", "bolum": "bölüm", "kisim": "kısım"}.get(ad, ad)
