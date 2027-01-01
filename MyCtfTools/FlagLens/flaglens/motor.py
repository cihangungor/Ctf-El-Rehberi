"""Arama motoru. Her veriyi inceler; çözülen her şeyi yeniden kuyruğa koyup aynı şekilde inceler."""
import gzip
import heapq
import io
import itertools
import os
import re
import tarfile
import time
import unicodedata
import zipfile
import zlib
from pathlib import Path

from . import aescoz
from . import cozuculer as C
from . import dagitik as D
from . import depo, dil, egri, fernet, harfharf, harita, ortakxor
from . import ilave as E
from . import parcalar as P
from . import parola, psac, rsa, shamir
from . import sifreler as S
from .bicim import KALIP, dil_puani, govde_puani, metin_mi, sahte, yazdirilabilir, tek_uyan
from .konum import Yer, konumla

EGRI = re.compile(r"(?i)y\s*(?:\^|\*\*)?\s*[2²]\s*(?:=|≡)\s*x\s*(?:\^|\*\*)?\s*[3³]|EllipticCurve|elli[pb]ti[ck]|\bECDH\b|\bECDLP\b")
FORMAT = re.compile(r"\{[A-Za-zÇĞİÖŞÜçğıöşü _\-.|/]+\}$")          # içinde rakam olmayan gövde: anlatım olabilir
FORMAT_ON = re.compile(r"(?i)(?:bayra[kğg]\w*|flag\w*|cevap\w*|answer)\W{0,3}(?:\w+\W{1,3}){0,2}?(?:format\w*|bi[cç]im\w*|[sş]ekl?\w*|yap[ıi]\w*|[oö]rne\w*)|format\w*\s+(?:of|is|:)|[oö]rnek\s*:|for example|e\.g\.")


ORNEK_ON = re.compile(r"(?i)(?:examples?|[oö]rne[kğg]\w*|e\.g\.?|format\w*|bi[cç]im\w*|looks? like(?: this)?|submit(?: it)? as|in the form(?: of)?|[sş]eklinde|mesela|sample|misal)\s*(?:\([^()]{0,40}\))?\s*(?:is\b|are\b)?\s*[:=\->]{0,2}\s*[`\"'*(\[]*$")


def format_ornegi(satir, flag):
    on = satir.split(flag)[0][-60:].decode("utf-8", "replace")
    if ORNEK_ON.search(on):                         # "Example: flag{...}", "Flag Format: flag{...}": hemen önünde yazıyor
        return True
    return FORMAT.search(flag.decode("utf-8", "replace")) is not None and FORMAT_ON.search(satir.split(flag)[0][-60:].decode("utf-8", "replace")) is not None


ANAHTAR_ADI = re.compile(r"(?i)(?<![a-z])(?:\w*(?:seed|nonce|key|iv|salt|tag|cipher\w*|ct|pt|plain\w*|ad|aad|hex|msg|message|uuid|guid|token|enc\w*|expected|vector)(?:_\w{1,12})?)[\"']?\s*[:=]\s*(?:bytes\.fromhex\()?(?:0x|[bru]?[\"'])?$")


def hash_degil(h, on):
    """"seed_hex": "7f28...", "key": "000102...": anahtar veya sıralı deneme verisi, kırılacak parola özeti değil"""
    b = bytes.fromhex(h) if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", h) else b""
    if len(b) > 7 and len({(y - x) & 255 for x, y in zip(b, b[1:])}) == 1:
        return True
    return ANAHTAR_ADI.search(on) is not None and not re.search(r"(?i)hash|md5|sha|ntlm|digest|pass|parola|[sş]ifre", on)


ATLA = {".git", ".hg", ".svn", "node_modules", "__pycache__", "site-packages"}
SONUC_ADI = "flaglens_sonuc"
RAPOR = re.compile(rb"(?:STEGOLENS|NETWORKLENS|FLAGLENS) RAPORU\r?\n=+")
AZAMI_DOSYA = 1_500_000_000

TOKEN = re.compile(rb"[A-Za-z0-9+/_\-]{8,}={0,6}")
SEMBOL = re.compile(rb"[!-~]{10,}")
SEMBOL45 = re.compile(rb"[0-9A-Z $%*+\-./:]{12,}")
SAYILAR = re.compile(rb"(?<![\w.])\d{1,6}(?:[\s,;:|/_+\-\[\]()]{1,4}\d{1,6}){4,}(?![\w.])")
HEXLER = re.compile(rb"(?<![0-9A-Za-z])(?:(?:0x|\\x|%|=|:|#)?[0-9A-Fa-f]{2}[\s,;:_|\-]{0,3}(?=(?:0x|\\x|%|=|:|#)?[0-9A-Fa-f]{2}(?![0-9A-Za-z]))){4,}(?:0x|\\x|%|=|:|#)?[0-9A-Fa-f]{2}(?![0-9A-Za-z])")
SOZCUK = re.compile(r"[^\W\d_]{3,16}|[A-Za-z0-9_!@.\-]{3,20}")
IPUCU = re.compile(r"(?i)(?:parola|[sş]ifre|password|passwd|passphrase|passcode|pass|pwd|key|keyword|codeword|anahtar|secret|gizli|ipucu|hint|clue|token|pin|kelime|passwort|kennwort|schl[uü]ssel|contrase[nñ]a|clave|senha|chave|mot de passe|cl[eé]|пароль|ключ)[\w ]{0,20}\s*(?:=|:|->|=>|\bis\b)\s*(\S.{0,120})")
HASHLER = [("SHA-512", r"\b[a-fA-F0-9]{128}\b"), ("SHA-256", r"\b[a-fA-F0-9]{64}\b"), ("SHA-1", r"\b[a-fA-F0-9]{40}\b"), ("MD5 veya NTLM", r"\b[a-fA-F0-9]{32}\b")]
HASH_RE = [(ad, d) for ad, d, _ in parola.OZEL] + [(ad, re.compile(d)) for ad, d in HASHLER]
CIKART = {"png", "jpg", "gif", "pdf", "7z", "rar", "elf", "exe", "wav", "mp3", "ogg", "sqlite", "pcap", "pcapng", "zip"}


# Bu işlemler satır sonlarına dokunmaz: çözülen yazıdaki satır numarası dosyadakiyle aynıdır
SATIR_KORUR = ("URL Decode", "HTML", "Unicode / ka", "Süslü ve", "Kiril", "Terminal renk", "UTF-16 yazı")


def satirli(zincir):
    return all(z.startswith(SATIR_KORUR) for z in zincir)


class SureDoldu(Exception):
    """Büyük bir dosyanın ortasında süre bitti."""


class Is:
    """İncelenecek bir veri parçası."""
    __slots__ = ("v", "zincir", "dosya", "satir", "girdi", "tahmin")

    def __init__(self, v, zincir=(), dosya="", satir=None, girdi=b"", tahmin=0):
        if not isinstance(dosya, Yer):
            dosya = Yer(dosya)
        if zincir and girdi and not dosya.kok:          # dosyadaki asıl yazı: sonraki adımlarda da hatırlansın
            dosya = dosya.ile(girdi)
        self.v, self.zincir, self.dosya, self.satir, self.girdi, self.tahmin = v, tuple(zincir), dosya, satir, girdi, tahmin


class Bulgu:
    def __init__(self, flag, guven, i, zincir, girdi):
        self.flag, self.guven, self.dosya, self.satir, self.zincir, self.girdi = flag, guven, i.dosya, i.satir, list(zincir), girdi
        self.yerler = set()
        self.konumlu, self.parcalar, self.sifreli, self.yer_adi = False, [], b"", ""      # konum.py doldurur


class Motor:
    def __init__(self, bicim, derin=False, sure=60, klasor=None, haber=None):
        self.b, self.derin, self.klasor, self.haber = bicim, derin, klasor, haber or (lambda *a: None)
        self.hizli = S.Hizli(bicim)
        self.bas, self.sure = time.time(), sure
        self.kuyruk, self.no = [], 0
        self.gorulen, self.tokenlar = set(), set()
        self.siklik = []
        self.ortak = True                               # aynı anahtarla XOR'lanmış dosyalar (Toplayici kendisi bakıyorsa kapalı)
        self.flagler, self.ipuclari, self.hashler, self.cikanlar, self.notlar = {}, {}, {}, [], []
        self.sozcukler, self.onemli = {}, {}
        self.anahtarlar = {}                        # 'key = "..."' satırlarındaki değerin kendisi: en önce denenir
        self.parantezli, self.copler = {}, {}
        self.dosyalar, self.boyut, self.atlanan, self.incelenen = [], 0, 0, 0
        self.kes = False
        self.doldu, self.hedef = False, None        # hedef: yalnızca bu flag aranıyor (satır daraltma)
        self.kucukler, self.veriler, self.boylar, self.yazilar, self.kisalar = [], {}, [], {}, {}
        self.dagitik = D.Dagitik(bicim)
        self.cizimler, self.okunanlar, self.etiketli = [], {}, set()
        self.bitler = {}                            # uzun 0-1 dizileri
        self.tek_neden = ""
        self.aes_hex = set()                             # AES anahtarı, iv veya şifreli metin olduğu anlaşılan hex'ler: hash değil
        self.anahtar_d, self.kucuk_d = [], []       # RSA anahtar dosyaları, onlarla şifrelenmiş olabilecek dosyalar
        self.depolar = []                           # git depoları
        self.gizliler = {}                          # görünmez karakterlerden çıkan okunur yazı
        self.jwtler = {}                            # {token: [başlık, içerik, bulunan anahtar, dosya, satır]}
        self.kirilan = {}                           # {hash: (parola, tür)}
        self.hash_yok = set()                       # anahtar, nonce gibi adı belli değerler
        self.ornekler = set()                       # sorunun flag biçimini anlatmak için yazdığı örnek
        self.egriler = []                           # eliptik eğri soruları: (dosya, sonuç)
        self.rsalar = []                            # çözülemeyen RSA soruları: (dosya, sayılar)
        self.betikler = {}                              # açılan gizlenmiş PowerShell: yazı → (dosya, zincir)
        self.tek_satir, self.cozulen, self.duyurulan, self.ilk_flag = set(), set(), set(), None

    # ------------------------------------------------------------ yardımcılar
    def vakit(self):
        if not self.doldu and time.time() - self.bas > self.sure:
            self.doldu = True
        return not self.doldu

    def kaydet(self, flag, i, zincir, girdi=b"", guven=None):
        flag = flag.strip()
        if i.satir is None and i.dosya in self.tek_satir:
            i = Is(b"", i.zincir, i.dosya, 1, i.girdi)
        g = self.b.guven(flag, bool(zincir))
        if guven in ("yabanci", "yabanci?"):
            g, guven = "kesin" if guven == "yabanci" else "olasi", None
        elif g is None:
            return False
        elif zincir and g != "ornek":
            t = self.b.tahmini(flag, zincir)
            if t is None:
                return False
            guven = "olasi" if t == "olasi" else guven
            if any(z.startswith(("Sezar (", "ROT13", "Atbash", "Affine")) for z in zincir) and re.search("[çğışöü]", flag.decode("utf-8", "replace").lower()):
                guven = "olasi"                     # Türkçe harf varsa asıl alfabe 29 harflidir
        if guven == "olasi" and g == "kesin":
            g = "olasi"
        yazi = flag.decode("utf-8", "replace")
        if not [z for z in zincir if not z.startswith(("Boşluk", "Satır"))] and "{" in yazi and KALIP.fullmatch(yazi[yazi.find("{") + 1:-1].strip()):
            g = "ornek"
        if g == "kesin" and not zincir and isinstance(i.satir, int):
            v = self.veri(i.dosya)
            t = v.split(b"\n", i.satir)[i.satir - 1:i.satir] if v and len(v) < 5_000_000 else []
            if t and format_ornegi(t[0], flag):
                self.ornekler.update((yazi, "".join(yazi.split())))
        if g == "kesin" and yazi in self.ornekler:
            g = "olasi"                             # "Flag formatı: MSKU{gizli_anahtar_sayisi}"
        if g == "kesin" and sahte(yazi):
            g = "olasi"
        if g == "kesin" and zincir:
            self.cozulen.add((i.dosya, girdi or i.girdi))
        sira = {"kesin": 0, "olasi": 1, "ornek": 2}
        yeni = Bulgu(yazi, g, i, zincir, girdi or i.girdi)
        if yazi == self.hedef:
            self.doldu = True
        eski = self.flagler.get(yazi)
        if eski is None:
            self.flagler[yazi] = yeni
            if g == "kesin":
                self.duyur(yeni)
        else:
            if (sira[g], len(zincir)) < (sira[eski.guven], len(eski.zincir)):
                yeni.yerler = eski.yerler - {(i.dosya, i.satir)}
                self.flagler[yazi] = yeni
                if g == "kesin" and eski.guven != "kesin":
                    self.duyur(yeni)
            elif i.satir is not None and (i.dosya, i.satir) != (eski.dosya, eski.satir):
                eski.yerler.add((i.dosya, i.satir))
        return g == "kesin"

    def duyur(self, b):
        """Anahtar denenerek bulunanlar elemeden geçsin diye sona bırakılır, diğerleri hemen yazılır."""
        if not self.b.tahminli(b.zincir) and (self.b.verildi or not b.zincir):
            self.duyurulan.add(b.flag)
            self.konumla(b)
            self.haber(b)
        if not self.derin and self.ilk_flag is None:
            self.ilk_flag = time.time()
            self.sure = min(self.sure, max(time.time() - self.bas + 20, 25))

    def ele(self):
        """Aynı şifreli yazıdan tahminle birden çok sonuç çıktıysa en anlamlısı kalır."""
        for a, b in list(self.flagler.items()):          # f"... from {addr}": kodun kendi değişkeni, şifreli flag değil
            m = re.search(rb"\{([A-Za-z_]\w*)\}", b.girdi or b"") if b.zincir and b.guven == "olasi" else None
            if m and len(re.findall(rb"\b" + m.group(1) + rb"\b", self.veriler.get(b.dosya, b""))) >= 2 and re.search(r"(?i)\.(?:py|js|ts|sage|rb|cs|kt|rs)$", str(b.dosya)):
                del self.flagler[a]
        grup = {}
        for b in self.flagler.values():
            if b.guven == "kesin" and self.b.tahminli(b.zincir) and b.girdi:
                grup.setdefault((b.dosya, b.satir, b.girdi), []).append(b)
        for g in grup.values():
            if len(g) > 1:
                puan = lambda b: govde_puani(b.flag.split("{", 1)[-1][:-1]) + S._dogal(b.flag.split("{", 1)[-1][:-1].encode()) - len(b.zincir) * 0.02 + min(len(b.flag), 60) * 0.001
                en = max(g, key=puan)
                for b in g:
                    if b.zincir != en.zincir:
                        b.guven = "olasi"
        ks = [b for b in self.flagler.values() if b.guven == "kesin"]
        sade = lambda f: "".join(h for h in unicodedata.normalize("NFKD", f) if not unicodedata.combining(h))
        for b in ks:
            for g in ks:
                if b is g or "sil" in (b.guven, g.guven):
                    continue
                if len(g.flag) > len(b.flag) and (g.flag.endswith(b.flag) or g.zincir and sade(g.flag).endswith(sade(b.flag))):      # "uiuctf{..}" / "ctf{..}" veya "bunagoreflag{..}"
                    fazla = len(g.flag) - len(b.flag)
                    (b if fazla <= 8 and len(g.zincir) <= len(b.zincir) and b.zincir else g).guven = "sil"
                elif g.zincir and not g.flag.isascii() and sade(g.flag) == sade(b.flag) and len(g.zincir) > len(b.zincir):
                    g.guven = "sil"             # aksanı düşmüş kopya: cafe / café
        self.flagler = {a: b for a, b in self.flagler.items() if b.guven != "sil"}
        grup = {}
        for b in ks:
            if b.guven == "kesin" and self.b.tahminli(b.zincir) or b.zincir and b.zincir[-1].startswith("Harf sıklığı"):
                grup.setdefault((str(b.dosya), re.sub("[A-Za-z]", "a", b.flag)), []).append(b)
        for g in grup.values():                 # aynı şifreli yazının farklı anahtarlarla çözülmüş halleri
            en = max(dil.govde(b.flag[b.flag.find("{"):]) for b in g)
            for b in g:
                if dil.govde(b.flag[b.flag.find("{"):]) < en - 0.25:
                    b.guven = "olasi"
        ks = [b for b in self.flagler.values() if b.guven == "kesin"]
        if len(ks) > 14:                        # yüzlerce sahte flag arasında kurala uyan tek flag
            tek, neden = tek_uyan([b.flag for b in ks if not b.zincir] or [b.flag for b in ks])
            for b in ks:
                if tek and b.flag not in tek:
                    b.guven = "tuzak"
            if tek:
                self.tek_neden = neden
        for b in self.flagler.values():
            if b.guven == "kesin" and b.flag not in self.duyurulan and len(ks) < 200:
                self.duyurulan.add(b.flag)
                self.konumla(b)
                self.haber(b)

    def bak(self, v, i, zincir, girdi=b"", guven=None, kok=False):
        """Veride flag var mı? Varsa kaydeder."""
        buldu = False
        if b"{" in v or self.b.parantezsiz:
            for m in self.b.desen.finditer(v):
                j = i
                if kok:
                    j = Is(b"", i.zincir, i.dosya, self.satir_no(v, m.start(), i), b"")
                buldu |= self.kaydet(m.group(0), j, zincir, girdi or (i.girdi if zincir else b"") or self.cevre(v, m.start(), m.end()), guven)
        return buldu

    @staticmethod
    def cevre(v, a, b):
        bas = max(v.rfind(b"\n", max(0, a - 60), a) + 1, a - 60, 0)
        son = v.find(b"\n", b, b + 60)
        return v[bas:son if son >= 0 else b + 60]

    @staticmethod
    def sozcuk_al(v, k, son=""):
        """k konumundaki şifreli yazının tamamı: soldan ve sağdan boşluğa, tırnağa kadar."""
        a = k
        while a > 0 and k - a < 60 and v[a - 1:a] not in (b" ", b"\n", b"\t", b'"', b"'", b":", b",", b">", b"(", b"`", b"|", b"\0", b"="):
            a -= 1
        if son:                                     # harf şifresi: kapanan paranteze kadar
            e = v.find(son.encode(), k, k + 500)
            if e >= 0 and b"\n" not in v[k:e]:
                return v[a:e + 1]
        e = k
        while e < len(v) and e - k < 120 and v[e:e + 1] not in (b" ", b"\n", b"\r", b"\t", b'"', b"'", b",", b"<", b")", b"`", b"|", b"\0"):
            e += 1
        return v[a:e]

    def veri(self, dosya):
        """Dosyanın asıl içeriği (satır numarası bulmak için)."""
        v = self.veriler.get(str(dosya))
        if v is None and os.path.isfile(dosya):
            try:
                with open(dosya, "rb") as f:
                    v = f.read(AZAMI_DOSYA)
            except OSError:
                pass
        return v

    def konumla(self, b):
        if self.hedef:
            return

        def dene(v):
            """Aynı flag bu satırlardan da çıkıyor mu?"""
            m = Motor(self.b, self.derin, 4)
            m.flag_zinciri = b.zincir
            m.hedef, m.hizli, m.onemli = b.flag, self.hizli, dict(list(self.onemli.items())[:300])
            m.metin_ekle(v, "deneme")
            m.calis()
            return b.flag in m.flagler
        konumla(b, self.veri, None if any("(ECM)" in z or z.startswith("Eliptik") for z in b.zincir) else dene)      # bunları yeniden çözmek uzun sürer

    @staticmethod
    def satir_no(v, konum, i):
        if i.satir is not None or not satirli(i.zincir):
            return i.satir
        if b"\0" in v[:8192]:
            return f"bayt {konum} (0x{konum:x})"
        return v.count(b"\n", 0, konum) + 1

    def harf_bak(self, v, i, zincir, girdi):
        """Süslü parantezin yazılamadığı şifreler (Mors, Bacon, A1Z26): STMCTFGIZLIMESAJ"""
        self.bak(v, i, zincir, girdi)
        if not self.b.verildi:
            return
        y = v.decode("utf-8", "replace")
        sade = re.sub(r"[^A-Za-zÇĞİÖŞÜçğıöşü0-9_]", "", y)
        for h in self.b.harfler:
            if sade.lower().startswith(h) and 3 <= len(sade) - len(h) <= 200 and "{" not in y:
                self.kaydet(f"{sade[:len(h)]}{{{re.sub(r'[^A-Za-zÇĞİÖŞÜçğıöşü0-9_ ]', '', y)[len(h):].strip(' _')}}}".encode(), i,
                            tuple(zincir) + ("süslü parantezi FlagLens ekledi, bu şifrede yazılamıyor",), girdi, "olasi")

    # ------------------------------------------------------------ kuyruk
    def ekle(self, i):
        if len(i.v) < 4 or len(i.zincir) > 80:
            return
        k = (len(i.v), hash(i.v))
        if k in self.gorulen:
            return
        self.gorulen.add(k)
        self.no += 1
        heapq.heappush(self.kuyruk, (i.tahmin * 4 + len(i.zincir) + len(i.v).bit_length() / 8, self.no, i))

    def cocuk(self, c, ad, i, satir=None, girdi=b"", tahmin=0, ayni_yer=True):
        """Bir işlemin sonucunu değerlendirir: yazıysa kuyruğa, değilse şifre denemelerine."""
        if not c or len(c) < 3 or c == i.v:
            return
        self.dur()
        z = i.zincir + (ad,)
        yeni = Is(c, z, i.dosya, satir if satir is not None else i.satir, girdi or i.girdi, i.tahmin + tahmin)
        o = yazdirilabilir(c)
        if 8 <= len(c) <= 120 and o >= 0.8 and b" " not in c and len(self.kisalar) < 1000 and not i.tahmin:
            self.kisalar.setdefault(c, yeni)
        if o >= 0.93 and len(self.yazilar) < 5000 and (b"{" in c or b"}" in c or 100 <= len(c) <= 20000) and not i.tahmin:
            self.yazilar.setdefault(c, yeni)
        if o >= 0.93 and (len(c) >= 6 or b"{" in c):
            self.ekle(yeni)
            self.okunani_sakla(c, yeni, ad)
            if ad in ("Base64", "Hex", "Base32", "Ondalık (ASCII kodu)") and not tahmin and 6 <= len(c) <= 2000 and b" " not in c:
                self.cop(c, yeni)                   # yazı gibi duruyor ama XOR'lu olabilir
            return
        tur = C.imza(c)
        if tur and len(c) > 12:
            if tur in CIKART:
                self.cikar(c, tur, yeni)
            self.ekle(yeni)
            return
        self.bak(c, yeni, z)
        if tahmin:
            return
        if len(c) >= 6:
            self.cop(c, yeni)

    def okunani_sakla(self, c, i, ad):
        """Çözülünce flag değil de okunur bir cümle veya link çıktıysa öğrenciye göster"""
        if i.tahmin or self.hedef or not 10 <= len(c) <= 3000 or len(self.okunanlar) >= 60 or ad.startswith(("HTML", "UTF-16", "Dosyadaki", "PDF", "Terminal", "Satır", "Tırnak", "Koddaki", "JSON", "Her ", "Süslü", "Unicode /")):
            return
        y = c.decode("utf-8", "replace").strip()
        if self.b.desen.search(c) or E.okunur(i.girdi.decode("utf-8", "replace")) > 0.6:
            return
        if E.okunur(y) >= 0.72:
            self.okunanlar.setdefault(y, (i.dosya, i.satir, i.zincir))
        elif E.okunur(y[::-1]) >= 0.72:
            self.okunanlar.setdefault(y[::-1], (i.dosya, i.satir, i.zincir + ("Ters çevir",)))
        elif c.isascii() and re.search(r"[A-Za-z]{2}", y):
            en = max(((E.okunur(c.translate(t).decode()), n, c.translate(t).decode().strip()) for n, t in S.HARF_T[:26]), default=(0, "", ""))
            if en[0] >= 0.75:
                self.okunanlar.setdefault(en[2], (i.dosya, i.satir, i.zincir + (en[1],)))

    def kesin_yazi(self, c, i, ad):
        """Kesin yöntemle çözülen yazı: flag değilse de gösterilir"""
        y = c.decode("utf-8", "replace").strip()
        if len(y) >= 4 and y.isprintable() and len(self.okunanlar) < 60:
            self.okunanlar.setdefault(y[:3000], (i.dosya, i.satir, i.zincir + (ad,)))

    def cop(self, c, i):
        """Çözülünce anlamsız çıkan veri: şifreli olabilir."""
        self.bak(c[::-1], i, i.zincir + ("Baytları ters çevir",))
        if len(c) >= 8 and metin_mi(c[::-1]) and yazdirilabilir(c[::-1]) > 0.97:
            self.ekle(Is(c[::-1], i.zincir + ("Baytları ters çevir",), i.dosya, i.satir, i.girdi, i.tahmin + 1))
        for ad, d, kesin in S.xor_bul(c[:200_000], self.b.ipler):
            self.bak(d, i, i.zincir + (ad,), guven=None if kesin else "olasi")
        if len(c) >= 8 and c[1::2].count(0) > len(c) * 0.4 or c[0::2].count(0) > len(c) * 0.4:
            for kod, ad in (("utf-16-le", "UTF-16"), ("utf-16-be", "UTF-16 (büyük uçlu)")):
                self.ekle(Is(c.decode(kod, "replace").encode("utf-8", "replace"), i.zincir + (ad,), i.dosya, i.satir, i.girdi, i.tahmin))
        for ad, d in list(C.sikistirma(c)) + list(C.ham_deflate(c)):
            self.ekle(Is(d, i.zincir + (ad,), i.dosya, i.satir, i.girdi, i.tahmin))
        if len(c) <= 4096 and len(self.copler) < 200_000:
            self.copler.setdefault(c, i)

    def cikar(self, c, tur, i):
        """Metnin içinden çıkan resim, arşiv gibi dosyaları kaydeder."""
        if self.klasor is None or len(self.cikanlar) >= 40 or not i.zincir:
            return
        os.makedirs(self.klasor, exist_ok=True)
        ad = f"cikan_{len(self.cikanlar) + 1}.{tur}"
        with open(os.path.join(self.klasor, ad), "wb") as f:
            f.write(c)
        self.cikanlar.append((ad, i.dosya, i.satir, list(i.zincir)))

    # ------------------------------------------------------------ girdi
    def yol_ekle(self, yol):
        p = Path(yol)
        if p.is_dir():
            git = depo.bul(str(p))
            for y in git:
                d = depo.Depo(y)
                self.depolar.append(d)
                for ad, v in d.dosyalar():
                    self.metin_ekle(v, ad, grupla=False)
            for kok, alt, dosya in os.walk(p) if git != [str(p)] else ():
                alt[:] = sorted((a for a in alt if a not in ATLA and not a.startswith(SONUC_ADI) and os.path.join(kok, a) not in git), key=P.dogal)
                for d in sorted(dosya, key=P.dogal):
                    self.dosya_ekle(os.path.join(kok, d))
        else:
            self.dosya_ekle(str(p))

    def dosya_ekle(self, yol):
        try:
            if not os.path.isfile(yol):
                return
            n = os.path.getsize(yol)
            with open(yol, "rb") as f:
                v = f.read(AZAMI_DOSYA)
        except OSError as h:
            self.notlar.append(f"{yol} okunamadı: {h.strerror}")
            return
        if n > AZAMI_DOSYA:
            self.notlar.append(f"{yol} çok büyük, ilk {AZAMI_DOSYA // 10**6} MB'ı incelendi.")
        if RAPOR.match(v[:200]):                        # StegoLens, NetworkLens raporu: anlatım cümlelerini değil, bulduğu flag'leri al
            v = b"\n".join(x if re.match(rb"\d+\) |- .*\{", x) and b"   <- " not in x else b"" for x in v.split(b"\n"))
        self.metin_ekle(v, yol, True)

    def parca_ekle(self, ad, parcalar):
        """Başka araçların topladığı, sırası belli parçalar: [(dosya, içerik)]"""
        p = [(Yer(d), 1, v) for d, v in parcalar]
        t = b"".join(v for _, v in parcalar)
        self.ekle(Is(t, (ad,), Yer(f"{len(p)} dosya: {ad}").ile(harita=lambda: p)))

    def metin_ekle(self, v, ad, diskte=False, grupla=True):
        ad = Yer(ad)
        if not diskte or len(v) < 20_000_000 and self.boyut < 200_000_000:
            self.veriler[str(ad)] = v
        self.dosyalar.append(ad)
        if v.strip().count(b"\n") == 0 and len(v) < 5_000_000 and metin_mi(v):
            self.tek_satir.add(ad)
        self.boyut += len(v)
        taban = os.path.basename(ad)
        for m in SOZCUK.findall(os.path.splitext(taban)[0]):
            self.onemli.setdefault(m.lower(), 1)
        if len(v) <= 300 and grupla:
            self.kucukler.append((ad, 1 + v[:len(v) - len(v.lstrip(b"\r\n "))].count(b"\n"), v.strip(b"\r\n ")))
        if grupla:
            self.boylar.append((ad, len(v)))
        self.bak(taban.encode("utf-8", "replace"), Is(b"", (), ad, "dosyanın adı"), ("Dosyanın adında yazıyor",))
        self.ekle(Is(v, (), ad))

    # ------------------------------------------------------------ çalıştır
    def calis(self):
        self.dosyalari_birlestir()
        # Önce bütün dosyalarda hızlı ve kesin arama: süre dolsa bile bu bitmiş olur
        kokler = [k[2] for k in sorted(self.kuyruk, key=lambda k: k[1])]
        if not self.hedef:
            self.hizli.son = self.bas + self.sure * 2 + 30
        for i in kokler:
            if self.etiket(i):
                continue
            self.on_tarama(i)
            if not self.hedef and time.time() > self.hizli.son:
                self.notlar.append("Dosyalar çok büyük, hepsi baştan sona taranamadı. Dosyaları tek tek ver.")
                break
        self.parcalari_birlestir()
        self.kuyrugu_bitir()
        self.parcalari_birlestir()
        if self.hedef and not any("anahtar" in z for z in self.flag_zinciri):
            return
        self.son_asama()
        self.kuyrugu_bitir()
        self.parcalari_birlestir()
        self.ele()
        self.sure_gecen = time.time() - self.bas

    def dosyalari_birlestir(self):
        """parca1.txt + parca2.txt gibi dosyalar ve bütün küçük dosyalar."""
        gruplar = [("Numaralı dosyaları sırayla birleştir", g) for g in D.dosya_gruplari(self.boylar)]
        if len(self.kucukler) >= 2:
            gruplar.append(("Küçük dosyaların içeriğini ada göre sıralayıp birleştir", [a for a, _, _ in self.kucukler]))
        for ad, g in gruplar[:200]:
            v = [self.veri(a) or b"" for a in g]
            if sum(map(len, v)) > 300_000_000:
                continue
            if all(metin_mi(x) for x in v) and sum(map(len, v)) < 5_000_000:
                p = [(a, 1 + x[:len(x) - len(x.lstrip(b"\r\n "))].count(b"\n"), x.strip(b"\r\n ")) for a, x in zip(g, v)]
                # her dosya ayrı ayrı kodlanmış olabilir
                for f in ("Base64", "Base32", "Hex", "Base58"):
                    c = [next((y for z, y in D.coz(x[2]) if z == (f,)), None) for x in p] if len(g) <= 200 else [None]
                    if all(c):
                        self.bak(b"".join(c), Is(b"", (), D.grup_adi(g).ile(harita=lambda p=p, c=c: [(a, s, y) for (a, s, _), y in zip(p, c)])), (f"Her dosyayı {f} ile çöz", ad))
            else:
                p = [(a, "dosyanın tamamı", x) for a, x in zip(g, v)]
            y = D.grup_adi(g)
            t = b"".join(x for _, _, x in p)
            self.veriler.setdefault(str(y), t)
            self.ekle(Is(t, (ad,), y.ile(harita=lambda p=p: p)))

    def parcalari_birlestir(self):
        """Ayrı dosyalara veya raporlara dağıtılmış parçalar."""
        n = 0
        self.dagitik.bulunan = [k.encode() for k, x in self.flagler.items() if x.guven == "kesin"]
        for flag, guven, parca, ad in itertools.chain(self.dagitik.kucuk_dosyalar(self.kucukler), self.dagitik.birlestir()):
            if n >= 10 or any(flag in k.encode() for k, x in self.flagler.items() if x.guven == "kesin"):
                continue
            n += 1
            z = []
            for x in parca:
                if x[3] and x[3] not in z:
                    z.append(x[3])
            z = tuple(" → ".join(x) for x in z)
            i = Is(b"", (), Yer("ayrı yerlerdeki parçalar").ile(harita=lambda p=parca: [(a, s, c) for a, s, _, _, c in p]))
            self.kaydet(flag, i, (("Parçaları çöz: " + ", ".join(z),) if z else ()) + (ad,), guven=guven)

    def kuyrugu_bitir(self):
        while self.kuyruk:
            if not self.vakit():
                self.atlanan += len(self.kuyruk)
                self.kuyruk = []
                return
            self.kes = True
            try:
                self.incele(heapq.heappop(self.kuyruk)[2])
            except SureDoldu:
                self.atlanan += 1
            finally:
                self.kes = False

    def etiket(self, i):
        """'base32:...' gibi, sıradaki işlemin adı başında yazan veri. Uzun zincirse başka şey denenmez."""
        e = E.etiketli(i.v) if (len(i.v), hash(i.v)) not in self.etiketli else None
        self.etiketli.add((len(i.v), hash(i.v)))
        if e and (e[0] > 1 or not i.zincir):
            z = f"Başında yazan işlemi yap ({e[0]} kez: {', '.join(e[1][:8])}{'...' if len(e[1]) > 8 else ''})"
            self.bak(e[2], i, i.zincir + (z,), i.v[:120])
            self.cocuk(e[2], z, i, None if i.zincir else 1, i.v[:120])
        return bool(e and e[0] > 3)

    def dur(self):
        """Uzun incelemenin adımları arasında: süre bittiyse çık."""
        if self.kes and not self.vakit():
            raise SureDoldu

    # ------------------------------------------------------------ 1) hızlı arama
    def buyuk_xor(self, v, i):
        """Büyük dosyada tek bayt XOR: yan yana baytların farkı anahtardan bağımsızdır, flag'in başı bu farkla aranır"""
        n = len(v) - 1
        fark = (int.from_bytes(v[1:], "big") ^ int.from_bytes(v[:-1], "big")).to_bytes(n, "big")
        for ip in self.b.ipler:
            if len(ip) < 5:
                continue
            a, k, say = bytes(x ^ y for x, y in zip(ip, ip[1:])), -1, 0
            while say < 2000 and (k := fark.find(a, k + 1)) >= 0:
                say += 1
                q = v[k] ^ ip[0]
                m = self.b.desen.match(bytes(x ^ q for x in v[k:k + 420])) if q else None
                if m and yazdirilabilir(m.group(0)) == 1:
                    self.kaydet(m.group(0), Is(b"", (), i.dosya, self.satir_no(v, k, i)), i.zincir + (f"XOR (tek bayt, anahtar 0x{q:02x}" + (f" = '{chr(q)}'" if 32 < q < 127 else "") + ")",), v[k:k + 40])

    def on_tarama(self, i):
        """Boy sınırı yok: düz yazı, UTF-16 ve tek adımlık kodlamalar."""
        v = i.v
        self.bak(v, i, i.zincir, kok=True)
        for m in self.b.alt_cizgi.finditer(v) if self.b.alt_cizgi else ():
            self.kaydet(m.group(1) + b"{" + m.group(2) + b"}", Is(b"", i.zincir, i.dosya, self.satir_no(v, m.start(), i), m.group(0)), i.zincir + ("Addaki alt çizgilerin yerine { ve } koy",), m.group(0))
        if b"\0" in v:
            for bas in (0, 1):
                y = v[bas::2]
                for m in self.b.desen.finditer(y):
                    if v[bas + 2 * m.start() + 1:bas + 2 * m.start() + 6:2].count(0) >= 2 or v[max(0, bas + 2 * m.start() - 1)::2][:3].count(0) == 3:
                        self.kaydet(m.group(0), Is(b"", (), i.dosya, f"bayt {bas + 2 * m.start()}"), i.zincir + ("UTF-16 yazı",), m.group(0))
        kucuk = len(v) <= (20_000_000 if self.derin else 3_000_000)
        if not kucuk and len(v) <= 400_000_000 and self.b.verildi and not i.tahmin:
            self.buyuk_xor(v, i)
        if len(v) <= 5_000_000 and not any("birleştir" in z for z in i.zincir):
            self.dagitik.topla(v, i, self.satir_no)
        for w, on in ((v, ()), (v[::-1], ("Baştan sona ters çevir",))):
            if on:
                self.bak(w, i, i.zincir + on)
            for ad, konum, c in self.hizli.ara(w, bayt=kucuk):
                m = self.b.desen.search(c)
                if m and yazdirilabilir(m.group(0)) == 1:
                    satir = self.satir_no(v, len(v) - konum if on else konum, i)
                    self.kaydet(m.group(0), Is(b"", (), i.dosya, satir), i.zincir + on + tuple(ad), self.sozcuk_al(w, konum, "}" if len(ad) == 1 and ad[0] in S.HARF_AD else ""))
                elif not on and self.b.yarim and len(self.dagitik.bas) < 50:
                    m = self.b.yarim.search(c[:300])
                    t = self.dagitik.temiz_bas(m.group(0)) if m else None
                    ham = self.sozcuk_al(w, konum) if t else b""
                    if t and not (self.b.tahminli(tuple(ad)) and (len(t) < 9 or re.search(rb"%[sdxp]", ham))):
                        self.dagitik.bas.setdefault(t, (i.dosya, self.satir_no(v, konum, i), i.zincir + tuple(ad), ham))
        if not i.zincir and not self.b.verildi or self.derin:
            for m in self.b.genel.finditer(v[:20_000_000]):
                if len(self.flagler) < 400 and S._dogal(m.group(0)) > 0.8:
                    tek = v.strip() == m.group(0) and re.match(rb"[A-Z][A-Za-z0-9]{2,}\{\S{6,}\}$", m.group(0))       # dosyada yalnızca bu yazıyor
                    self.kaydet(m.group(0), Is(b"", (), i.dosya, self.satir_no(v, m.start(), i)), i.zincir, self.cevre(v, m.start(), m.end()), "yabanci" if tek else "olasi")

    def sogan(self, v, i):
        """Üst üste defalarca kodlanmış tek parça yazı (Base64, Base32, Hex, Base85): sonuna kadar aç"""
        yol, t = [], v
        while len(yol) < 400:
            t = t.strip()
            if b"\n" in t[:2000] or b"\r" in t[:2000]:
                t = b"".join(t.split())
            bas = t[:4000]
            if len(t) < 8 or b" " in bas or not bas.isascii():
                break
            c = None
            for f in (C.hexa, C.b32, C.b64) + ((C.b85,) if len(t) < 3_000_000 else ()):
                c = next(((ad, y) for ad, y in f(t) if len(y) >= 4 and y[:4000].isascii() and yazdirilabilir(y[:4000]) == 1), None)
                if c:
                    break
            if not c:
                break
            yol.append(c[0])
            t = c[1]
        if len(yol) < 4:
            return False
        ad = " → ".join(f"{a} ({n} kez)" if n > 1 else a for a, n in ((a, len(list(g))) for a, g in itertools.groupby(yol))) if len(list(itertools.groupby(yol))) < 6 else f"Üst üste {len(yol)} kez kodlanmış ({', '.join(sorted(set(yol)))}), hepsini aç"
        self.bak(t, i, i.zincir + (ad,), b"")
        self.ekle(Is(t, i.zincir + (ad,), i.dosya, i.satir, v[:120]))
        self.kesin_yazi(t, i, ad)
        return True

    # ------------------------------------------------------------ 2) ayrıntılı inceleme
    def incele(self, i):
        v = i.v
        self.incelenen += 1
        if i.tahmin == 0 and len(v) < 200_000 and not self.hedef and len(self.kucuk_d) < 400:
            self.rsa_topla(i)
        if self.etiket(i):
            return
        if not i.tahmin and len(v) > 150 and not any(" kez" in z for z in i.zincir) and self.sogan(v, i):
            return
        if i.zincir:
            if len(v) < 400:
                if i.tahmin == 0 and not any("birleştir" in z or "sil" in z or "çevir" in z.lower() or "karakter" in z for z in i.zincir):
                    self.dagitik.topla(v, i, self.satir_no)
                self.bak(v, i, i.zincir, kok=satirli(i.zincir))
                self.bak(v[::-1], i, i.zincir + ("Ters çevir",))
                self.kucuk_hizli(v, i)
            else:
                self.on_tarama(i)
        tur = C.imza(v)
        if tur in ("zip", "tar", "gz") or v[-4096:].find(b"PK\x05\x06") >= 0 or b"PK\x05\x06" in v[-70000:]:
            self.kap_ac(i, tur)
        for ad, c in C.sikistirma(v):
            self.cocuk(c, ad, i)
        if tur == "pdf" or b"/FlateDecode" in v:
            for m in re.finditer(rb"stream\r?\n(.*?)endstream", v, re.S):
                try:
                    self.cocuk(zlib.decompressobj().decompress(m.group(1), 20_000_000), "PDF içindeki sıkıştırılmış bölümü aç", i, None if i.zincir else f"bayt {m.start(1)} (0x{m.start(1):x})")
                except zlib.error:
                    pass
        elif self.derin and tur and len(v) < 50_000_000:
            for m in list(re.finditer(rb"\x78[\x01\x5e\x9c\xda]", v))[:20000]:
                if not self.vakit():
                    break
                try:
                    c = zlib.decompressobj().decompress(v[m.start():], 5_000_000)
                    if len(c) > 20 and yazdirilabilir(c[:2000]) > 0.9:
                        self.cocuk(c, "Gömülü sıkıştırılmış veriyi aç (Zlib)", i, None if i.zincir else f"bayt {m.start()} (0x{m.start():x})")
                except zlib.error:
                    pass
        if b"\x1b[" in v and metin_mi(v):
            self.cocuk(re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", v), "Terminal renk kodlarını sil", i)
        ikili = not metin_mi(v)
        if len(v) < 5000 and not i.zincir:              # UTF-8 Türkçe metin bayt bayt ters çevrilmiş olabilir
            try:
                v.decode("utf-8")
            except UnicodeDecodeError:
                if metin_mi(v[::-1]):
                    self.ekle(Is(v[::-1], ("Baytları ters çevir",), i.dosya, 1, v[:120]))
        if ikili and i.zincir and len(v) <= 4096:
            self.cop(v, i)
        if v[:2] in (b"\xff\xfe", b"\xfe\xff"):
            self.cocuk(v.decode("utf-16", "replace").encode("utf-8", "replace"), "UTF-16 yazı", i)
            return
        if ikili:
            if len(v) > 20 and (v[1::2].count(0) > len(v) * 0.42 or v[0::2].count(0) > len(v) * 0.42):
                kod = "utf-16-le" if v[1::2].count(0) > v[0::2].count(0) else "utf-16-be"
                self.cocuk(v.decode(kod, "replace").encode("utf-8", "replace"), "UTF-16 yazı", i)
            for desen, kod in ((rb"(?:[\x20-\x7e]\0){6,}", "utf-16-le"),):
                y = "\n".join(m.decode(kod) for m in re.findall(desen, v))
                if len(y) > 8:
                    self.cocuk(y.encode(), "Dosyadaki UTF-16 yazıları topla", i)
            if len(v) <= (20_000_000 if self.derin else 1_000_000):
                for ad, d, kesin in S.xor_bul(v, self.b.ipler):
                    if kesin:
                        self.bak(d, i, i.zincir + (ad,))
                for n in (4, 8, 2):
                    self.bak(self.blok_ters(v, n), i, i.zincir + (f"Her {n} baytı ters çevir (little endian)",))
            yazilar = re.findall(rb"[\x20-\x7e]{6,}", v)
            metin = b"\n".join(yazilar)
            if len(metin) >= 8:
                self.metin(metin, Is(metin, i.zincir, i.dosya, i.satir if i.zincir else None, i.girdi, i.tahmin), True)
        else:
            self.metin(v, i, False)

    def kucuk_hizli(self, v, i):
        for w, on in ((v, ()), (v[::-1], ("Ters çevir",))):
            for ad, konum, c in self.hizli.ara(w):
                self.bak(c, i, i.zincir + on + tuple(ad))

    @staticmethod
    def blok_ters(v, n):
        g = len(v) // n * n
        c = bytearray(g)
        for j in range(n):
            c[j::n] = v[n - 1 - j:g:n]
        return bytes(c) + v[g:][::-1]

    def pdf_yazi(self, i):
        """PDF'te harf harf yazılmış metinler: [(S)10(T)-5(M)] TJ"""
        p = [re.sub(rb"\\([()\\])", rb"\1", b"".join(re.findall(rb"\(((?:[^()\\]|\\.)*)\)", m))) for m in re.findall(rb"\[((?:[^\[\]])*)\]\s*TJ|(\((?:[^()\\]|\\.)*\))\s*Tj", i.v) for m in m if m]
        if p:
            self.cocuk(b"\n".join(p), "PDF metnini topla", i)
            self.cocuk(b"".join(p), "PDF metnini topla, birleştir", i)

    def ic_dosya(self, v, i, ad):
        """Arşivin içinden çıkan dosya: satır numarası onun içindeki satırdır."""
        s = f" ({i.satir}. satırdan çıkan arşivin)" if i.zincir and isinstance(i.satir, int) else ""
        y = Yer(f"{i.dosya}{s} içindeki {ad}")
        if sum(map(len, self.veriler.values())) < 400_000_000:
            self.veriler.setdefault(str(y), v)
        self.ekle(Is(v, i.zincir, y, None, b"", i.tahmin))

    def kap_ac(self, i, tur):
        if tur == "tar" or tur == "gz":
            try:
                with tarfile.open(fileobj=io.BytesIO(i.v)) as t:
                    for u in t:
                        if u.isfile() and u.size < C.SINIR:
                            self.ic_dosya(t.extractfile(u).read(), i, u.name)
            except Exception:
                pass
            return
        try:
            z = zipfile.ZipFile(io.BytesIO(i.v))
        except Exception:
            return
        with z:
            if not i.zincir and not self.hedef:
                try:
                    for d in depo.zipten(z, str(i.dosya)):
                        self.depolar.append(d)
                        for ad, v in d.hazir:
                            self.metin_ekle(v, ad, grupla=False)
                except Exception:
                    pass
            self.bak(z.comment, i, i.zincir + ("ZIP'in notu (comment)",))
            for u in z.infolist():
                self.bak(u.filename.encode("utf-8", "replace") + b"\n" + u.comment, i, i.zincir + ("ZIP içindeki dosya adı veya notu",))
                if u.is_dir() or u.file_size > C.SINIR:
                    continue
                if u.flag_bits & 1:
                    n = f"{i.dosya}: ZIP içinde parolalı dosya var ({u.filename}). Parolayı bulup aç, sonra içini yeniden tarat."
                    if n not in self.notlar and len(self.notlar) < 30:
                        self.notlar.append(n)
                    continue
                try:
                    self.ic_dosya(z.read(u), i, u.filename)
                except Exception:
                    pass

    # ------------------------------------------------------------ 3) metin
    def metin(self, v, i, ikili):
        yazi = v.decode("utf-8", "replace")
        satirlar = yazi.split("\n")
        kok = satirli(i.zincir) and i.satir is None and not ikili
        yerli = not i.zincir and i.satir is None and not ikili      # v dosyanın kendisi: parçaların satırları bilinir
        kisa = len(v) <= 2_000_000
        self.sozcuk_topla(yazi, satirlar, ikili)
        self.dur()
        if not ikili:
            for ad, c in C.tum_metin(v):
                self.cocuk(c, ad, i)
            self.dur()
            for ad, c, y in P.unicode_hileleri(yazi) if i.tahmin == 0 or len(v) < 2000 else ():
                self.cocuk(c, ad, i)
                self.bak(c, i, i.zincir + (ad,))
                if ad.startswith("Görünmez") and not i.tahmin and not self.hedef and len(self.gizliler) < 20:
                    y = c.decode("utf-8", "replace").strip("\0 \r\n\t")
                    if len(y) >= 4 and y.isprintable() and "\ufffd" not in y and (dil_puani(y) >= 0.35 or re.fullmatch(r"[\w:/.@?=&%+-]{6,}", y) and len(re.findall(r"[a-z]", y)) > len(y) * 0.4):
                        self.gizliler.setdefault(y, (i.dosya, i.satir, i.zincir + (ad,)))
            self.dur()
            if b"<" in v and b">" in v:
                self.gorunum(re.sub(rb"<[^<>\n]{1,500}>", b"", v), "HTML etiketlerini sil", i)
            if b"TJ" in v or b"Tj" in v:
                self.pdf_yazi(i)
        self.dur()
        dokum = any(P.dokum_satiri(s) for s in satirlar[:300]) if not ikili else False
        ham = v.split(b"\n")
        self.gorunum(v.replace(b"\r", b"").replace(b"\n", b""), "Satırları birleştir",
                     self.haritali(i, lambda: [(n, s.replace(b"\r", b"")) for n, s in enumerate(ham, 1)], yerli), len(satirlar) > 1 and not dokum)
        if kisa:
            self.gorunum(b"".join(v.split()), "Boşlukları sil", self.haritali(i, lambda: [(n, b"".join(s.split())) for n, s in enumerate(ham, 1)], yerli), not dokum)
            if not ikili:
                self.tersler(v, i, satirlar, kok)
            self.aralikli(v, i)
        self.dur()
        if not ikili and i.tahmin == 0 and len(self.bitler) < 40:
            for m in E.BITLER.finditer(v):
                self.bitler.setdefault(m.group(0), Is(b"", i.zincir, i.dosya, v.count(b"\n", 0, m.start()) + 1 if kok else i.satir, m.group(0)[:120]))
        if not ikili and not self.hedef and i.tahmin <= 1 and 60 < len(yazi) < 2_000_000 and len(self.betikler) < 20 and psac.IZ.search(yazi):
            for ad, y in psac.ac(yazi):
                self.bak(y.encode(), i, i.zincir + (ad,), b"")
                self.cocuk(y.encode(), ad, i)
                self.betikler.setdefault(y, (i.dosya, i.zincir + (ad,)))
            self.dur()
        tek_tek = False
        if not ikili and i.tahmin == 0 and len(yazi) < 5_000_000 and not self.hedef:
            for ad, c in harfharf.rsa_harfler(yazi) if re.search(r"(?i)\b(?:n|modulus)[_ ]?\d?\s*[=:]\s*\[?(?:0x)?[0-9a-f]{12}", yazi) else ():
                self.rsalar = [x for x in self.rsalar if x[0] != i.dosya]
                self.bak(c, i, i.zincir + (ad,), b"n, c1 c2 c3 ...")
                self.cocuk(c, ad, i, girdi=b"n, c1 c2 c3 ...")
                self.kesin_yazi(c, i, ad)
                tek_tek = True
            for ad, c, on in harfharf.ozet_zinciri(yazi) if len(yazi) < 2_000_000 else ():
                self.bak(c, i, i.zincir + (ad,), b"")
                self.kesin_yazi(c, i, ad)
                k = harfharf.anahtar_cikar(c, on)
                if len(k) >= 8:
                    self.kesin_yazi(k, i, ad + ", sonra şifreli hâliyle XOR'la: anahtar")
            self.dur()
        if not ikili and i.tahmin == 0 and not tek_tek and re.search(r"(?i)\b(?:n|c|modulus|cipher(?:text)?|ct)[_ ]?\d{0,2}\s*(?:=|:)\s*(?:0x)?[0-9a-f]{12}", yazi):
            zor = rsa.ozet(yazi) if not self.hedef else None
            if zor and zor not in [x[1] for x in self.rsalar]:
                self.rsalar.append((i.dosya, zor))
            for ad, c in rsa.coz(yazi, self.derin):
                if len(c) >= 4 and (yazdirilabilir(c) > 0.97 or C.imza(c)):
                    self.rsalar = [x for x in self.rsalar if x[1] != zor]       # çözüldü
                if len(c) >= 4:
                    self.bak(c, i, i.zincir + (ad,), b"n, e, c")
                    self.cocuk(c, ad, i, girdi=b"n, e, c")
                self.dur()
        if not ikili and len(yazi) < 200_000 and not self.hedef and i.tahmin == 0:
            for ad, c in shamir.coz(yazi):
                if 4 <= len(c) < 5000 and yazdirilabilir(c) > 0.97:
                    self.bak(c, i, i.zincir + (ad,))
                    self.cocuk(c, ad, i)
                self.dur()
        if not ikili and not i.zincir and not self.hedef and len(yazi) < 20_000_000 and re.search(r"\]\s*,\s*\[|\}\s*,|^\s*\(?\d+\D{1,3}\d+\D{1,3}\d+", yazi[:200_000]):
            n = [int(x) for v_ in list(self.veriler.values())[:40] if len(v_) < 5000 and v_ is not v for x in re.findall(rb"(?<![\w.])\d{1,6}(?![\w.])", v_)][:30]
            for tur, ad, c in harita.coz(yazi, self.b.desen, n):
                if tur == "flag":
                    self.bak(c, i, (ad,), b"")
                elif len(self.notlar) < 30:
                    self.notlar.append(f"{i.dosya}: {ad}")
        if not ikili and i.tahmin == 0 and len(yazi) < 200_000 and not self.hedef and len(self.egriler) < 5 and EGRI.search(yazi):
            r = egri.coz(yazi, self.derin)
            if r and r["d"]["p"] not in [x[1]["d"]["p"] for x in self.egriler]:
                self.egriler.append((i.dosya, r))
                for ad, c in r["acik"]:
                    self.bak(c, i, i.zincir + (ad,), b"")
                    if len(c) >= 6 and yazdirilabilir(c) > 0.97:
                        self.cocuk(c, ad, i)
        if not i.zincir and not self.hedef and b"PRIVATE KEY-----" not in v and rsa.acik_anahtar(v):
            self.rsalar.append((i.dosya, None))
        if not ikili and not i.zincir and not self.hedef:   # bütün satır harf kaydırmalı bir cümle olabilir
            for no, s in enumerate(satirlar[:300], 1):
                if 25 <= len(s) <= 3000 and len(re.findall(r"[A-Za-z]{2,}", s)) >= 5 and E.okunur(s) < 0.4:
                    en = max((E.okunur(y), n, y) for n, y in ((n, s.encode().translate(t).decode("utf-8", "replace").strip()) for n, t in S.HARF_T[:26]))
                    if en[0] >= (0.68 if len(s) > 80 else 0.75) and len(self.okunanlar) < 60:
                        self.okunanlar.setdefault(en[2], (i.dosya, no, (en[1],)))
        if not ikili and i.tahmin == 0 and len(yazi) < 5_000_000 and not self.hedef and ("U2FsdGVkX1" in yazi or aescoz.IZ.search(yazi)):
            for ad, c in aescoz.coz(yazi, list(self.onemli)[:300] + parola.YAYGIN):
                self.aes_hex |= set(re.findall(r"\b[0-9a-fA-F]{32,128}\b", yazi))
                self.bak(c, i, i.zincir + (ad,), b"")
                self.cocuk(c, ad, i)
                if yazdirilabilir(c) > 0.97 and not self.b.desen.search(c):
                    self.okunanlar.setdefault(c.decode("utf-8", "replace").strip()[:3000], (i.dosya, i.satir, i.zincir + (ad,)))
                self.dur()
        if not ikili and "eyJ" in yazi and not self.hedef:
            self.jwt_bak(yazi, i, kok)
        for ad, c in E.isaretli_sayilar(yazi):
            self.bak(c, i, i.zincir + (ad,))
            self.cocuk(c, ad, i)
        for ad, c, no, t in E.kaydirilmis(yazi, [x.decode() for x in self.b.ipler]):
            self.cocuk(c.encode(), ad, i, no if kok else None, t[:60].encode())
        for m in re.finditer(r"[+\-<>\[\].,\s]{30,}", yazi):
            for ad, c in C.brainfuck(m.group(0)):
                self.cocuk(c, ad, i)
        if not ikili and "\t" in yazi:
            for ad, c in C.whitespace_ara(yazi):
                if not i.tahmin and not self.hedef and not any(c.decode("utf-8", "replace").strip() in x for x in self.gizliler):
                    self.gizliler[c.decode("utf-8", "replace").strip()] = (i.dosya, i.satir, i.zincir + (ad,))
                self.cocuk(c, ad, i)
        if "Ook" in yazi:
            o = re.findall(r"Ook[.?!]", yazi)
            for ad, c in C.brainfuck([C.OOK.get((a, b), "") for a, b in zip(o[::2], o[1::2])]):
                self.cocuk(c, "Ook! çalıştır", i)
        self.dur()
        self.cizgili(yazi, i, kok)
        # dağılmış parçalar (tahminle ulaşılan dallarda yalnızca deep modunda)
        tam = i.tahmin == 0 or self.derin
        if kisa:
            for uret in (P.satir_gruplari(satirlar), P.hex_dokumu(yazi), P.numarali(yazi) if tam and not ikili else (),
                         P.kod_parcalari(v), P.json_degerleri(yazi, satirlar) if tam and not ikili else (), P.sutunlar(satirlar) if tam and not ikili else ()):
                for ad, c, y in uret:
                    if not self.vakit():
                        break
                    j = self.haritali(i, y, yerli)
                    if ad.startswith("Koddaki parçalı") or ad.startswith("Tırnak"):
                        self.gorunum(c, ad, j)
                    else:
                        self.bak(c, j, i.zincir + (ad,), c[:120] if yazdirilabilir(c[:120]) == 1 else b"")
                        self.cocuk(c, ad, j, None, c[:120])
            if not ikili:
                for ad, c, y in P.bas_harfler(yazi, satirlar) if tam else ():
                    if ad.startswith("Yalnızca büyük"):     # açıkta yazan flag'in büyük harflerini yeni flag sanma
                        c = "".join(h for h in self.b.desen.sub(b"", v).decode("utf-8", "replace") if h.isupper() or h in "{}_").encode()
                    j = self.haritali(i, y, yerli)
                    self.gorunum(c, ad, j)
                    self.harf_bak(c, j, i.zincir + (ad,), c[:80])
                for ad, c, y in P.sembol_dizileri(yazi, satirlar):
                    j = Is(b"", i.zincir, i.dosya, y if kok and y else i.satir, i.girdi, i.tahmin)
                    if "Mors" in ad or "Bacon" in ad:
                        self.harf_bak(c, j, i.zincir + (ad,), c[:80])
                    if yazdirilabilir(c) > 0.95 and "Bacon" not in ad:
                        self.cocuk(c, ad, j, girdi=c[:80])
                    elif "Bacon" not in ad and "Mors" not in ad:
                        self.cop(c, Is(c, i.zincir + (ad,), i.dosya, y if kok and y else i.satir, i.girdi, i.tahmin))
        self.dur()
        self.tokenlari_coz(v, i, kok, ikili)

    @staticmethod
    def haritali(i, harita, yerli):
        """Parçaların hangi satırlardan geldiğini bilen kopya."""
        if not callable(harita) or not yerli:
            return i
        return Is(i.v, i.zincir, i.dosya.ile(harita=harita), i.satir, i.girdi, i.tahmin)

    def gorunum(self, c, ad, i, kosul=True):
        """Metnin değişik okunuşu: yalnızca hızlı aramayla bakılır."""
        self.dur()
        if not kosul or len(c) < 5:
            return
        z = i.zincir + (ad,)
        self.bak(c, i, z, kok=satirli(z))
        if len(c) <= 300_000:
            for w, on in ((c, ()), (c[::-1], ("Ters çevir",))):
                for a, konum, d in self.hizli.ara(w, bayt=False):
                    self.bak(d, i, z + on + tuple(a), self.sozcuk_al(w, konum, "}" if len(a) == 1 and a[0] in S.HARF_AD else ""))

    @staticmethod
    def kodlu(s):
        """Düz cümle değil de kodlanmış yazıya mı benziyor?"""
        s = s[:3000].strip()
        if s.upper() == s and re.search(r"\d", s) and len(s) >= 12:
            return True                                 # Base32, Base45, hex
        return dil_puani(s) < 0.45 or len(s) >= 20 and s.count(" ") < len(s) / 30 and re.search(r"\d", s) is not None

    def tersler(self, v, i, satirlar, kok):
        """Baştan sona ters yazılmış hex / sayı / Base85 listeleri."""
        if i.zincir and i.zincir[-1] == "Ters çevir":
            return
        if i.zincir and len(v) <= 200_000 and self.kodlu(v.decode("utf-8", "replace")):
            self.ekle(Is(v.strip()[::-1], i.zincir + ("Ters çevir",), i.dosya, i.satir, i.girdi, i.tahmin + 1))
        say = 0
        for no, s in enumerate(satirlar, 1):
            s = s.strip()
            if len(s) >= 12 and s.isascii() and (" " not in s or not re.search(r"[A-Za-z]{4}", s) or "}" in s.split("{")[0] or s.upper() == s) and self.kodlu(s):
                say += 1
                if say > (5000 if self.derin else 1000):
                    break
                self.ekle(Is(s[::-1].encode(), i.zincir + ("Ters çevir",), i.dosya, no if kok else i.satir, s[:120].encode(), i.tahmin + 1))

    def aralikli(self, v, i):
        """S.T.M.C.T.F.{ gibi arasına işaret konmuş veya her n. karaktere saklanmış."""
        for ip in self.b.kucuk_ipler:
            if len(ip) < 5:
                continue
            d = rb"(?i)" + re.escape(ip[:1]) + rb"([^A-Za-z0-9{}]{1,3})" + rb"(?:\1)".join(re.escape(ip[k:k + 1]) for k in range(1, len(ip)))
            for m in re.finditer(d, v):
                a = m.group(1)
                self.bak(v[m.start():m.start() + 3000].replace(a, b""), i, i.zincir + (f"Aradaki {a.decode('utf-8', 'replace')!r} işaretlerini sil",), self.sozcuk_al(v, m.start(), "}"))
        if len(v) <= (2_000_000 if self.derin else 200_000):
            for w, not_ in ((v, ""), (v.replace(b"\n", b""), ", satır sonları atılmış")):
                k = w.lower()
                for n in range(2, 60 if self.derin else 20):
                    for bas in range(n):
                        p = k[bas::n]
                        if any(ip in p for ip in self.b.kucuk_ipler if len(ip) >= 5):
                            self.bak(w[bas::n], i, i.zincir + (f"Her {n}. karakteri al ({bas + 1}. karakterden başla{not_})",))

    def cizgili(self, yazi, i, kok):
        """İçinde { } geçen parçalar: Türkçe alfabe, karışık sıra, sonra Vigenere."""
        for w, on in ((yazi, ()), (yazi[::-1], ("Ters çevir",)) if len(yazi) < 200_000 else (yazi, ())):
            for ad, d in S.turkce(w, self.b):
                self.bak(d.encode(), i, i.zincir + on + (ad,))
        say = 0
        hepsi = [(yazi.strip(), None)] if len(yazi) < 400 and yazi.count("\n") else []
        for no, s in enumerate(yazi.split("\n"), 1):
            if ("{" in s and "}" in s) or (self.b.parantezsiz and len(s) < 200):
                hepsi.append((s.strip(), no if kok else None))
                hepsi += [(p, no if kok else None) for p in s.split() if "{" in p and "}" in p and p != s.strip()]
        kisa_onek = max(map(len, self.b.harfler or [""])) < 5 or not self.b.verildi
        cok = len(hepsi) > 300
        for t, no in hepsi:
            if not 8 <= len(t) <= 400 or t in self.tokenlar:
                continue
            self.tokenlar.add(t)
            say += 1
            if say > 20000 or not self.vakit():
                break
            if self.b.desen.search(t.encode()) or self.b.desen.search(t.encode()[::-1]) or self.b.desen.search(t[::-1].encode()):
                continue
            j = Is(b"", i.zincir, i.dosya, no or i.satir, i.girdi or t.encode()[:120])
            if (kisa_onek or cok) and (" " in t or len(t) > 80) and not self.derin:
                kar = ()                            # kod satırlarında boşuna uğraşma
            else:
                kar = itertools.chain(S.karisik(t, self.b, self.derin, list(self.onemli)[:300]),
                                      (("Ters çevir → " + a, d) for a, d in S.karisik(t[::-1], self.b, self.derin, list(self.onemli)[:300])))
            for ad, d in kar:
                m = self.b.desen.search(d.encode())
                if m and S._dogal(m.group(0).split(b"{", 1)[-1][:-1]) > 0.7:
                    tam = len(m.group(0)) >= len(d.strip().encode()) - 2
                    if not tam and " " not in d.strip():
                        continue
                    self.kaydet(m.group(0), j, i.zincir + (ad,), t.encode()[:120], None if tam else "olasi")
            if len(self.parantezli) < 20000 and re.search(r"[A-Za-z]{3,16}\s?\{", t):
                self.parantezli.setdefault(t, j)

    def sozcuk_topla(self, yazi, satirlar, ikili):
        if len(yazi) < 3_000_000 and not ikili:
            for no, s in enumerate(satirlar[:50000]):
                if len(s) < 400:
                    m = IPUCU.search(s)
                    if m and "{" not in m.group(1):
                        if len(self.ipuclari) < 500:
                            self.ipuclari.setdefault(s.strip()[:160], None)
                        d = m.group(1).strip().strip("\"'`.,;")
                        for k in re.findall(r"[=:]\s*[\"']([^\"']{2,24})[\"']", s)[:4]:
                            if len(self.anahtarlar) < 60:
                                self.anahtarlar.setdefault(k, 1)
                        for k in ([d] if len(d) <= 40 else []) + re.findall(r"[^\s\"',;]{3,40}", d)[:6] + SOZCUK.findall(d)[:8]:
                            self.onemli.setdefault(k.lower(), 1)
                            self.onemli.setdefault(k, 1)
            y = yazi
            for n, (ad, d) in enumerate(HASH_RE):
                if n < len(parola.OZEL) and "$" not in y and ad[:5] not in ("Windo", "MySQL"):
                    continue
                for m in d.finditer(y):
                    if hash_degil(m.group(0), y[max(0, m.start() - 60):m.start()]):
                        self.hash_yok.update((m.group(0), m.group(0)[::-1]))
                    elif len(self.hashler) < 300 and len(set(m.group(0))) > 6 and m.group(0) not in self.hash_yok:
                        self.hashler.setdefault(m.group(0), ad)
                if n < len(parola.OZEL):                # tuzlu hash'in içindeki hex parçaları ayrı hash sanma
                    y = d.sub(" ", y)
        sinir = 300_000 if self.derin else 20_000
        if len(self.sozcukler) < sinir:
            for k in SOZCUK.findall(yazi[:5_000_000]):
                self.sozcukler.setdefault(k.lower(), 1)
                if len(self.sozcukler) >= sinir:
                    break

    def jwt_bak(self, yazi, i, kok):
        """JWT: içini okunur yaz, HS256 ise zayıf anahtarı dene"""
        for m in parola.JWT.finditer(yazi):
            r = parola.jwt_ac(m.group(0))
            if r and m.group(0) not in self.jwtler and len(self.jwtler) < 50:
                self.jwtler[m.group(0)] = [r[0], r[1], None, i.dosya, yazi.count("\n", 0, m.start()) + 1 if kok else i.satir]

    # ------------------------------------------------------------ 4) token'lar
    def tokenlari_coz(self, v, i, kok, ikili):
        yer = [0, 1]

        def satir(konum):
            if not kok:
                return i.satir
            yer[1] += v.count(b"\n", yer[0], konum)
            yer[0] = konum
            return yer[1]

        say = 0
        for m in TOKEN.finditer(v):
            t = m.group(0)
            if t in self.tokenlar:
                continue
            self.tokenlar.add(t)
            say += 1
            if say % 256 == 0:
                if not self.vakit():
                    self.atlanan += 1
                    return
                if say % 4096 == 0:
                    self.ara_ver(i)
            self.token(t, i, satir(m.start()), ikili)
        yer[:] = [0, 1]
        for desen, isle in ((HEXLER, self._hexler), (SAYILAR, self._sayilar)):
            for m in desen.finditer(v):
                if not self.vakit():
                    return
                isle(m.group(0), i, satir(m.start()) if m.start() >= yer[0] else i.satir)
            yer[:] = [0, 1]
        say = 0
        for m in SEMBOL.finditer(v):
            t = m.group(0)
            if t in self.tokenlar or not t.translate(None, C.A62[0] + b"+/=_-.:"):
                continue
            self.tokenlar.add(t)
            say += 1
            if say % 256 == 0 and not self.vakit():
                return
            if len(t) > 400 and ikili:
                continue
            s = satir(m.start())
            self.sembollu(t, i, s)
            for a, b in ((b"\"'`(<[", b"\"'`,;.)>]"),):      # tırnak, virgül gibi çevre işaretlerini soy
                soy = t.lstrip(a).rstrip(b)
                if soy != t and len(soy) >= 8:
                    self.sembollu(soy, i, s)
                    if b"=" in soy or b":" in soy:
                        self.sembollu(re.split(rb"[=:]", soy, maxsplit=1)[1], i, s)
        if not ikili:
            yer[:] = [0, 1]
            for m in SEMBOL45.finditer(v):
                for ad, c in C.b45(m.group(0).strip(b"\n")):
                    if yazdirilabilir(c) > 0.97:
                        self.cocuk(c, ad, i, satir(m.start()), m.group(0)[:120])
            if len(v) < 100_000 and v.count(b"\n") > 1:       # alt alta bölünmüş Base85/91
                self.sembollu(b"".join(v.split()), i, i.satir)

    def ara_ver(self, i):
        """Uzun dosyalarda sırada bekleyen kısa işleri araya al."""
        for _ in range(200):
            if not self.kuyruk or len(self.kuyruk[0][2].v) > 20000 or not self.vakit():
                return
            self.incele(heapq.heappop(self.kuyruk)[2])

    def sembollu(self, t, i, satir):
        for f in C.SEMBOLLU:
            for ad, c in f(t):
                if len(c) >= 5 and yazdirilabilir(c) > 0.97:
                    self.cocuk(c, ad, i, satir, t[:120])
                elif len(c) >= 6 and C.imza(c):
                    self.cocuk(c, ad, i, satir, t[:120])

    def token(self, t, i, satir, ikili):
        temiz = False
        for f in C.TOKEN:
            for ad, c in f(t):
                o = yazdirilabilir(c)
                if o >= 0.93:
                    temiz = temiz or len(c) >= 6
                    self.cocuk(c, ad, i, satir, t[:120])
                elif ad in ("Base64", "Hex", "Base32") or C.imza(c):
                    self.cocuk(c, ad, i, satir, t[:120])
        if not temiz and 10 <= len(t) <= 4000 and re.search(rb"[a-z]", t) and re.search(rb"[A-Z]", t):
            for f in (C.b85, C.b91) if len(t) <= 200 else (C.b85,):   # içinde hiç işaret olmayan Base85/91
                for ad, c in f(t):
                    if yazdirilabilir(c) == 1:
                        self.cocuk(c, ad, i, satir, t[:120])
        if not temiz and not ikili and 24 <= len(t) <= 20_000:    # "burayiUW1GNW...": başına başka yazı yapışmış Base64
            for n in (1, 2, 3):
                c = next((c for _, c in C.b64(t[n:])), b"")
                p = re.search(rb"[\t\n\r\x20-\x7e]{16,}$", c)
                k = p.start() + -p.start() % 3 if p else 0
                if p and k and len(c) - k >= max(16, len(c) // 2):
                    self.cocuk(c[k:], "Base64 (başındaki yapışık yazıyı at)", i, satir, t[n + k // 3 * 4:][:120])
        if not temiz and len(t) >= 12 and i.tahmin < (3 if self.derin else 2):
            ters = t[::-1].lstrip(b"=") + b"=" * (len(t) - len(t.lstrip(b"=")))
            dene = [("Ters çevir", ters), ("ROT13", t.translate(S.HARF_T[12][1])), ("Atbash", t.translate(S.HARF_T[25][1])),
                    ("Büyük/küçük harf yer değiştir", t.swapcase()), ("Ters çevir → ROT13", ters.translate(S.HARF_T[12][1]))]
            if self.derin:
                dene += [(ad, t.translate(tb)) for ad, tb in S.HARF_T[:25] if ad != "ROT13"]
            for ad, d in dene:
                for f in (C.b64, C.b32, C.hexa):
                    for ad2, c in f(d):
                        if len(c) >= 8 and yazdirilabilir(c) > 0.99:
                            self.ekle(Is(c, i.zincir + (ad, ad2), i.dosya, satir, t[:120], i.tahmin + 1))
                        elif len(c) > 30 and C.imza(c) in ("zip", "gz", "png", "pdf", "xz"):
                            self.ekle(Is(c, i.zincir + (ad, ad2), i.dosya, satir, t[:120], i.tahmin + 1))

    def _satir_satir(self, isle, t, i, satir):
        """Dizi birden çok satıra yayılıyorsa her satıra ayrıca bak (yanındaki tarih, sayı karışmasın)."""
        if b"\n" in t:
            p = t.split(b"\n")
            for n, s in enumerate(p[:2000]):
                if len(s.strip()) >= 12:
                    isle(s.strip(), i, satir + n if isinstance(satir, int) else satir)
            if 3 <= len(p) and len(p) < 5000:       # ilk veya son satır fazlalık olabilir
                isle(b"\n".join(p[1:]).strip(), i, satir)
                isle(b"\n".join(p[:-1]).strip(), i, satir)

    def _hexler(self, t, i, satir):
        if ("hex", t) not in self.tokenlar:
            self.tokenlar.add(("hex", t))
            self._hex(t, i, satir)
            self._satir_satir(lambda s, *a: ("hex", s) in self.tokenlar or (self.tokenlar.add(("hex", s)), self._hex(s, *a)), t, i, satir)

    def _hex(self, t, i, satir):
        h = re.sub(rb"0x|\\x|[^0-9A-Fa-f]", b"", t)
        if len(h) >= 10 and len(h) % 2 == 0:
            c = bytes.fromhex(h.decode())
            self.bak(c, i, i.zincir + ("Hex",), t[:120])
            self.cizim(c, i)
            self.cocuk(c, "Hex", i, satir, t[:120])
            for n in (2, 4, 8):
                self.bak(self.blok_ters(c, n), Is(b"", i.zincir, i.dosya, satir), i.zincir + ("Hex", f"Her {n} baytı ters çevir (little endian)"), t[:120])

    def _sayilar(self, t, i, satir):
        if ("sayı", t) in self.tokenlar or len(t) > 2_000_000:
            return
        self.tokenlar.add(("sayı", t))
        self._sayi(t, i, satir)
        self._satir_satir(lambda s, *a: ("sayı", s) in self.tokenlar or (self.tokenlar.add(("sayı", s)), self._sayi(s, *a)), t, i, satir)

    def _sayi(self, t, i, satir):
        d = [int(x) for x in re.findall(rb"\d+", t)]
        for w, on in ((d, ()), (d[::-1], ("Sayıları sondan başa sırala",))):
            for ad, c, harf in S.sayilar(w, self.b):
                j = Is(b"", i.zincir + on, i.dosya, satir, t[:120], i.tahmin)
                if harf:
                    self.harf_bak(c, j, j.zincir + (ad,), t[:120])
                    m = [b"%c" % (64 + x) if 1 <= x <= 26 else b"" for x in w] if ad.startswith("A1Z26") else None
                    if m and len(c) >= 6:
                        self.kucuk_hizli(c, Is(c, j.zincir + (ad,), i.dosya, satir, t[:120]))
                else:
                    self.cocuk(c, ad, j, satir, t[:120])

    # ------------------------------------------------------------ 5) kelimeyle açılan şifreler
    def kelimeler(self):
        """Önce ipucu satırlarındaki kelimeler, sonra dosyadaki bütün kelimeler, sonra hazır listeler."""
        from importlib import resources
        k = dict(self.onemli)
        hazir = (resources.files("flaglens") / "kelimeler.txt").read_text(encoding="utf-8").split()
        for x in hazir:
            k.setdefault(x, 1)
        for x in self.sozcukler:
            k.setdefault(x, 1)
        return list(k)

    # ------------------------------------------------------------ dil bilgisiyle çözülenler
    def cozuldu_mu(self):
        return any(b.guven == "kesin" for b in self.flagler.values())

    def dil_kir(self):
        """Anahtarsız: uzun şifreli metin (Vigenere, Beaufort, harf değiştirme). İngilizce ve Türkçe."""
        son = time.time() + (40 if self.derin else 12)
        d = [(v, Is(b"", (), Yer(str(a)), None, v[:120])) for a, v in list(self.veriler.items())[:300] if 80 <= len(v) <= 200_000 and metin_mi(v)]
        d += [(v, Is(b"", j.zincir, j.dosya, j.satir, j.girdi)) for v, j in list(self.yazilar.items())[:200] if len(v) >= 80]
        for v, j in d[:100]:
            r = E.parcali_sezar(v.decode("utf-8", "replace")) if len(v) <= 20_000 else None
            if r:
                ad = f"Her cümle ayrı miktarda kaydırılmış (Sezar): {', '.join(str(x).split(',')[0] for x in r[0][:8])}"
                self.bak(r[1].encode(), j, j.zincir + (ad,), v[:120])
                self.okunanlar.setdefault(r[1][:3000], (j.dosya, j.satir, j.zincir + (ad,)))
        for v, j in d:
            y = v.decode("utf-8", "replace")
            if (j.dosya, j.girdi) in self.cozulen or not j.zincir and any(b.guven == "kesin" and b.dosya == j.dosya for b in self.flagler.values()):
                continue
            parca = [y] + [x for x in re.split(r"\n\s*\n|\n", y) if len(x) >= 80 and len(x) < len(y) * 0.95][:6]
            for x in parca:
                if time.time() > son or not self.vakit():
                    return
                if sum(h.isascii() and h.isalpha() for h in x) < len(x) * 0.6 or dil.anlam(x) >= 0.35:
                    continue
                if len(re.findall(r"[a-z][A-Z]|_", re.sub(r"\{[^{}]*\}", "", x))) > len(x) * 0.02 + 1:
                    continue                            # DeğişkenAdları, işlev_adları
                s_ = x.split()                          # program içindeki yazılar, işlev adları: şifreli metin değil
                if len(s_) > 3 and (sum(re.fullmatch(r"[\"'(\[]?[A-Za-zçğıöşüÇĞİÖŞÜ]+(?:['’-][A-Za-z]+)?[.,;:!?)\]\"']*|\d+[.,]?|\S*\{\S*\}\S*", q) is not None for q in s_) < len(s_) * 0.8 or sum(re.search(r"[a-z][A-Z]", q) is not None for q in s_) > len(s_) * 0.2):
                    continue
                r = dil.vigenere_kir(x) or dil.yerine_kir(x, sure=max(1, min(6 if not self.derin else 25, son - time.time())))
                if r:
                    ad, c, _ = r
                    ad = "Harf sıklığıyla çözüldü: " + ad
                    self.bak(c.encode(), j, j.zincir + (ad,), x.encode()[:120])
                    self.ekle(Is(c.encode(), j.zincir + (ad,), j.dosya, j.satir, x.encode()[:120], 1))
                    self.okunanlar.setdefault(c.strip()[:3000], (j.dosya, j.satir, j.zincir + (ad,)))
                    break

    YABANCI = re.compile(rb"(?<![\w\\$])([A-Za-z0-9_]{2,16})\{([\w!?@.$+\-*&#%',]{4,100})\}")
    KOD = {"begin", "end", "ref", "cite", "label", "textbf", "textit", "usepackage", "documentclass", "section", "subsection", "caption", "class", "struct", "enum", "return", "function", "body", "html", "style", "div", "span", "url", "href", "mathrm", "frac", "sqrt", "input", "include", "item"}

    def yabanci(self):
        """Format verilmedi ve bilinen adlarla bulunamadı: SEKAI{...}, crypto{...} gibi bilinmeyen adları anlamlı içerikten tanır"""
        d = [(v, Is(b"", (), Yer(str(a)), None, b"")) for a, v in list(self.veriler.items())[:300] if len(v) <= 1_000_000]
        d += list(self.yazilar.items())[:2000] + list(self.kisalar.items())[:400] + [(c, j) for c, j in list(self.copler.items())[:400] if len(c) <= 200]
        say = 0
        for v, j in d:
            if not self.vakit():
                return
            for w, on in ((v, ()), (v[::-1], ("Ters çevir",))):
                t = list(self.YABANCI.finditer(w))
                if len(t) > 5:
                    continue                            # kaynak kod, stil dosyası
                for m in t:
                    if m.group(1).lower() in {k.encode() for k in self.KOD} or KALIP.fullmatch(m.group(2).decode("latin-1").strip()):
                        continue
                    en = []
                    for ad, tb in [("", None)] + S.HARF_T[:26]:
                        x = m.group(0).translate(tb) if tb else m.group(0)
                        g = x[x.find(b"{") + 1:-1].decode("latin-1")
                        en.append((dil.govde(g), ad, x, g))
                    p, ad, x, g = max(en, key=lambda k: k[0] + (0.15 if not k[1] else 0))
                    tek = p - max(k[0] for k in en if k[1] != ad) >= 0.3
                    if p < (0.5 if "_" in g else 0.6) or sum(h.isalpha() for h in g) < 6:
                        continue
                    z = j.zincir + on + ((ad,) if ad else ())
                    i = Is(b"", j.zincir, j.dosya, self.satir_no(v, m.start(), j) if not on else j.satir, j.girdi)
                    say += self.kaydet(x, i, z, (j.girdi or m.group(0))[:120], "yabanci" if p >= 0.8 or p >= 0.6 and tek or not ad and ("_" in g or re.search(r"\d", g)) else "yabanci?")
            if len(v) <= 200 and len(set(v)) >= 5:
                en = []
                for k in range(1, 256):
                    x = v.translate(bytes(b ^ k for b in range(256)))
                    m = self.YABANCI.fullmatch(x.strip())
                    if m:
                        en.append((dil.govde(m.group(2).decode("latin-1")), k, x.strip()))
                if en and max(en)[0] >= (0.5 if b"_" in max(en)[2] else 0.7):
                    _, k, x = max(en)
                    self.kaydet(x, j, j.zincir + (f"XOR (tek bayt, anahtar 0x{k:02x}" + (f" = '{chr(k)}'" if 32 < k < 127 else "") + ")",), j.girdi, "yabanci" if max(en)[0] >= 0.7 else "yabanci?")

    @staticmethod
    def rockyou(n):
        for yol in ("/usr/share/wordlists/rockyou.txt", "/usr/share/wordlists/rockyou.txt.gz"):
            try:
                with (gzip.open if yol.endswith("gz") else open)(yol, "rb") as f:
                    c = []
                    for s in f:
                        c.append(s.strip().decode("latin-1"))
                        if len(c) >= n:
                            break
                    return c
            except OSError:
                continue
        return []

    def cizim(self, c, i):
        """Yazıyla çizilmiş resim: araç okuyamaz, öğrenci gözüyle okur"""
        r = E.cizim(c)
        if r and self.klasor and not self.hedef and len(self.cizimler) < 5 and not any(r[1].strip()[:-3] in x for x in self.cizimler):
            self.cizimler.append(r[1])
            os.makedirs(self.klasor, exist_ok=True)
            y = os.path.join(self.klasor, f"yazili_resim_{len(self.cizimler)}.txt")
            with open(y, "w") as f:
                f.write(r[1])
            self.notlar.append(f"{i.dosya}: harflerle çizilmiş resim çıktı (Hex{f', her bayttan {r[0]} çıkar' if r[0] else ''}). Oku: cat {y}")

    def benzerler(self):
        """Birbirine çok benzeyen iki metin: aradaki farklar flag olabilir"""
        d = [(a, v.decode("utf-8", "replace")) for a, v in list(self.veriler.items())[:400] if 40 <= len(v) <= 400_000 and metin_mi(v)]
        say = 0
        for (a, x), (b, y) in itertools.combinations(sorted(d, key=lambda k: len(k[1])), 2):
            if x == y or len(y) > len(x) * 1.6:
                continue
            say += 1
            if say > (400 if self.derin else 60) or not self.vakit():
                return
            for ad, c in E.farklar(x, y):
                if any(b.guven == "kesin" and b.zincir and b.zincir[0].startswith("İki metni") for b in self.flagler.values()):
                    break
                yer = Yer(f"{a} ile {b} arasındaki fark")
                j, z = Is(b"", (), yer, None, c[:120].encode()), (f"İki metni karşılaştır: {ad}",)
                self.bak(c.encode(), j, z, c[:120].encode())
                self.gorunum(c.encode(), z[0], j)
                self.ekle(Is(c.encode(), z, yer, None, c[:120].encode()))

    def rsa_topla(self, i):
        """Anahtar dosyası ile şifreli dosya ayrı ayrı verilmiş olabilir"""
        v = i.v
        self.kucuk_d.append((i.dosya, v, i))
        if b"-----ORTVA " in v:                         # anahtar ROT13 ile yazılmış
            v = v.translate(S.HARF_T[12][1])
        if b"-----BEGIN " in v or v[:1] == b"\x30":
            for t, n, e, d in rsa.anahtar_dosyasi(v):
                if n not in [x[2] for x in self.anahtar_d]:
                    self.anahtar_d.append((i.dosya, t, n, e, d))
        elif len(v) < 60_000 and re.search(rb"(?i)\b(?:n|modulus)\s*[=:]\s*(?:0x)?[0-9a-f]{15}", v):
            s = rsa.oku(v.decode("utf-8", "replace"))
            if "c" not in s:
                for n in s.get("n", [])[:10]:
                    if n.bit_length() >= 48:
                        self.anahtar_d.append((i.dosya, "n değeri", n, (s.get("e") or [65537])[0], (s.get("d") or [None])[0]))

    def rsa_dosya(self):
        """public.pem / sertifika + flag.enc"""
        if not self.anahtar_d or self.cozuldu_mu():
            return
        kok = {ad: i for ad, _, i in self.kucuk_d}
        for ad, yer, c in rsa.dosyadan_coz(self.anahtar_d[:20], [x[:2] for x in self.kucuk_d], self.derin):
            i = kok[yer]
            self.rsalar = []
            self.bak(c, i, i.zincir + (ad,), b"")
            self.cocuk(c, ad, i, girdi=b"")
            if yazdirilabilir(c) > 0.97 and len(c) >= 4 and not self.b.desen.search(c):
                self.notlar.append(f"{ad}. Çıkan mesaj: {c.decode('utf-8', 'replace').strip()[:300]}")
            return
        for ad, _, n, e, _ in self.anahtar_d[:5]:       # çözülemedi: hazır RsaCtfTool komutu ver
            c = [y for a, v, _ in self.kucuk_d if a != ad for x in rsa.sifreli_mi(v, n) for y in x]
            if c and all(not x[1] or n not in x[1][0] for x in self.rsalar):
                self.rsalar = [x for x in self.rsalar if x != (ad, None)] + [(ad, ((n,), (e,), tuple(c[:5])))]

    def hash_kir(self):
        """Dosyada yazan tuzsuz hash'ler: dosyadaki kelimeler, yaygın parolalar, varsa rockyou"""
        if self.jwtler and not self.cozuldu_mu():
            y = [t for t, r in self.jwtler.items() if r[0].get("alg", "")[:2] == "HS"][:5]
            for t, a in parola.jwt_kir(y, list(self.sozcukler)[:5000] + list(self.onemli)[:2000], self.rockyou(10_000_000 if self.derin else 1_000_000)).items():
                self.jwtler[t][2] = a
        for x in self.aes_hex:
            self.hashler.pop(x, None)
        h = [x for x in list(self.hashler)[:60] if parola.duz_mu(x) and any(x.encode() in v for v in list(self.veriler.values())[:300] if len(v) < 1_000_000)]
        if h and not self.cozuldu_mu():
            n = 14_000_000 if self.derin else 1_500_000
            self.kirilan = parola.kir(h, list(self.sozcukler)[:5000] + dil.kelimeler()[:20_000], self.rockyou(n), n)

    def son_asama(self):
        if not self.hedef:
            for a, b, k, y, t in fernet.coz(list(self.veriler.items())):
                i, ad = Is(b"", (), a, None, t[:120]), f"Fernet ile çöz (anahtar: {k}" + (")" if a == b else f", {os.path.basename(str(b))} içinde)")
                self.bak(y, i, (ad,), b"")
                self.ekle(Is(y, (ad,), a, None, t[:120]))
                self.kesin_yazi(y, i, ad)
            s = ortakxor.coz(list(self.veriler.items())) if 3 <= len(self.veriler) and self.ortak else None
            for a, y in s.acik.items() if s else ():
                ad = "aynı anahtarla şifrelenmiş dosyaları XOR ile çöz" + (f" (anahtar {s.anahtar.hex()})" if len(s.anahtar) <= 64 else "")
                i = Is(b"", (), a, None, b"")
                sup, y = s.supheli(y, self.b.desen)
                for f, g in sup:
                    self.siklik.append((f.decode("utf-8", "replace"), g))
                    self.kaydet(f, i, (ad, f"? olan harfler yanlış olabilir: {g}"), guven="olasi")
                self.bak(y, i, (ad,), b"")
                self.ekle(Is(y, (ad,), a, None, b""))
            self.rsa_dosya()
            self.kuyrugu_bitir()
            self.benzerler()
            self.kuyrugu_bitir()
            self.dil_kir()
            self.kuyrugu_bitir()
            self.hash_kir()
            if not self.b.verildi and not self.cozuldu_mu():
                self.yabanci()
        if self.bitler and self.b.verildi and not self.hedef and not self.cozuldu_mu():
            for t, j in list(self.bitler.items())[:200 if self.derin else 12]:
                if not self.vakit():
                    break
                for ad, d in E.kayan_bitler(t, self.b.ipler, 40_000 if self.derin else 4000):
                    self.bak(d, j, j.zincir + (ad,), t[:120])
        k = self.kelimeler()
        onemli = [x for x in list(self.anahtarlar) + list(self.onemli) + k[:len(self.onemli) + 80]]
        onemli = [x for x in dict.fromkeys(onemli) if 2 <= len(x) <= 24]
        harfli = list(dict.fromkeys(x.lower() for x in k if x.isascii() and x.isalpha() and 3 <= len(x) <= 16))
        if self.derin:
            harfli += [x.lower() for x in self.rockyou(300_000) if x.isascii() and x.isalpha() and 3 <= len(x) <= 16]
            harfli = list(dict.fromkeys(harfli))
        ipucu = []
        sozluk_v = harfli
        if self.parantezli:                             # Vigenere: anahtar sık kullanılan bir İngilizce / Türkçe kelime olabilir
            sozluk_v = list(dict.fromkeys(harfli + dil.kelimeler()))
        for no, (t, j) in enumerate(list(self.parantezli.items())):
            if not self.vakit():
                break
            buldu = False
            for ad, d, kesin in S.vigenere_bul(t, self.b, sozluk_v if no < 200 else harfli):
                m = self.b.desen.search(d.encode())
                if m:
                    self.kaydet(m.group(0), j, j.zincir + (ad,), t.encode()[:120], None if kesin else "olasi")
                    buldu = True
            if not buldu and len(ipucu) < 3:
                pa = S.vigenere_ipucu(t, self.b)
                if pa and S.dil_puani(pa) >= 0.6:
                    ipucu.append(f"{t[:60]}  Vigenere olabilir, anahtar şöyle başlıyor: {pa}... (dCode'da bu harflerle başlayan bir anahtar dene)")
        self.notlar += ipucu
        # Vigenere: anahtar kelimeyle bütün metin (flag cümlenin içinde olabilir)
        copler = sorted(self.copler.items(), key=lambda x: (len(x[1].zincir), len(x[0])))[:20000 if self.derin else 3000]
        sozluk = S.XorKelime([x for x in dict.fromkeys(k + harfli) if x], self.b, onemli[:2000 if self.derin else 200])
        for no, (c, j) in enumerate(copler):
            if not self.vakit():
                self.atlanan += 1
                break
            if (j.dosya, j.girdi) in self.cozulen:
                continue
            for ad, d, kesin in sozluk.dene(c, no < (3000 if self.derin else 400)):
                self.bak(d, j, j.zincir + (ad,), guven=None if kesin else "olasi")
                if yazdirilabilir(d) == 1 and (dil_puani(d.decode("utf-8", "replace")) > 0.5 or re.fullmatch(rb"[A-Za-z0-9+/=_\-]{16,}", d)):
                    self.ekle(Is(d, j.zincir + (ad,), j.dosya, j.satir, j.girdi, j.tahmin + 1))
            if no < (2000 if self.derin else 300):
                for ad, d in S.sirali_xor(c):
                    if self.bak(d, j, j.zincir + (ad,)):
                        break
                    for ad2, e, kesin in S.xor_bul(d, self.b.ipler) if len(c) < 500 else ():
                        if kesin and len(re.sub(r"[^'x]*'|0x", "", ad2.split("anahtar ")[1])) <= 6:
                            self.bak(e, j, j.zincir + (ad, ad2))
        # iki şifreli parçanın birbiriyle XOR'u
        boy = {}
        for c, j in copler[:4000]:
            boy.setdefault(len(c), []).append((c, j))
        for n, d in boy.items():
            if 2 <= len(d) <= 60 and n >= 6:
                for x in range(len(d)):
                    for y in range(x + 1, len(d)):
                        self.bak(S.xor(d[x][0], d[y][0]), d[x][1], d[x][1].zincir + (f"Aynı uzunluktaki diğer parçayla XOR ({d[y][1].girdi[:40].decode('utf-8', 'replace')}...)",))
        for c, j in copler[:200 if self.derin else 40]:
            if len(c) <= 600:
                for w in onemli[:1000 if self.derin else 120]:
                    if not self.vakit():
                        return
                    d = S.rc4(c[:16], w.encode())
                    if yazdirilabilir(d) == 1:
                        self.bak(S.rc4(c, w.encode()), j, j.zincir + (f"RC4 (anahtar '{w}')",))
        # ipucu kelimeleriyle Vigenere: metnin tamamı
        for w in onemli[:200]:
            if w.isascii() and w.isalpha() and len(w) > 2:
                for t, j in list(self.parantezli.items())[:300]:
                    for tur in "vbt":
                        self.bak(S.vigenere_coz(t, w, tur).encode(), j, j.zincir + (f"{S.TURLER[tur]} (anahtar '{w}')",), t.encode()[:120])
