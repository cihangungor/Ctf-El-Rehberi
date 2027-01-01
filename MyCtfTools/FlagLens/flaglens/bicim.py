"""Flag biçimi: neyi arıyoruz ve bulduğumuz şey gerçekten flag'e benziyor mu?"""
import re

# Format verilmezse şifre çözerken bunlar aranır
BILINEN = ["flag", "ctf", "stmctf", "picoctf", "htb", "thm", "bayraksende", "mebrobot"]
YAZDIRILIR = bytes(range(32, 127)) + b"\t\r\n"
_SIL = bytes.maketrans(b"", b"")

# İngilizce ve Türkçede sık geçen harf çiftleri: çözülen yazı anlamlı mı, rastgele mi?
IKILILER = set("""th he in er an re nd at on nt ha es st en ed to it ou ea hi is or ti as te et ng of al de se le sa si ar ve ra ld
ur la li ri io co me ne ta ma el ll ro be il us so om ec ic ca no em ch ot ec ut un ss ge ac ke ey pa wo rd
ar la an er in le de en ya ir bi ka ma di da al ak iz li yi ol im ik ki ti si sa ba il un ay az ad am at as
gi zl ek ok uk ul um us ut uz ru du bu mu nu su tu yu lu ku or oz oy on ce ca ci sl sm rk rt rm rd lm ld kl kt mi et ed ez
uy vi va gu gl na ni ha he ho hi me mo""".split())


def yazdirilabilir(veri):
    """Baytların kaçta kaçı normal yazı? (UTF-8 Türkçe harfler de sayılır)"""
    if not veri:
        return 0.0
    kotu = veri.translate(None, YAZDIRILIR)
    if not kotu:
        return 1.0
    try:
        yazi = veri.decode("utf-8")
    except UnicodeDecodeError:
        return 1 - len(kotu) / len(veri)
    return sum(h.isprintable() or h in "\r\n\t" for h in yazi) / len(yazi)


def metin_mi(veri):
    """Yazı dosyası mı? Görünmez Unicode karakterleri yazıdan sayılır, denetim karakterleri sayılmaz."""
    p = veri[:100_000]
    if yazdirilabilir(p) >= 0.88:
        return True
    try:
        y = p.decode("utf-8")
    except UnicodeDecodeError as h:
        if h.start < len(p) - 4:
            return False
        y = p[:h.start].decode("utf-8")
    return sum(ord(h) < 32 and h not in "\t\r\n\x1b" for h in y) < len(y) * 0.02


SADE = str.maketrans("çğıöşü", "cgiosu")
LEET = str.maketrans("431057", "aeiost")


def govde_puani(govde):
    """Flag içindeki yazı anlamlı mı? '1zm1r' gibi rakamla yazılmış harfleri de tanır."""
    return max(dil_puani(govde), dil_puani(govde.translate(LEET)))


def dil_puani(yazi):
    """0-1 arası. Rastgele harflerde ~0.2, gerçek kelimelerde ~0.5 ve üstü."""
    kucuk = yazi.lower().translate(SADE)
    ciftler = [kucuk[i:i + 2] for i in range(len(kucuk) - 1) if kucuk[i:i + 2].isalpha()]
    if len(ciftler) < 4:
        return 0.35
    return sum(c in IKILILER for c in ciftler) / len(ciftler)


# flag{password}, flag{bulduğunşifre}: flag değil, "bulduğunu buraya yaz" kalıbı
KALIP = re.compile(r"(?i)(?:(?:the|your|enter|insert|correct|dogru|doğru|buldu[gğ]un(?:uz)?)[ _-]?)*(?:(?:the|your)[ _-]?(?:answer|input|text|here)|input|pass(?:word|phrase|code)?|pwd|key|serial|pin|licen[sc]e(?:[ _-]?key)?|secret[ _-]?key|(?:md5|sha-?(?:1|256|512))?[ _-]?(?:hash|sum|value|degeri|değeri)|md5|sha-?(?:1|256)|parola(?:n[ıi]?z?)?|[sş]ifre(?:n[ıi]?z?)?|anahtar|cevap)(?:[ _-]?(?:here|buraya))?")


YER_TUTUCU = re.compile(r"(?i)(?:[a-z]+[ _-]?){0,4}place[ _-]?holder\w*|redacted|change[ _-]?me|replace[ _-]?me")


# flag{fake_flag}, flag{bu_bir_yem}: yanıltmak için konmuş sahte flag
SAHTE = re.compile(r"(?i)f[a4]k[e3][ _-]?fl[a4]g|fl[a4]g[ _-]?f[a4]k[e3]|n[o0]t[ _-]?(?:the|a|real|an?[ _-]actual)[ _-]?(?:real[ _-]?)?fl[a4]g|sahte|^fake.{0,2}$|^(?:lol[ _-]?jk|jk|lol|sike|haha|decoy|dummy|yem|example|ornek|test|test[ _-]?flag|deneme)$|nice[ _-]?try|try[ _-]?harder|(?:okadar|o_kadar)[ _-]?kolay[ _-]?de[gğ]il|wrong[ _-]?flag|yanl[iı][sş][ _-]?flag")


# harf yerine rakam yazılmış tuzaklar için: ayraçsız, küçük harfli hâlinde aranır (n0t_r3al → notreal)
SAHTE_DUZ = re.compile(r"fake(?:decoy|flag|one)|not(?:the|a|your)(?:real|actual)?flag|obviouslynot|obvnot|(?:its|isa|thisisa)fake|decoyflag|notreal(?!l)|nottherealflag|nota?flag|obviousone|too(?:long|short|easy|obvious)tobe|flagtrap|notthisone|redherring|bubir(?:tuzak|yem|sahte)|(?:tuzak|yem)flag|gercekdegil|asilflagdegil")
_LEET = str.maketrans("034@5$7!", "oeaassti")


def sahte(flag):
    if "{" not in flag:
        return False
    g = flag[flag.find("{") + 1:].rstrip("}").strip()
    d = re.sub(r"[^a-z0-9]", "", g.lower().translate(_LEET))
    if len(g) >= 8 and len(set(g)) == 1:                # flag{00000000}
        return True
    return SAHTE.search(g) is not None or any(SAHTE_DUZ.search(d.replace("1", x)) for x in "il")


KURALLAR = [re.compile(x) for x in (r"[0-9a-f]{32}", r"[0-9A-F]{32}", r"[0-9a-f]{40}", r"[0-9a-f]{64}", r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")]


def tek_uyan(flaglar):
    """Yüzlerce flag içinde bir tanesi doğruysa çoğu zaman kurala yalnızca o uyar: hepsi 32 hane ama yalnızca birinde 'g', 'O', 'l' gibi yabancı harf yok. → (doğru olanlar, neden)"""
    g = {f: f[f.find("{") + 1:].rstrip("}") for f in flaglar}
    if len(g) < 15:
        return [], ""
    for k in KURALLAR:
        c = [f for f, x in g.items() if k.fullmatch(x)]
        if 0 < len(c) <= 2 and sum(len(x) == len(g[c[0]]) for x in g.values()) > len(g) * 0.6:
            return c, f"{len(g)} flag içinde yalnızca bunun bütün harfleri kurala uyuyor ({len(g[c[0]])} haneli onaltılık)"
    boy = {}
    for f, x in g.items():
        boy.setdefault(len(x), []).append(f)
    tek = [x for x in boy.values() if len(x) == 1]
    if len(boy) == 2 and len(tek) == 1:
        return tek[0], f"{len(g)} flag içinde yalnızca bunun uzunluğu farklı"
    return [], ""


def tekrar(ad, govde):
    """bayraksende{rayraksende}: resim gürültüsünden zorla üretilmiş, gövdesi önekin kopyası"""
    a, g = re.sub(r"[^a-z]", "", ad.lower()), re.sub(r"[^a-z]", "", govde.lower())
    return len(a) >= 4 and len(g) >= 4 and len(g) >= len(govde) - 1 and (g in a or a in g and len(g) < len(a) + 3 or len(a) == len(g) and sum(p != r for p, r in zip(a, g)) <= 2)


EKLER = ("ctf", "flag", "bende", "sende", "bayrak", "sec", "hack", "cyber", "siber", "team", "lab", "labs")


def _yazilislar(a):
    """Öğrenci küçük harfle yazsa da: bayrakbende → BayrakBende, picoctf → picoCTF, PicoCTF"""
    k = a.lower()
    for e in EKLER:
        if k.endswith(e) and len(k) - len(e) >= 3:
            b = k[:-len(e)]
            return [b.capitalize() + e.capitalize(), b + e.upper(), b.capitalize() + e.upper(), b.upper() + e, b + e.capitalize()]
    return []



KODDAN = re.compile(r"[\"'][^\"'{}]{0,20}[\"']\s*;|[\"'`]\s*\)\s*(?:&&|\|\||[;,)?:{])|[\"'`]\s*\+\s*\w|=>\s*[{(\w]|console\.log")


class Bicim:
    def __init__(self, formatlar=()):
        temiz = []
        for f in formatlar or ():
            f = f.strip().split("{")[0].strip()
            if f and f not in temiz:
                temiz.append(f)
        self.verildi = bool(temiz)
        self.adlar = temiz or list(BILINEN)
        # "FLAG-", "KEY:" gibi süslü parantezsiz biçimler
        self.parantezsiz = [a for a in self.adlar if not re.fullmatch(r"[\w.\- ]*\w", a)]
        self.parantezli = [a for a in self.adlar if a not in self.parantezsiz]
        govde = rb"(?:[^{}\r\n]|\{[^{}\r\n]{0,80}\}){1,400}"
        desenler = []
        if self.parantezli:
            on = b"" if self.verildi else rb"\w{0,20}"
            secenek = b"|".join(re.escape(a.encode()) for a in sorted(self.parantezli, key=len, reverse=True))
            desenler.append(on + b"(?:" + secenek + rb")[ \t]{0,3}\{" + govde + rb"\}")
            desenler.append(b"(?:" + secenek + rb")=\{[\w!?@.$+\-]{6,120}\}")       # FLAG={...}
        for a in self.parantezsiz:
            desenler.append(re.escape(a.encode()) + rb"[ \t]?[\w.\-]{4,200}")
        self.desen = re.compile(b"(?i)" + b"|".join(b"(?:" + d + b")" for d in desenler))
        self.genel = re.compile(rb"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,24}\{" + rb"[^{}\r\n]{3,200}" + rb"\}")
        # Format verilmediyse programın çalışırken ürettiği SKYSEC{...}, HM2024{...}: adı bilinmese de flag'dir
        self.acik = None if self.verildi else re.compile(rb"(?<![A-Za-z0-9_])(?!Activity|Result|Object|Error)[A-Za-z][A-Za-z0-9]{2,15}\{(?=[^{}]*[_\d])[\w!?@.$+\-]{8,120}\}")
        if self.parantezli:
            self.yarim = re.compile(b"(?i)(?:" + secenek + rb")[ \t]{0,3}\{[^{}\r\n]{2,300}(?=[\r\n]|$)")
        else:
            self.yarim = None
        # Fonksiyon ve değişken adlarında { } yazılamaz: flag_<32 hane>_
        self.alt_cizgi = re.compile(rb"(?i)(?<![A-Za-z0-9])(" + b"|".join(re.escape(a.encode()) for a in self.parantezli) + rb")_((?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}))_(?![A-Za-z0-9])") if self.parantezli else None
        # Şifre çözerken bilinen başlangıçlar ("stmctf{"), farklı yazılışlarıyla
        self.ipler = []
        for a in self.adlar:
            son = "" if a in self.parantezsiz else "{"
            for y in (a, a.upper(), a.lower(), a.capitalize(), *_yazilislar(a)):
                ip = (y + son).encode()
                if ip not in self.ipler and len(ip) >= 3:
                    self.ipler.append(ip)
        self.kucuk_ipler = list(dict.fromkeys(i.lower() for i in self.ipler))
        # Harfleri verilen adlar (süslü parantezin yazılamadığı şifreler için)
        self.harfler = list(dict.fromkeys(re.sub(r"[^a-z]", "", a.lower()) for a in self.adlar))
        self.harfler = [h for h in self.harfler if len(h) >= 4]

    def acikca(self, v):
        """v içindeki SKYSEC{...} gibi adı bilinmeyen ama okunur flag'ler; kaydırılmış (GYPB{_ykjcn...}) olanlar değil"""
        for m in self.acik.finditer(v) if self.acik else ():
            g = m.group(0).split(b"{", 1)[1][:-1].decode()
            if re.fullmatch(r"(?:\w{1,10}[-_])?[0-9a-f]{16,}|(?:\w{1,10}[-_])?[0-9A-F]{16,}", g) or govde_puani(g) >= 0.45:
                yield m

    TAHMIN = ("Sezar", "Affine", "ROT47 benzeri", "XOR", "Her bayttan", "Atbash", "Rakam", "Rail", "Scytale", "Sütunlu", "Her ", "Metin ", "Ters çevir → ",
              "İkinci", "Baştan ve", "Hex basamak", "Bit sırası", "EBCDIC", "Vigenere", "Beaufort", "RC4", "ROT13")

    def tahminli(self, zincir):
        return any(z.startswith(self.TAHMIN) for z in zincir)

    def tahmini(self, flag, zincir):
        """Çok sayıda anahtar deneyerek bulunan kısa önekli flag'ler (ctf{, flag{) rastlantı olabilir."""
        if not self.tahminli(zincir):
            return "kesin"
        yazi = flag.decode("utf-8", "replace")
        i = yazi.find("{")
        ad, govde = yazi[:i], yazi[i + 1:-1]
        if tekrar(ad, govde) or len(zincir) >= 2 and "XOR" in " ".join(zincir) and re.fullmatch(r"[A-Z]{1,5}|[a-z]{1,5}", govde):
            return None                         # gürültü
        if any(z.startswith("Yalnızca") for z in zincir) and ("__" in yazi or len(govde) < 4):
            return None                         # asıl flag'in ayıklanmış artığı
        if not self.verildi and len(ad.strip()) <= 5 and ad.strip().lower() not in BILINEN and any(z.startswith("Affine") for z in zincir):
            return None                         # QCTF{u34os...}: 312 anahtardan biri "ctf" tutturmuş
        if ad.strip().encode() + b"{" not in self.ipler and not (not self.verildi and (ad.strip() in (ad.strip().upper(), ad.strip().lower()) or re.fullmatch(r"(?:[a-z0-9]+|[A-Z][a-z0-9]+)CTF", ad.strip()))):
            return None                         # "PicoCtF": yanlış anahtarın bozduğu harfler
        temiz = re.fullmatch(r"[\w!?@$.\-çğıöşüÇĞİÖŞÜ' ]+", govde) is not None
        p = govde_puani(govde)
        if len(re.sub(r"\W", "", ad)) >= 6 and not ad.endswith(" ") and len(govde) >= (3 if len(zincir) <= 2 else 5) and (self.verildi or temiz and p >= 0.35 and ad.strip().lower() in BILINEN):
            return "kesin"
        if self.verildi and temiz and len(ad) >= 4 and len(govde) >= 4 and all(z.startswith(("Sezar", "ROT13", "Atbash")) or not z.startswith(self.TAHMIN) for z in zincir):
            return "kesin"                      # yalnızca 26 anahtar var, verilen formatın tutması rastlantı olamaz
        if temiz and not ad.endswith(" ") and len(govde) >= 4 and (p >= 0.45 or "_" in govde and p >= 0.35):
            return "kesin"
        return "olasi" if temiz and len(govde) >= 4 and p >= 0.3 else None

    def guven(self, flag, cozuldu):
        """'kesin' / 'olasi' / None (gösterme)"""
        yazi = flag.decode("utf-8", "replace")
        i = yazi.find("{")
        ad, govde = (yazi[:i].strip(" \t=").lower(), yazi[i + 1:-1]) if i >= 0 else ("", yazi)
        if yazdirilabilir(flag) < 0.99 or "\ufffd" in yazi:
            return None
        if cozuldu and re.search(r"\s{4}|(?:[0-9a-f]{4} ){3}|[0-9a-f]{6,8}:|:[0-9a-f]{6,8}(?![0-9a-f])", govde):
            return None                         # hex dökümünün adres sütunu araya karışmış
        if cozuldu and govde.count("_") > len(govde) * 0.5:
            return None                         # harfleri ayıklanmış artık
        if cozuldu and (re.fullmatch(r"(.{4,}?)\1+", govde) or len(ad.strip()) > 2 and re.fullmatch(rf"(?i)(?:{re.escape(ad.strip())}[ _-]?)+", govde)):
            return None                         # FLAG{FLAGFLAG}: aynı sözcük sütun boyunca yinelenmiş
        if KODDAN.search(govde):
            return None                         # "ctf{")&&x.includes("...": koddaki karşılaştırma, flag değil
        if YER_TUTUCU.fullmatch(govde.strip()) or re.fullmatch(r"[.\s*xX_?…-]*|%[-\d.]*(?:l|ll|z)?[sdxXcu]|flag|\.\.\.|yaz|buraya|your_?flag.*|<.*>", govde.strip(), re.I) or not cozuldu and KALIP.fullmatch(govde.strip()):
            return "ornek"                      # STMCTF{...} gibi format anlatımı
        if len(govde.strip()) < 2:
            return "olasi"                      # flag{0}
        if cozuldu and len(govde) > 90 and govde.count(" ") > 5:
            return "olasi"                      # koddaki ayrı yazılar uç uca eklenmiş
        if i >= 0 and self.verildi and ad in {a.lower() for a in self.parantezli}:
            return "kesin"
        if i < 0:
            return "kesin"
        if ad.endswith(("ctf", "flag")) or ad in BILINEN:
            return "olasi" if self.verildi else "kesin"
        return None if cozuldu else "olasi"
