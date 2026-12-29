"""İngilizce ve Türkçe bilgisi: metin anlamlı mı, Vigenere ve harf değiştirme şifresini anahtarsız kırma."""
import math
import random
import re
import time

SADE = str.maketrans("çğıöşüâîûéèêëáàäíìïóòôúùñ", "cgiosuaiueeeeaaaiiiooouun")
_D, _K = {}, {}
EK = """byte bytes xor rsa aes des cipher ciphers hash hashes hashing stego steganography forensics pwn pwned heap stack buffer overflow shell shellcode
binary hex decode decoded encode encoded crypto cryptography vigenere caesar rot reverse reversing reversed reverser exploit exploits payload injection
sqli xss csrf cookie cookies malware ransomware packer packed unpack unpacked debugger debugging disassemble decompile assembly opcode register registers
kernel sandbox bypass bypassed obfuscated obfuscation keygen crackme crackmes serial metadata pcap packet packets wireshark dns http tcp icmp morse
modulus prime primes exponent nonce padding oracle entropy bruteforce brute forced wordlist rockyou hacker hackers hacked leet noob ninja wizard dragon
pirate phantom penguin panda lotus unicorn phoenix kraken cyber quantum matrix cheater cheating ghidra gdb elf dll exe regex unicode ascii octal""".split()


class Dil:
    def __init__(self, ad, kelimeler):
        self.ad = ad
        self.sira = {}
        for i, k in enumerate(kelimeler):
            self.sira.setdefault(k.translate(SADE), i)
        dort, iki, tek = {}, [[0.0] * 26 for _ in range(26)], [0.0] * 26
        top = 0.0
        for k, i in self.sira.items():
            p = 1 / (i + 3)
            y = [ord(h) - 97 for h in k]
            for h in y:
                tek[h] += p
            for a, b in zip(y, y[1:]):
                iki[a][b] += p
            for j in range(len(k) - 3):
                g = k[j:j + 4]
                dort[g] = dort.get(g, 0) + p
                top += p
        t = sum(tek)
        self.tek = [x / t for x in tek]
        self.logtek = [math.log(x / t + 1e-5) for x in tek]
        t = sum(map(sum, iki))
        self.iki = [[x / t for x in s] for s in iki]
        self.logiki = [[math.log(x / t + 2e-5) for x in s] for s in iki]
        self.dort = {g: math.log(x / top) for g, x in dort.items()}
        self.taban = math.log(1e-6)

    def dortlu(self, y):
        """Dörtlü harf puanı: anlamlı yazıda büyük (sıfıra yakın)"""
        n = len(y) - 3
        return sum(self.dort.get(y[i:i + 4], self.taban) for i in range(n)) / n if n > 0 else self.taban


def diller():
    if not _D:
        from importlib import resources
        s = (resources.files("flaglens") / "diller.txt").read_text(encoding="utf-8").split("\n")
        _D["en"], _D["tr"] = Dil("İngilizce", s[1].split() + EK), Dil("Türkçe", s[2].split() + EK)
    return _D


def kelimeler():
    """Anahtar olarak denenecek sık kelimeler"""
    if "kelime" in _K:
        return _K["kelime"]
    c = {}
    for d in diller().values():
        for k in d.sira:
            if 3 <= len(k) <= 16:
                c.setdefault(k, 1)
    _K["kelime"] = list(c)
    return _K["kelime"]


def anlam(yazi):
    """0-1: harflerin kaçta kaçı bilinen kelimelerin içinde? (3 harf ve üstü kelimeler)"""
    k = re.findall(r"[a-z]{3,}", re.sub(r"['’]", "", yazi.lower()).translate(SADE))
    n = sum(map(len, k))
    if n < 12:
        return 0.0
    return max(sum(len(x) for x in k if x in d.sira) for d in diller().values()) / n


LEET = str.maketrans("431057@$!", "aeiostasi")


def govde(yazi):
    """0-1: flag'in içindeki harflerin kaçta kaçı bilinen kelime? (leet yazımı ve bitişik kelimeler dahil)"""
    en = 0.0
    for t in dict.fromkeys((yazi, yazi.translate(LEET), yazi.replace("1", "l").translate(LEET))):
        t = re.sub(r"(?<=[a-zçğıöşü])(?=[A-Z])", "_", t).lower().translate(SADE)
        k = re.findall(r"[a-z]+", t)
        n = sum(map(len, k))
        if n < 4 or n < len(re.sub(r"[\W_]", "", t)) * 0.6:
            continue
        for d in diller().values():
            en = max(en, sum(_kapla(d, x) for x in k) / n)
    return en


def _kapla(d, x):
    """x'in kaç harfi yan yana kelimelerle kaplanır? (3 harften kısa kelimeler yalnızca tek başına sayılır)"""
    if x in d.sira:
        return len(x) if len(x) > 2 or d.sira[x] < 300 else len(x) * 0.5
    en = [0] * (len(x) + 1)
    for i in range(1, len(x) + 1):
        en[i] = en[i - 1]
        for j in range(max(0, i - 14), i - 3):
            if x[j:i] in d.sira:
                en[i] = max(en[i], en[j] + i - j)
    return en[-1] * 0.85


def ic(y):
    n = len(y)
    return sum(y.count(h) * (y.count(h) - 1) for h in set(y)) / (n * (n - 1)) if n > 1 else 0


def _harfler(yazi):
    return "".join(h for h in yazi.lower() if "a" <= h <= "z")


def _anlamli(d, y, bosluklu):
    """Çözüm gerçekten dil mi?"""
    p = d.dortlu(_harfler(y))
    return anlam(y) >= 0.5 and p > -11.6 if bosluklu else p > -10.4


def _bosluklu(yazi):
    k = re.findall(r"[A-Za-z]+", yazi)
    return len(k) > 5 and sum(map(len, k)) / len(k) < 9


def vigenere_kir(yazi, en_uzun=20):
    """Anahtarsız Vigenere / Beaufort: [(ad, çözülen yazı)]"""
    from .sifreler import TURLER, vigenere_coz
    y = [ord(h) - 97 for h in _harfler(yazi)][:3000]
    if len(y) < 60:
        return None
    bos = _bosluklu(yazi)
    en = []
    for d in diller().values():
        for tur, w in (("v", y), ("b", [-x % 26 for x in y])):
            for n in range(2, en_uzun + 1):
                if len(y) / n < 7:
                    break
                a = []
                for j in range(n):
                    s = w[j::n]
                    say = [0] * 26
                    for x in s:
                        say[x] += 1
                    a.append(max(range(26), key=lambda k: sum(say[(p + k) % 26] * d.logtek[p] for p in range(26))))
                c = "".join(chr(97 + (x - a[i % n]) % 26) for i, x in enumerate(w))
                en.append((d.dortlu(c), -n, d, tur, a))
    for p, n, d, tur, a in sorted(en, key=lambda x: (-x[0], -x[1]))[:6]:
        a = _duzelt(d, y if tur == "v" else [-x % 26 for x in y], a)
        k = "".join(chr(97 + (x if tur == "v" else -x) % 26) for x in a)
        k = next((k[:m] for m in range(1, len(k)) if len(k) % m == 0 and k[:m] * (len(k) // m) == k), k)
        if len(k) < 2:
            continue
        c = vigenere_coz(yazi, k, tur)
        if _anlamli(d, c, bos):
            return f"{TURLER[tur]} (anahtar '{k}')", c, d.ad
    return None


def _duzelt(d, w, a):
    """Az harfli sütunlarda yanlış seçilen anahtar harflerini dörtlü puanla düzelt"""
    n, w = len(a), w[:600]
    puan = lambda b: d.dortlu("".join(chr(97 + (x - b[i % n]) % 26) for i, x in enumerate(w)))
    en = puan(a)
    for _ in range(3):
        eski = en
        for j in range(n):
            for k in range(26):
                b = a[:j] + [k] + a[j + 1:]
                p = puan(b)
                if p > en:
                    a, en = b, p
        if en == eski:
            break
    return a


def yerine_kir(yazi, onekler=(), sure=8.0):
    """Tek alfabeli harf değiştirme (substitution): ikili harf tablosuyla tepe tırmanma, sonra dörtlü puanla düzeltme"""
    y = _harfler(yazi)[:2500]
    if len(y) < 70 or not 0.05 < ic(y) < 0.1:
        return None
    bos = _bosluklu(yazi)
    k_ = re.findall(r"[a-z]+", yazi.lower()) if bos else [y]
    son, r = time.time() + sure, random.Random(1)
    F = [[0] * 26 for _ in range(26)]
    for k in k_:
        for a, b in zip(k, k[1:]):
            F[ord(a) - 97][ord(b) - 97] += 1
    say = [y.count(chr(97 + i)) for i in range(26)]
    sirali = sorted(range(26), key=lambda i: -say[i])
    dl = list(diller().values())
    en_iyi = None
    tur = 0
    while time.time() < son and tur < 60:
        d = dl[tur % 2]
        G = d.logiki
        hedef = sorted(range(26), key=lambda i: -d.tek[i])
        a = [0] * 26                                    # şifre harfi → açık harf
        for s, h in zip(sirali, hedef):
            a[s] = h
        if tur > 1:
            for _ in range(3 + tur):
                p, q = r.randrange(26), r.randrange(26)
                a[p], a[q] = a[q], a[p]

        def fark(p, q):
            """p ve q yer değiştirirse puan ne kadar artar?"""
            x, z, t = a[p], a[q], 0.0
            for i in range(26):
                if i != p and i != q:
                    g = a[i]
                    if F[i][p] or F[i][q]:
                        t += F[i][p] * (G[g][z] - G[g][x]) + F[i][q] * (G[g][x] - G[g][z])
                    if F[p][i] or F[q][i]:
                        t += F[p][i] * (G[z][g] - G[x][g]) + F[q][i] * (G[x][g] - G[z][g])
            return t + F[p][p] * (G[z][z] - G[x][x]) + F[q][q] * (G[x][x] - G[z][z]) + F[p][q] * (G[z][x] - G[x][z]) + F[q][p] * (G[x][z] - G[z][x])
        while True:
            e = max(((fark(p, q), p, q) for p in range(26) for q in range(p)), key=lambda x: x[0])
            if e[0] <= 1e-9:
                break
            a[e[1]], a[e[2]] = a[e[2]], a[e[1]]
        # dörtlü puan
        puan = lambda: d.dortlu(y[:700].translate({97 + i: 97 + a[i] for i in range(26)}))
        en, degisti = puan(), True
        while degisti and time.time() < son:
            degisti = False
            for p in range(26):
                for q in range(p):
                    if say[p] or say[q]:
                        a[p], a[q] = a[q], a[p]
                        z = puan()
                        if z > en:
                            en, degisti = z, True
                        else:
                            a[p], a[q] = a[q], a[p]
        if en_iyi is None or en > en_iyi[0]:
            en_iyi = (en, a[:], d)
            c = yazi.translate({k + i: k + a[i] for i in range(26) for k in (97, 65)})
            if anlam(c) >= 0.5 and en > -11.4 if bos else en > -9.4:
                break
        tur += 1
    _, a, d = en_iyi
    if bos:                                             # az geçen harfleri kelimelere bakarak düzelt
        w = yazi[:3000]
        puan = lambda: anlam(w.translate({k + i: k + a[i] for i in range(26) for k in (97, 65)}))
        en, degisti = puan(), True
        while degisti and en < 1:
            degisti = False
            for p in range(26):
                for q in range(p):
                    if say[p] or say[q]:
                        a[p], a[q] = a[q], a[p]
                        z = puan()
                        if z > en:
                            en, degisti = z, True
                        else:
                            a[p], a[q] = a[q], a[p]
    c = yazi.translate({k + i: k + a[i] for i in range(26) for k in (97, 65)})
    if not _anlamli(d, c, bos):
        return None
    return "Harf değiştirme (Substitution), alfabe " + "".join(chr(97 + a.index(i)) for i in range(26)), c, d.ad
