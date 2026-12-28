"""identify: 'Bu hangi şifreleme?' Yalnızca türü söyler ve ne yapılacağını önerir."""
import re
from collections import Counter

from . import cozuculer as C
from .bicim import dil_puani, yazdirilabilir
from .motor import HASH_RE

INGILIZCE_IC = 0.066


def _yazi(c, ust=0.95):
    return len(c) >= 3 and yazdirilabilir(c) >= ust


def tani(metin):
    """[(puan 0-100, tür, neden, ne yapmalı)]"""
    t = metin.strip()
    s = "".join(t.split())
    b = s.encode("utf-8", "replace")
    n = len(s)
    c = []

    def ekle(p, tur, neden, yap):
        c.append((p, tur, neden, yap))

    if not s:
        return c
    harf = re.sub(r"[^A-Za-z]", "", t)
    # --- kesin biçimler
    if re.fullmatch(r"eyJ[\w-]+\.[\w-]+\.?[\w-]*", s):
        ekle(99, "JWT (oturum çerezi)", "eyJ ile başlıyor, noktayla ayrılmış", "CyberChef: JWT Decode. Bak: Web rehberi, JWT")
    if "-----BEGIN" in t:
        ekle(99, "PEM anahtarı / sertifikası", "-----BEGIN ile başlıyor", "RSA PRIVATE KEY ise: ssh -i veya openssl ile kullan")
    if t.startswith("begin ") and "end" in t:
        ekle(98, "UUEncode", "begin ... end arasında", "CyberChef: From UUEncode, veya: uudecode dosya")
    if t.startswith("<~"):
        ekle(98, "ASCII85", "<~ ile başlıyor", "CyberChef: From Base85")
    for ad, d in HASH_RE:
        if d.fullmatch(s):
            ekle(92 if len(set(s)) > 8 else 40, f"Hash: {ad}", f"{n} karakter, bu hash'in biçimi. Çözülmez, kırılır", "CrackStation'a yapıştır. Olmazsa john veya hashcat")
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", s, re.I):
        ekle(95, "UUID", "8-4-4-4-12 biçiminde bir kimlik numarası", "Şifre değildir")
    if re.fullmatch(r"(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[a-z0-9]{25,60})", s):
        ekle(70, "Bitcoin adresi", "uzunluğu ve başlangıcı uyuyor", "blockchain.com'da arat")
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", s):
        ekle(90, "Ethereum adresi", "0x + 40 hex karakter", "Etherscan'da arat")
    if re.search(r"(?m)^\s*[ec]\s*[=:]\s*\d+", t) and re.search(r"(?m)^\s*n\s*[=:]\s*\d+", t):
        ekle(97, "RSA", "n, e, c değerleri var", "RsaCtfTool veya dCode: RSA Cipher. n küçükse factordb.com")
    # --- garip görünenler
    if re.fullmatch(r"[+\-<>\[\].,]{10,}", s):
        ekle(97, "Brainfuck", "yalnızca + - < > [ ] . , var", "dCode: Brainfuck")
    if re.search(r"Ook[.?!]", t):
        ekle(98, "Ook!", "Ook. Ook? Ook! kelimeleri", "dCode: Ook")
    if n > 20 and re.fullmatch(r"[\[\]()!+]+", s):
        ekle(98, "JSFuck", "yalnızca [ ] ( ) ! + var", "Tarayıcı konsoluna yapıştır veya dCode: JSFuck")
    if re.search(r"[\u2800-\u28ff]", t):
        ekle(98, "Braille (kabartma alfabe)", "⠃⠗ gibi noktalı karakterler", "dCode: Braille")
    if re.search(r"[\u200b-\u200f\u2060-\u2064\ufeff]", t):
        ekle(96, "Görünmez karakterlerle gizleme", "sıfır genişlikli Unicode karakterler var", "flaglens deep ile tara veya 'zero width steganography' sitesi")
    if re.search(r"(?:%[0-9A-Fa-f]{2}){2}", t):
        ekle(95, "URL Encoding", "%XX dizileri", "CyberChef: URL Decode")
    if re.search(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-z]+);", t):
        ekle(94, "HTML Entity", "&#...; dizileri", "CyberChef: From HTML Entity")
    if re.search(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){2}", t):
        ekle(95, "Unicode / Hex kaçış dizisi", "\\u.... veya \\x.. dizileri", "CyberChef: Unescape Unicode Characters / From Hex")
    if re.search(r"(?:=[0-9A-F]{2}){3}", t):
        ekle(92, "Quoted-Printable", "=XX dizileri", "CyberChef: From Quoted Printable")
    # --- iki / üç sembol
    sembol = set(s) - set("/|")
    if n >= 7 and sembol <= set(".-_•·–—−") and re.search(r"[.•·]", s):
        ekle(97 if re.search(r"\s", t) else 70, "Mors", "yalnızca nokta ve çizgi", "CyberChef: From Morse Code. Boşluk yoksa dCode: Morse")
    if len(set(s)) == 2 and n >= 15:
        ikilik = set(s) == {"0", "1"}
        if n % 8 == 0 and any(_yazi(x) for _, x in C.ikilik(b.translate(bytes.maketrans(bytes(sorted(set(b))), b"01")))):
            ekle(97, "Binary (ikilik)", "8'erli bölününce yazı çıkıyor", "CyberChef: From Binary")
        elif n % 7 == 0 and ikilik:
            ekle(80, "Binary, 7 bit", "uzunluk 7'nin katı", "CyberChef: From Binary, Byte Length 7")
        elif ikilik:
            ekle(75, "Binary (ikilik)", "yalnızca 0 ve 1", "CyberChef: From Binary. Karekök tam sayıysa QR veya resim olabilir")
        if n % 5 == 0:
            ekle(88 if set(s.upper()) == {"A", "B"} else 60, "Bacon şifresi", "iki sembol, uzunluk 5'in katı", "dCode: Bacon Cipher")
    # --- sayılar
    sayi = [int(x) for x in re.findall(r"\d+", t)] if re.fullmatch(r"[\d\s,;:|/.\-_]+", t) else []
    if len(sayi) >= 4:
        if all(1 <= x <= 26 for x in sayi):
            ekle(93, "A1Z26 (1=A, 2=B...)", "bütün sayılar 1-26 arasında", "CyberChef: A1Z26 Cipher Decode")
        elif all(1 <= x <= 29 for x in sayi):
            ekle(88, "A1Z29 (Türkçe alfabe sırası)", "bütün sayılar 1-29 arasında", "1=A, 2=B, 3=C, 4=Ç diye say")
        if all(32 <= x <= 126 for x in sayi):
            ekle(94, "Ondalık ASCII", "bütün sayılar 32-126 arasında", "CyberChef: From Decimal")
        if all(re.fullmatch("[0-7]{2,3}", x) for x in re.findall(r"\d+", t)) and all(32 <= int(str(x), 8) <= 126 for x in sayi):
            ekle(92, "Sekizlik (octal) ASCII", "yalnızca 0-7 rakamları", "CyberChef: From Octal")
        if all(re.fullmatch("[1-5]{2}", x) for x in re.findall(r"\d+", t)):
            ekle(90, "Polybius karesi / Tap code", "iki haneli, yalnızca 1-5 rakamları", "dCode: Polybius Cipher, Tap Code")
    if s.isdigit() and n > 25 and len(sayi) <= 1:
        ekle(75, "Büyük sayı (long_to_bytes)", "ayraçsız uzun sayı", "Python: n.to_bytes((n.bit_length()+7)//8,'big'). RSA sorusuysa n veya c")
    if re.fullmatch(r"(?:([2-9])\1{0,3}[\s-]?){4,}", t):
        ekle(80, "Telefon tuş takımı (multitap)", "tekrar eden 2-9 rakamları", "dCode: Multitap Abc Cipher")
    # --- hex ve base ailesi
    h = re.sub(r"(?i)0x|\\x|[^0-9A-Fa-f]", "", t)
    if re.fullmatch(r"(?i)(?:0x|\\x)?[0-9a-f]{2}(?:[\s,:;-]*(?:0x|\\x)?[0-9a-f]{2})+", t) and len(h) % 2 == 0 and not (len(set(s)) == 2 and n > 20):
        c2 = bytes.fromhex(h)
        if _yazi(c2, 0.9):
            ekle(97, "Hex", "çevrilince yazı çıkıyor", "CyberChef: From Hex")
        elif not s.isdigit() or n > 8:
            ekle(60, "Hex (içi şifreli veya dosya)", f"hex ama yazı çıkmıyor (dosya türü: {C.imza(c2) or 'bilinmiyor'})", "CyberChef: From Hex, sonra XOR Brute Force")
    if n >= 8 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s) and not s.isdigit():
        for _, x in C.b64(b):
            tur = C.imza(x)
            if _yazi(x):
                ekle(96, "Base64", "çözülünce yazı çıkıyor", "CyberChef: From Base64")
            elif tur:
                ekle(96, "Base64 (içinde dosya var)", f"çözülünce {tur} dosyası çıkıyor", "base64 -d dosya > cikan, sonra: file cikan")
            elif s.endswith("=") or (n % 4 == 0 and re.search(r"\d", s) and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s)):
                ekle(68, "Base64 (içi şifreli olabilir)", "Base64 karakterleri, ama yazı çıkmıyor", "CyberChef: From Base64, sonra XOR Brute Force veya Magic")
    if s[:1] == "=" and re.fullmatch(r"=+[A-Za-z0-9+/]+", s):
        ekle(97, "Ters çevrilmiş Base64", "= işareti başta", "CyberChef: Reverse, sonra From Base64")
    for f, ad, op in ((C.b32, "Base32", "From Base32"), (C.b58_62, "", ""), (C.b85, "", "From Base85"), (C.b45, "Base45", "From Base45"), (C.b91, "Base91", "dCode: Base 91")):
        for a, x in f(t.encode() if f is C.b45 else b):
            if _yazi(x, 1.0) and len(x) >= 5 and (dil_puani(x.decode("utf-8", "replace")) >= 0.35 or b"{" in x):
                ekle(95, a, "çözülünce yazı çıkıyor", f"CyberChef: {op}" if op.startswith("From") else op or f"CyberChef: From {a}")
    if re.fullmatch(r"[A-Z2-7]{16,}=*", s) and not any(x[1].startswith("Base32") for x in c):
        ekle(66, "Base32 (içi şifreli olabilir)", "yalnızca A-Z ve 2-7", "CyberChef: From Base32")
    # --- klasik şifreler
    if len(set(s)) > 2 and len(harf) >= 6 and len(harf) / max(1, n) > 0.55 and not any(p > 90 for p, *_ in c):
        for ad, d, yap in _sezar(t):
            ekle(90, ad, "çevrilince anlamlı yazı çıkıyor", yap)
        say = Counter(harf.lower())
        N = len(harf)
        ic = sum(x * (x - 1) for x in say.values()) / (N * (N - 1))
        if set(harf.upper()) <= set("ADFGVX") and N >= 10:
            ekle(92, "ADFGVX", "yalnızca A, D, F, G, V, X harfleri", "dCode: ADFGVX Cipher")
        elif N >= 40:
            dp = dil_puani(t)
            if ic > 0.055:
                if dp > 0.45:
                    ekle(50, "Düz yazı", "harf dağılımı ve çiftleri normal dile benziyor", "Şifre olmayabilir; satır başlarına, büyük harflere bak")
                sesli = sum(say[x] for x in "aeiou") / N
                if 0.33 < sesli < 0.50 and dp <= 0.45:
                    ekle(82, "Yer değiştirme (Rail Fence, sütunlu...)", f"harf sıklığı normal dildeki gibi (IC={ic:.3f}) ama sıraları karışık", "dCode: Rail Fence, Columnar Transposition")
                elif dp <= 0.5:
                    ekle(85, "Tek alfabeli yerine koyma (Substitution)", f"harf sıklığı dildeki gibi düzensiz (IC={ic:.3f})", "quipqiup.com veya dCode: Mono-alphabetic Substitution")
            elif ic > 0.041:
                ekle(84, "Vigenere veya benzeri çok alfabeli", f"harf sıklığı düzleşmiş (IC={ic:.3f})", "dCode: Vigenere Cipher, anahtarı kendisi arar")
            else:
                ekle(72, "Çok alfabeli (uzun anahtarlı Vigenere, Playfair, Hill)", f"harfler neredeyse eşit dağılmış (IC={ic:.3f})", "dCode: Vigenere, Playfair, Hill")
            if N % 2 == 0 and "j" not in say and all(harf[i].lower() != harf[i + 1].lower() for i in range(0, N, 2)) and N > 60:
                ekle(70, "Playfair", "J harfi yok, çiftlerde aynı harf yan yana gelmiyor", "dCode: Playfair Cipher")
        elif "{" in t and "}" in t:
            ekle(60, "Harf şifresi (Sezar, Vigenere, Atbash, Affine)", "süslü parantez yerinde, harfler değişmiş", "Flag formatını biliyorsan: flaglens quick ile çöz. Yoksa dCode: Vigenere")
        else:
            ekle(45, "Klasik harf şifresi olabilir", "yalnızca harfler var, metin kısa olduğu için kesin değil", "dCode: Cipher Identifier; önce Caesar, sonra Vigenere")
    if "}" in t and "{" in t and t.find("}") < t.find("{"):
        ekle(88, "Ters yazılmış metin", "} işareti { işaretinden önce", "CyberChef: Reverse")
    if n >= 8 and len(harf) / n < 0.5 and re.fullmatch(r"[!-~]+", s) and not any(p > 80 for p, *_ in c):
        x = "".join(chr(33 + (ord(k) + 14) % 94) for k in s)
        if dil_puani(x) >= 0.45 or re.search(r"\w{3,}\{.+\}", x):
            ekle(92, "ROT47", "çevrilince anlamlı yazı çıkıyor", "CyberChef: ROT47")
        else:
            ekle(40, "Base85 / Base91 / ROT47 / XOR olabilir", "çok sayıda işaret var", "CyberChef: Magic (Intensive mode)")
    en = {}
    for x in sorted(c, key=lambda x: -x[0]):
        en.setdefault(x[1], x)
    return list(en.values())[:5]


def _sezar(t):
    from .sifreler import HARF_T, TR_K, _tr_cevir
    taban = dil_puani(t)
    en = []
    for ad, tb in HARF_T[:26]:
        d = t.encode("utf-8", "replace").translate(tb).decode("utf-8", "replace")
        p = dil_puani(d)
        if re.search(r"(?i)(?:flag|ctf)\{.+\}", d):
            p = 1.0
        en.append((p, ad))
    p, ad = max(en)
    harf = sum(h.isalpha() for h in t)
    if p >= 0.55 and p - taban > 0.15 and (harf >= 12 or p == 1.0):
        yield ad, "", "CyberChef: ROT13 (Amount değerini değiştir) veya ROT13 Brute Force" if "Atbash" not in ad else "CyberChef: Atbash Cipher"
        return
    if any(h in TR_K for h in t.lower() if not h.isascii()):
        en = [(dil_puani(_tr_cevir(t, lambda i, n=n: i - n)), n) for n in range(1, 29)]
        p, n = max(en)
        if p >= 0.5 and p - taban > 0.12:
            yield f"Sezar, 29 harfli Türkçe alfabe (kaydırma {n})", "", "dCode: Caesar Cipher, alfabeyi Türkçe yap"
