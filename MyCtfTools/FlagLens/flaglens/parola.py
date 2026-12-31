"""Parola özetleri (hash): türü tanır, hazır kırma komutu verir, tuzsuz olanları yaygın parolalarla kendisi dener."""
import base64
import hashlib
import hmac
import itertools
import json
import re
import time

# rockyou kurulu değilse de denensin: en sık kullanılan parolalar
YAYGIN = """123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 football monkey letmein shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212 000000
qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn
555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love ashley nicole chelsea biteme matthew access yankees 987654321 dallas austin thunder taylor matrix hello welcome admin admin123 root toor
password1 password123 passw0rd p@ssw0rd P@ssw0rd Password Password1 Password123 qwerty123 qwerty1 1q2w3e4r 1q2w3e 1q2w3e4r5t q1w2e3r4 test test123 guest secret changeme default user infected flag ctf hacker hack kali 0000 1111 1212 4321 54321
galatasaray fenerbahce besiktas trabzonspor istanbul ankara izmir turkiye parola sifre sifre123 parola123 merhaba ataturk mustafa mehmet ahmet fatma ayse 1905 1907 1903 1453 1923 123654 147258 147258369 159357 asdasd asdf1234 asd123 qwe123 a123456 12341234
0123456789 01234567 987654 88888888 99999999 internet samsung pokemon naruto google facebook spiderman liverpool barcelona arsenal ronaldo messi whatever nothing""".split()

# (ad, desen, hashcat numarası): john ile hash çıkarılmış dosyalar ve tuzlu parolalar
OZEL = [(ad, re.compile(d), no) for ad, d, no in (
    ("ZIP parolası (AES)", r"\$zip2\$\*[^\s:]+\*\$/zip2\$", 13600), ("ZIP parolası", r"\$pkzip2?\$[^\s:]+\$/pkzip2?\$", None), ("RAR5 parolası", r"\$rar5\$\d+\$[^\s:]+", 13000), ("RAR3 parolası", r"\$RAR3\$\*[^\s:]+", None),
    ("7-Zip parolası", r"\$7z\$[^\s:]+", 11600), ("Office 2007 parolası", r"\$office\$\*2007\*[^\s:]+", 9400), ("Office 2010 parolası", r"\$office\$\*2010\*[^\s:]+", 9500), ("Office 2013 parolası", r"\$office\$\*2013\*[^\s:]+", 9600),
    ("eski Office parolası", r"\$oldoffice\$[^\s:]+", None), ("PDF parolası", r"\$pdf\$[^\s:]+", None), ("KeePass kasası", r"\$keepass\$\*[^\s:]+", 13400), ("LibreOffice parolası", r"\$odf\$\*[^\s:]+", None),
    ("SSH anahtarı parolası", r"\$sshng\$[^\s:]+", None), ("BitLocker parolası", r"\$bitlocker\$[^\s:]+", 22100), ("Kerberos bileti (TGS)", r"\$krb5tgs\$\d+\$[^\s]{40,}", 13100), ("Kerberos bileti (AS-REP)", r"\$krb5asrep\$[^\s]{40,}", 18200),
    ("Windows ağ girişi (NetNTLMv2)", r"[^\s:]{1,64}::[^\s:]{0,64}:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]{20,}", 5600), ("WordPress / phpBB", r"\$[PH]\$[./0-9A-Za-z]{31}", 400), ("Apache MD5", r"\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}", 1600),
    ("Argon2", r"\$argon2(?:id|i|d)\$[^\s:]{20,}", None), ("Django", r"pbkdf2_sha256\$\d+\$[^\s:$]+\$[A-Za-z0-9+/=]{43,44}", 10000), ("MySQL 4.1+", r"(?<![\w*])\*[0-9A-F]{40}\b", 300),
    ("bcrypt", r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}", 3200), ("Linux SHA-512", r"\$6\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}", 1800), ("Linux SHA-256", r"\$5\$(?:rounds=\d+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}", 7400),
    ("Linux MD5", r"\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}", 500), ("yescrypt", r"\$y\$[^\s:]{20,}", None))]
DUZ = {32: ("md5", "raw-md5"), 40: ("sha1", "raw-sha1"), 64: ("sha256", "raw-sha256"), 128: ("sha512", "raw-sha512")}
LISTE = "/usr/share/wordlists/rockyou.txt"


def duz_mu(h):
    return re.fullmatch(r"[0-9a-fA-F]+", h) is not None and len(h) in DUZ


def adimlar(h, ad, dosya=""):
    """Öğrencinin sırayla yapacağı işler (hazır komutlarla)"""
    d = dosya or "hash.txt"
    d = f"'{d}'" if re.search(r"[^\w./-]", d) else d
    yaz = "" if dosya else "Hash'i tek satır olarak hash.txt dosyasına kaydet"
    if duz_mu(h):
        return [f"crackstation.net sayfasında dene: {h}", yaz, f"Sonra kır: `john --format={DUZ[len(h)][1]} --wordlist={LISTE} {d}`" + (" (sonuç çıkmazsa --format=nt, yani Windows NTLM)" if len(h) == 32 else ""), "Crypto.md, 5. bölüm (Hash)"]
    no = next((n for _, x, n in OZEL if x.fullmatch(h)), None)
    return [yaz, f"Sözlükle kır: `john --wordlist={LISTE} {d}` `john --show {d}`", f"Ekran kartın varsa hashcat daha hızlı: `hashcat -m {no} {d} {LISTE}` Satırın başında dosya adı ve iki nokta varsa önce onları sil" if no else "", "Çıkan parolayla kilitli dosyayı veya hesabı aç" if "parolası" in ad or "kasası" in ad else "Crypto.md, 5. bölüm (Hash)"]


def kir(hashler, kelimeler, rockyou=(), sinir=2_000_000):
    """Tuzsuz MD5, SHA-1, SHA-256, SHA-512: {hash: (parola, tür)}"""
    kalan = {}
    for h in hashler:
        if duz_mu(h):
            kalan.setdefault(DUZ[len(h)][0], {})[bytes.fromhex(h)] = h
    c = {}
    if not kalan:
        return c
    say = 0
    ek = ("", "1", "123", "1234", "2024", "2025", "2026", "!")
    for w in itertools.chain((x + e for x in itertools.chain(YAYGIN, kelimeler) for e in ek), rockyou):
        say += 1
        if say > sinir or not kalan:
            break
        w = w.encode("utf-8", "surrogateescape") if isinstance(w, str) else w
        for t in list(kalan):
            h = kalan[t].pop(hashlib.new(t, w).digest(), None)
            if h:
                c[h] = (w.decode("utf-8", "replace"), t.upper())
                if not kalan[t]:
                    del kalan[t]
    return c


# ==================== JWT ====================

JWT = re.compile(r"eyJ[\w-]{8,}\.eyJ[\w-]{2,}\.[\w-]*")


def _b(x):
    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))


def jwt_ac(t):
    """(başlık, içerik) sözlükleri veya None"""
    try:
        a, b, _ = t.split(".")
        a, b = json.loads(_b(a)), json.loads(_b(b))
        return (a, b) if isinstance(a, dict) and isinstance(b, dict) else None
    except (ValueError, RecursionError):
        return None


def jwt_kir(tokenlar, kelimeler, rockyou=(), sure=12):
    """HS256 / 384 / 512 imzasının zayıf anahtarı: {token: anahtar}"""
    h = {}
    for t in tokenlar:
        a, _, imza = t.rpartition(".")
        try:
            oz = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}[jwt_ac(t)[0].get("alg")]
            if imza:
                h[t] = (a.encode(), _b(imza), oz)
        except (KeyError, ValueError, TypeError):
            continue
    c, bas = {}, time.time()
    if not h:
        return c
    for n, w in enumerate(itertools.chain(("secret", "jwt_secret", "your-256-bit-secret", "supersecret", "secretkey", "key", ""), YAYGIN, kelimeler, rockyou)):
        k = w.encode("utf-8", "surrogateescape") if isinstance(w, str) else w
        for t in [t for t in h if t not in c]:
            v, imza, oz = h[t]
            if hmac.digest(k, v, oz) == imza:
                c[t] = k.decode("utf-8", "replace")
        if len(c) == len(h) or n % 4096 == 0 and time.time() - bas > sure:
            break
    return c


BASLIK_JWT = "JWT (OTURUM ÇEREZİ)"


def jwt_anlat(jwtler):
    c = []
    for t, (a, b, k, d, s) in list(jwtler.items())[:10]:
        c.append(f"{t[:40]}...   <- {d}" + (f", {s}. satır" if isinstance(s, int) else ""))
        c.append(f"  başlık: {json.dumps(a, ensure_ascii=False)}")
        c.append(f"  içerik: {json.dumps(b, ensure_ascii=False)}")
        if k is not None:
            c.append(f"  İMZA ANAHTARI BULUNDU: {k!r}")
    return c


def jwt_durum(jwtler):
    from .sonraki import SON, YOL, Durum
    t, (a, b, k, d, _) = max(jwtler.items(), key=lambda x: (x[1][2] is not None, len(json.dumps(x[1][1]))))
    y = json.dumps(b, ensure_ascii=False)
    if k is not None:
        return Durum(SON + 0.35, f"JWT içindeki bilgileri okudum ve imza anahtarını buldum: {k!r}. İçerik: {y[:300]}", "Bu anahtarla yeni jeton yazıp siteye göndermek senin işin", "jwt.io sayfasını aç, jetonu yapıştır, `secret` kutusuna anahtarı yaz, içeriği değiştir (admin: true gibi)", "Yeni jetonu tarayıcıda çerezin yerine koy: Web.md, 15. bölüm (JWT)", uzun=False)
    yer = re.search(r"ChIJ[\w-]{23}", y)
    return Durum(YOL + 0.11, f"Bir JWT (oturum jetonu) buldum ve içini okudum: {y[:400]}", "İçinde flag biçiminde bir yazı yok", f"ChIJ ile başlayan yazı Google Haritalar yer kimliğidir, aç: `https://www.google.com/maps/place/?q=place_id:{yer.group(0)}`" if yer else "", "Yazılanları oku: adres, konum, kullanıcı adı veya sıradaki ipucu olabilir", "Bir site sorusuysa jetonu değiştirmeyi dene: Web.md, 15. bölüm (JWT)", uzun=False)
