"""Git deposu (.git klasörü): bütün kayıtlar, silinen dosyalar, mesajlar. git kurulu olması gerekmez."""
import difflib
import hashlib
import os
import re
import struct
import tempfile
import time
import zlib

TUR = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
AZAMI = 60_000_000


def depo_mu(yol):
    return os.path.isfile(os.path.join(yol, "HEAD")) and os.path.isdir(os.path.join(yol, "objects"))


def _ac(v, b):
    d = zlib.decompressobj()
    c = d.decompress(v[b:b + 200_000_000], AZAMI)
    return c, len(v) - b - len(d.unused_data) if not d.unconsumed_tail else 0


def _fark(asil, d):
    """Paketteki fark (delta) kaydını uygula"""
    def boy(i):
        r = k = 0
        while True:
            x = d[i]
            r |= (x & 127) << k
            i, k = i + 1, k + 7
            if x < 128:
                return r, i
    _, i = boy(0)
    _, i = boy(i)
    c = []
    while i < len(d):
        x = d[i]
        i += 1
        if x & 128:
            y = n = 0
            for k in range(4):
                if x >> k & 1:
                    y |= d[i] << 8 * k
                    i += 1
            for k in range(3):
                if x >> 4 + k & 1:
                    n |= d[i] << 8 * k
                    i += 1
            n = n or 0x10000
            c.append(asil[y:y + n])
        elif x:
            c.append(d[i:i + x])
            i += x
        else:
            raise ValueError("bozuk delta")
    return b"".join(c)


def _paket(v, nes):
    """*.pack dosyası: nesneleri nes sözlüğüne ekler"""
    if v[:4] != b"PACK":
        return
    sayi, = struct.unpack(">I", v[8:12])
    b, yer, bekle = 12, {}, []
    for _ in range(min(sayi, 400_000)):
        bas = b
        x = v[b]
        b += 1
        t = x >> 4 & 7
        while x & 128:
            x = v[b]
            b += 1
        asil = None
        if t == 6:
            x = v[b]
            b += 1
            o = x & 127
            while x & 128:
                x = v[b]
                b += 1
                o = (o + 1) << 7 | x & 127
            asil = bas - o
        elif t == 7:
            asil = v[b:b + 20].hex()
            b += 20
        d, n = _ac(v, b)
        if not n:
            break
        b += n
        if t in TUR:
            yer[bas] = (TUR[t], d)
            nes[hashlib.sha1(f"{TUR[t]} {len(d)}\0".encode() + d).hexdigest()] = (TUR[t], d)
        else:
            bekle.append((bas, asil, d))
    while bekle:
        kalan = []
        for bas, asil, d in bekle:
            k = yer.get(asil) if isinstance(asil, int) else nes.get(asil)
            if k is None:
                kalan.append((bas, asil, d))
                continue
            try:
                y = _fark(k[1], d)
            except (ValueError, IndexError):
                continue
            yer[bas] = (k[0], y)
            nes[hashlib.sha1(f"{k[0]} {len(y)}\0".encode() + y).hexdigest()] = (k[0], y)
        if len(kalan) == len(bekle):
            break
        bekle = kalan


def nesneler(yol):
    """{hash: (tür, içerik)}"""
    nes = {}
    for kok, alt, ds in os.walk(os.path.join(yol, "objects")):
        alt.sort()
        for a in sorted(ds):
            y = os.path.join(kok, a)
            try:
                if a.endswith(".pack"):
                    with open(y, "rb") as f:
                        _paket(f.read(1_000_000_000), nes)
                elif re.fullmatch("[0-9a-f]{38}", a) and os.path.getsize(y) < 100_000_000:
                    with open(y, "rb") as f:
                        d = zlib.decompressobj().decompress(f.read(), AZAMI)
                    t, d = d.split(b"\0", 1)
                    nes[os.path.basename(kok) + a] = (t.split(b" ")[0].decode(), d)
            except (OSError, zlib.error, ValueError, IndexError, struct.error):
                continue
    return nes


def _agac(nes, h, on="", der=0):
    """{dosya yolu: blob}"""
    c = {}
    t = nes.get(h)
    if not t or t[0] != "tree" or der > 40:
        return c
    v, i = t[1], 0
    while i < len(v):
        j = v.find(b"\0", i)
        if j < 0:
            break
        kip, ad = v[i:j].split(b" ", 1)
        x = v[j + 1:j + 21].hex()
        i = j + 21
        ad = on + ad.decode("utf-8", "replace")
        if kip in (b"40000", b"040000"):
            c.update(_agac(nes, x, ad + "/", der + 1))
        else:
            c[ad] = x
    return c


class Depo:
    def __init__(self, yol, ad=None):
        self.yer, self.yol, self.nes = yol, ad or yol, nesneler(yol)
        self.kayit = {}                                 # hash: (zaman, yazan, mesaj, {dosya: blob}, üstler)
        for h, (t, d) in self.nes.items():
            if t == "commit":
                bas, _, mesaj = d.decode("utf-8", "replace").partition("\n\n")
                ust = re.findall(r"(?m)^parent ([0-9a-f]{40})", bas)
                a = re.search(r"(?m)^tree ([0-9a-f]{40})", bas)
                y = re.search(r"(?m)^author (.*?) (\d+) [+-]\d{4}$", bas)
                self.kayit[h] = (int(y.group(2)) if y else 0, y.group(1) if y else "?", mesaj.strip(), _agac(self.nes, a.group(1)) if a else {}, ust)
        self.sira = sorted(self.kayit, key=lambda h: (self.kayit[h][0], len(self.kayit[h][3])))
        ust = {u for k in self.kayit.values() for u in k[4]}
        for _ in range(len(self.sira)):                 # aynı saniyedeki kayıtlarda önce üstteki
            deg = False
            for i in range(len(self.sira) - 1):
                if self.sira[i + 1] in self.kayit[self.sira[i]][4]:
                    self.sira[i], self.sira[i + 1], deg = self.sira[i + 1], self.sira[i], True
            if not deg:
                break
        uc = [h for h in self.sira if h not in ust]
        son = self._bas()
        self.son = self.kayit[son if son in self.kayit else uc[-1]][3] if uc else {}
        self.bilinen = {}                               # blob: (dosya, ilk kayıt)
        for h in self.sira:
            for ad, b in self.kayit[h][3].items():
                self.bilinen.setdefault(b, (ad, h))
        self.silinen = sorted({ad for k in self.kayit.values() for ad in k[3]} - set(self.son))

    def _bas(self):
        try:
            with open(os.path.join(self.yer, "HEAD"), errors="replace") as f:
                x = f.read().strip()
            if x.startswith("ref: "):
                r = x[5:]
                y = os.path.join(self.yer, *r.split("/"))
                if ".." not in r and os.path.isfile(y):
                    with open(y, errors="replace") as f:
                        return f.read().strip()
                with open(os.path.join(self.yer, "packed-refs"), errors="replace") as f:
                    return next((s.split()[0] for s in f if s.rstrip().endswith(r)), None)
            return x
        except OSError:
            return None

    def dosyalar(self):
        """[(ad, içerik)]: incelenecek her şey"""
        c = []
        for h, (t, d) in self.nes.items():
            if t == "blob" and d:
                ad, kay = self.bilinen.get(h, (None, None))
                if ad is None:
                    c.append((f"{self.yol} ▸ hiçbir kayıtta olmayan dosya {h[:7]}", d))
                else:
                    durum = "" if self.son.get(ad) == h else ", sonradan silinmiş" if ad not in self.son else ", eski hali"
                    c.append((f"{self.yol} ▸ {ad} (git kaydı {kay[:7]}{durum})", d))
            elif t == "tag":
                c.append((f"{self.yol} ▸ etiket {h[:7]}", d))
        m = "\n".join(f"{h[:7]} {self.kayit[h][1]}\n{self.kayit[h][2]}\n" for h in self.sira)
        if m:
            c.append((f"{self.yol} ▸ kayıt mesajları", m.encode()))
        for kok, alt, ds in os.walk(self.yer):          # config, logs, dal adları, elle bırakılmış dosyalar
            alt[:] = sorted(a for a in alt if a != "objects")
            for a in sorted(ds):
                y = os.path.join(kok, a)
                if a.endswith(".sample") or a == "index" or not os.path.isfile(y) or os.path.getsize(y) > 5_000_000:
                    continue
                try:
                    with open(y, "rb") as f:
                        c.append((self.yol + y[len(self.yer):], f.read()))
                except OSError:
                    pass
        return c

    def gecmis(self):
        """Okunur geçmiş: her kayıtta eklenen ve silinen satırlar"""
        c = [f"GİT GEÇMİŞİ: {self.yol}", "=" * 60, f"{len(self.kayit)} kayıt, {len(self.bilinen)} farklı dosya hali" + (f", silinmiş dosyalar: {', '.join(self.silinen[:20])}" if self.silinen else ""),
             "Satır başındaki - silinen, + eklenen satırdır. Parola ve anahtarları en çok - ile başlayan satırlarda ara.", ""]
        for h in self.sira[-300:]:
            z, yazan, mesaj, ag, ust = self.kayit[h]
            c += ["-" * 60, f"kayıt {h[:7]}   {time.strftime('%d.%m.%Y %H:%M', time.gmtime(z))}   {yazan}", f"mesaj: {mesaj[:300]}"]
            on = self.kayit[ust[0]][3] if ust and ust[0] in self.kayit else {}
            for ad in sorted(set(on) | set(ag)):
                if on.get(ad) == ag.get(ad):
                    continue
                a, b = (self.nes.get(x.get(ad), ("", b""))[1] for x in (on, ag))
                c.append(f"  {'YENİ' if ad not in on else 'SİLİNDİ' if ad not in ag else 'DEĞİŞTİ'}: {ad}")
                if len(a) + len(b) < 300_000 and b"\0" not in a[:4000] + b[:4000]:
                    f = list(difflib.unified_diff(a.decode("utf-8", "replace").split("\n"), b.decode("utf-8", "replace").split("\n"), n=0, lineterm=""))[2:]
                    c += ["      " + s[:300] for s in f[:200] if not s.startswith("@@")]
        bos = [h for h, (t, _) in self.nes.items() if t == "blob" and h not in self.bilinen]
        if bos:
            c += ["-" * 60, "HİÇBİR KAYITTA OLMAYAN DOSYALAR (geri alınmış veya eklenip kaydedilmemiş)"] + [f"  {h[:7]}: {self.nes[h][1][:200].decode('utf-8', 'replace')}" for h in bos[:50]]
        return "\n".join(c) + "\n"

    def ozet(self):
        return f"{self.yol}: git deposu, {len(self.kayit)} kayıt" + (f", silinmiş dosya: {', '.join(self.silinen[:6])}" if self.silinen else "")


def bul(kok):
    """Klasörün içindeki depolar (.git veya adı değiştirilmiş hali)"""
    c = []
    if depo_mu(kok):
        return [kok]
    for k, alt, _ in os.walk(kok):
        for a in list(alt):
            if depo_mu(os.path.join(k, a)):
                c.append(os.path.join(k, a))
                alt.remove(a)
        if len(c) >= 10:
            break
    return c


def durum(depolar, klasor):
    from .sonraki import YOL, Durum
    d = depolar[0]
    return Durum(YOL + 0.13, "Git deposunu açtım: " + "; ".join(x.ozet().split("git deposu, ", 1)[1] for x in depolar[:3]) + ". Bütün eski ve silinmiş dosyalara baktım", "Geçmişte flag biçiminde bir yazı yok",
                 f"Geçmişi oku (çıkmak için q): `less {klasor}/git_gecmisi.txt`", "Eksi (-) ile başlayan satırlarda parola, anahtar, gizli adres ara. Bulduğunu sitede veya kilitli dosyada dene", f"Silinen dosyalar: {', '.join(d.silinen[:6])}" if d.silinen else "", uzun=False) if d.kayit else None


def yaz(depolar, klasor):
    if depolar:
        os.makedirs(klasor, exist_ok=True)
        with open(os.path.join(klasor, "git_gecmisi.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(d.gecmis() for d in depolar))


def zipten(z, ad):
    """Arşivin içindeki .git klasörü → [Depo]"""
    n = [u for u in z.infolist() if not u.is_dir() and not u.flag_bits & 1 and u.file_size < 500_000_000]
    kok = sorted({u.filename[:u.filename.rfind("objects/")] for u in n if "objects/" in u.filename})
    kok = [k for k in kok if any(u.filename == k + "HEAD" for u in n)][:5]
    if not kok:
        return []
    c = []
    with tempfile.TemporaryDirectory() as d:
        for no, k in enumerate(kok):
            t = os.path.join(d, str(no))
            os.makedirs(os.path.join(t, "objects"))
            for u in n:
                x = u.filename[len(k):]
                if u.filename.startswith(k) and x and ".." not in x.split("/") and not x.startswith("/") and "\\" not in x:
                    y = os.path.join(t, *x.split("/"))
                    try:
                        os.makedirs(os.path.dirname(y), exist_ok=True)
                        with open(y, "wb") as f:
                            f.write(z.read(u))
                    except (OSError, RuntimeError, NotImplementedError, zlib.error):
                        continue
            r = Depo(t, f"{ad} içindeki {k.rstrip('/') or '.git'}")
            r.hazir = r.dosyalar()                      # geçici klasör silinmeden oku
            if r.kayit or r.nes:
                c.append(r)
    return c
