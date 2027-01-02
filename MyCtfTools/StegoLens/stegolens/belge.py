"""PDF, Office, arşiv, metin dosyaları ve steghide / outguess / stegsnow gibi parola isteyen araçlar."""
import hashlib
import io
import itertools
import json
import os
import re
import sys
import time
import shutil
import struct
import zipfile
import zlib
from base64 import b64decode as b64

from flaglens import depo
from flaglens.parola import YAYGIN

from . import birlestir, yapi, zipaes
from .araclar import calistir, oku, rockyou, var


# ==================== PDF ====================

def pdf(m, i):
    v, y = i.v, m.gecici.yaz(i.v, ".pdf")
    m.durum(f"{i.kisa()}: PDF")
    if not var("pdftotext"):
        m.eksik("pdftotext")
    sifre = []
    o, h, _ = calistir(["pdfinfo", y], 20)
    if b"password" in h.lower():
        for p in m.parolalar(300):
            if b"password" not in calistir(["pdfinfo", "-upw", p, y], 10)[1].lower():
                sifre = ["-upw", p]
                m.not_al(f"{i.yer}: PDF parolası: {p}")
                break
        else:
            return parolali(m, i, "pdf", [])
        o = calistir(["pdfinfo", *sifre, y], 20)[0]
    m.metin(o, i, "PDF bilgileri (pdfinfo)")
    for ek in ([], ["-layout"]):
        m.metin(calistir(["pdftotext", *sifre, *ek, y, "-"], 60)[0], i, "PDF yazısını çıkar (görünmeyen yazı dahil)")
    # eski sürümler: PDF sonradan değiştirilmişse her %%EOF bir sürümdür
    son = [x.end() for x in re.finditer(rb"%%EOF\s?", v)]
    for n, k in enumerate(son[:-1][:6], 1):
        e = m.gecici.yaz(v[:k], ".pdf")
        m.metin(calistir(["pdftotext", e, "-"], 30)[0], i, f"PDF'in {n}. (eski) sürümündeki yazı")
    d = m.gecici.klasor()
    calistir(["pdfdetach", *sifre, "-saveall", "-o", d, y], 30)
    for a in sorted(os.listdir(d)):
        m.dosya(oku(os.path.join(d, a)), i, f"PDF'e eklenmiş dosya: {a}", ad=a)
    d = m.gecici.klasor()
    calistir(["pdfimages", *sifre, "-all", y, os.path.join(d, "r")], 60)
    gorulen = 0
    for a in sorted(os.listdir(d))[:60 if m.derin else 15]:
        m.dosya(oku(os.path.join(d, a)), i, "PDF'in içindeki resim", ad=a)
        gorulen += 1
    # hiçbir sayfada kullanılmayan nesneler
    import zlib
    gorunmez = []                                   # görünmez yazı kipi (3 Tr) veya içi boş harf dizileri: aralık sayılarına veri saklanabilir
    for x in re.finditer(rb"stream\r?\n", v):
        s = v[x.end():]
        e = s.find(b"endstream")
        s = s[:e if e >= 0 else None]
        if yapi.tur(s) in ("jpg", "png", "zip"):
            m.dosya(s, i, "PDF'te saklı dosya")
            continue
        try:
            a = zlib.decompressobj().decompress(s, 50_000_000)
        except zlib.error:
            continue
        if yapi.tur(a):
            m.dosya(a, i, "PDF'te saklı sıkıştırılmış dosya")
        elif len(a) < 3_000_000:
            m.metin(a, i, "PDF nesnesinin içi", sozcuk=False)
            if a.count(b"TJ") and (b"3 Tr" in a or a.count(b"()") > 3) and len(a) < 200_000:
                gorunmez.append(a)
        if not m.vakit():
            return
    sayi = [[int(n) for n in re.findall(rb"(?<![\d.])-?\d+(?![\d.])", re.sub(rb"\((?:\\.|[^\\)])*\)", b" ", d))] for a in gorunmez[:40] for d in re.findall(rb"\[((?:\((?:\\.|[^\\)])*\)|[^\]])*)\]\s*TJ", a) if b"()" in d]
    bol = [[n for n in d if 0 <= n < 256] for d in sayi if sum(0 <= n < 256 for n in d) >= max(4, len(d) * 0.7)]
    if sayi:
        for d in bol:
            m.metin(bytes(d), i, "PDF'teki görünmez yazının harf aralıkları")
        for ad, d in (("", sum(bol, [])), (", bütün sayılar", [n & 255 for d in sayi for n in d])):
            if len(d) >= 4:
                m.metin(bytes(d), i, "PDF'teki görünmez yazının harf aralıkları" + ad)
        y = m.t.cikti(i.guvenli() + "_harf_araliklari.txt", "\n".join(" ".join(map(str, d)) for d in sayi))
        m.bilgi("PDF'TE GÖRÜNMEZ YAZI BLOKLARI VAR", f"{i.kisa()}: {len(gorunmez)} blokta harf yok, yalnızca aralık sayıları var. Veri bu sayılarda saklı olabilir: {m.t.klasor}/arac_ciktilari/{i.guvenli()}_harf_araliklari.txt")
    if var("pdftoppm"):
        d = m.gecici.klasor()
        calistir(["pdftoppm", *sifre, "-r", "100", "-l", "20" if m.derin else "4", "-png", y, os.path.join(d, "s")], 90)
        from .resim import ac, goruntu_bak
        import numpy as np
        liste = [(10, f"{n}. sayfa", np.asarray(ac(oku(os.path.join(d, a))).convert("L"))) for n, a in enumerate(sorted(os.listdir(d)), 1)]
        if liste:
            goruntu_bak(m, i, liste, 0, 0)


# ==================== .DS_Store (macOS klasör kaydı) ====================

def ds_store(v):
    """Klasörde bulunan veya bir zamanlar bulunmuş dosyaların adları, kayıttaki sırayla"""
    c = []
    try:
        kok, boy = struct.unpack(">II", v[8:16])
        b = v[4 + kok:4 + kok + boy]
        n = struct.unpack(">I", b[:4])[0]
        adres = struct.unpack(f">{n}I", b[8:8 + 4 * n])
        k = 8 + 4 * ((n + 255) // 256 * 256)
        for _ in range(struct.unpack(">I", b[k:k + 4])[0]):
            uz = b[k + 4]
            ad, no = b[k + 5:k + 5 + uz], struct.unpack(">I", b[k + 5 + uz:k + 9 + uz])[0]
            k += 5 + uz
            if ad == b"DSDB":
                break
        blok = lambda x: v[4 + (adres[x] & ~31):4 + (adres[x] & ~31) + (1 << (adres[x] & 31))]

        def gez(x, der=0):
            q = blok(x)
            son, say = struct.unpack(">II", q[:8])
            k = 8
            for _ in range(say):
                if son and der < 12:
                    gez(struct.unpack(">I", q[k:k + 4])[0], der + 1)
                    k += 4
                uz = struct.unpack(">I", q[k:k + 4])[0]
                ad = q[k + 4:k + 4 + 2 * uz].decode("utf-16-be", "replace")
                k += 4 + 2 * uz
                tur = q[k + 4:k + 8]
                k += 8
                if tur in (b"blob", b"ustr"):
                    m = struct.unpack(">I", q[k:k + 4])[0]
                    k += 4 + m * (2 if tur == b"ustr" else 1)
                else:
                    k += {b"bool": 1, b"comp": 8, b"dutc": 8}.get(tur, 4)
                if ad not in c:
                    c.append(ad)
            if son and der < 12:
                gez(son, der + 1)
        gez(struct.unpack(">I", blok(no)[:4])[0])
    except (struct.error, IndexError, UnboundLocalError):
        pass
    if not c:                                           # bozuk kayıt: okunabilen adları topla
        for x in re.findall(rb"\0\0\0[\x01-\xff]((?:\0[\x20-\x7e]){2,})(?=[A-Za-z]{4}(?:blob|ustr|long|bool|shor|type|comp|dutc))", v):
            if x.decode("utf-16-be") not in c:
                c.append(x.decode("utf-16-be"))
    return c


def ds_store_bak(m, i):
    d = [x for x in ds_store(i.v) if x != "."]
    if not d:
        return []
    m.t.cikti(i.guvenli() + "_dosya_adlari.txt", "\n".join(d))
    m.metin("\n".join(d), i, "macOS klasör kaydındaki (.DS_Store) dosya adları")
    if len(d) >= 5:
        m.metin("".join(x[0] for x in d), i, "macOS klasör kaydındaki (.DS_Store) dosya adları", "Her adın ilk harfini al")
        s = [(int(q.group(1)), q.group(2)) for q in (re.match(r"(\d{1,4})[\s_.)-]*(.)", x) for x in d) if q]
        if len(s) >= 5:
            m.metin("".join(x for _, x in sorted(s, key=lambda x: x[0])), i, "macOS klasör kaydındaki (.DS_Store) dosya adları", "Numara sırasıyla her adın ilk harfini al")
    return d


# ==================== arşiv, Office ====================

ISLEM = re.compile(r"\s*\(*\s*(?:0x[0-9a-fA-F]+|\d{1,12})(?:\s*\)*\s*(?:<<|>>|\*\*|//|[-+*/%&|^x])\s*\(*\s*(?:0x[0-9a-fA-F]+|\d{1,12}))+\s*\)*\s*")


def islem_sonucu(ad):
    """'96273 >> 54802' gibi dosya adlarındaki matematik işleminin sonuçları. Yalnızca sayı ve işaret: kod çalıştırmaz."""
    s = re.sub(r"\.(?:zip|7z|rar|txt)$", "", os.path.basename(ad).strip(), flags=re.I).replace("_", " ")
    if not ISLEM.fullmatch(s):
        return []
    y = [int(x, 16 if x[:2] == "0x" else 10) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", s)]
    if re.search(r"<<|\*\*", s) and (len(y) != 2 or y[1] > 200_000 or "**" in s and y[1] > 2000):
        return []
    try:
        r = eval(compile(re.sub(r"(?<!\b0)(?<=[\d)\s])x(?=[\s(\d])", "*", re.sub(r"\b0+(?=\d)", "", s)), "ad", "eval"), {"__builtins__": {}}, {})
    except Exception:
        return []
    c = [str(int(r))] if isinstance(r, float) and r.is_integer() else []
    sinir = getattr(sys, "set_int_max_str_digits", lambda n: None)      # eski Python'da yok
    eski = getattr(sys, "get_int_max_str_digits", lambda: 0)()
    sinir(0)
    try:
        c.append(str(r))
    finally:
        sinir(eski)
    return c


SOZ_ISLEM = {"arti": "+", "topla": "+", "plus": "+", "add": "+", "eksi": "-", "cikar": "-", "minus": "-", "sub": "-", "carpi": "*", "carp": "*", "kere": "*", "times": "*", "mul": "*", "bolu": "//", "bol": "//", "div": "//", "over": "//",
             "xor": "^", "ozel veya": "^", "mod": "%", "kalan": "%", "ve": "&", "and": "&", "veya": "|", "or": "|", "uzeri": "**", "us": "**", "pow": "**"}


def sozlu_islem(ad, bilinen):
    """'[682 gab 856]': işareti kelimeyle yazılmış işlem → (sonuç, {kelime: işaret}) adayları. Bilinmeyen kelime için bütün işaretler denenir."""
    s = re.sub(r"\.(?:zip|7z|rar|txt)$", "", os.path.basename(ad), flags=re.I).strip(" []()_").replace("_", " ").lower()
    p = re.split(r"(?<=\d)\s*([^\W\d]+)\s*(?=\d)", s)
    if len(p) < 3 or len(p) > 9 or not all(re.fullmatch(r"\d{1,30}", x) for x in p[::2]):
        return
    kel = list(dict.fromkeys(p[1::2]))
    sade = str.maketrans("çğıöşü", "cgiosu")
    sec = [[bilinen[k]] if k in bilinen else [SOZ_ISLEM[k.translate(sade)]] if k.translate(sade) in SOZ_ISLEM else ["+", "-", "*", "//", "^", "%", "|", "&"] for k in kel]
    if len(kel) > 3:
        return
    for x in itertools.product(*sec):
        q = dict(zip(kel, x))
        if "**" in x and max(map(len, p[2::2])) > 3:
            continue
        try:
            r = eval("".join(str(int(y)) if n % 2 == 0 else q[y] for n, y in enumerate(p)), {"__builtins__": {}}, {})
        except (ZeroDivisionError, OverflowError, SyntaxError):
            continue
        yield str(r), q


def zip_oku(v, z, u, parolalar):
    """(içerik, parola) veya (None, None): eski ZIP şifresi ve AES"""
    s = zipaes.oku(v, u)
    for p in parolalar:
        try:
            if s:
                k = zipaes.anahtar(s, p)
                if k:
                    return zipaes.ac(s, k), p
            else:
                return z.read(u, pwd=p.encode()), p
        except Exception:
            continue
    return None, None


def zincirleme(m, i):
    """İçinde tek arşiv olan, parolası kendi adında yazan (işlem, ad, ters ad) matruşkaları sonuna kadar açar."""
    v, ad, n, son = i.v, i.ad or os.path.basename(i.yer), 0, ""
    kelime = {}                                         # {"gab": "*"}: dosya adlarındaki kelimelerin anlamı
    while n < 5000 and v[:4] == b"PK\x03\x04" and m.vakit():
        try:
            z = zipfile.ZipFile(io.BytesIO(v))
            u = [x for x in z.infolist() if not x.is_dir()]
        except Exception:
            break
        if len(u) != 1 or u[0].file_size > 100_000_000:
            break
        w = p = None
        if not u[0].flag_bits & 1:
            try:
                w = z.read(u[0])
            except Exception:
                break
        else:
            aday = []
            for a in (ad, u[0].filename, z.comment.decode("utf-8", "replace")):
                k = os.path.splitext(os.path.basename(a))[0]
                aday += [*islem_sonucu(a), a, k, k[::-1]]
            w, p = zip_oku(v, z, u[0], dict.fromkeys(x for x in aday if x))
            soz = {}
            if w is None:
                for a in (u[0].filename, ad):
                    for x, q in sozlu_islem(a, kelime):
                        soz.setdefault(x, q)
                w, p = zip_oku(v, z, u[0], soz)
            if w is None:
                break
            kelime.update(soz.get(p, {}))
            son = "dosya adındaki işlemin sonucu" if p in soz or p in islem_sonucu(ad) + islem_sonucu(u[0].filename) else "dosya adı"
        v, ad, n = w, u[0].filename, n + 1
    if kelime:
        son += ": " + ", ".join(f"{a} = {b}" for a, b in kelime.items())
    return (v, ad, n, son) if n >= 2 and son else None


ELECTRON = re.compile(r"(?i)(?:^|/)resources/app(?:\.asar$|\.asar\.unpacked/(?!.*node_modules)|/(?!.*node_modules))")


def onemsiz(adlar):
    """Arşivde ayrıntılı bakmaya değmeyecek dosyalar: macOS yan dosyaları, Electron'un kendi dosyaları, paketlenmiş Python/Node.js → (küme, ne)"""
    mac = {a for a in adlar if a.startswith("__MACOSX/")}
    if any(ELECTRON.search(a) for a in adlar) and len(adlar) > 20:
        return {a for a in adlar if not ELECTRON.search(a)}, "Electron'un (Chromium) kendi"
    k = {a for a in adlar if KITAPLIK.search(a)} if len(adlar) > 300 else set()
    return (mac | k, "hazır kitaplık (Python, Node.js)") if len(k) >= 200 else (mac, "macOS'un eklediği")


def _flag_var(m, v):
    return any(m.b.guven(g.group(0), False) == "kesin" and re.fullmatch(rb"[^\s{]+\{[\w!@#$%&*?+=.-]{8,}\}", g.group(0)) for g in m.b.desen.finditer(v))


def asar(m, i):
    """Electron uygulamasının kodu: app.asar"""
    v = i.v
    if len(v) < 20 or v[:4] != b"\x04\0\0\0" or v[16:25] != b'{"files":':
        return False
    try:
        bas = 8 + int.from_bytes(v[4:8], "little")
        d = json.loads(v[16:16 + int.from_bytes(v[12:16], "little")])
    except ValueError:
        return False
    L = []

    def gez(d, yol):
        for a, x in d.get("files", {}).items():
            if "files" in x:
                gez(x, f"{yol}{a}/")
            elif "offset" in x and len(L) < 50_000:
                k = bas + int(x["offset"])
                L.append((yol + a, v[k:k + x.get("size", 0)]))
    gez(d, "")
    kendi = [(a, y) for a, y in L if "node_modules/" not in a]
    m.durum(f"{i.kisa()}: Electron uygulamasının kodu (asar), {len(L)} dosya, uygulamanın kendi dosyası {len(kendi)}")
    pak = sorted({re.sub(r".*node_modules/((?:@[^/]+/)?[^/]+)/.*", r"\1", a) for a, _ in L if "node_modules/" in a})
    m.not_al(f"{i.kisa()}: Electron uygulaması. Kendi dosyaları: {', '.join(a for a, _ in kendi[:12])}" + (f". Kullandığı paketler: {', '.join(pak[:25])}" if pak else ""))
    for a, y in kendi[:2000] + [(a, y) for a, y in L if "node_modules/" in a and _flag_var(m, y)]:
        m.dosya(y, i, f"app.asar içindeki {a}", ad=os.path.basename(a), goster=20)
    return True


def zip_ac(m, i, t):
    if t == "zip":
        r = zincirleme(m, i)
        if r:
            m.durum(f"{i.kisa()}: iç içe {r[2]} arşiv açıldı")
            m.not_al(f"{i.yer}: iç içe {r[2]} arşiv açıldı, parola: {r[3]}")
            m.dosya(r[0], i, f"İç içe {r[2]} arşivi aç (parola: {r[3]})", ad=r[1])
            return
    try:
        z = zipfile.ZipFile(io.BytesIO(i.v))
        icerik = z.infolist()
    except Exception:
        return yedi_zip(m, i, t)
    m.durum(f"{i.kisa()}: {t.upper()}, {len(icerik)} dosya")
    if t == "zip" and any("objects/" in u.filename for u in icerik):
        for d in depo.zipten(z, i.yer):
            m.t.depolar.append(d)
            for ad, v in d.hazir:
                m.metin(v, i, ad) if b"\0" not in v[:4000] else m.dosya(v, i, ad)
    if z.comment:
        m.metin(z.comment, i, "ZIP'in notu (comment)")
    m.metin("\n".join(u.filename + ("  " + u.comment.decode("utf-8", "replace") if u.comment else "") for u in icerik), i, "Arşivdeki dosya adları")
    sifreli = [u for u in icerik if u.flag_bits & 1]
    ofis = t in ("docx", "xlsx", "pptx", "odt")
    for u in icerik:                                    # saatler: parçaları sıraya dizmek gerekebilir
        m.saatler.setdefault(os.path.basename(u.filename), time.mktime(u.date_time + (0, 0, -1)) if u.date_time[1] and u.date_time[2] else 0)
    toplam = 0
    if any(u.filename.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp")) for u in icerik):
        from . import resim
        parca = resim.parcali(m, i, z.read, [u.filename for u in icerik if not u.flag_bits & 1 and u.file_size < 20_000_000])
        icerik = [u for u in icerik if u.filename not in parca or m.derin]
    ad = [u.filename for u in icerik if not u.is_dir() and not u.flag_bits & 1]
    if not ofis and len(ad) <= 200 and birlestir.olabilir(ad) and sum(u.file_size for u in icerik) < 600_000_000:
        try:
            for a, v, ne, p in birlestir.bul([(x, z.read(x)) for x in ad]):
                m.dosya(v, i, f"{t.upper()} içindeki {ne}", ad=a)
                icerik = [u for u in icerik if u.filename not in p]
        except Exception as h:
            m.not_al(f"{i.yer}: parçalı dosya birleştirilemedi ({type(h).__name__}).")
    atla, ne = onemsiz([u.filename for u in icerik if not u.is_dir()]) if not ofis else (set(), "")
    say = 0
    for u in sorted(icerik, key=lambda u: (u.filename in atla, u.file_size))[:4000]:
        if u.is_dir() or u.flag_bits & 1 or u.file_size > 300_000_000 or toplam > 1_000_000_000:
            continue
        try:
            d = z.read(u)
        except Exception:
            m.not_al(f"{i.yer}: {u.filename} açılamadı ({'sıkıştırma türü desteklenmiyor' if u.compress_type not in (0, 8, 12, 14) else 'bozuk'}).")
            continue
        toplam += len(d)
        if u.filename in atla:
            if not _flag_var(m, d):
                say += 1
                continue
        if ofis and u.filename.endswith((".xml", ".rels", ".vml")):
            m.metin(d, i, f"Belgenin içindeki {u.filename}", sozcuk=False)
            y = re.sub(rb"<[^>]+>", b"", re.sub(rb"<w:tab/>", b"\t", re.sub(rb"<w:br/>", b"\n", re.sub(rb"</(?:w:p|a:p|row|c|si)>" if b"<w:tab/>" in d else rb"</(?:w:p|a:p|row|c|si|t)>", b"\n", d))))
            m.metin(y, i, f"Belgenin içindeki {u.filename} yazısı")
            if u.filename.endswith("workbook.xml") and re.search(rb'state="(?:very)?hidden"', d, re.I):
                m.not_al(f"{i.yer}: gizlenmiş Excel sayfası var. LibreOffice'te sayfa adına sağ tıkla, 'Sayfayı Göster' de.")
        elif ofis and u.filename.endswith("vbaProject.bin"):
            m.not_al(f"{i.yer}: makro var. Okumak için: olevba challenge.docm")
            m.dosya(d, i, f"Belgenin içindeki {u.filename}", ad=u.filename)
        else:
            m.dosya(d, i, f"{t.upper()} içindeki {u.filename}", ad=u.filename)
    if say:
        m.not_al(f"{i.kisa()}: {ne} {say} dosyasında yalnızca açık yazılmış flag arandı, ayrıntılı incelenmedi.")
    if sifreli:
        parolali(m, i, t, [u.filename for u in sifreli])
    elif t == "odt" and any(u.filename == "META-INF/manifest.xml" for u in icerik):
        s = odf_sifreli(z.read("META-INF/manifest.xml"))
        if s is not None:
            parolali(m, i, "odf", [] if s else ["yeni şifreleme türü, yalnızca LibreOffice ile açılır"])


# ==================== parolalı LibreOffice (ODS, ODT, ODP) ====================

def odf_sifreli(x):
    """manifest.xml → [(dosya, ...ayrıntı)]; şifreli değilse None, tanınmıyorsa []"""
    b = re.findall(rb"<manifest:file-entry[^>]*?>(?:(?!</?manifest:file-entry).)*?<manifest:encryption-data.*?</manifest:file-entry>", x, re.S)
    if not b:
        return None
    c = []
    for e in b:
        al = lambda ad: (re.search(rb'manifest:' + ad + rb'="([^"]*)"', e) or [b"", b""])[1].decode()
        try:
            c.append((al(b"full-path"), al(b"algorithm-name"), b64(al(b"initialisation-vector")), b64(al(b"salt")), int(al(b"iteration-count")), 32 if "aes256" in al(b"algorithm-name") else 16,
                      hashlib.sha256 if "sha256" in al(b"start-key-generation-name") else hashlib.sha1, al(b"checksum-type"), b64(al(b"checksum"))))
        except ValueError:
            return []
    return c if all("aes256-cbc" in x[1] or "lowfish" in x[1] for x in c) else []


def odf_coz(z, s, parola):
    """Parola doğruysa dosyanın içeriği, değilse None"""
    ad, alg, iv, tuz, tur, boy, oz, ozt, ozet = s
    k = hashlib.pbkdf2_hmac("sha1", oz(parola.encode()).digest(), tuz, tur, boy)
    v = z.read(ad)
    if "aes256" in alg:
        o = calistir(["openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-K", k.hex(), "-iv", iv.hex()], 30, v)[0]
    else:
        o = calistir(["openssl", "enc", "-d", "-bf-cfb", "-provider", "legacy", "-provider", "default", "-K", k.hex(), "-iv", iv.hex()], 30, v)[0]
    h = (hashlib.sha256 if "256" in ozt else hashlib.sha1)(o[:1024] if ozt.lower().endswith("1k") else o).digest()
    if h != ozet:
        return None
    try:
        return zlib.decompressobj(-15).decompress(o)
    except zlib.error:
        return None


def odf_dene(m, i, p):
    with zipfile.ZipFile(io.BytesIO(i.v)) as z:
        s = odf_sifreli(z.read("META-INF/manifest.xml")) or []
        s = [x for x in s if x[0] in z.namelist()]
        if not s:
            return False
        en = min(s, key=lambda x: z.getinfo(x[0]).file_size)
        for x in p:
            if not m.vakit():
                return False
            if odf_coz(z, en, x) is None:
                continue
            y, sif = io.BytesIO(), {k[0]: k for k in s}
            with zipfile.ZipFile(y, "w", zipfile.ZIP_DEFLATED) as w:
                for u in z.infolist():
                    d = odf_coz(z, sif[u.filename], x) if u.filename in sif else z.read(u)
                    if u.filename == "META-INF/manifest.xml":
                        d = re.sub(rb"<manifest:encryption-data.*?</manifest:encryption-data>", b"", d, flags=re.S)
                    if d is not None:
                        w.writestr(u.filename, d)
            m.not_al(f"{i.yer}: {i.kisa().rsplit(' ', 1)[-1]} belgesinin parolası: {x}")
            m.dosya(y.getvalue(), i, f"Parolayı dene ({x})", ad="parolasiz_" + (i.ad or "belge.odt"))
            return True
    return False


# ==================== KeePass ====================

def keepass(m, i):
    def ac(y, d, p):
        o, h, kod = calistir(["keepassxc-cli", "export", "-q", y], 30, (p + "\n").encode())
        if kod == 0 and o:
            with open(os.path.join(d, "kasa.xml"), "wb") as f:
                f.write(o)
        return o, h, kod if o else 1
    m.durum(f"{i.kisa()}: KeePass parola kasası")
    if not var("keepassxc-cli"):
        m.eksik("keepassxc-cli")
    parolali(m, i, "kdbx", [], ac)


def kirma(t, yol):
    """Kaliye özel hazır komut: parolayı rockyou ile kır"""
    a = JOHN.get(t)
    yol = f"'{yol}'" if re.search(r"[^\w./-]", str(yol)) else yol
    if not a or not os.path.exists(str(yol).strip("'")):
        return "Kırmak için: Misc.md, 2. bölüm (Parolalı dosyalar)"
    return f"Büyük listeyle kır: `{a} {yol} > hash.txt` `john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt` Parola çıkınca arşivi aç, içindekini yeniden tarat (Misc.md, 2. bölüm)"


JOHN = {"zip": "zip2john", "jar": "zip2john", "apk": "zip2john", "rar": "rar2john", "7z": "7z2john", "kdbx": "keepass2john", "odf": "libreoffice2john", "docx": "office2john", "xlsx": "office2john", "pptx": "office2john", "pdf": "pdf2john"}


def kir(m, i, t, adlar, ac, sure):
    """Dosyalardaki kelimeler yetmedi: rockyou listesiyle dene. Bulunan parolayı döndürür."""
    liste = rockyou(m.gecici)
    if not liste:
        if not getattr(m, "rockyou_yok", False):
            m.rockyou_yok = True
            m.not_al("rockyou.txt bulunamadı, arşiv parolası yalnızca dosyalardaki kelimelerle denendi.")
        return None
    y = m.gecici.yaz(i.v, "." + ("ods" if t == "odf" else t))
    m.durum(f"{i.kisa()}: parola rockyou ile deneniyor (en fazla {sure:.0f} sn)")
    try:
        aes = t == "zip" and any(u.compress_type == 99 for u in zipfile.ZipFile(io.BytesIO(i.v)).infolist())
    except (zipfile.BadZipFile, ValueError):
        aes = False
    if t == "zip" and not aes and var("fcrackzip"):
        o = calistir(["fcrackzip", "-u", "-D", "-p", liste, y], sure)[0]
        g = re.search(rb"pw == (.*)", o)
        if g:
            return g.group(1).decode("utf-8", "replace").strip()
    arac = JOHN.get(t)
    if not arac or not var("john"):
        return None
    h = b""
    for k in [arac] + [os.path.join("/usr/share/john", arac + s) for s in (".pl", ".py", "")] + [os.path.join(os.path.dirname(os.path.realpath(shutil.which("john"))), arac + s) for s in ("", ".pl", ".py")]:
        if os.path.sep in k and not os.path.isfile(k) or os.path.sep not in k and not var(k):
            continue
        h = calistir(([] if not k.endswith((".pl", ".py")) else ["perl"] if k.endswith(".pl") else ["python3"]) + [k, y], 60)[0]
        if b"$" in h:
            break
    if b"$" not in h:
        return None
    c, pot = m.gecici.yaz(h, ".hash"), m.gecici.yaz(b"", ".pot")
    john = os.path.realpath(shutil.which("john"))
    calistir([john, f"--pot={pot}", f"--wordlist={liste}", c], sure)
    o = oku(pot).decode("utf-8", "replace").strip().split("\n")[0]
    if ":" in o:
        s = calistir([john, f"--pot={pot}", "--show", c], 20)[0].decode("utf-8", "replace").split("\n")[0]
        p = s.split(":")
        return p[1] if len(p) > 1 and p[1] else o.rsplit(":", 1)[1]
    return None


def yedi_zip(m, i, t):
    if not var("7z"):
        m.eksik("7z")
        return
    if t == "rar" and var("unrar"):
        ac = lambda y, d, p: calistir(["unrar", "x", "-o+", "-y", "-p" + (p or "-"), y, d + "/"], 60)
    else:
        ac = lambda y, d, p: calistir(["7z", "x", "-y", "-p" + (p or "x"), "-o" + d, y], 60)
    y = m.gecici.yaz(i.v, "." + t)
    d = m.gecici.klasor()
    o, h, kod = ac(y, d, "")
    m.durum(f"{i.kisa()}: {t.upper()} arşivi")
    hata = (o + h).lower()
    if kod != 0 and (b"password" in hata or b"encrypted" in hata or b"checksum error" in hata):
        return parolali(m, i, t, [], ac)
    klasor_ekle(m, i, d, t)


KITAPLIK = re.compile(r"(?:^|/)(?:lib/(?:python|tcl|tk|itcl|tdbc|thread|perl|ruby)\d?[\w.]*|lib/terminfo|include/python\d[\w.]*|site-packages|dist-packages|node_modules|share/(?:terminfo|man|doc|locale|zoneinfo))/|(?:^|/)(?:bin/(?:python|node|pip|idle|pydoc|2to3)[\w.-]*|lib(?:python|node)\d?[\w.-]*)$")


def klasor_ekle(m, i, d, t, on=""):
    n, hep = 0, []
    for kok, _, ds in os.walk(d):
        for a in sorted(ds):
            y = os.path.join(kok, a)
            if os.path.islink(y) or not os.path.isfile(y) or os.path.getsize(y) > 300_000_000 or n > 4000:
                continue
            n += 1
            hep.append(y)
    par = birlestir.bul([(y, oku(y)) for y in hep]) if birlestir.olabilir(hep) and sum(map(os.path.getsize, hep)) < 600_000_000 else []
    for ad, v, ne, p in par:
        m.dosya(v, i, (on + " → " if on else "") + f"{t.upper()} içindeki {ne}", ad=ad)
    gor = {y: os.path.relpath(y, d) for y in hep}
    atla, ne = onemsiz(list(gor.values()))
    atla = {y for y in hep if gor[y] in atla and not _flag_var(m, oku(y))}
    if atla:
        m.not_al(f"{i.kisa()}: {ne} {len(atla)} dosyasında yalnızca açık yazılmış flag arandı, ayrıntılı incelenmedi.")
    for y in hep:
        if y not in atla and not any(y in x[3] for x in par):
            m.saatler.setdefault(os.path.basename(y), os.path.getmtime(y))
            m.dosya(oku(y), i, (on + " → " if on else "") + f"{t.upper()} içindeki {os.path.relpath(y, d)}", ad=os.path.basename(y))


def parolali(m, i, t, adlar, ac=None):
    """Dosyaların içinde görülen kelimeleri parola olarak dener. Kaba kuvvet yapmaz."""
    m.bekle(i, t, adlar, ac)


def parola_dene(m, i, t, adlar, ac, denenen):
    y = m.gecici.yaz(i.v, "." + t)
    hizli = t in ("zip", "apk", "jar", "odt")
    p = [x for x in m.parolalar(3000 if m.derin or hizli else 400) + (YAYGIN if hizli else YAYGIN[:60]) if x not in denenen]
    denenen.update(p)
    if not p:
        return False
    if t == "pdf":
        for x in p[:3000]:
            if not m.vakit():
                return False
            if b"password" not in calistir(["pdfinfo", "-upw", x, y], 10)[1].lower():
                m.t.sozcukler[x] = -1
                pdf(m, i)
                return True
        return False
    if t == "odf":
        return odf_dene(m, i, p[:300])
    if t in ("zip", "docx", "xlsx", "pptx", "apk", "jar", "odt"):
        try:
            z = zipfile.ZipFile(io.BytesIO(i.v))
            u = min((u for u in z.infolist() if u.flag_bits & 1), key=lambda u: u.file_size)
            aes = u.compress_type == 99
            hiz = zipaes.oku(i.v, u) if aes else None
        except Exception:
            aes, u, hiz = True, None, None
        for x in p:
            if not m.vakit():
                return False
            if not aes:
                try:
                    if z.open(u, pwd=x.encode()).read() is None:
                        continue
                except Exception:
                    continue
            elif hiz and not zipaes.anahtar(hiz, x):
                continue
            elif not hiz and calistir(["7z", "t", "-y", "-p" + x, y], 15)[2] != 0:
                continue
            d = m.gecici.klasor()
            if calistir(["7z", "x", "-y", "-p" + x, "-o" + d, y], 60)[2] is None and not aes:
                z.extractall(d, pwd=x.encode())
            m.not_al(f"{i.yer}: arşivin parolası: {x}")
            klasor_ekle(m, i, d, t, f"Parolayı dene ({x})")
            return True
        return False
    for x in p[:400]:
        if not m.vakit():
            return False
        d = m.gecici.klasor()
        if ac(y, d, x)[2] == 0 and any(os.path.getsize(os.path.join(k, a)) for k, _, f in os.walk(d) for a in f):
            m.not_al(f"{i.yer}: {'KeePass kasasının' if t == 'kdbx' else 'arşivin'} parolası: {x}")
            klasor_ekle(m, i, d, t, f"Parolayı dene ({x})")
            return True
    return False


# ==================== steghide, outguess, stegsnow ====================

def steghide_yeniden(m):
    """Sonradan çözülen yazılar (başka dosyadan çıkan cümle, kırılan parola) steghide parolası olabilir"""
    for x in list(m.steg_bekle):
        i, y, gor = x
        yeni = [p for p in m.parolalar(2000) if p not in gor][:400]
        gor.update(yeni)
        if not yeni or not m.vakit():
            continue
        d = m.gecici.klasor()
        c = os.path.join(d, "cikan")
        o, h, _ = calistir(["stegseek", "-f", y, m.gecici.yaz(("\n".join(yeni) + "\n").encode("utf-8", "replace"), ".txt"), c], min(30, m.kalan() + 5))
        if os.path.exists(c):
            g = re.search(rb'passphrase: "(.*?)"\r?\n', o + h) or re.search(rb'passphrase: "(.*?)"', o + h)
            a = re.search(rb'original filename: "(.*?)"', (o + h).lower())
            p = g.group(1).decode("utf-8", "replace") if g else "?"
            m.dosya(oku(c), i, f"steghide ile çıkar (parola {p!r}, dosyalardan çözülen yazı)", ad=a.group(1).decode("utf-8", "replace") if a else "steghide_cikan", goster=100)
            m.not_al(f"{i.yer}: steghide parolası: {p}")
            m.steg_bekle.remove(x)


def steghide(m, i, t):
    """Önce boş parola, sonra dosyalardaki kelimeler, sonra rockyou."""
    son = {"jpg": ".jpg", "wav": ".wav", "bmp": ".bmp", "au": ".au"}[t]
    y = m.gecici.yaz(i.v, son)
    d = m.gecici.klasor()

    def al(p):
        o, h, kod = calistir(["steghide", "extract", "-sf", y, "-p", p, "-f"], 20, cwd=d)
        if kod == 0:
            for a in os.listdir(d):
                m.dosya(oku(os.path.join(d, a)), i, f"steghide ile çıkar (parola {p!r})" if p else "steghide ile çıkar (parola boş)", ad=a, goster=100)
                m.not_al(f"{i.yer}: steghide parolası: {p or '(boş)'}")
                return True
        return False
    if not var("steghide"):
        m.eksik("steghide")
    elif al(""):
        return
    p = m.parolalar(2000)
    if var("stegseek"):
        liste = m.gecici.yaz(("\n".join([""] + p) + "\n").encode("utf-8", "replace"), ".txt")
        for ad, dosya, sure in (("dosyadaki kelimeler", liste, 30), ("rockyou", rockyou(m.gecici), 600 if m.derin else 60)):
            if not dosya or not m.vakit():
                if ad == "rockyou" and not dosya:
                    m.not_al("rockyou.txt bulunamadı, steghide parolası yalnızca dosyadaki kelimelerle denendi.")
                continue
            c = os.path.join(d, "cikan")
            o, h, kod = calistir(["stegseek", "-f", y, dosya, c], min(sure, m.kalan() + 5))
            if os.path.exists(c):
                g = re.search(rb'passphrase: "(.*?)"', o + h)
                a = re.search(rb'original filename: "(.*?)"', (o + h).lower())
                x = g.group(1).decode("utf-8", "replace") if g else "?"
                m.dosya(oku(c), i, f"steghide ile çıkar (parola {x!r}, {ad})", ad=a.group(1).decode("utf-8", "replace") if a else "steghide_cikan", goster=100)
                m.not_al(f"{i.yer}: steghide parolası: {x}")
                return
        if len(m.steg_bekle) < 12:
            m.steg_bekle.append((i, y, set(p)))
    else:
        m.eksik("stegseek")
        if var("steghide"):
            for x in p[:300 if m.derin else 60]:
                if not m.vakit() or al(x):
                    return


def outguess(m, i):
    if not var("outguess"):
        m.eksik("outguess")
        return
    y, c = m.gecici.yaz(i.v, ".jpg"), m.gecici.yaz(b"", ".out")
    for p in [""] + m.parolalar(200 if m.derin else 40):
        if not m.vakit():
            return
        calistir(["outguess", *(["-k", p] if p else []), "-r", y, c], 20)
        d = oku(c, 5_000_000)
        t = yapi.tur(d)
        if t and t not in ("mp3", "ico") or len(d) >= 6 and sum(32 <= x < 127 or x in b"\r\n\t" for x in d[:400]) > len(d[:400]) * 0.95:
            m.dosya(d, i, f"outguess ile çıkar (parola {p!r})" if p else "outguess ile çıkar (parolasız)", ad="outguess_cikan", goster=100)
            return


def stegsnow(m, i):
    if len(re.findall(rb"[ \t]{2,}\r?\n", i.v)) < 2 and not re.search(rb"\t[ \t]*\r?\n", i.v):
        return
    if not var("stegsnow"):
        m.eksik("stegsnow")
        return
    y = m.gecici.yaz(i.v, ".txt")
    for p in [""] + m.parolalar(200 if m.derin else 60):
        for ek in (["-C"], []):
            o = calistir(["stegsnow", *ek, *(["-p", p] if p else []), y], 10)[0]
            if len(o) >= 4 and sum(32 <= x < 127 or x in b"\r\n\t" for x in o) > len(o) * 0.97 and len(set(o)) > 3:
                h = [x for x in o.lower() if 97 <= x < 123]
                if len(h) >= 30 and len(set(h)) <= 12 and sum(x in b"aeiou" for x in h) < 0.12 * len(h) and not m.b.desen.search(o):
                    continue                            # betiklerdeki sıradan satır sonu boşlukları: çıkan "yazı" anlamsız
                m.metin(o, i, "stegsnow ile satır sonundaki boşlukları çöz" + (f" (parola {p!r})" if p else ""))
                return


def ole(m, i):
    """Eski .doc / .xls: içindeki resimler gömülü dosya aramasıyla, yazılar FlagLens ile bulunur."""
    if b"_\0V\0B\0A\0" in i.v or b"V\0B\0A\0" in i.v:
        m.not_al(f"{i.yer}: makro olabilir. Okumak için: olevba challenge.doc")
