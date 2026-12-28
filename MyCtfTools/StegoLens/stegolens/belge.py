"""PDF, Office, arşiv, metin dosyaları ve steghide / outguess / stegsnow gibi parola isteyen araçlar."""
import io
import os
import re
import zipfile

from . import yapi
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
            m.not_al(f"{i.yer}: PDF parolalı. Parola bulmak için: pdf2john challenge.pdf > hash.txt, sonra john hash.txt")
            return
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
        if not m.vakit():
            return
    if var("pdftoppm"):
        d = m.gecici.klasor()
        calistir(["pdftoppm", *sifre, "-r", "100", "-l", "20" if m.derin else "4", "-png", y, os.path.join(d, "s")], 90)
        from .resim import ac, goruntu_bak
        import numpy as np
        liste = [(10, f"{n}. sayfa", np.asarray(ac(oku(os.path.join(d, a))).convert("L"))) for n, a in enumerate(sorted(os.listdir(d)), 1)]
        if liste:
            goruntu_bak(m, i, liste, 0, 0)


# ==================== arşiv, Office ====================

def zip_ac(m, i, t):
    try:
        z = zipfile.ZipFile(io.BytesIO(i.v))
        icerik = z.infolist()
    except Exception:
        return yedi_zip(m, i, t)
    m.durum(f"{i.kisa()}: {t.upper()}, {len(icerik)} dosya")
    if z.comment:
        m.metin(z.comment, i, "ZIP'in notu (comment)")
    m.metin("\n".join(u.filename + ("  " + u.comment.decode("utf-8", "replace") if u.comment else "") for u in icerik), i, "Arşivdeki dosya adları")
    sifreli = [u for u in icerik if u.flag_bits & 1]
    ofis = t in ("docx", "xlsx", "pptx", "odt")
    toplam = 0
    for u in sorted(icerik, key=lambda u: u.file_size)[:4000]:
        if u.is_dir() or u.flag_bits & 1 or u.file_size > 300_000_000 or toplam > 1_000_000_000:
            continue
        try:
            d = z.read(u)
        except Exception:
            m.not_al(f"{i.yer}: {u.filename} açılamadı ({'sıkıştırma türü desteklenmiyor' if u.compress_type not in (0, 8, 12, 14) else 'bozuk'}).")
            continue
        toplam += len(d)
        if ofis and u.filename.endswith((".xml", ".rels", ".vml")):
            m.metin(d, i, f"Belgenin içindeki {u.filename}", sozcuk=False)
            y = re.sub(rb"<[^>]+>", b"", re.sub(rb"</(?:w:p|a:p|row|c|si|t)>", b"\n", d))
            m.metin(y, i, f"Belgenin içindeki {u.filename} yazısı")
            if u.filename.endswith("workbook.xml") and re.search(rb'state="(?:very)?hidden"', d, re.I):
                m.not_al(f"{i.yer}: gizlenmiş Excel sayfası var. LibreOffice'te sayfa adına sağ tıkla, 'Sayfayı Göster' de.")
        elif ofis and u.filename.endswith("vbaProject.bin"):
            m.not_al(f"{i.yer}: makro var. Okumak için: olevba challenge.docm")
            m.dosya(d, i, f"Belgenin içindeki {u.filename}", ad=u.filename)
        else:
            m.dosya(d, i, f"{t.upper()} içindeki {u.filename}", ad=u.filename)
    if sifreli:
        parolali(m, i, t, [u.filename for u in sifreli])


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


def klasor_ekle(m, i, d, t, on=""):
    n = 0
    for kok, _, ds in os.walk(d):
        for a in sorted(ds):
            y = os.path.join(kok, a)
            if os.path.islink(y) or not os.path.isfile(y) or os.path.getsize(y) > 300_000_000 or n > 4000:
                continue
            n += 1
            m.dosya(oku(y), i, (on + " → " if on else "") + f"{t.upper()} içindeki {os.path.relpath(y, d)}", ad=a)


def parolali(m, i, t, adlar, ac=None):
    """Dosyaların içinde görülen kelimeleri parola olarak dener. Kaba kuvvet yapmaz."""
    m.bekle(i, t, adlar, ac)


def parola_dene(m, i, t, adlar, ac, denenen):
    y = m.gecici.yaz(i.v, "." + t)
    p = [x for x in m.parolalar(3000 if m.derin else 400) if x not in denenen]
    denenen.update(p)
    if not p:
        return False
    if t in ("zip", "docx", "xlsx", "pptx", "apk", "jar", "odt"):
        try:
            z = zipfile.ZipFile(io.BytesIO(i.v))
            u = min((u for u in z.infolist() if u.flag_bits & 1), key=lambda u: u.file_size)
            aes = u.compress_type == 99
        except Exception:
            aes, u = True, None
        for x in p:
            if not m.vakit():
                return False
            if not aes:
                try:
                    if z.open(u, pwd=x.encode()).read() is None:
                        continue
                except Exception:
                    continue
            elif calistir(["7z", "t", "-y", "-p" + x, y], 15)[2] != 0:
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
            m.not_al(f"{i.yer}: arşivin parolası: {x}")
            klasor_ekle(m, i, d, t, f"Parolayı dene ({x})")
            return True
    return False


# ==================== steghide, outguess, stegsnow ====================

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
            o, h, kod = calistir(["stegseek", "-q", "-f", y, dosya, c], min(sure, m.kalan() + 5))
            if os.path.exists(c):
                g = re.search(rb'passphrase: "(.*?)"', o + h)
                a = re.search(rb'original filename: "(.*?)"', (o + h).lower())
                x = g.group(1).decode("utf-8", "replace") if g else "?"
                m.dosya(oku(c), i, f"steghide ile çıkar (parola {x!r}, {ad})", ad=a.group(1).decode("utf-8", "replace") if a else "steghide_cikan", goster=100)
                m.not_al(f"{i.yer}: steghide parolası: {x}")
                return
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
                m.metin(o, i, "stegsnow ile satır sonundaki boşlukları çöz" + (f" (parola {p!r})" if p else ""))
                return


def ole(m, i):
    """Eski .doc / .xls: içindeki resimler gömülü dosya aramasıyla, yazılar FlagLens ile bulunur."""
    if b"_\0V\0B\0A\0" in i.v or b"V\0B\0A\0" in i.v:
        m.not_al(f"{i.yer}: makro olabilir. Okumak için: olevba challenge.doc")
