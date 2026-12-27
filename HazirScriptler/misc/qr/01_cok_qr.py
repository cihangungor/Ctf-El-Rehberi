#!/usr/bin/env python3
"""
BİNLERCE QR KOD İÇİNDEN FLAG'İ BUL
PDF, resim, hareketli GIF, video veya resim dolu klasör ver. Bütün QR kodları okur, sonra:
  - flag'i arar (Base64, Hex, ROT13 veya ters yazılmışsa da),
  - parçalara bölünmüş flag'i birleştirmeyi dener,
  - diğerlerine benzemeyen QR kodları gösterir,
  - okunamayanları ayrı klasöre resim olarak koyar.

Kullanım:  python3 01_cok_qr.py challenge.pdf stmctf
           python3 01_cok_qr.py challenge.png stmctf
           python3 01_cok_qr.py klasor stmctf
(stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan hiç yazma.)

Kurulum:   sudo apt install python3-opencv python3-pyzbar poppler-utils
Kali dışında: pip install opencv-python pyzbar
"""
import base64, codecs, csv, os, re, shutil, subprocess, sys, tempfile
from collections import Counter

try:
    import cv2
    import numpy as np
    from pyzbar import pyzbar
except ImportError as h:
    sys.exit(f"Eksik kütüphane: {h.name}\n"
             "Kali : sudo apt install python3-opencv python3-pyzbar poppler-utils\n"
             "Diğer: pip install opencv-python pyzbar")

RESIM = (".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".ppm", ".pgm")
VIDEO = (".gif", ".mp4", ".avi", ".mkv", ".mov", ".webm")

# ==================== 1) QR KODLARI BUL VE OKU ====================

T = pyzbar.ZBarSymbol
BARKOD = [T.QRCODE, T.CODE128, T.CODE39, T.EAN13]

def zbar_oku(resim, turler=(T.QRCODE,)):
    return [s for s in pyzbar.decode(resim, symbols=list(turler)) if s.data]

def yazi(sonuc):
    return sonuc.data.decode("utf-8", "replace")

def koseleri_bul(ikili):
    """QR'ın köşesindeki iç içe kareleri bulur: siyah halka > beyaz halka > siyah kare."""
    konturlar, agac = cv2.findContours(ikili, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)[-2:]
    if agac is None:
        return []
    koseler = []
    for i, (_, _, cocuk, _) in enumerate(agac[0]):
        if cocuk < 0 or agac[0][cocuk][2] < 0:
            continue
        x, y, g, u = cv2.boundingRect(konturlar[i])
        ix, iy, ig, iu = cv2.boundingRect(konturlar[agac[0][cocuk][2]])
        if min(g, u) < 7 or not 0.75 < g / u < 1.33 or not 0.27 < ig / g < 0.62 or not 0.27 < iu / u < 0.62:
            continue
        if abs((x + g / 2) - (ix + ig / 2)) > g * 0.12 or abs((y + u / 2) - (iy + iu / 2)) > u * 0.12:
            continue
        # döndürülmüş karede dış kutu büyür, bu yüzden alandan da hesapla
        alan = cv2.contourArea(konturlar[i])
        boy = min((g + u) / 2, (alan ** 0.5) + 1) if alan > 0 else (g + u) / 2
        koseler.append((ix + ig / 2, iy + iu / 2, boy / 7))
    return koseler

def ornekle(gri, p, a, b, n):
    """Üç köşeden yararlanıp QR'ı düzgün n x n kareye çevirir (her modül 6 piksel)."""
    k = 6
    hedef = np.float32([[3.5 * k, 3.5 * k], [(n - 3.5) * k, 3.5 * k], [3.5 * k, (n - 3.5) * k]])
    m = cv2.getAffineTransform(np.float32([p[:2], a[:2], b[:2]]), hedef)
    return cv2.warpAffine(gri, m, (n * k, n * k), flags=cv2.INTER_LINEAR, borderValue=255)

def cizgi_puani(duz, n):
    """Köşeler arasındaki siyah-beyaz-siyah çizgi (timing) ne kadar düzgün? 1 = kusursuz."""
    k = 6
    orta = [int((i + 0.5) * k) for i in range(8, n - 8)]
    esik = (int(duz.max()) + int(duz.min())) / 2
    beklenen = [i % 2 == 0 for i in range(8, n - 8)]
    s = int(6.5 * k)
    yatay = [duz[s, o] < esik for o in orta]
    dikey = [duz[o, s] < esik for o in orta]
    return min(np.mean([y == b for y, b in zip(yatay, beklenen)]), np.mean([d == b for d, b in zip(dikey, beklenen)]))

def duz_oku(duz, n):
    """Düzeltilmiş QR'ı önce modül modül temizleyip, olmazsa olduğu gibi okur."""
    k = 6
    kucuk = duz.reshape(n, k, n, k)[:, 2:4, :, 2:4].mean(axis=(1, 3)).astype(np.uint8)
    _, temiz = cv2.threshold(kucuk, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
    for resim in (np.kron(temiz, np.ones((4, 4), np.uint8)), duz):
        kenarli = cv2.copyMakeBorder(resim, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
        s = zbar_oku(kenarli)
        if s:
            return yazi(s[0])
    return None

def qrlari_oku(gri):
    """Resimdeki QR'ları [(x, y, boy, metin veya None, kesit)] olarak döndürür."""
    bulunan = []

    izgara = {}                                     # hızlı "burada zaten var mı" kontrolü
    okundu = np.zeros(gri.shape, np.uint8)          # okunan QR'ların yeri, tekrar bakılmaz

    def ekle(x, y, boy, metin, kesit=None):
        if metin is not None:
            b = boy * 0.5
            okundu[max(0, int(y - b)):int(y + b) + 1, max(0, int(x - b)):int(x + b) + 1] = 1
        hucre = (int(x // 20), int(y // 20))
        for dx in range(-3, 4):
            for dy in range(-3, 4):
                for i in izgara.get((hucre[0] + dx, hucre[1] + dy), []):
                    q = bulunan[i]
                    pay = min(boy, q[2]) * (0.8 if q[3] == metin else 0.4)
                    if abs(q[0] - x) < pay and abs(q[1] - y) < pay:
                        if q[3] is None and metin is not None:
                            bulunan[i] = (x, y, boy, metin, None)
                        return
        izgara.setdefault(hucre, []).append(len(bulunan))
        bulunan.append((x, y, boy, metin, kesit))

    def zbar_tara(resim, olcek=1, turler=(T.QRCODE,)):
        """zbar'ın kendi okuması: çok hızlıdır."""
        for s in zbar_oku(resim, turler):
            k = s.rect
            boy = max(k.width, k.height, 1)
            ekle((k.left + k.width / 2) / olcek, (k.top + k.height / 2) / olcek, boy / olcek, yazi(s))

    def bos_koseler(ikili, olcek):
        """Henüz okunmamış QR'lara ait köşeler."""
        y_son, x_son = okundu.shape
        return [k for k in koseleri_bul(ikili)
                if not okundu[min(int(k[1] / olcek), y_son - 1), min(int(k[0] / olcek), x_son - 1)]]

    def kose_tara(resim, olcek):
        """Üç köşeyi eşleştirip her QR'ı tek tek okur. Okunamayan köşe kaldıysa True döner."""
        kalan = False
        for r in (resim, 255 - resim):              # renkleri ters QR'lar için ikinci tur
            for sira in (0, 1):
                ikili = (cv2.threshold(r, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)[1] if sira == 0 else
                         cv2.adaptiveThreshold(r, 255, cv2.ADAPTIVE_THRESH_MEAN_C, cv2.THRESH_BINARY_INV, 51, 4))
                koseler = bos_koseler(ikili, olcek)
                if len(koseler) < 3:
                    continue
                if sira == 0:
                    zbar_tara(r, olcek)
                    koseler = bos_koseler(ikili, olcek)
                if olcek == 1 and koseler and np.median([k[2] for k in koseler]) < 2.5:
                    kalan = True                    # çok küçük, büyütülmüş halinde bakılacak
                elif len(koseler) >= 3:
                    esle(r, np.array(koseler), olcek)
                    kalan = kalan or len(bos_koseler(ikili, olcek)) >= 3
        return kalan

    def esle(r, K, olcek):
        hucre_boy = max(20.0, float(np.median(K[:, 2])) * 30)
        kutular = {}
        for i, (x, y, _) in enumerate(K):
            kutular.setdefault((int(x // hucre_boy), int(y // hucre_boy)), []).append(i)
        kullanilan = set()
        for i, (x, y, m) in enumerate(K):
            if i in kullanilan:
                continue
            hx, hy = int(x // hucre_boy), int(y // hucre_boy)
            yakin = [j for dx in (-1, 0, 1) for dy in (-1, 0, 1) for j in kutular.get((hx + dx, hy + dy), []) if j != i]
            if len(yakin) < 2 or len(K) < 60:
                yakin = [j for j in range(len(K)) if j != i]
            v = K[yakin][:, :2] - (x, y)
            uz = np.hypot(v[:, 0], v[:, 1]) / m
            uygun = (uz > 12) & (uz < 180) & (np.abs(K[yakin][:, 2] / m - 1) < 0.35)
            sira = [s for s in np.argsort(uz) if uygun[s]][:14]
            adaylar = []
            for a in sira:
                for b in sira:
                    if a == b or abs(uz[a] - uz[b]) > 0.12 * uz[a]:
                        continue
                    capraz = v[a][0] * v[b][1] - v[a][1] * v[b][0]
                    ic = v[a] @ v[b]
                    carpim = uz[a] * uz[b] * m * m
                    if capraz > 0.9 * carpim and abs(ic) < 0.2 * carpim:
                        adaylar.append(((uz[a] + uz[b]) / 2, yakin[a], yakin[b]))
            adaylar.sort()
            en_iyi = None
            for d, a, b in adaylar[:12]:
                tahmin = round((d + 7 - 17) / 4)
                for surum in sorted(range(tahmin - 1 - int(d > 60), tahmin + 2 + int(d > 60)), key=lambda s: abs(s - tahmin)):
                    n = 17 + 4 * surum
                    if not 21 <= n <= 177:
                        continue
                    duz = ornekle(r, K[i], K[a], K[b], n)
                    puan = cizgi_puani(duz, n)
                    if puan >= 0.75 and (en_iyi is None or puan > en_iyi[0] + 0.01):
                        en_iyi = (puan, n, duz, a, b, d)
                if en_iyi and en_iyi[0] > 0.95:
                    break
            if en_iyi:
                _, n, duz, a, b, d = en_iyi
                ox, oy = (K[a][0] + K[b][0]) / 2, (K[a][1] + K[b][1]) / 2
                metin = duz_oku(duz, n)
                if metin is not None or en_iyi[0] > 0.9:
                    ekle(ox / olcek, oy / olcek, n * m / olcek, metin, None if metin is not None else duz)
                    kullanilan.update((i, a, b))

    zbar_tara(gri, turler=BARKOD)
    kalan = kose_tara(gri, 1)
    # Okunamayan veya hiç bulunamayan varsa kodlar çok küçük olabilir: büyütüp tekrar bak
    if (kalan or not bulunan) and gri.size < 60_000_000:
        olcek = 4 if gri.size < 8_000_000 else 2
        for yontem in (cv2.INTER_NEAREST, cv2.INTER_CUBIC):
            buyuk = cv2.resize(gri, None, fx=olcek, fy=olcek, interpolation=yontem)
            if not bulunan:
                zbar_tara(buyuk, olcek)
            if not kose_tara(buyuk, olcek) and bulunan:
                break
    return bulunan

def resmi_oku(resim):
    """Gri haline bakar. Resim renkliyse kırmızı, yeşil ve mavi kanala da ayrı ayrı bakar."""
    if resim.ndim == 2:
        return qrlari_oku(resim)
    if resim.shape[2] == 4:                         # saydam yerleri beyaz yap
        a = resim[:, :, 3:].astype(np.uint16)
        resim = ((resim[:, :, :3] * a + 255 * (255 - a)) // 255).astype(np.uint8)
    sonuc = qrlari_oku(cv2.cvtColor(resim, cv2.COLOR_BGR2GRAY))
    if (resim.max(axis=2).astype(int) - resim.min(axis=2)).max() > 60:
        gorulen = {q[3] for q in sonuc}
        for kanal in cv2.split(resim):
            for q in qrlari_oku(kanal):
                if q[3] is not None and q[3] not in gorulen:
                    gorulen.add(q[3])
                    sonuc.append(q)
    return sonuc

def sirala(qrlar):
    """Soldan sağa, yukarıdan aşağıya sıralar. (satır, sütun, QR) döndürür."""
    qrlar = list(qrlar)
    if len(qrlar) > 10:                             # sayfa hafif eğikse önce düzelt
        M = np.array([q[:2] for q in qrlar])
        acilar = []
        for p in M[::max(1, len(M) // 200)]:
            f = M - p
            u = np.hypot(f[:, 0], f[:, 1])
            u[u < 1] = 1e9
            e = f[int(np.argmin(u))]
            acilar.append((np.degrees(np.arctan2(e[1], e[0])) + 45) % 90 - 45)
        aci = float(np.median(acilar))
        if abs(aci) > 0.3 and np.median(np.abs(np.array(acilar) - aci)) < 2:
            c, sn = np.cos(np.radians(-aci)), np.sin(np.radians(-aci))
            qrlar = [(q[0] * c - q[1] * sn, q[0] * sn + q[1] * c) + tuple(q[2:]) for q in qrlar]
    satirlar = []
    for q in sorted(qrlar, key=lambda q: q[1]):
        if satirlar and abs(satirlar[-1][-1][1] - q[1]) < 0.5 * min(q[2], satirlar[-1][-1][2]):
            satirlar[-1].append(q)
        else:
            satirlar.append([q])
    return [(i, j, q) for i, s in enumerate(satirlar, 1) for j, q in enumerate(sorted(s, key=lambda q: q[0]), 1)]

# ==================== 2) DOSYALARI AÇ ====================

def dogal(ad):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in re.split(r"(\d+)", ad)]

def oku(yol):
    veri = np.fromfile(yol, np.uint8)
    return cv2.imdecode(veri, cv2.IMREAD_UNCHANGED) if veri.size else None

def sekiz_bit(resim):
    return resim if resim.dtype == np.uint8 else (resim / 257).astype(np.uint8)

def pdf_sayfalari(yol):
    for arac in ("pdftoppm", "pdfinfo"):
        if not shutil.which(arac):
            sys.exit("Önce kur: sudo apt install poppler-utils")
    bilgi = subprocess.run(["pdfinfo", yol], capture_output=True, text=True, errors="ignore").stdout
    m = re.search(r"Pages:\s+(\d+)", bilgi)
    if not m:
        sys.exit("PDF açılamadı. Parolalı veya bozuk olabilir.")
    gecici = tempfile.mkdtemp()

    def cek(sayfa, dpi):
        hedef = os.path.join(gecici, "sayfa")
        subprocess.run(["pdftoppm", "-r", str(dpi), "-f", str(sayfa), "-l", str(sayfa), "-singlefile", "-png", yol, hedef],
                       capture_output=True)
        return oku(hedef + ".png") if os.path.exists(hedef + ".png") else None

    for s in range(1, int(m.group(1)) + 1):
        resim = cek(s, 300)
        if resim is None:
            continue
        # Karelerin boyunu ölç: bir modül 3 pikselden küçükse daha yüksek çözünürlükte al
        gri = resim if resim.ndim == 2 else cv2.cvtColor(resim[:, :, :3], cv2.COLOR_BGR2GRAY)
        k = koseleri_bul(cv2.threshold(gri, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)[1])
        modul = float(np.median([q[2] for q in k])) if len(k) > 2 else 2.0
        if modul < 3:
            kat = min(4.0, 4 / modul, (150_000_000 / gri.size) ** 0.5)
            if kat > 1.2:
                buyuk = cek(s, int(300 * kat))
                resim = buyuk if buyuk is not None else resim
        yield f"sayfa {s}", resim
    # Sayfada görünmeyen (üstü örtülmüş, sayfa dışında kalmış) resimler
    if shutil.which("pdfimages"):
        subprocess.run(["pdfimages", "-png", yol, os.path.join(gecici, "gomulu")], capture_output=True)
        for ad in sorted((d for d in os.listdir(gecici) if d.startswith("gomulu")), key=dogal):
            yield "gizli resim " + ad[7:-4], oku(os.path.join(gecici, ad))

def kareler(yol):
    v = cv2.VideoCapture(yol)
    n = 0
    while True:
        var, kare = v.read()
        if not var:
            break
        n += 1
        yield f"kare {n}", kare

def kaynaklar(yol):
    if os.path.isdir(yol):
        for ad in sorted(os.listdir(yol), key=dogal):
            tam = os.path.join(yol, ad)
            if os.path.isfile(tam) and ad.lower().endswith(RESIM + VIDEO + (".pdf",)):
                for alt, resim in kaynaklar(tam):
                    yield (ad if alt == "resim" else f"{ad} {alt}"), resim
        return
    with open(yol, "rb") as f:
        bas = f.read(16)
    if bas.startswith(b"%PDF"):
        yield from pdf_sayfalari(yol)
    elif bas.startswith(b"GIF8") or yol.lower().endswith(VIDEO):
        yield from kareler(yol)
    else:
        yield "resim", oku(yol)

# ==================== 3) FLAG'İ ARA ====================

def cozumler(m):
    """Metnin Base64, Base32, Hex, ROT13 ve ters çevrilmiş halleri."""
    sade = "".join(m.split())
    for ad, coz in (("Base64", lambda: base64.b64decode(sade + "=" * (-len(sade) % 4), validate=True)),
                    ("Base32", lambda: base64.b32decode(sade + "=" * (-len(sade) % 8))),
                    ("Hex", lambda: bytes.fromhex(sade)),
                    ("ROT13", lambda: codecs.decode(m, "rot13").encode()),
                    ("ters", lambda: m[::-1].encode())):
        try:
            s = coz().decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if s and s.isprintable():
            yield ad, s

def flag_ara(metin, desen):
    """(nasıl bulundu, flag) çiftleri."""
    for f in desen.findall(metin):
        yield "", f
    for ad, s in cozumler(metin):
        for f in desen.findall(s):
            yield f" ({ad})", f

NUMARA = re.compile(r"^\s*[\[(#]?(\d{1,5})(?:\s*/\s*\d+)?\s*[\]):;|,.=>_-]+\s*(.*)$", re.S)

def birlestirmeler(kayit):
    """Parçalar birden çok QR'a dağılmışsa olası birleşik haller."""
    metinler = [k[3] for k in kayit]
    yield "soldan sağa okuyunca", "".join(metinler)
    yield "yukarıdan aşağıya okuyunca", "".join(k[3] for k in sorted(kayit, key=lambda k: (dogal(k[0]), k[2], k[1])))
    numarali = {}
    for m in metinler:
        e = NUMARA.match(m)
        if e:
            numarali.setdefault(int(e.group(1)), []).append(e.group(2))
    if len(numarali) >= 2:
        yield "başındaki numaraya göre dizince", "".join(p for n in sorted(numarali) for p in dict.fromkeys(numarali[n]))

def sinif(m):
    return "".join(ad for ad, d in (("A", r"[A-Z]"), ("a", r"[a-z]"), ("0", r"\d"), ("ö", r"[^\x00-\x7f]")) if re.search(d, m))

def farklilar(kayit):
    """Diğerlerine en az benzeyen QR'lar: uzunluğu, karakter türü, işaretleri veya başı farklı olanlar."""
    n = len(kayit)
    ozellikler = []
    adet = Counter(k[3] for k in kayit)
    for k in kayit:
        m = k[3]
        o = [("boy", len(m) if len(m) < 40 else len(m) // 10 * 10), ("tur", sinif(m)), ("bas", m[:4]), ("isaret", "".join(sorted(set(re.findall(r"[^\w\s]", m)))))]
        if len(adet) < n / 2:
            o.append(("metin", m))
        ozellikler.append(o)
    say = Counter(x for o in ozellikler for x in o)
    # Bir özellik yalnızca başkaları birbirine benziyorsa anlamlıdır
    yaygin = {ad: max(c for (a, _), c in say.items() if a == ad) for ad in {a for a, _ in say}}
    puanli = []
    for k, o in zip(kayit, ozellikler):
        p = sum(1 for x in o if yaygin[x[0]] > n * 0.3 and say[x] <= max(1, n * 0.02))
        if p:
            puanli.append((p, k))
    return puanli                                   # okuma sırasında: [(puan, kayıt)]

def main():
    if len(sys.argv) < 2 or not os.path.exists(sys.argv[1]):
        sys.exit("Kullanım: python3 01_cok_qr.py challenge.pdf stmctf")
    bicim = sys.argv[2].rstrip("{} ") if len(sys.argv) > 2 else ""
    desen = re.compile(re.escape(bicim) + r"\s*\{[^{}]{1,300}\}", re.I) if bicim else re.compile(r"[A-Za-z0-9_]{2,20}\{[^{}\r\n]{2,300}\}")

    klasor, n = "qr_sonuc", 1
    while os.path.exists(klasor):
        n += 1
        klasor = f"qr_sonuc_{n}"
    os.makedirs(klasor)

    print("Okunuyor... Çok sayıda veya çok küçük QR varsa birkaç dakika sürebilir.", flush=True)
    kayit, okunmayan, onceki, gorulen = [], 0, None, set()
    for yer, resim in kaynaklar(sys.argv[1]):
        if resim is None:
            print(f"{yer}: resim açılamadı")
            continue
        hepsi = sirala(resmi_oku(sekiz_bit(resim)))
        okunan = [(yer, s, u, q[3]) for s, u, q in hepsi if q[3] is not None]
        if yer.startswith("gizli resim"):           # sayfada zaten görüneni tekrar yazma
            okunan = [k for k in okunan if k[3] not in gorulen]
        if "kare " in yer and okunan and [k[3] for k in okunan] == onceki:
            continue                                # videoda aynı kare
        onceki = [k[3] for k in okunan]
        gorulen.update(onceki)
        kayit += okunan
        bozuk = [(s, u, q) for s, u, q in hepsi if q[3] is None and q[4] is not None and not yer.startswith("gizli resim")]
        for s, u, q in bozuk:
            os.makedirs(klasor + "/okunamayan", exist_ok=True)
            ad = re.sub(r"[^\w.-]+", "_", f"{yer}_satir{s}_sutun{u}.png")
            cv2.imwrite(f"{klasor}/okunamayan/{ad}", cv2.copyMakeBorder(q[4], 30, 30, 30, 30, cv2.BORDER_CONSTANT, value=255))
        okunmayan += len(bozuk)
        if okunan or bozuk:
            print(f"{yer}: {len(okunan)} QR okundu" + (f", {len(bozuk)} okunamadı" if bozuk else ""), flush=True)

    if not kayit:
        print("\nHiç QR okunamadı." + (f" Okunamayanlar: {klasor}/okunamayan" if okunmayan else ""))
        print("Resmi yakınlaştırıp bak: gerçekten QR mı, köşe kareleri duruyor mu?")
        return
    with open(klasor + "/hepsi.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["yer", "satir", "sutun", "icerik"])
        w.writerows(kayit)
    with open(klasor + "/hepsi.txt", "w", encoding="utf-8") as f:
        f.writelines(k[3] + "\n" for k in kayit)

    adet = Counter(k[3] for k in kayit)
    print(f"\nToplam {len(kayit)} QR okundu, {len(adet)} farklı içerik. Liste: {klasor}/hepsi.csv")

    # Tek QR'da flag
    flagler = {}
    for yer, s, u, m in kayit:
        for nasil, f in flag_ara(m, desen):
            flagler.setdefault(f, f"{yer}, satır {s}, sütun {u}{nasil}")
    if flagler:
        print(f"\n*** FLAG OLABİLİR ({len(flagler)} tane):")
        sirali = list(flagler)
        if len(sirali) > 5:                         # çoğu sahtedir: diğerlerine benzemeyeni öne al
            puan = {k[3]: p for p, k in farklilar([("", 0, 0, f) for f in sirali])}
            sirali.sort(key=lambda f: -puan.get(f, 0))
            print("   Çoğu sahte olabilir. Diğerlerine benzemeyenler en üstte:")
        for f in sirali[:20]:
            print("  ", f, "  <-", flagler[f])
        if len(sirali) > 20:
            print(f"   ... hepsi: {klasor}/flagler.txt")
        with open(klasor + "/flagler.txt", "w", encoding="utf-8") as f:
            f.writelines(f"{a}\t{b}\n" for a, b in flagler.items())

    # Parçalar
    kisa = sorted(len(k[3]) for k in kayit)[len(kayit) // 2] <= 4
    for nasil, metin in birlestirmeler(kayit) if len(kayit) > 1 else []:
        bulunan = [(a, f) for a, f in flag_ara(metin, desen) if f not in flagler and len(f) < 200]
        if bulunan and (bicim or kisa or "numara" in nasil):
            print(f"\n*** PARÇALAR BİRLEŞTİ, {nasil}{bulunan[0][0]}:\n  ", bulunan[0][1])
        elif kisa and "soldan" in nasil:
            print(f"\nQR'ların içeriği çok kısa, {nasil} birleşik hali:\n  ", metin[:500])

    fark = [(p, k) for p, k in farklilar(kayit) if k[3] not in flagler]
    if fark and len(kayit) > 5:
        print(f"\nDiğerlerine benzemeyenler ({len(fark)} tane" + (", ilk 15" if len(fark) > 15 else "") + "):")
        for _, (yer, s, u, m) in sorted(fark, key=lambda t: -t[0])[:15]:
            print(f"   {yer}, satır {s}, sütun {u}:  {m[:120]}")
        for esik in sorted({p for p, _ in fark}, reverse=True):     # önce en farklılar
            ek = "".join(k[3] for p, k in fark if p >= esik)
            bulunan = [(a, f) for a, f in flag_ara(ek, desen) if f not in flagler and len(f) < 200]
            if bulunan and not flagler:
                print(f"\n*** PARÇALAR BİRLEŞTİ, yalnızca farklı olanları yan yana koyunca{bulunan[0][0]}:\n  ", bulunan[0][1])
                break
        else:
            ek = "".join(k[3] for p, k in fark if p == max(p for p, _ in fark))
            if 1 < len(fark) and len(ek) < 300:
                print("   En farklılar yan yana:", ek)
    if okunmayan:
        print(f"\n{okunmayan} QR okunamadı, büyütülmüş halleri: {klasor}/okunamayan  (telefonla okutmayı dene)")
    if not flagler:
        print(f"\nElle aramak için: grep -iE 'yarismaformati|flag|ctf' {klasor}/hepsi.txt")

if __name__ == "__main__":
    main()
