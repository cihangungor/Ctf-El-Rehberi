#!/usr/bin/env python3
"""
VİDEODA GİZLENMİŞ KAREYİ BUL
Videonun (veya GIF'in) bütün karelerine bakar:
  - Bir an görünüp kaybolan resim, yazı veya QR'ı bulur, resim olarak kaydeder.
  - Bütün karelerdeki QR kodları okur.
  - Karelerdeki yazıları okur (OCR) ve flag'i arar.
  - Altyazı, video bilgisi, ikinci görüntü, dosyanın sonuna eklenmiş ZIP ve sesin
    spektrogramına da bakar.

Kullanım:  python3 01_video_tara.py challenge.mp4 stmctf
(stmctf yerine yarışmanın flag formatını yaz. Bilmiyorsan hiç yazma.)

Kurulum:   sudo apt install ffmpeg tesseract-ocr python3-opencv python3-pyzbar
Kali dışında: pip install opencv-python pyzbar
"""
import base64, codecs, json, os, re, shutil, subprocess, sys
from collections import deque
from concurrent.futures import ThreadPoolExecutor

try:
    import cv2
    import numpy as np
    from pyzbar import pyzbar
except ImportError as h:
    sys.exit(f"Eksik kütüphane: {h.name}\n"
             "Kali : sudo apt install ffmpeg tesseract-ocr python3-opencv python3-pyzbar\n"
             "Diğer: pip install opencv-python pyzbar")

EN_COK_SUPHELI = 60         # kaydedilecek en fazla şüpheli kare
OCR_VAR = shutil.which("tesseract") is not None
ISCI = max(2, os.cpu_count() or 2)

# ==================== FLAG ARAMA ====================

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

BULUNAN, BENZEYEN = {}, {}

def flag_ara(metin, nerede, desen):
    for ad, m in [("", metin)] + list(cozumler(metin)):
        for f in desen.findall(m):
            if f not in BULUNAN:
                BULUNAN[f] = nerede + (f" ({ad})" if ad else "")
                print("   *** FLAG OLABİLİR:", f, "  <-", BULUNAN[f], flush=True)

# ==================== VİDEO OKUMA ====================

def calistir(*komut):
    return subprocess.run(komut, capture_output=True, stdin=subprocess.DEVNULL)

def ilk_kare(dosya, akis):
    r = calistir("ffmpeg", "-v", "error", "-i", dosya, "-map", f"0:v:{akis}", "-frames:v", "1",
                 "-f", "image2pipe", "-c:v", "png", "-")
    return cv2.imdecode(np.frombuffer(r.stdout, np.uint8), cv2.IMREAD_COLOR) if r.stdout else None

def kareleri_oku(dosya, akis, boyut, secim=None):
    """Videonun karelerini hiç atlamadan, tam boyutta sırayla verir."""
    en, boy = boyut
    komut = ["ffmpeg", "-v", "error", "-i", dosya, "-map", f"0:v:{akis}"]
    if secim is not None:
        komut += ["-vf", "select='" + "+".join(f"eq(n,{n})" for n in secim) + "'"]
    # -fps_mode eski ffmpeg sürümlerinde yok, orada -vsync kullanılır
    yeni = b"fps_mode" in calistir("ffmpeg", "-hide_banner", "-h", "long").stdout
    komut += ["-fps_mode", "passthrough"] if yeni else ["-vsync", "0"]
    komut += ["-s", f"{en}x{boy}", "-f", "rawvideo", "-pix_fmt", "bgr24", "-"]
    p = subprocess.Popen(komut, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, bufsize=10 ** 7)
    adet = en * boy * 3
    while True:
        veri = p.stdout.read(adet)
        if len(veri) < adet:
            break
        yield np.frombuffer(veri, np.uint8).reshape(boy, en, 3)
    p.stdout.close()
    p.wait()

def qr_oku(resim, zorla=False):
    """Resimdeki QR metinleri. zorla: büyütülmüş, ters renkli ve tek renk kanallı hallerine de bakar."""
    gri = resim if resim.ndim == 2 else cv2.cvtColor(resim, cv2.COLOR_BGR2GRAY)
    haller = [gri]
    if zorla:
        haller += [255 - gri] + (list(cv2.split(resim)) if resim.ndim == 3 else [])
        haller += [cv2.resize(h, None, fx=3, fy=3, interpolation=cv2.INTER_CUBIC) for h in haller[:2] if h.size < 3_000_000]
        haller += [cv2.equalizeHist(gri)]
    for h in haller:
        s = [q.data.decode("utf-8", "replace") for q in pyzbar.decode(h, symbols=[pyzbar.ZBarSymbol.QRCODE]) if q.data]
        if s:
            return s
    return []

# ==================== AYKIRI KAREYİ BULMA ====================

def blok_fark(a, b):
    m, y, k = cv2.split(cv2.absdiff(a, b))              # mavi, yeşil, kırmızı farkının en büyüğü
    return cv2.max(cv2.max(m, y), k)

def bloklar(fark):
    """8x8'lik kutuların ortalaması."""
    y, x = fark.shape[0] // 8, fark.shape[1] // 8
    return cv2.resize(fark[:y * 8, :x * 8], (x, y), interpolation=cv2.INTER_AREA)

def blok_enfazla(fark):
    return float(bloklar(fark).max())

def olc(fark):
    """Üç ölçü: en çok değişen kutu (küçük yazı), değişimin %10'u ve yarısı (tam ekran görüntü)."""
    b = bloklar(fark)
    return float(b.max()), float(np.percentile(b, 90)), float(np.median(b))

def hizala(es, kare, es_gri, kare_gri):
    """Kamera kaydıysa es karesini kare'nin üstüne kaydırır. (kaydırılmış hali, geçerli alan)"""
    (dx, dy), guven = cv2.phaseCorrelate(es_gri, kare_gri)
    kat = kare.shape[1] / kare_gri.shape[1]
    dx, dy = dx * kat, dy * kat
    if guven < 0.05 or max(abs(dx), abs(dy)) < 0.15 or abs(dx) > kare.shape[1] * 0.3 or abs(dy) > kare.shape[0] * 0.3:
        return None
    m = np.float32([[1, 0, dx], [0, 1, dy]])
    boy = (kare.shape[1], kare.shape[0])
    return cv2.warpAffine(es, m, boy, borderMode=cv2.BORDER_REPLICATE), (dx, dy)

def en_az_fark(kare, es, kare_gri, es_gri):
    """İki karenin farkı; kamera kayması düzeltilince azalıyorsa düzeltilmiş hali."""
    duz = blok_fark(kare, es)
    if duz.mean() < 0.3:
        return duz
    h = hizala(es, kare, es_gri, kare_gri)
    if h is None:
        return duz
    kaymis, (dx, dy) = h
    f = blok_fark(kare, kaymis)
    px, py = int(abs(dx)) + 2, int(abs(dy)) + 2         # kenarda karşılığı olmayan şerit
    if dx > 0: f[:, :px] = 0
    else: f[:, -px:] = 0
    if dy > 0: f[:py] = 0
    else: f[-py:] = 0
    return f if f.mean() < duz.mean() * 0.9 else duz

def yerel_orta(dizi, yuzde=50, yaricap=45):
    d = np.asarray(dizi, float)
    return np.array([np.percentile(d[max(0, i - yaricap):i + yaricap + 1], yuzde) for i in range(len(d))])

def incele(dosya, akis, boyut, fps):
    """Her kareyi k kare öncesi ve k kare sonrasıyla karşılaştırır.
    İkisinden de farklıysa o şey bir an görünüp kaybolmuştur."""
    adimlar = [1, 2, 4, 8, 16] + ([32] if fps > 40 else [])
    en_uzak = adimlar[-1]
    kat = min(1.0, 640 / max(boyut))
    kucuk_boy = (max(16, round(boyut[0] * kat)), max(16, round(boyut[1] * kat)))
    tampon, puanlar, degisim, qrlar, bekleyen = deque(), {k: [] for k in adimlar}, [], {}, deque()
    n = 0

    def degerlendir(i, ilk, son):
        """i. kareyi puanlar. Tamponda ilk..son arası kareler var."""
        f, g = tampon[i - ilk]
        for k in adimlar:
            farklar = []
            for j in (i - k, i + k):
                if max(ilk, 0) <= j <= son:
                    farklar.append(en_az_fark(f, tampon[j - ilk][0], g, tampon[j - ilk][1]))
            if not farklar:
                puanlar[k].append((0.0, 0.0, 0.0))
            elif len(farklar) == 1:                         # videonun başı ve sonu: tek yan var, daha temkinli ol
                puanlar[k].append(tuple(p if p > 25 else 0.0 for p in olc(farklar[0])))
            else:
                puanlar[k].append(olc(cv2.min(farklar[0], farklar[1])))

    with ThreadPoolExecutor(ISCI) as havuz:
        onceki, sirada = None, 0
        for kare in kareleri_oku(dosya, akis, boyut):
            kucuk = cv2.resize(kare, kucuk_boy, interpolation=cv2.INTER_AREA)
            fark = 255.0 if onceki is None else blok_enfazla(blok_fark(kucuk, onceki))
            degisim.append(fark)
            if fark > 0.5:                                  # aynı kareyi tekrar okutma
                bekleyen.append((n, havuz.submit(qr_oku, kare)))
            else:
                bekleyen.append((n, None))
            while bekleyen and (len(bekleyen) > ISCI * 4):
                i, is_ = bekleyen.popleft()
                qrlar[i] = is_.result() if is_ else qrlar.get(i - 1, [])
            onceki = kucuk
            gri = cv2.cvtColor(cv2.resize(kucuk, (kucuk_boy[0] // 2, kucuk_boy[1] // 2), interpolation=cv2.INTER_AREA), cv2.COLOR_BGR2GRAY)
            tampon.append((kucuk, np.float32(gri)))
            n += 1
            if n - 1 - sirada >= en_uzak:
                degerlendir(sirada, n - len(tampon), n - 1)
                sirada += 1
            if len(tampon) > 2 * en_uzak + 1:
                tampon.popleft()
            if n % 500 == 0:
                print(f"   {n} kare bakıldı...", flush=True)
        while sirada < n:
            degerlendir(sirada, n - len(tampon), n - 1)
            sirada += 1
        while bekleyen:
            i, is_ = bekleyen.popleft()
            qrlar[i] = is_.result() if is_ else qrlar.get(i - 1, [])
    return n, puanlar, degisim, qrlar

def supheliler(n, puanlar, degisim):
    """[(kare, karşılaştırılacak kare, puan, kaç kare sürdü)]"""
    guc, adim = np.zeros(n), np.ones(n, int)
    for k, uclu in puanlar.items():
        for p in np.array(uclu).T:
            orta = yerel_orta(p)
            yayilim = yerel_orta(p, 90) - orta              # normal karelerde ne kadar oynuyor?
            z = (p - orta) / (0.8 * yayilim + 0.25 * orta + 0.7)
            z[p < 2] = 0
            daha = z > guc * 1.3                            # yakın kareyle karşılaştırmayı tercih et
            guc[daha], adim[daha] = z[daha], k
    aday = [i for i in range(n) if guc[i] > 3.0]
    gruplar = []
    for i in aday:                                          # art arda gelen aynı görüntü tek sayılır
        if gruplar and gruplar[-1][-1] == i - 1 and degisim[i] < 12:
            gruplar[-1].append(i)
        else:
            gruplar.append([i])
    sonuc = []
    for g in gruplar:
        i = max(g, key=lambda j: guc[j])
        es = i - adim[i] if i - adim[i] >= 0 else min(n - 1, i + adim[i])
        sonuc.append((i, int(es), float(guc[i]), len(g)))
    sonuc.sort(key=lambda s: -s[2])
    return sorted(sonuc[:EN_COK_SUPHELI]), len(sonuc)

def genel_kareler(n, degisim, fps):
    """Daha uzun süre görünen yazılar için: saniyede bir kare ve her sahne değişiminden bir kare."""
    aralik = max(1, round(fps), n // 90)
    secilen = set(range(aralik // 2, n, aralik)) | {n - 1, 0}
    d = np.array(degisim)
    kesme = np.where((d > 12) & (d > 4 * (yerel_orta(d) + 0.5)))[0]
    secilen |= {min(n - 1, int(i) + 2) for i in kesme[:60]}
    return sorted(secilen)

# ==================== YAZI OKUMA (OCR) ====================

def ocr(resim):
    if not OCR_VAR:
        return ""
    if resim.mean() < 110:                                  # OCR koyu yazı, açık zemini daha iyi okur
        resim = 255 - resim
    if resim.shape[0] < 900:
        kat = min(3, max(2, round(1080 / resim.shape[0])))
        resim = cv2.resize(resim, None, fx=kat, fy=kat, interpolation=cv2.INTER_CUBIC)
    veri = cv2.imencode(".png", resim)[1].tobytes()
    r = subprocess.run(["tesseract", "-", "-", "--psm", "11", "-l", "eng", "tsv"], input=veri, capture_output=True,
                       env=dict(os.environ, OMP_THREAD_LIMIT="1"))
    satirlar = {}
    for s in r.stdout.decode("utf-8", "replace").splitlines()[1:]:
        h = s.split("\t")
        if len(h) == 12 and h[11].strip():
            satirlar.setdefault(tuple(h[2:5]), []).append((float(h[10]), h[11].strip()))
    # emin olunmayan satırları at, ama flag'e benzeyen işaret varsa tut
    return "\n".join(" ".join(k for _, k in kel) for kel in satirlar.values()
                     if max(g for g, _ in kel) > 50 or re.search(r"\w{3,}[{(\[]+\w|^\W?\w[)}\]]*$", " ".join(k for _, k in kel)))

FLAG_ADI = r"\w*(?:flag|ctf)\w*"                    # main() içinde yarışmanın formatıyla değişir

def ocr_duzelt(m):
    """OCR { yerine ( veya ({ okuyabilir. Flag adından sonrakileri düzeltir."""
    return re.sub(rf"({FLAG_ADI})\s?[({{\[]+([^\s(){{}}\[\]]{{2,}})[)}}\]]+", r"\1{\2}", m, flags=re.I)

def fark_resmi(kare, es):
    """İki kare arasındaki farkı belirginleştirir: yalnızca gizlenen şey kalır."""
    kucult = lambda k: np.float32(cv2.cvtColor(cv2.resize(k, (320, max(16, round(320 * k.shape[0] / k.shape[1])))), cv2.COLOR_BGR2GRAY))
    f = cv2.GaussianBlur(en_az_fark(kare, es, kucult(kare), kucult(es)), (3, 3), 0)
    ust = max(4.0, float(np.percentile(f, 99.8)))
    return 255 - np.clip(f * (255.0 / ust), 0, 255).astype(np.uint8)

def tablo(resimler, yol, sutun=5):
    """Kareleri tek resimde, kare numarasıyla yan yana dizer."""
    if not resimler:
        return
    hucreler = []
    for ad, r in resimler:
        if r.ndim == 2:
            r = cv2.cvtColor(r, cv2.COLOR_GRAY2BGR)
        kat = min(360 / r.shape[1], 270 / r.shape[0])
        r = cv2.resize(r, (max(1, int(r.shape[1] * kat)), max(1, int(r.shape[0] * kat))), interpolation=cv2.INTER_AREA)
        h = np.full((300, 370, 3), 255, np.uint8)
        h[25:25 + r.shape[0], 5:5 + r.shape[1]] = r
        cv2.putText(h, ad, (6, 18), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (0, 0, 200), 1, cv2.LINE_AA)
        hucreler.append(h)
    while len(hucreler) % sutun and len(hucreler) > sutun:
        hucreler.append(np.full((300, 370, 3), 255, np.uint8))
    s = min(sutun, len(hucreler))
    cv2.imwrite(yol, np.vstack([np.hstack(hucreler[i:i + s]) for i in range(0, len(hucreler), s)]))

# ==================== KARELER DIŞINDAKİ YERLER ====================

def dosyaya_bak(dosya, bilgi, klasor, desen):
    """Video bilgisi, altyazı, ek dosya, dosyanın sonundaki fazlalık ve ses."""
    olagan = {"major_brand", "minor_version", "compatible_brands", "encoder", "handler_name", "vendor_id", "language",
              "creation_time", "duration"}
    for yer in [bilgi.get("format", {})] + bilgi.get("streams", []) + bilgi.get("chapters", []):
        for ad, deger in yer.get("tags", {}).items():
            if ad.lower() not in olagan and not ad.startswith(("NUMBER_OF", "BPS", "_STATISTICS", "DURATION")):
                print(f"   Bilgi alanı {ad}: {str(deger)[:200]}")
            flag_ara(str(deger), f"video bilgisi ({ad})", desen)

    turler = [a.get("codec_type") for a in bilgi.get("streams", [])]
    for i in range(turler.count("subtitle")):
        hedef = f"{klasor}/altyazi_{i + 1}.srt"
        calistir("ffmpeg", "-v", "error", "-i", dosya, "-map", f"0:s:{i}", hedef)
        if os.path.exists(hedef):
            print("   Altyazı var:", hedef)
            metin = open(hedef, encoding="utf-8", errors="replace").read()
            flag_ara(metin, "altyazı", desen)
            sade = [s for s in metin.splitlines() if s.strip() and "-->" not in s and not s.strip().isdigit()]
            for s in sade:
                flag_ara(s, "altyazı", desen)
            flag_ara("".join(sade), "altyazı satırları birleşince", desen)
    for i in range(turler.count("attachment")):
        hedef = f"{klasor}/ek_dosya_{i + 1}"
        calistir("ffmpeg", "-v", "error", f"-dump_attachment:t:{i}", hedef, "-i", dosya)
        if os.path.exists(hedef):
            print("   Videonun içinde ek dosya var:", hedef, "(file komutuyla türüne bak)")

    veri = open(dosya, "rb").read()
    flag_ara(" ".join(m.decode() for m in re.findall(rb"[\x20-\x7e]{6,}", veri)
                      if desen.search(m.decode())), "dosyanın içindeki yazı", desen)
    if veri[4:8] == b"ftyp":                                # mp4: kutuları atla, sonda ne kalıyor?
        yer = 0
        while yer + 8 <= len(veri):
            boy = int.from_bytes(veri[yer:yer + 4], "big")
            if boy == 1:
                boy = int.from_bytes(veri[yer + 8:yer + 16], "big")
            if not re.fullmatch(rb"[A-Za-z0-9 \xa9_-]{4}", veri[yer + 4:yer + 8]) or boy < 8 or yer + boy > len(veri):
                break
            yer += boy
        if yer < len(veri):
            with open(f"{klasor}/sona_eklenen", "wb") as f:
                f.write(veri[yer:])
            print(f"   Videonun sonuna {len(veri) - yer} bayt eklenmiş: {klasor}/sona_eklenen (file komutuyla türüne bak)")
    elif b"PK\x05\x06" in veri[-70000:]:
        print("   Dosyanın sonunda ZIP var. Aç: 7z x", dosya)

    if "audio" in turler:
        hedef = f"{klasor}/ses_spektrogram.png"
        calistir("ffmpeg", "-v", "error", "-i", dosya, "-filter_complex", "[0:a:0]showspectrumpic=s=1600x700", "-frames:v", "1", hedef)
        if os.path.exists(hedef):
            print("   Sesin spektrogramı:", hedef, "(içinde yazı var mı, gözle bak)")

# ==================== ANA BÖLÜM ====================

def akisi_tara(dosya, akis, fps, klasor, onek, desen, gevsek):
    ilk = ilk_kare(dosya, akis)
    if ilk is None:
        print("   Görüntü açılamadı.")
        return
    boyut = (ilk.shape[1], ilk.shape[0])
    n, puanlar, degisim, qrlar = incele(dosya, akis, boyut, fps)
    if not n:
        print("   Kare okunamadı.")
        return
    print(f"   {n} kareye bakıldı ({boyut[0]}x{boyut[1]}).")
    sn = lambda i: f"{i / fps:.2f}sn"

    supheli, toplam = supheliler(n, puanlar, degisim)
    genel = genel_kareler(n, degisim, fps)
    gerekli = sorted({i for s in supheli for i in s[:2]} | set(genel))
    kareler = dict(zip(gerekli, (k.copy() for k in kareleri_oku(dosya, akis, boyut, gerekli))))
    supheli = [s for s in supheli if s[0] in kareler and s[1] in kareler]
    genel = [i for i in genel if i in kareler]

    # --- Şüpheli kareler ---
    farklar = {}
    if supheli:
        os.makedirs(f"{klasor}/{onek}supheli", exist_ok=True)
        for i, es, puan, sure in supheli:
            farklar[i] = fark_resmi(kareler[i], kareler[es])
            cv2.imwrite(f"{klasor}/{onek}supheli/kare_{i + 1:06d}.png", kareler[i])
            cv2.imwrite(f"{klasor}/{onek}supheli/kare_{i + 1:06d}_fark.png", farklar[i])
            if not qrlar.get(i):                            # zor okunan veya soluk QR için ısrar et
                qrlar[i] = qr_oku(kareler[i], True) or qr_oku(farklar[i], True)
        tablo([(f"kare {i + 1}  {sn(i)}", kareler[i]) for i, *_ in supheli], f"{klasor}/{onek}supheli_kareler.png")
        tablo([(f"kare {i + 1}  {sn(i)}", farklar[i]) for i, *_ in supheli], f"{klasor}/{onek}supheli_farklar.png")
        print(f"\n   Bir an görünüp kaybolan {toplam} görüntü" + (f", en belirgin {len(supheli)} tanesi" if toplam > len(supheli) else "") + ":")
        for i, es, puan, sure in sorted(supheli, key=lambda s: -s[2])[:12]:
            print(f"      kare {i + 1} ({sn(i)}), {sure} kare sürüyor")
        print(f"      Hepsi tek resimde: {klasor}/{onek}supheli_kareler.png  <- ÖNCE BUNU AÇ")
        print(f"      Yalnızca farklar : {klasor}/{onek}supheli_farklar.png")
    else:
        print("\n   Bir an görünüp kaybolan görüntü bulunamadı.")
    tablo([(f"kare {i + 1}  {sn(i)}", kareler[i]) for i in genel], f"{klasor}/{onek}genel_bakis.png", 8)

    # --- QR ---
    ilk_yer, adet, sirali = {}, {}, []
    for i in range(n):
        for m in qrlar.get(i, []):
            ilk_yer.setdefault(m, i)
            adet[m] = adet.get(m, 0) + 1
        if qrlar.get(i) and qrlar[i] != qrlar.get(i - 1):
            sirali.append(qrlar[i])
    if ilk_yer:
        print(f"\n   QR kod bulundu, {len(ilk_yer)} farklı içerik:")
        for m in sorted(ilk_yer, key=lambda m: adet[m])[:20]:
            print(f"      kare {ilk_yer[m] + 1} ({sn(ilk_yer[m])}): {m[:150]}")
        for m, i in ilk_yer.items():
            flag_ara(m, f"kare {i + 1} QR kodu", desen)
        birlesik = "".join(m for grup in sirali for m in grup)
        flag_ara(birlesik, "QR'lar sırayla birleşince", desen)
        flag_ara("".join(ilk_yer), "QR'lar sırayla birleşince", desen)
        if 1 < len(sirali) and len(birlesik) < 400:
            print("      Sırayla birleşik hali:", birlesik)
        with open(f"{klasor}/{onek}qr.txt", "w", encoding="utf-8") as f:
            f.writelines(f"kare {ilk_yer[m] + 1}\t{m}\n" for m in ilk_yer)

    # --- Yazı ---
    if not OCR_VAR:
        print("\n   Yazılar okunmadı. Okunsun istersen: sudo apt install tesseract-ocr")
        return
    print("\n   Karelerdeki yazılar okunuyor...", flush=True)
    isler = [(i, "", kareler[i]) for i, *_ in supheli] + [(i, " farkı", farklar[i]) for i, *_ in supheli]
    isler += [(i, "", kareler[i]) for i in genel if i not in farklar]
    supheli_yazi, kayit = {}, []
    with ThreadPoolExecutor(ISCI) as havuz:
        for (i, tur, _), metin in zip(isler, havuz.map(lambda t: ocr(t[2]), isler)):
            if not metin:
                continue
            kayit.append((i, tur, metin))
            satirlar = [ocr_duzelt(s) for s in metin.splitlines()]
            for s in satirlar + ["".join("".join(satirlar).split())]:
                flag_ara(s, f"kare {i + 1}{tur}, resimden okundu, harfleri gözle kontrol et", desen)
                for f in gevsek.findall(s):                  # OCR süslü parantezi yanlış okumuş olabilir
                    if not desen.search(s) and f not in BENZEYEN:
                        BENZEYEN[f] = i
                        print(f"   *** FLAG'E BENZİYOR: {f}   <- kare {i + 1}{tur}, resme gözle bak", flush=True)
            if i in farklar and (i not in supheli_yazi or len(metin.splitlines()) < len(supheli_yazi[i].splitlines())):
                supheli_yazi[i] = metin
    with open(f"{klasor}/{onek}yazilar.txt", "w", encoding="utf-8") as f:
        f.writelines(f"--- kare {i + 1}{tur}\n{m}\n" for i, tur, m in sorted(kayit, key=lambda k: k[0]))
    # fotoğraf parçalarından okunan anlamsız işaretleri ele
    supheli_yazi = {i: m for i, m in supheli_yazi.items() if len(m.splitlines()) <= 4 and re.search(r"[A-Za-z0-9{}]", m)}
    if supheli_yazi:
        print("   Şüpheli karelerde okunan yazılar (sırayla):")
        for i in sorted(supheli_yazi)[:20]:
            print(f"      kare {i + 1}: {' | '.join(supheli_yazi[i].splitlines())[:120]}")
        for parcalar in ([m for _, m in sorted(supheli_yazi.items())],
                         [m for _, m in sorted(supheli_yazi.items()) if len(m.split()) == 1 and re.search(r"\w", m)]):
            flag_ara(ocr_duzelt("".join("".join(m.split()) for m in parcalar)), "karelerdeki yazılar birleşince, gözle kontrol et", desen)

def main():
    global FLAG_ADI
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        sys.exit("Kullanım: python3 01_video_tara.py challenge.mp4 stmctf")
    for arac in ("ffmpeg", "ffprobe"):
        if not shutil.which(arac):
            sys.exit("Önce kur: sudo apt install ffmpeg")
    dosya = os.path.abspath(sys.argv[1])
    bicim = sys.argv[2].rstrip("{} ") if len(sys.argv) > 2 else ""
    if bicim:
        FLAG_ADI = re.escape(bicim)
        desen = re.compile(re.escape(bicim) + r"\s*\{[^{}\n]{1,300}\}", re.I)
        gevsek = re.compile(re.escape(bicim) + r"\S{4,80}", re.I)
    else:
        desen = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,19}\{[^{}\s]{3,300}\}")
        gevsek = re.compile(r"(?:flag|ctf)[\[({]\S{3,80}", re.I)

    r = calistir("ffprobe", "-v", "error", "-show_format", "-show_streams", "-show_chapters", "-of", "json", dosya)
    bilgi = json.loads(r.stdout or b"{}")
    gorseller = [a for a in bilgi.get("streams", []) if a.get("codec_type") == "video"]
    if not gorseller:
        sys.exit("Videoda görüntü bulunamadı. Tür: file " + sys.argv[1])

    klasor, k = "video_sonuc", 1
    while os.path.exists(klasor):
        k += 1
        klasor = f"video_sonuc_{k}"
    os.makedirs(klasor)

    print("1) Dosyanın kendisine bakılıyor")
    dosyaya_bak(dosya, bilgi, klasor, desen)
    for i, a in enumerate(gorseller):
        try:
            pay, payda = map(float, a.get("avg_frame_rate", "25/1").split("/"))
            fps = pay / payda
        except (ValueError, ZeroDivisionError):
            fps = 0
        fps = fps if 0.1 < fps < 1000 else 25.0
        ek = f" ({i + 1}. görüntü, videoda gizlenmiş olabilir)" if i else ""
        print(f"\n{i + 2}) Karelere bakılıyor{ek}. Uzun videoda birkaç dakika sürebilir.", flush=True)
        akisi_tara(dosya, i, fps, klasor, f"goruntu{i + 1}_" if i else "", desen, gevsek)

    print("\n" + "=" * 50)
    if BULUNAN:
        for f, yer in BULUNAN.items():
            print("FLAG:", f, "  <-", yer)
    else:
        for f, i in BENZEYEN.items():
            print(f"FLAG'E BENZİYOR: {f}   <- kare {i + 1}, harfleri gözle kontrol et")
        print("Flag tam okunamadı. Şimdi gözle bak:" if BENZEYEN else "Flag yazı olarak bulunamadı. Şimdi gözle bak:")
        print(f"  1. {klasor}/supheli_kareler.png ve supheli_farklar.png")
        print(f"  2. {klasor}/genel_bakis.png")
        print(f"  3. {klasor}/yazilar.txt ve ses_spektrogram.png")
    print("Bütün sonuçlar:", klasor)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nDurduruldu.")
