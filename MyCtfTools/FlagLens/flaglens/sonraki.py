"""Flag bulunamadığında: ne yapıldı, neden kalındı, öğrencinin sıradaki adımı ne? (bütün Lens araçları ortak kullanır)"""
import os
import re
import textwrap

SON, YOL, YOK = 1, 2, 3
BASLIK = {SON: "SON ADIM SENDE", YOL: "YOL BULUNDU, BURADAN SONRASI SENDE", YOK: "ÇÖZEMEDİM, KESİN BİR İZ YOK"}
RESIM = re.compile(r"(?i)\.(?:png|jpe?g|gif|bmp|webp|tiff?)$")

# notlardaki engeller: (desen, ne yapıldı, neden kalındı)
ENGEL = [
    (r"ağ kaydı\. Bunu networklens", "Dosyanın bir ağ kaydı olduğunu buldum", "Ağ kaydını NetworkLens inceler"),
    (r"Android uygulaması\. Flag'i MobilLens", "Dosyanın bir Android uygulaması olduğunu buldum", "Android uygulamasını MobilLens inceler"),
    (r"BitLocker|LUKS", "Diskin bölümlerine baktım", "Bir bölüm parolayla şifreli"),
    (r"sertifikayla şifrelenmiş|parolayla şifrelenmiş", "İmajı açmayı denedim", "İmaj şifreli, parolası veya sertifikası bende yok"),
    (r"parolalı (?:arşiv|belge)|KeePass parola kasası", "İçinde parolalı bir dosya buldum, dosyalardaki kelimeleri parola olarak denedim", "Parola tutmadı"),
    (r"Wi-Fi el sıkışması", "Kaydın içinde Wi-Fi el sıkışması buldum", "Wi-Fi parolasını kırmak uzun sürer, onu ayrı araç yapar"),
    (r"TLS/HTTPS", "Ağ kaydındaki açık trafiği inceledim", "Trafiğin bir kısmı şifreli (HTTPS), anahtarı olmadan okunmaz"),
    (r"UPX ile paketlenmiş ama açılamadı|PyInstaller içindeki .* şifreli", "Programın paketlenmiş olduğunu buldum", "Paketi açamadım"),
    (r"JSFuck", "Kodun JSFuck ile yazıldığını buldum", "Bu kod tarayıcıda açılır"),
    (r"işlemcisi için derlenmiş|yalnızca ARM işlemci|sanal işlemcide yürütülmedi|\.NET yürütülemedi|\.NET bilgisi okunamadı|DEX yürütülemedi", "Programın yazılarına ve koduna baktım", "Programı sanal ortamda yürütemedim"),
    (r"sembol dosyasını bulamadı", "RAM imajındaki yazılara ve dosyalara baktım", "Bu işletim sisteminin sembol dosyası eksik, programlar ve komutlar okunamadı"),
    (r"Paint açık", "RAM imajını inceledim", "Paint açıkmış: çizim yalnızca gözle okunur"),
]


GIZLI = re.compile(r"QR kodu|[Bb]arkod|Mors sesini|Telsiz yazısı|[Mm]odem sesi|steghide|outguess|stegsnow|[Gg]örünmez")


class Durum:
    """sira: küçük olan öne geçer (1: son adım, 2: yol, 3: çözemedim; arada kesirli olabilir)"""
    def __init__(self, sira, yaptim, neden, *simdi, uzun=True):
        self.uzun = uzun                            # deep işe yarar mı?
        self.sira, self.yaptim, self.neden, self.simdi = sira, yaptim, neden, [s for s in simdi if s]

    @property
    def seviye(self):
        return min(YOK, max(SON, int(self.sira)))

    def baslik(self):
        return BASLIK[self.seviye]

    def satirlar(self):
        c = []
        for ad, s in (("Ne yaptım", self.yaptim), ("Neden kaldım", self.neden)):
            c += _sar(f"  {ad:<12}: ", s)
        for n, s in enumerate(self.simdi, 1):
            c += _sar(f"  {'Şimdi sen' if n == 1 else '':<12}{':' if n == 1 else ' '} {n}) ", s)
        return c


def _sar(on, s):
    """Uzun açıklamayı böl. Komutlar bölünmez: ters tırnak içindeki parça tek satırda kalır"""
    p = re.split(r"\s*`([^`]+)`\s*", s)
    c = textwrap.wrap(p[0], 100 - len(on), break_long_words=False, break_on_hyphens=False) or [""]
    for k in range(1, len(p), 2):
        c.append("  " + p[k])
        c += textwrap.wrap(p[k + 1], 100 - len(on), break_long_words=False, break_on_hyphens=False)
    return [(on if n == 0 else " " * len(on)) + x for n, x in enumerate(c)]


def duz(s):
    return s.replace("`", "")


def nottan(notlar):
    """'dosya: engel. Yapılacak iş' biçimindeki notlardan"""
    c = []
    for n in notlar:
        for k, (d, yaptim, neden) in enumerate(ENGEL):
            if re.search(d, n):
                c.append(Durum(YOL + 0.2 + k / 1000, yaptim, neden, n))
                break
    return c


def eksik_adim(eksik):
    return f"Bu bilgisayarda şu yardımcı araçlar kurulu değil: {', '.join(list(eksik)[:6])}. Aracın klasöründe bash kur.sh ile kur, sonra aynı komutu yeniden çalıştır" if eksik else ""


def sec(adaylar, eksik=(), deep="", bicim=True):
    """En iyi adayı seç, eksik araç, yazılmamış format ve deep adımını ekle"""
    a = [x for x in adaylar if x is not None]
    if not a:
        return None
    d = min(a, key=lambda x: x.sira)
    d.simdi = d.simdi[:4]
    if d.seviye != SON:
        e = eksik_adim(eksik)
        if e:
            d.simdi.insert(0 if d.seviye == YOK else len(d.simdi), e)
        if not bicim:                               # format bilinince çok daha fazla yöntem denenir
            d.simdi.insert(0 if d.seviye == YOK else len(d.simdi), "Yarışmanın flag formatını komutun sonuna yazıp yeniden çalıştır (stmctf gibi): format bilinince çok daha fazla yöntem denenir")
        if deep and d.uzun and not any(deep in s for s in d.simdi):
            d.simdi.append(f"Sonuç çıkmazsa daha uzun arat: `{deep}`")
    return d


def toplayicidan(t, notlar=True):
    """StegoLens ailesinin ortak bulgularından adaylar (t: Toplayici)"""
    c = []
    o = [b for b in t.flagler.values() if b.guven == "olasi"]
    gz = [x[1:] for x in sorted(t.gozle, key=lambda x: -x[0])]
    ocr = [b for b in o if b.kontrol]
    if ocr:
        y = gz[0][0] if gz else ocr[0].dosya
        c.append(Durum(SON + 0.1, "Resimde flag'e benzeyen bir yazı buldum", "Harfleri kesin okuyamadım, karıştırmış veya eksik okumuş olabilirim", f"Şu resmi aç, flag'i gözünle oku ve kendin yaz: `{y}`", f"Yazı net değilse aynı resmin diğer hallerine bak: {t.klasor}/gozle_bak/"))
    if t.parcalar:
        c.append(Durum(SON + 0.2, "Flag'in bir parçasını buldum", "Kalan parçası bu dosyada çıkmadı", "Aşağıdaki FLAG PARÇALARI bölümüne bak, eksik parçayı sorunun diğer dosyalarında ara", "Soruda birden çok dosya varsa hepsini tek klasöre koyup klasörü ver"))
    iyi = [x for x in t.gozle if x[0] >= 95 and "cikan_dosyalar" in str(x[1])]      # spektrogram gibi her dosyada çıkanlar sayılmaz
    if iyi:
        _, d, a = max(iyi, key=lambda x: x[0])
        c.append(Durum(SON + 0.3, f"Dosyanın içinden bir resim çıkardım ({a})", "Resimde okuyabildiğim bir flag yok. Yazı eğik, soluk veya şekil olabilir", f"Resmi aç ve gözünle bak: `{d}`", f"Diğer resimler: {t.klasor}/gozle_bak/ ve {t.klasor}/cikan_dosyalar/"))
    for yer, z, v, asil, _ in t.belgeler.values():      # QR, Mors gibi gizli yerden çıkan ama flag biçiminde olmayan yazı
        m = GIZLI.search(z[-1]) if z else None
        y = " ".join(v[:400].decode("utf-8", "replace").split()) if m else ""
        if len(y) >= 6 and y.isprintable() and "\ufffd" not in y and len(set(y)) >= 5 and not y.startswith(("http://", "https://")):
            c.append(Durum(YOL + 0.05, f"Gizli bir yazı buldum ({z[-1]}): {y[:160]}", "Bu yazı verdiğin flag biçiminde değil", "Yazıyı oku: cevabın kendisi, bir parola veya sıradaki ipucu olabilir. Flag formatını doğru yazdığını da kontrol et", f"Şifreli görünüyorsa sor: `flaglens identify '{y[:120]}'`" if "'" not in y else "Şifreli görünüyorsa flaglens identify ile sor"))
            break
    if notlar:
        c += nottan(t.notlar)
    for ad, d in t.bilgi:
        if ad.startswith("GİZLİ YERDEN ÇIKAN LİNK") and d:
            c.append(Durum(YOL + 0.1, "Gizlenmiş bir yerden link çıktı", "Araç internete bağlanmaz, sorunun devamı bu linkte olabilir", f"Linki tarayıcıda aç: {d[0].split('   <- ')[0]}"))
    if t.hashler:
        c.append(Durum(YOL + 0.8, "Dosyada parola özeti (hash) buldum", "Hash geri çözülmez, sözlükle kırılır", f"crackstation.net sayfasında dene: {list(t.hashler)[0]}", "Crypto.md, 5. bölüm (Hash)"))
    return c


def dosya_adi(y):
    return os.path.basename(str(y))
