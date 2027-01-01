"""Program sorusunda flag çıkmadıysa: nerede kalındı, sıradaki adım ne?"""
import re

from flaglens.sonraki import SON, YOK, YOL, Durum, sec, toplayicidan


def adaylar(m, rapor):
    """ReverseLens bulgularından adaylar. ZararliLens ve CodingLens de kullanır"""
    b, c = m.r.b, []
    al = lambda bo: list(b.get(bo, {}))
    kabul = list(dict.fromkeys(g for _, g, _ in m.kabul))
    pwn = "\n".join(al("PWN KARNESİ"))
    tur = re.search(r"SORU TÜRÜ \(tahmin\): (.+)", pwn)
    if m.yapboz and not kabul:
        c.append(Durum(SON + 0.02, f"{len(m.yapboz)} programı yürüttüm, her biri kısa bir parça yazıyor: " + ", ".join(f"{a} → {y}" for a, y in m.yapboz[:12]), "Parçaların doğru sırasını bulamadım", "Parçaları sıraya diz: flag'in başı ({ işaretli parça) ilk, } ile biten sondadır", "Sırayı dosyaların tarihinden, adından veya simgesinden anlayabilirsin: `ls -lrt --time-style=full-iso`"))
    if m.apk:
        c.append(Durum(YOL, "Dosyanın bir Android uygulaması olduğunu buldum", "Android uygulamasını MobilLens inceler", f"Şunu çalıştır: `mobillens quick {m.apk[0] if isinstance(m.apk[0], str) else 'challenge.apk'}`"))
    if tur and "belirsiz" not in tur.group(1):
        r = re.search(r"REHBER: (.+?), (\S+)", pwn)
        c.append(Durum(YOL, f"Programın açığını buldum ({tur.group(1).rstrip('.')})" + (f", doğru parola: {kabul[0]}" if kabul else ""), "Program flag'i kendisi göstermiyor. Soruda 'nc adres port' varsa flag sunucudadır, araç sunucuya bağlanmaz", f"PWN KARNESİ bölümünü oku (kaç bayt, hangi adres): {rapor}", f"{r.group(1)} rehberinde {r.group(2)} numaralı bölümü uygula" if r else "", f"Soru yalnızca parolayı istiyorsa cevap: {kabul[0]}. Yarışmanın formatına kendin yaz" if kabul else "'nc' verilmediyse bu bir pwn sorusu değildir: Reverse.md, 6. bölüm (Ghidra)", uzun=False))
    elif "C kaynak kodu" in pwn:
        s = [x.strip() for x in al("PWN KARNESİ") if re.match(r"\s*\d+\. satır:", x)]
        c.append(Durum(YOL + 0.02, "C kodunda tehlikeli satırları buldum. " + " ".join(x + "." for x in s[:2]), "Kodda flag yok, flag sunucudaki programda. Araç sunucuya bağlanmaz", f"PWN KARNESİ bölümünü oku: {rapor}", "Derlenmiş program verildiyse onu da ReverseLens'e ver: kaç bayt gerektiğini söyler", "Pwn.md, 3. bölüm", uzun=False))
    elif kabul:
        c.append(Durum(SON, f"Programın kabul ettiği parolayı buldum: {kabul[0]}", "Program doğru parolada flag göstermiyor", "Soruda 'bulduğun parolayı flag{...} içine yaz' deniyorsa cevap bu parola. Yarışmanın formatına kendin yaz", "Denmiyorsa programı sanal makinede aç, bu parolayı yaz, ne gösterdiğine bak", f"Soru parola değil bir bilgi (kayıt defteri, mutex, adres) istiyorsa rapordan bul: {rapor}"))
    if m.gecit:
        d, n = m.gecit
        c.append(Durum(YOL + 0.15, "Programı yürüttüm, bir yerde 32 bitten 64 bit koda geçtiğini buldum (Heaven's Gate)", "Araç o kısmı yürütemiyor, Ghidra da yanlış gösteriyor", f"O kısmın kodunu 64 bit olarak göster: `objdump -D -b binary -m i386:x86-64 -M intel '{d}' --start-address={n} --stop-address={n + 160}`", "Çıkan kodda cmp satırlarını oku: parolanın harfleri onlarla karşılaştırılıyor, bazılarında önce toplama veya çıkarma var. 0x21 gibi sayılar harfin kodudur, CyberChef ile harfe çevir", uzun=False))
    c.append(sifre_durumu(m, al("PROGRAMIN YAPTIKLARI")))
    el = al("ELLE DEVAM ET")
    s = next((x for x in el if "yazdığını şifreleyip gösteriyor" in x), None)
    if s:
        c.append(Durum(YOL + 0.3, "Programın yazdığın metni şifreleyip gösterdiğini buldum", "Geri çözmem için sorudaki şifreli metin gerekli", "Soruda verilen şifreli metni mesaj.txt adıyla programın yanına kaydet, klasörü araca ver"))
    s = next((x for x in el if "Zararlı yazılım gibi" in x), None)
    if s:
        c.append(Durum(YOL + 0.4, "Program zararlı yazılım gibi davranıyor", "Bu tür sorularda flag çoğu zaman programın içinde yazmaz, C2 adresi gibi bir bilgi sorulur", "ZararliLens ile incele: `" + s.split(": ", 1)[-1] + "`"))
    f = any(v[:4] == b"\x7fELF" or v[:2] == b"MZ" for _, v in m.dosyalar if b"flag.txt" in v)
    if f and not any(y.replace("\\", "/").endswith("flag.txt") for y, _ in m.dosyalar):
        c.append(Durum(YOL + 0.55, "Programın flag'i flag.txt dosyasından okuduğunu buldum", "O dosya sunucuda, sana verilen dosyalar arasında yok. Araç sunucuya bağlanmaz", "Sanal makinede programın yanına deneme dosyası koy: `echo 'flag{deneme}' > flag.txt`", "Programı çalıştır, hangi girdide deneme flag'ini gösterdiğini bul. Koşulu Ghidra'da oku: Reverse.md, 6. bölüm", "Aynı girdiyi sunucuya gönder: `nc adres port`", uzun=False))
    if m.hamle:
        c.append(Durum(YOL + 0.44, f"Programın, hamleleri dosyadan okuyan bir oyun olduğunu buldum ({m.hamle})", "Doğru hamle dizisini bulamadım. Skoru Cheat Engine ile yükseltmek yetmeyebilir: program çoğu zaman belirli bir diziyi arar", f"PROGRAMIN KULLANIMI bölümünü oku (dosya biçimi, kaç hamle, hedef): {rapor}", "Programı sanal makinede aç, bu biçimde küçük bir deneme dosyası ver, ne yazdığına bak", "Oyunun kurallarını Ghidra'da bul (Reverse.md, 6. bölüm), kuralları Python'da yaz ve hamleleri bilgisayara denet", uzun=False))
    elif any("oyuna benziyor" in x for x in el):
        c.append(Durum(YOL + 0.45, "Programın bir oyun olduğunu buldum", "Skoru veya canı değiştirerek flag çıkaramadım", "Cheat Engine ile skor, can veya altın değerini bul ve yükselt: Reverse.md, 9. bölüm"))
    for y, v in m.incelenen_pe:
        if v[:2] == b"MZ" and len(v) > 400 and v[(k := int.from_bytes(v[60:64], "little")):k + 2] == b"PE" and v[k + 92] in (10, 11, 12):
            c.append(Durum(YOL + 0.5, f"{y.rsplit('/', 1)[-1]}: bu bir UEFI programı. Windows'ta değil, bilgisayar açılırken işletim sisteminden önce çalışır", "UEFI ekranı olmadan yürütemedim", "Sanal makinede aç: `sudo apt install qemu-system-x86 ovmf`", "Programı bir klasöre koy: `mkdir -p efi/EFI/BOOT && cp '" + y + "' efi/EFI/BOOT/BOOTX64.EFI`", "Başlat: `qemu-system-x86_64 -bios /usr/share/ovmf/OVMF.fd -drive format=raw,file=fat:rw:efi -net none`", "Ne istediğini gör, sonra kodunu Ghidra'da oku: Reverse.md, 6. bölüm"))
            break
    if m.sunucu_izi and not kabul:
        c.append(Durum(YOL + 0.5, f"Sorunun bir pwn sorusu olduğunu buldum: programın yanında {m.sunucu_izi} verilmiş. Bu dosya ancak sunucuya saldırırken işe yarar", "Flag programın içinde değil, sunucuda. Bu programda bilinen kolay açıklardan birini de göremedim: açık başka bir türde olabilir", f"PWN KARNESİ bölümünü oku (korumalar, tehlikeli fonksiyonlar): {rapor}" if pwn else f"Programın fonksiyonları ve karşılaştırmaları: {rapor}", "Programı çalıştır, her menüye çok uzun yazı, eksi sayı ve %p yaz. Nerede çöküyor veya garip sayı gösteriyorsa açık oradadır", "Pwn.md, 2. bölüm", uzun=False))
    k = al("KARŞILAŞTIRILAN DEĞERLER")
    y = next((x for x in k if "bulunamayanlar ?)" in x and x.count("?") > 1), None)
    if y:
        y = y.split("?): ", 1)[-1]
        c.append(Durum(SON + 0.2, f"Programın beklediği yazının çoğunu buldum: {y}", "? olan harfleri program denetlemiyor, ama flag onlara göre değişiyor", "Kelimelerden cümleyi tahmin et, ? yerlerini doldur", "Programı verilen dosyalarla aynı klasörde, sanal makinede çalıştır ve cümleyi yaz: flag'i program gösterecek", uzun=False))
    if k:
        c.append(Durum(YOL + 0.6, "Programın girdini neyle karşılaştırdığına baktım, gördüklerimi rapora yazdım", "Doğru girdiyi bütünüyle bulamadım", f"KARŞILAŞTIRILAN DEĞERLER bölümünü oku: {rapor}", "Karşılaştırmayı Ghidra'da bul (Reverse.md, 6. bölüm) veya kontrolü tersine çevir (7. bölüm)"))
    return [x for x in c if x is not None]


BETIK = '''#!/usr/bin/env python3
"""Anahtarın bir kısmını biliyorsan kalanını dener. Örnek: python3 anahtar_dene.py 'AB????'
? = harf veya rakam, # = rakam, @ = küçük harf. 4 tane ? yaklaşık 15 milyon denemedir (birkaç dakika), 5 tanesi saatler sürer.
Gerekir: sudo apt install -y python3-pycryptodome"""
import base64
import hashlib
import itertools
import string
import sys
from multiprocessing import Pool
try:
    from Crypto.Cipher import AES, DES, DES3
except ImportError:
    from Cryptodome.Cipher import AES, DES, DES3
VERI = base64.b64decode("{veri}")
IV = bytes.fromhex("{iv}")
ALG, KIP = {alg}, "{kip}"
ONEK = {onek}
KUME = {{"?": string.digits + string.ascii_letters, "#": string.digits, "@": string.ascii_lowercase}}


def anahtar(b):
    return {uret}


def coz(b, v):
    k = anahtar(b)
    if KIP == "ECB":
        return ALG.new(k, ALG.MODE_ECB).decrypt(v)
    if KIP == "CTR":
        return ALG.new(k, ALG.MODE_CTR, nonce=b"", initial_value=IV).decrypt(v)
    if KIP == "CFB8":
        return ALG.new(k, ALG.MODE_CFB, IV, segment_size=8).decrypt(v)
    if KIP == "CFB":
        return ALG.new(k, ALG.MODE_CFB, IV, segment_size=128).decrypt(v)
    return ALG.new(k, getattr(ALG, "MODE_" + KIP), IV).decrypt(v)


def dene(bas):
    n = VERI[:16]
    for x in itertools.product(*[KUME.get(c, c) for c in sys.argv[1][len(bas):]]):
        b = (bas + "".join(x)).encode()
        try:
            y = coz(b, n)
        except ValueError:
            return "anahtar boyu uymuyor"
        if any(y.lower().startswith(o) for o in ONEK) or not ONEK and all(32 <= c < 127 for c in y):
            return b.decode() + "   ->   " + coz(b, VERI).decode("latin-1")
    return None


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    m = sys.argv[1]
    k = next((i for i, c in enumerate(m) if c in KUME), len(m))
    isler = [m[:k] + "".join(x) + "" for x in itertools.product(*[KUME.get(c, c) for c in m[k:k + 2]])]
    with Pool() as p:
        for n, r in enumerate(p.imap_unordered(dene, isler), 1):
            print(f"\\r%{{n * 100 // len(isler)}}", end="", flush=True)
            if r:
                print("\\nBULUNDU:", r)
                p.terminate()
                break
        else:
            print("\\nBulunamadı. Kalıbı değiştirip yeniden dene.")
'''


def anahtar_betigi(m, olaylar):
    """Program, yazdığın anahtarla bir veriyi çözüyorsa: eksik harfleri deneyen hazır betik → (yöntem, betiğin yolu, anahtar boyu) veya None"""
    for x in olaylar:
        g = re.match(r"şifre çözme: (AES|DES|3DES)/(\w+), anahtar (\d+) bayt \(yazdığın (metin|metnin)([^)]*)\)(?:, IV \(hex\) ([0-9a-f]+))?, veri \(Base64\) (\S+)", x)
        if not g:
            continue
        alg, kip, n, _, nasil, iv, veri = g.groups()
        t = re.search(r"(\d+) kez", nasil)
        h = re.search(r"(MD5|SHA256|SHA1) özeti", nasil)
        uret = f"b * {t.group(1)}" if t else f"hashlib.{h.group(1).lower()}(b).digest()[:{n}]" if h else f'b.ljust({n}, b"\\0")'
        onek = tuple(a.lower().encode() + b"{" for a in m.b.parantezli) if m.b.verildi else ()
        y = m.t.yaz("anahtar_dene.py", BETIK.format(veri=veri, iv=iv or "", alg={"3DES": "DES3"}.get(alg, alg), kip=kip, onek=repr(onek), uret=uret))
        return f"{alg}/{kip}", y, int(n) // int(t.group(1)) if t else int(n) if not h and "0 ile" not in nasil else 0
    return None


def sifre_durumu(m, olaylar):
    r = anahtar_betigi(m, olaylar)
    if not r:
        return None
    return Durum(YOL + 0.03, f"Programın, yazdığın anahtarla gizli bir veriyi çözdüğünü buldum ({r[0]}" + (f", anahtar {r[2]} karakter)" if r[2] else ")"), "Doğru anahtarı bilmiyorum, bütün ihtimalleri denemek çok uzun sürer", "Soruda, ekranda ve kodda anahtarla ilgili ipucu ara: uzunluğu, ilk harfleri", f"Bir kısmını biliyorsan kalanını hazır betikle dene (bilinmeyen her harf için ?): `python3 {r[1]} '" + ("AB" + "?" * max(1, min(4, r[2] - 2)) if r[2] else "abc??") + "'`", "Anahtarın tamamını bulursan programa yaz")


def durum(m, klasor, dosya, tek, mod):
    c = toplayicidan(m.t) + adaylar(m, f"{klasor}/{dosya}")
    if not m.r.b and not m.apk:
        c.append(Durum(YOK, "Dosyadaki yazılara baktım", "İçinde inceleyebileceğim bir program bulamadım", f"Dosyanın türüne bak: `file '{m.dosyalar[0][0]}'`" if m.dosyalar else "", "Resim, ses, belge ise StegoLens; yazı ise FlagLens ile dene"))
    y = [x for x in m.r.b.get("ELLE DEVAM ET", {}) if re.search(r"dnSpy|jadx-gui", x)]
    c.append(Durum(YOK, "Programın yazılarına baktım, sanal ortamda yürüttüm ve parola aradım", "Flag veya kabul edilen bir parola çıkmadı", y[0] if y else "Programı Ghidra ile aç, main fonksiyonundan başla: Reverse.md, 6. bölüm", f"Programın yaptıkları ve fonksiyonları raporda: {klasor}/{dosya}"))
    return sec(c, m.t.eksik, f"reverselens deep {tek}" if mod == "quick" else "", m.b.verildi)
