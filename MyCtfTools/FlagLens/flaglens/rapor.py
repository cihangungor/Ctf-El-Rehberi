"""Ekran çıktısı ve rapor dosyası."""
import io
import os
import re
import sys
import time
import zipfile

from . import depo, egri, parola, sonraki
from .bicim import sahte
from .konum import parca_satiri

RENK = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
CHEF = [("Base64", "From Base64"), ("Base32hex", None), ("Base32", "From Base32"), ("Base58", "From Base58"), ("Base62", "From Base62"), ("Base45", "From Base45"),
        ("ASCII85", "From Base85"), ("Base85", "From Base85"), ("Z85", "From Base85 (Z85)"), ("Hex", "From Hex"), ("ROT13", "ROT13"), ("Sezar (", "ROT13 (Amount: {n})"), ("Atbash", "Atbash Cipher"),
        ("Affine", "Affine Cipher Decode"), ("ROT47", "ROT47"), ("URL", "URL Decode"), ("HTML Entity", "From HTML Entity"), ("Ters çevir", "Reverse"), ("Baştan sona ters", "Reverse"),
        ("Baytları ters", "Reverse"), ("Gzip", "Gunzip"), ("Zlib", "Zlib Inflate"), ("Bzip2", "Bzip2 Decompress"), ("XZ", None), ("Raw Inflate", "Raw Inflate"), ("Vigenere (ters", None),
        ("Vigenere", "Vigenère Decode"), ("XOR (", "XOR"), ("Rail Fence", "Rail Fence Cipher Decode"), ("Mors", "From Morse Code"), ("Bacon", "Bacon Cipher Decode"), ("Ondalık (ASCII", "From Decimal"),
        ("Sekizlik", "From Octal"), ("İkilik", "From Binary"), ("Quoted", "From Quoted Printable"), ("A1Z26", "A1Z26 Cipher Decode"), ("Braille", "From Braille"), ("Unicode / ka", "Unescape Unicode Characters"),
        ("Hex dökümünü", "From Hexdump"), ("RC4", "RC4"), ("Büyük/küçük harf yer", "Swap case"), ("UTF-16", "Decode text (UTF-16LE)")]


def boya(kod, yazi):
    return f"\033[{kod}m{yazi}\033[0m" if RENK else yazi


def satir_yaz(s):
    if isinstance(s, tuple):
        return f"{s[0]}. satır" if s[0] == s[1] else f"{s[0]}-{s[1]}. satırlar"
    return f"{s}. satır" if isinstance(s, int) else str(s)


def yer(b):
    ad = b.yer_adi or b.dosya
    return ad if b.satir is None else f"{ad}, {satir_yaz(b.satir)}"


def _yazi(v, n):
    g = v.decode("utf-8", "replace").replace("\n", "⏎").replace("\r", "")
    g = "".join(h if h.isprintable() else "·" for h in g).strip()
    return g[:n] + ("..." if len(g) > n else "")


def parcalar(b):
    """Flag birden çok yerden toplandıysa her parçanın yeri. Aynı satırdakiler tek yazılır."""
    c = []
    for d, s, p in b.parcalar:
        if c and c[-1][:2] == [d, s]:
            c[-1][2] += p
        else:
            c.append([d, s, p])
    return c


def islem(zincir):
    if not zincir:
        return "açık yazılmış, işlem gerekmedi"
    # art arda aynı adımları topla: Base64 → Base64 → Base64 = Base64 (3 kez)
    c = []
    for z in zincir:
        if c and c[-1][0] == z:
            c[-1][1] += 1
        else:
            c.append([z, 1])
    return "  →  ".join(a + (f" ({n} kez)" if n > 1 else "") for a, n in c)


def chef(zincir):
    """Aynısını CyberChef'te yapmak için adımlar; bilinmeyen adım varsa boş."""
    c = []
    for z in zincir:
        for a, op in CHEF:
            if z.startswith(a):
                if op is None:
                    return ""
                m = re.search(r"ROT(\d+)\b", z)
                c.append(op.format(n=m.group(1) if m else "?"))
                break
        else:
            return ""
    return " → ".join(c)


def satirlar(b, girinti="   ", hepsi=False):
    c = [f"{girinti}Nerede   : {yer(b)}"]
    baska = sorted((x for x in b.yerler if isinstance(x[1], int) and x != (b.dosya, b.satir) and (b.satir != (x[1], x[1]) or x[0] != b.dosya)), key=lambda x: (x[0], x[1]))
    if baska:
        n = 20 if hepsi else 2
        c.append(f"{girinti}Ayrıca   : " + "; ".join(f"{d}, {s}. satır" for d, s in baska[:n]) + (f" ve {len(baska) - n} yerde daha" if len(baska) > n else ""))
    p = parcalar(b)
    if len(p) > 1:
        n = 200 if hepsi else 8
        for k, (d, s, x) in enumerate(p[:n], 1):
            c.append(f"{girinti}  parça {k}: {_yazi(x, 60)}   <- {d + ', ' if not b.yer_adi or b.satir is None else ''}{satir_yaz(s) if s is not None else 'satırı bilinmiyor'}")
        if len(p) > n:
            c.append(f"{girinti}  ... {len(p) - n} parça daha, hepsi raporda")
    c.append(f"{girinti}Zincir   : {islem(b.zincir)}")
    g = b.sifreli or b.girdi
    if b.zincir and g and _yazi(g, 90) != b.flag:
        c.append(f"{girinti}Şifreli  : {_yazi(g, 90)}")
    k = chef(b.zincir) if b.zincir else ""
    if k:
        c.append(f"{girinti}CyberChef: {k}")
    return c


def canli(b):
    print(boya("1;32", f"\n[+] FLAG: {b.flag}"))
    for s in satirlar(b, "    "):
        print(s)
    sys.stdout.flush()


def grupla(m):
    k = [b for b in m.flagler.values() if b.guven == "kesin"]
    cozulmus = {(b.dosya, b.girdi) for b in k if b.girdi}
    o = [b for b in m.flagler.values() if b.guven == "olasi" and not (b.zincir and (b.dosya, b.girdi) in cozulmus)]
    s = lambda b: (len(b.zincir), b.dosya, str(b.satir))
    return sorted(k, key=s), sorted(o, key=lambda b: (bool(b.zincir) is False, len(b.zincir)))


ARACLAR = [     # (araç, ne, uzantılar, dosyanın başı)
    ("MobilLens", "Android uygulaması", r"\.(?:apk|aab|xapk|apks)$", rb"(?!)"),
    ("ForensicsLens", "disk veya bellek imajı", r"\.(?:e01|ad1|dd|vmdk|qcow2|vdi|vhdx?|ova|vmem|lime|evtx|img)$", rb"EVF\t|KDMV|QFI\xfb|ElfFile|LiME|EMiL|regf"),
    ("NetworkLens", "ağ kaydı", r"\.(?:pcap|pcapng|cap)$", rb"\xd4\xc3\xb2\xa1|\xa1\xb2\xc3\xd4|\n\r\r\n"),
    ("StegoLens", "sinyal veya teletekst kaydı", r"\.(?:sr|vcd|sal|t42)$", rb"<SALEAE>"),
    ("ReverseLens", "derlenmiş program", r"\.(?:exe|dll|elf|pyc|class|jar|efi)$", rb"\x7fELF|MZ[\s\S]{58}|\xcf\xfa\xed\xfe"),
    ("StegoLens", "resim, ses veya video", r"\.(?:png|jpe?g|gif|bmp|webp|tiff?|wav|mp3|flac|ogg|mp4|mkv|avi|mov|webm)$", rb"\x89PNG|\xff\xd8\xff|GIF8|RIFF|ID3|fLaC|OggS"),
]


def uygun_arac(m):
    """Yazı olmayan dosya verilmişse: (araç, ne, hangi dosya)"""
    d = []
    for a, v in list(m.veriler.items())[:300]:
        d.append((str(a), v[:64]))
        if v[:4] == b"PK\x03\x04":
            try:
                d += [(x, b"") for x in zipfile.ZipFile(io.BytesIO(v)).namelist()[:500] if "node_modules/" not in x and "static/" not in x]
            except (zipfile.BadZipFile, ValueError, OSError):
                pass
    for ad, ne, uzanti, bas in ARACLAR:
        y = next((a for a, v in d if re.search(uzanti, a, re.I) or re.match(bas, v)), None)
        if y:
            return ad, ne, y.rsplit("/", 1)[-1]


def durum(m, klasor, mod, tek):
    """Flag yoksa: ne yapıldı, neden kalındı, sıradaki adım"""
    D, c = sonraki.Durum, []
    if parca_listesi(m, []):
        c.append(D(1.2, "Flag'in parçalarını buldum", "Parçalar eksik veya hangi sırayla birleşeceği belli değil", "Aşağıdaki FLAG PARÇALARI bölümündeki parçaları elle birleştir", "Eksik parça varsa sorunun diğer dosyalarında ara, bütün dosyaları tek klasöre koyup klasörü ver"))
    c += [egri.durum(r, klasor) for _, r in m.egriler]
    if m.gizliler:
        c.append(sonraki.gizli_durum(m.gizliler))
    if any(v[:16] == b"SQLite format 3\0" for v in list(m.veriler.values())[:300]):
        y = next(a for a, v in m.veriler.items() if v[:16] == b"SQLite format 3\0")
        c.append(D(2.45, "Dosyanın bir veritabanı (SQLite) olduğunu buldum", "İçindeki yazılarda flag biçiminde bir şey yok", f"Tabloları oku (çıkmak için q): `sqlite3 '{y}' .dump | less`", "Parola, token, adres gibi değerleri sorunun diğer adımlarında dene"))
    if m.jwtler:
        c.append(parola.jwt_durum(m.jwtler))
    if m.depolar:
        c.append(depo.durum(m.depolar, klasor))
    if m.rsalar:
        c.append(D(2.25, "Bunun bir RSA sorusu olduğunu buldum, kolay yolları denedim", "Anahtar kolay yollarla kırılmıyor", f"RsaCtfTool daha çok yöntem dener, komutu hazır: `bash {klasor}/rsactftool.sh`" if any(x for _, x in m.rsalar) else "Aşağıdaki RSA bölümünde yazan RsaCtfTool komutunu çalıştır", "Crypto.md, 6. bölüm (RSA)"))
    c += [sonraki.siklik_durum(f, g) for f, g in m.siklik[:1]]
    o = [b for b in grupla(m)[1] if b.zincir and not sahte(b.flag) and b.flag not in m.ornekler]
    if o:
        c.append(D(2.4, "Flag'e benzeyen yazılar buldum", "Doğru olduklarından emin değilim, rastlantı olabilir", "Aşağıdaki OLABİLİR listesini oku. İçinde anlamlı kelimeler olan varsa onu dene, yoksa geç"))
    c += sonraki.hash_durum(m.hashler, m.kirilan, [(a, v) for a, v in list(m.veriler.items())[:300]], 0.5)
    if m.okunanlar:
        y, (_, _, z) = max(m.okunanlar.items(), key=lambda x: len(x[0]))
        c.append(D(2.6, f"Şifreli bir yazıyı çözdüm ({islem(z)[:70]}): {' '.join(y.split())[:300]}", "Çıkan yazı flag biçiminde değil", "Aşağıdaki ÇÖZÜLEN YAZILAR bölümünü oku: cevap bu cümle olabilir veya sıradaki ipucunu verir"))
    if any("parolalı dosya var" in n for n in m.notlar):
        c.append(D(2.3, "İçinde parolalı bir ZIP buldum", "FlagLens arşiv parolası denemez", f"StegoLens dosyalardaki kelimeleri, dosya adındaki işlemi ve yaygın parolaları dener: `stegolens quick {tek}`", "O da açamazsa: Misc.md, 2. bölüm (Parolalı dosyalar)", uzun=False))
    c += sonraki.sunucu_kodu(list(m.veriler.items())[:300])
    c += sonraki.betik_durum(m.betikler, klasor)
    c += sonraki.komut_karisan(list(m.veriler.items())[:300]) + sonraki.ozet_sorusu(list(m.veriler.items())[:300])
    c += sonraki.cuzdan(v for v in list(m.veriler.values())[:300] if len(v) < 200_000)
    u = uygun_arac(m)
    if u:
        c.append(D(2.9, f"Yazılarda flag aradım, çıkmadı. Dosyaların arasında {u[1]} var ({u[2]})", "FlagLens yalnızca yazılara bakar, bu tür dosyanın içini açamaz", f"{u[0]} ile incele: `{u[0].lower()} quick {tek}`", uzun=False))
    son = "Resim, ses, program veya parolalı dosya ise o kategorinin aracını kullan (StegoLens, ReverseLens...)"
    c.append(D(3, "Açık yazılmış, kodlanmış, kaydırılmış ve XOR'lanmış flag aradım", "Hiçbiri tutmadı. Anahtar gerekiyor olabilir veya dosya yazı değildir", "Yazının şifresini sor: `flaglens identify 'yazı'`", "Crypto.md, 'Bir şey çıktı ama flag değil' tablosuna bak", son))
    return sonraki.sec(c, (), f"flaglens deep {tek}" if mod == "quick" else "", m.b.verildi)


def ozet(m, klasor, mod, tek):
    k, o = grupla(m)
    print("\n" + "=" * 60)
    if k:
        print(boya("1;32", f"{len(k)} FLAG BULUNDU"))
        for b in k[:20]:
            m.konumla(b)
            print(boya("1;32", f"  {b.flag}") + f"   <- {yer(b)}")
        if len(k) > 20:
            print(f"  ... {len(k) - 20} tane daha, hepsi raporda")
        if m.tek_neden:
            print(f"  Neden bu: {m.tek_neden}. Diğerlerini tuzak saydım.")
        elif len(k) > 14:
            print("  Bu kadar çok flag varsa biri dışında hepsi sahtedir. Farklı olanı ara: uzunluğu, harfleri, yeri.\n  Bir programın içindeyse doğru olanı program seçiyordur: reverselens quick DOSYA")
        elif len(k) > 3:
            print("  Çok sayıda flag var, bazıları sahte olabilir.")
    else:
        dr = durum(m, klasor, mod, tek)
        print(boya("1;36" if dr.seviye < 3 else "1;33", "Flag bulunamadı. " + dr.baslik()))
        print("\n".join(dr.satirlar()))
    if o and (len(k) == 0 or any(b.zincir for b in o)):
        print(f"\nOLABİLİR, gözle kontrol et ({len(o)}):")
        for b in o[:5 if k else 10]:
            m.konumla(b)
            print(f"  {b.flag}   <- {yer(b)}" + (f", {islem(b.zincir)[:70]}" if b.zincir else ""))
    pl = parca_listesi(m, k)
    if pl:
        print("\nFLAG PARÇALARI (eksik flag, elle birleştir):")
        for x in pl[:12]:
            print("  " + x)
        if len(pl) > 12:
            print(f"  ... {len(pl) - 12} tane daha, hepsi raporda")
    if m.gizliler and not k:
        print("\nGÖRÜNMEZ KARAKTERLERDEN ÇIKAN YAZI:")
        for y, (d, s, z) in list(m.gizliler.items())[:8]:
            print(f"  {y[:600]}   <- {d}: {islem(z)[:90]}")
    if m.jwtler and not k:
        print(boya("1;33", f"\n{parola.BASLIK_JWT}:"))
        for x in parola.jwt_anlat(m.jwtler):
            print("  " + x[:600])
    for d, r in m.egriler if not k else ():
        print(boya("1;33", f"\n{egri.BASLIK}: {d}"))
        for x in egri.anlat(r, klasor):
            print("  " + x)
    if not k and m.rsalar:
        print(boya("1;33", f"\n{RSA_BASLIK}:"))
        for s in rsa_mesaji(klasor, m.rsalar):
            print("  " + s)
    if not k and m.okunanlar:
        print("\nÇÖZÜLEN YAZILAR (flag değil ama ipucu olabilir):")
        for y, (d, s, z) in list(m.okunanlar.items())[:8]:
            print(f"  {' '.join(y.split())[:600]}   <- {d}" + (f", {satir_yaz(s)}" if s is not None else "") + f": {islem(z)[:90]}")
    if not k and m.ipuclari:
        print("\nİŞE YARAYABİLİR:")
        for s in list(m.ipuclari)[:6]:
            print(f"  {s[:110]}")
    if not k and m.hashler:
        print("\nHASH:")
        for h, ad in list(m.hashler.items())[:4]:
            print(f"  {h[:80]}   {ad}" + (f"   KIRILDI: {m.kirilan[h][0]}" if h in m.kirilan else ""))
    for ad, d, s, z in m.cikanlar[:5]:
        print(f"\nÇIKARILAN DOSYA: {klasor}/{ad}   <- {d}, {islem(z)[:80]}")
    for n in m.notlar[:5]:
        print(f"\nNot: {sonraki.duz(n)}")
    if m.doldu:
        print(boya("1;33", "\nFlag bulununca karışık denemeler kısa kesildi." if m.ilk_flag and mod == "quick" else f"\nSüre doldu ({m.sure:.0f} sn), bazı karışık denemeler yarım kaldı."))
        if k and mod == "quick":
            print(f"Bulunan flag sahte çıkarsa: flaglens deep {tek}")
        print("Açık yazılmış ve tek adımla kodlanmış flag'ler bütün dosyalarda arandı.")
    if not k:
        print(boya("1;36", f"\nŞimdi: {sonraki.simdi(dr.simdi[0])}") + ("   (diğer adımlar yukarıda)" if len(dr.simdi) > 1 else ""))
    print(f"\nRapor: {klasor}/rapor.txt")


def rsa_mesaji(klasor, rsalar):
    """FlagLens'in gücünün yetmediği RSA soruları: ne olduğunu söyler, RsaCtfTool komutunu hazırlar. [satırlar]"""
    c, komut = [], []
    for yeri, x in rsalar[:5]:
        if x is None:
            a = str(yeri) if os.path.isfile(yeri) else os.path.basename(str(yeri))
            c.append(f"{yeri}: RSA açık anahtarı (PUBLIC KEY). FlagLens anahtar dosyasıyla çözme yapmaz, RsaCtfTool yapar")
            c.append(f"  Komut: RsaCtfTool --publickey '{a}' --decryptfile SIFRELI_DOSYA      (SIFRELI_DOSYA yerine sorudaki şifreli dosyayı yaz)")
            continue
        n, e, s = x
        if s:
            c.append("FlagLens kolay RSA yollarını denedi, bu soruya gücü yetmedi.")
        c.append(f"{yeri}: n ({', '.join(str(k.bit_length()) for k in n[:4])} bit)" + (", e" if e else "") + (", c" if s else "") + " bulundu")
        if not e:
            c.append("  e yazmıyor. En yaygın değer olan 65537 kullanıldı. Soruda başka bir e varsa betikte değiştir")
        if not s:
            c.append("  c (şifreli mesaj) yazmıyor. Sorunun diğer dosyalarında ara")
        if min(k.bit_length() for k in n) <= 330:
            c.append("  n küçük: önce n sayısını factordb.com sitesinde arat. İki sayı çıkarsa bunlar p ve q'dur, dCode RSA sayfasına yaz")
        for j, k in enumerate(n):
            es = e[j:j + 1] if len(e) == len(n) > 1 else e or (65537,)
            cs = s[j:j + 1] if len(s) == len(n) > 1 else s
            komut.append(f"RsaCtfTool -n {k} -e {','.join(map(str, es))} " + (f"--decrypt {','.join(map(str, cs))}" if cs else "--private"))
    if komut:
        os.makedirs(klasor, exist_ok=True)
        y = os.path.join(klasor, "rsactftool.sh")
        with open(y, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\nif ! command -v RsaCtfTool >/dev/null; then\n    echo \"RsaCtfTool kurulu degil. Internet varken: pipx install git+https://github.com/RsaCtfTool/RsaCtfTool\"\n    exit 1\nfi\n" + "\n".join(komut) + "\n")
        c += ["Sıradaki araç RsaCtfTool: çok daha fazla yöntem dener. Komut hazır, şunu çalıştır:", f"  bash {y}", "Dakikalarca sürebilir, çok yazı çıkar, normaldir (durdurmak için Ctrl+C). Çıktının en altındaki 'Decrypted data' bölümünde utf-8 veya STR satırına bak."]
    c += ["RsaCtfTool kurulu değilse: pipx install git+https://github.com/RsaCtfTool/RsaCtfTool   (Crypto rehberi, RSA bölümü)"]
    if komut:
        c.append("O da çözemezse n sayısını factordb.com sitesinde arat. Yine olmazsa soruda ek bir ipucu veya kod vardır, ona bak.")
    return c


RSA_BASLIK = "BU BİR RSA SORUSU, FlagLens çözemedi"


def parca_listesi(m, k):
    c = []
    for tur, p in m.dagitik.liste([b.flag.encode() for b in k]):
        if p is None:
            c.append(f"[{tur}] başka dosyalarda ara")
            continue
        d, s, ham, z, acik = p
        s = parca_satiri(d, s, ham if z else b"", m.veri)
        yeri = d if s is None else f"{d}, {satir_yaz(s)}"
        c.append(f"[{tur}] {_yazi(acik, 80)}   <- {yeri}" + (f"   ({islem(z)}: {_yazi(ham, 40)})" if z else ""))
    return c


def yaz(m, klasor, mod, format_yazi, tek=""):
    os.makedirs(klasor, exist_ok=True)
    depo.yaz(m.depolar, klasor)
    k, o = grupla(m)
    c = ["FLAGLENS RAPORU", "=" * 60, f"Tarih   : {time.strftime('%d.%m.%Y %H:%M')}", f"Mod     : {mod}", f"Format  : {format_yazi}",
         f"Dosya   : {len(m.dosyalar)} dosya, {m.boyut / 1e6:.1f} MB", f"Süre    : {m.sure_gecen:.1f} saniye", ""]
    if not k:
        dr = durum(m, klasor, mod, tek)
        c += [dr.baslik(), "-" * 60] + [s[2:] for s in dr.satirlar()] + [""]
    c += [f"BULUNAN FLAG'LER ({len(k)})", "-" * 60]
    for n, b in enumerate(k, 1):
        m.konumla(b)
        c += [f"{n}) {b.flag}"] + satirlar(b, hepsi=True) + [""]
    if not k:
        c += ["Yok.", ""]
    if o:
        c += [f"OLABİLİR, GÖZLE KONTROL ET ({len(o)})", "-" * 60]
        for b in o[:200]:
            m.konumla(b)
            c += [f"- {b.flag}"] + satirlar(b) + [""]
    pl = parca_listesi(m, k)
    if pl:
        c += ["FLAG PARÇALARI (eksik flag, elle birleştir)", "-" * 60] + [f"- {x}" for x in pl] + [""]
    if m.gizliler:
        c += ["GÖRÜNMEZ KARAKTERLERDEN ÇIKAN YAZI", "-" * 60] + [f"- {y}   <- {d}: {islem(z)}" for y, (d, s, z) in m.gizliler.items()] + [""]
    if m.jwtler:
        c += [parola.BASLIK_JWT, "-" * 60] + parola.jwt_anlat(m.jwtler) + [""]
    for d, r in m.egriler:
        c += [f"{egri.BASLIK}: {d}", "-" * 60] + [f"- {x}" for x in egri.anlat(r, klasor)] + [""]
    if m.rsalar:
        c += [RSA_BASLIK, "-" * 60] + rsa_mesaji(klasor, m.rsalar) + [""]
    if m.okunanlar:
        c += ["ÇÖZÜLEN YAZILAR (flag değil ama ipucu olabilir)", "-" * 60] + [f"- {y}   <- {d}: {islem(z)}" for y, (d, s, z) in m.okunanlar.items()] + [""]
    if m.ipuclari:
        c += ["PAROLA, ANAHTAR, İPUCU SATIRLARI", "-" * 60] + [f"- {s}" for s in list(m.ipuclari)[:200]] + [""]
    if m.hashler:
        c += ["HASH'LER", "-" * 60] + [f"- {h}   ({ad})" + (f"   KIRILDI: {m.kirilan[h][0]}" if h in m.kirilan else "") for h, ad in list(m.hashler.items())[:200]] + [""]
    if m.cikanlar:
        c += ["ÇIKARILAN DOSYALAR", "-" * 60] + [f"- {ad}   <- {d}: {islem(z)}" for ad, d, s, z in m.cikanlar] + [""]
    if m.notlar:
        c += ["NOTLAR", "-" * 60] + [f"- {n}" for n in m.notlar] + [""]
    if m.doldu:
        c += ["Süre dolduğu için bazı karışık denemeler yapılmadı. Açık ve tek adımlık flag'ler bütün dosyalarda arandı."]
    with open(os.path.join(klasor, "rapor.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(c) + "\n")
