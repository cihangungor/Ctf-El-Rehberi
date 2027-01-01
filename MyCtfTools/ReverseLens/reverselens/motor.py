"""ReverseLens motoru: programı tanır, açar, okur, sanal işlemcide yürütür."""
import hashlib
import os
import re
import struct
import time

from flaglens.bicim import KALIP
from stegolens import motor as sm
from stegolens import yapi
from stegolens.araclar import ARACLAR, calistir, var

from . import dizi, ikili, tekdosya
from .rapor import ONEMLI, Rapor

ARACLAR.setdefault("upx", ("upx-ucl", "UPX ile paketlenmiş programı açma"))
SONUC = "reverselens_sonuc"


def oyun_mu(v):
    """Skor, can, seviye gibi kelimeler veya oyun kütüphaneleri var mı?"""
    k = {x.lower() for x in re.findall(rb"(?i)\b(score|skor|puan|level|seviye|lives|health|game ?over|oyun|player|oyuncu|enemy|d[u\xc3]\xbc?[s\xc5]\x9f?man|coins?|high ?score|you win|kazand|ammo|gold|alt[i\xc4]\xb1?n)", v.replace(b"\0", b"")[:20_000_000])}
    return len(k) >= 3 or bool(re.search(rb"(?i)SDL2?\.dll|libSDL|raylib|UnityEngine|pygame|glfw|sfml-graphics|libopenal", v)) and len(k) >= 1


HAMLE = re.compile(rb"(?i)--(?:replay|moves|actions|inputs|demo|playback)\b[ =]?(?:<?[A-Z_]{2,12}>?)?")


class Motor(sm.Motor):
    def __init__(self, *a):
        super().__init__(*a)
        self.r = Rapor()
        self.apk = []                                   # Android uygulamaları: MobilLens'in işi
        self.gecit = None                               # 32 → 64 bit geçişi (dosya, konum)
        self.kabul = []                                 # programın kabul ettiği girdiler
        self.elle = {}
        self.hamle = ""                                 # oyun hamleleri dosyadan okuyor: seçeneğin adı
        self.incelenen_pe = []                          # (yer, baş kısmı)
        self.sunucu_izi = ""                            # libc veya socat/xinetd ayarı verilmiş: pwn sorusu
        self.parca, self.yapboz = [], []                # birden çok program: her birinin yazdığı kısa yazı

    # ------------------------------------------------------------ sonuçlar
    def flag_bul(self, f, i, nasil, yer, kesin=True, zorla=False):
        s = f.decode("utf-8", "replace").strip() if isinstance(f, bytes) else f.strip()
        guven = "kesin" if zorla or kesin and self.b.guven(s.encode(), True) == "kesin" else "olasi"
        if ("değerini değiştir" in nasil or "ters çevir" in nasil) and "{" in s and not re.fullmatch(r"[\w!?@$.\-' çğıöşüÇĞİÖŞÜ]+", s[s.index("{") + 1:].rstrip("}")):
            guven = "olasi"                             # koşul zorla sağlandı: girdiden veya bilgisayardan üretilen flag bozuk çıkmış
        self.t.flag(s, guven, f"{i.kisa()}, {yer}", i.zincir + (nasil,), dosya=i.yol if i.zincir else "")

    def onekler(self):
        """Flag'in başı: diziler buna bakılarak çözülür"""
        c = [x.encode() + b"{" for x in self.b.parantezli] if self.b.verildi else [b"flag{", b"FLAG{", b"Flag{", b"CTF{", b"ctf{"]
        return list(dict.fromkeys(y for x in c for y in (x, x.upper(), x.lower(), x.capitalize()) if len(y) >= 4))

    def diziler(self, v, i, nerede, *islem):
        """Bir veri bölgesindeki sayı dizilerini çöz"""
        n = 0
        for f, ad in dizi.coz(v, self.onekler(), self.derin):
            self.flag_bul(f, i, " → ".join(islem + (f"diziyi çöz: {ad}",)), nerede)
            n += 1
        return n

    def gruplar(self):
        """Dosyalara bölünmüş flag: yalnızca okunur yazılar birleştirilir, program verisi değil"""
        for ad, p in super().gruplar():
            if all(all(32 <= c < 127 or c > 127 or c in (9, 10, 13) for c in v) for _, v in p) and "bölümündeki" not in ad:
                yield ad, p

    # ------------------------------------------------------------ türüne göre
    def incele(self, i):
        v = i.v
        t = yapi.tur(v)
        if b"GDPC" in (v[:4], v[-4:]) or v[:4] == b"GDSC":
            from . import godot
            if godot.dosya(self, i):
                return
        if v[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") or v[:2] == b"MZ" or v[:4] == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(v[4:8], "big") < 20:
            k = ikili.ac(v)
            if k is not None and re.match(r"(?:ld-(?:linux|musl|\d)|lib(?:c|m|pthread|dl|stdc\+\+|gcc_s|crypto|ssl|scudo|rt|util|resolv|z|seccomp|jemalloc|tcmalloc|mimalloc|uClibc)[.-])\S*so", os.path.basename(i.ad or i.yer)) and (i.zincir or len(self.dosyalar) > 1):
                self.sunucu_izi = self.sunucu_izi or os.path.basename(i.ad or i.yer)
                self.not_al(f"{i.kisa()}: sistem kitaplığı, sorunun programı değil. Pwn sorularında adres hesaplamak için verilir, incelemedim.")
                return
            if k is not None and i.zincir and re.match(r"lib(?:godot_android|flutter|unity|il2cpp|c\+\+_shared|hermes\w*|reactnative\w*|fbjni|jsc|monosgen\S*|monodroid|xamarin\S*|crashlytics\S*|sqlcipher|realm\S*|opencv\S*|tensorflow\S*)\.so$", os.path.basename(i.ad or "")):
                self.not_al(f"{i.kisa()}: hazır oyun motoru veya uygulama kitaplığı, sorunun kodu değil, incelemedim.")
                return
            if k is not None:
                self.program(i, k)
                return
        if len(v) < 20_000 and re.search(rb"socat|xinetd|ynetd|nsjail|pwn\.red|\bncat\b", v):
            self.sunucu_izi = self.sunucu_izi or os.path.basename(i.ad or i.yer)
        if self.ozel(i, t):
            return
        super().incele(i)

    def yan_dosyalar(self, i):
        """Programın yanında duran dosyalar: program açmak isterse içerikleri verilir"""
        d = {os.path.basename(y.replace("\\", "/")): v for y, v in self.dosyalar if v is not i.v and len(v) < 3_000_000}
        for yer, z, v, _, _ in list(self.t.belgeler.values()) if i.zincir else ():       # aynı arşivden çıkanlar
            if yer == i.yer and z and len(z) == len(i.zincir) and z[:-1] == i.zincir[:-1] and v is not i.v and len(v) < 3_000_000 and " içindeki " in z[-1]:
                d.setdefault(z[-1].split(" içindeki ", 1)[1].rsplit("/", 1)[-1], v)
        k = os.path.dirname(os.path.abspath(i.yer)) if not i.zincir and os.path.isfile(i.yer) else ""
        for a in sorted(os.listdir(k))[:200] if k else ():
            y = os.path.join(k, a)
            if a not in d and len(a) > 3 and a.encode() in i.v and os.path.isfile(y) and os.path.getsize(y) < 3_000_000:
                with open(y, "rb") as f:
                    d[a] = f.read()
        return {a: v for a, v in d.items() if a and not re.search(r"(?i)^readme", a)}

    def ozel(self, i, t):
        """Python, Java, betik dosyaları"""
        from . import betik, bincrypter, java, python_, wasm
        v = i.v
        if v[:8] == wasm.MAGIC:
            return wasm.incele(self, i)
        if v[:4] == b"\xca\xfe\xba\xbe":
            java.sinif(self, i)
            return True
        if python_.pyc_mi(v):
            python_.pyc(self, i)
            return True
        if v[:4] == b"dex\n":
            java.dex(self, i)
            return True
        if t in ("zip", "apk") or t is None and v[:4] == b"PK\x03\x04":
            return bool(java.arsiv(self, i))
        if v[:2] == b"#!" and bincrypter.coz(self, i):
            return True
        if t is None and b"\0" not in v[:4000]:
            return betik.incele(self, i)
        return False

    # ------------------------------------------------------------ makine kodu programı
    def program(self, i, k):
        v, r = i.v, self.r
        if v[:2] == b"MZ":
            self.incelenen_pe.append((i.yol if i.zincir and i.yol else i.ad or i.yer, v[:4096]))
        dil, der, paket = ikili.tani(k)
        self.durum(f"{i.kisa()}: {ad_ver(k)}{', ' + dil if dil else ''}{', ' + paket + ' ile paketlenmiş' if paket else ''}")
        self.kunye(i, k, dil, der, paket)
        if not getattr(k, "net", None) and tekdosya.ac(self, i):
            return
        self.ham(i, k)
        r.yazilar(v, i.ad)
        yazi = yazilar(v)
        y = self.t.cikti(i.guvenli() + "_yazilar.txt", "\n".join(yazi))
        if y and i.derinlik == 0:
            r.ekle("ELLE DEVAM ET", f"Programın içindeki bütün yazılar: {y}")
        kod = b"\0".join(bytes(b.veri) for b in k.bolum if b.calis) if any(not b.calis for b in k.bolum) else b""
        atla = {x.split("@")[0] for x in k.ithal.values()} | {s.ad for s in k.sembol} | {b.ad for b in k.bolum}
        kisa = [x for x in yazi if ilginc(x) and x not in atla and (len(x) >= 12 or x.encode() not in kod)]
        self.t.metin("\n".join(kisa[:1500]), f"{i.kisa()}, içindeki yazılar", i.zincir, sozcuk=True)
        if paket == "UPX" and self.upx(i):
            return
        if "PyInstaller" in dil:
            from . import python_
            if python_.pyinstaller(self, i):
                return
        if getattr(k, "net", None):
            from . import dotnet
            dotnet.incele(self, i, k)
            self.gomulu(i, k)
            return
        self.gomulu(i, k)
        if k.tur == "PE":
            self.kaynaklar(i, k)
        self.kod(i, k, dil, paket)
        al = {x.split("@")[0].rstrip("AW") for x in k.ithal.values()}
        if al & {"WriteProcessMemory", "URLDownloadToFile", "CryptEncrypt", "BCryptEncrypt", "CreateRemoteThread", "NtUnmapViewOfSection", "SetWindowsHookEx", "InternetOpenUrl"} or re.search(rb"(?i)your files have been encrypted|dosyalar\S{0,4}n\S{0,4}z \S{0,3}ifrelen", v):
            r.ekle("ELLE DEVAM ET", f"Zararlı yazılım gibi görünüyor. C2 adresi, indirdiği dosya veya şifrelenmiş dosyayı geri açma soruluyorsa: zararlilens quick {i.yer} stmctf")

    def ham(self, i, k):
        """Açık yazılmış flag'ler. Dosyanın tamamı FlagLens'e verilmez: kod baytları yanıltır."""
        v = i.v
        for ek, w in (("", v), ("UTF-16 yazı", re.sub(rb"([\x20-\x7e])\0", rb"\1", v))):
            for m in list(self.b.desen.finditer(w))[:200]:
                f = m.group(0).strip()
                if (not ek or f not in v) and self.b.guven(f, False) == "kesin":
                    yer = v.find(f) if not ek else v.find(f.decode("latin-1").encode("utf-16-le"))
                    b = next((x.ad for x in k.bolum if x.veri and f in bytes(x.veri)), "")
                    self.t.flag(f.decode("utf-8", "replace"), "kesin", f"{i.kisa()}, bayt {yer}" + (f" ({b} bölümü)" if b else ""), i.zincir + ((ek,) if ek else ()), dosya=i.yol if i.zincir else "")
        if not getattr(k, "statik", False):
            for b in k.bolum:
                if not b.calis and b.ad in (".data", ".rodata", ".rdata", "__const", "__cstring", "__data") and 4 <= len(b.veri) <= 65536:
                    self.metin(bytes(b.veri), i, f"{b.ad} bölümündeki veri", sozcuk=False)

    def kunye(self, i, k, dil, der, paket):
        r, v = self.r, i.v
        a = i.kisa()
        s = [f"{a}: {ad_ver(k)}"]
        if dil:
            s.append(f"dil: {dil}")
        if der:
            s.append(f"derleyici: {der}")
        if paket:
            s.append(f"paketleyici: {paket}")
        r.ekle("PROGRAM", ", ".join(s))
        r.ekle("PROGRAM", f"  MD5: {hashlib.md5(v).hexdigest()}   SHA-256: {hashlib.sha256(v).hexdigest()}")
        b = k.bilgi
        if k.tur == "PE" and k.tarih:
            r.ekle("PROGRAM", f"  derlenme tarihi: {time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(k.tarih))} (UTC)")
        ad = {x.split("@")[0] for x in k.ithal.values()}
        ev = lambda x: "var" if x else "yok"
        if k.tur == "ELF":
            r.ekle("PROGRAM", f"  korumalar: NX {ev(b['nx'])}, PIE {ev(k.pie)}, Canary {'fonksiyona göre değişir' if k.statik else ev('__stack_chk_fail' in ad)}, RELRO {b['relro']}; {'sembolleri silinmiş (stripped)' if not any(x.tur == 'fonk' and not x.dis for x in k.sembol) else 'fonksiyon adları duruyor'}{'; statik derlenmiş' if k.statik else ''}")
        elif k.tur == "PE":
            r.ekle("PROGRAM", f"  korumalar: ASLR {ev(b.get('aslr'))}, DEP {ev(b.get('dep'))}")
            gk = re.search(rb"(?s)\x6a\x33\xe8\0\0\0\0.{4,8}\xcb|[\x9a\xea].{4}\x33\0", v) if k.bit == 32 else None
            if gk and (gk.group(0)[0] == 0x6A):
                r.ekle("PROGRAM", f"  Heaven's Gate: 32 bit program bir yerde 64 bit koda geçiyor (dosyada bayt {gk.start()}). Araç o kısmı yürütemez, Ghidra da yanlış gösterir")
                self.gecit = (i.yol or i.yer, gk.end())
        r.ekle("PROGRAM", f"  giriş adresi: 0x{k.giris:x}   bölümler: " + ", ".join(x.ad for x in k.bolum[:14]))
        for x in k.bolum:
            if len(x.veri) > 2048 and ikili.entropi(bytes(x.veri[:200_000])) > 7.4 and x.ad != ".rsrc":
                r.ekle("PROGRAM", f"  {x.ad} bölümü şifreli veya sıkıştırılmış görünüyor (program kendini çalışırken açıyor olabilir)")
        for x in b.get("kaynak", [])[:12]:
            if not re.match(r"(?:[Sg]?crt|cyg|gcc|tls|mingw|pseudo|xtxt|natstart|wildcard|merr|dll|pesect|udiv|charset|ucrt|cxa_|libgcc|ld-|init|call_|reg_|usermat|fpreset|\.file)", x):
                r.ekle("PROGRAM", f"  kaynak dosya adı: {x}")
        for x in dict.fromkeys(re.findall(rb"[A-Za-z]:\\[\x20-\x7e]{3,200}\.pdb|/[\w./\-]{3,200}\.pdb", v if tekdosya.bas(v) is None else b"")):
            r.ekle("PROGRAM", f"  derlendiği yer (PDB): {x.decode()}")
        for ad in dict.fromkeys(k.ithal.values()):
            q = ad.split("@")[0]
            if q in ONEMLI:
                r.ekle("ÖNEMLİ HAZIR FONKSİYONLAR", f"{q}: {ONEMLI[q]}")

    def upx(self, i):
        """UPX: upx -d; olmazsa bozulmuş başlığı onar"""
        if not var("upx"):
            self.eksik("upx")
            return False
        y = self.gecici.yaz(i.v, ".bin")
        for ad, w in self._upx_onar(i.v):
            with open(y, "wb") as f:
                f.write(w)
            o = y + ".acik"
            calistir(["upx", "-d", "-q", "-o", o, y], 60)
            if os.path.exists(o):
                with open(o, "rb") as f:
                    d = f.read()
                self.r.ekle("PROGRAM", f"  UPX açıldı{ad}. Açılmış hali cikan_dosyalar/ klasöründe")
                self.dosya(d, i, f"UPX paketini aç (upx -d){ad}", ad=os.path.splitext(i.guvenli())[0] + "_acik" + (".exe" if d[:2] == b"MZ" else ""), goster=60)
                return True
        self.not_al(f"{i.kisa()}: UPX ile paketlenmiş ama açılamadı, başlığı bozulmuş olabilir. x64dbg veya gdb ile çalışırken bellekten al.")
        return False

    @staticmethod
    def _upx_onar(v):
        yield "", v
        m = ikili.upx_iz(v)
        c, ne = v, []
        if m:                                           # imzası değiştirilmiş
            c, ne = v.replace(m, b"UPX!"), ["değiştirilmiş UPX! imzasını düzelt"]
            yield f" ({ne[0]})", c
        else:
            p = ikili.upx_pe(v)
            if p is not None:
                c, ne = v[:p] + b"UPX!" + v[p + 4:], [f"UPX! yerine yazılmış {ascii(v[p:p + 4].decode('latin-1'))} imzasını düzelt"]
                yield f" ({ne[0]})", c
        if v[:2] == b"MZ":
            for x in (b"UPX0", b"UPX1", b"UPX2"):
                if x not in v[:1024]:
                    e = struct.unpack("<I", v[60:64])[0]
                    b = e + 24 + struct.unpack("<H", v[e + 20:e + 22])[0]
                    w = bytearray(c)
                    for j, s in enumerate((b"UPX0", b"UPX1", b"UPX2" if v[b + 80:b + 85] != b".rsrc" else b".rsrc")):
                        w[b + 40 * j:b + 40 * j + 8] = s.ljust(8, b"\0")
                    yield f" ({', '.join(ne + ['değiştirilmiş bölüm adlarını düzelt'])})", bytes(w)
                    break

    def gomulu(self, i, k):
        """Programın sonuna veya içine eklenmiş dosyalar"""
        v = i.v
        son = getattr(k, "son", 0)
        if son and len(v) > son + 8 and v[son:].strip(b"\0 \r\n"):
            d = v[son:]
            ad = f"Programın sonuna eklenmiş veri (bayt {son})"
            if not (k.tur == "PE" and len(d) < 40_000 and d[4:8] in (b"\0\2\2\0",)):      # dijital imza değil
                self.r.ekle("PROGRAM", f"  sonunda fazladan veri var: bayt {son}, {len(d)} bayt")
                self.dosya(d.lstrip(b"\0"), i, ad)
        if len(v) < 60_000_000:
            for n, x, d in yapi.gomulu(v, "exe"):
                if x in ("jpg", "png", "zip", "gif", "pdf", "7z", "rar", "exe", "wav", "gz") and n > 1024:
                    if x == "exe" and ikili.ac(d) is None:
                        continue
                    self.dosya(d, i, f"İçine gömülü {x.upper()} dosyası (bayt {n})")

    def kaynaklar(self, i, k):
        """Windows kaynakları (.rsrc): RCDATA, yazı tabloları, sürüm bilgisi"""
        b = next((x for x in k.bolum if x.ad == ".rsrc"), None)
        if b is None:
            return
        v = bytes(b.veri)

        def gez(o, yol, d):
            if d > 3 or o + 16 > len(v):
                return
            a, c = struct.unpack_from("<HH", v, o + 12)
            for n in range(min(a + c, 500)):
                if o + 24 + 8 * n > len(v):
                    return
                ad, h = struct.unpack_from("<II", v, o + 16 + 8 * n)
                if ad >> 31:
                    q = ad & 0x7FFFFFFF
                    ad = v[q + 2:q + 2 + 2 * struct.unpack_from("<H", v, q)[0]].decode("utf-16-le", "replace") if q + 2 <= len(v) else "?"
                if h >> 31:
                    yield from gez(h & 0x7FFFFFFF, yol + [ad], d + 1)
                elif h + 8 <= len(v):
                    a_, s = struct.unpack_from("<II", v, h)
                    yield yol + [ad], k.oku(k.taban + a_, s)
        try:
            for yol, d in gez(0, [], 0):
                t = yol[0]
                if t in (3, 14, 24, 1, 12) or not d:    # simge, manifest
                    continue
                ad = {10: "RCDATA", 6: "yazı tablosu", 16: "sürüm bilgisi", 5: "pencere", 2: "resim", 4: "menü"}.get(t, str(t))
                if t in (6, 16, 5, 4):
                    y = "\n".join(re.sub(rb"\0", b"", x).decode("latin-1") for x in re.findall(rb"(?:[\x20-\xff][\0\x01]){3,}", d))
                    self.metin(y, i, f"Kaynaklardaki {ad}", sozcuk=False)
                elif t == 2 and len(d) > 40:            # BMP başlığı eksiktir
                    n = struct.unpack_from("<I", d)[0]
                    if n == 40:
                        bit, _, _, _, _, renk = struct.unpack_from("<HIIIII", d, 14)
                        p = 14 + n + 4 * (renk or (1 << bit if bit <= 8 else 0))
                        self.dosya(b"BM" + struct.pack("<IHHI", len(d) + 14, 0, 0, p) + d, i, "Kaynaklardaki resim", ad=f"kaynak_{yol[1]}.bmp", goster=50)
                else:
                    self.r.ekle("PROGRAM", f"  içindeki kaynak: {ad} {yol[1] if len(yol) > 1 else ''}, {len(d)} bayt")
                    self.dosya(d, i, f"Kaynaklardaki {ad} ({yol[1] if len(yol) > 1 else ''})", ad=f"kaynak_{yol[1] if len(yol) > 1 else ad}")
        except (struct.error, IndexError):
            pass

    # ------------------------------------------------------------ kod
    def kod(self, i, k, dil, paket):
        r = self.r
        if k.mimari not in ("x86", "x64"):
            q = {"arm64": "aarch64", "arm": "arm", "mips": "mips"}.get(str(k.mimari).lower()) if i.v[:4] == b"\x7fELF" else None
            izler_ = k.mimari == "arm64" and re.search(rb"(?s)[\xa8]\x0e\x80[\xd2\x52](?:.{4}){0,20}?\x01\x00\x00\xd4", i.v) or b"ptrace\0" in i.v
            if q and izler_:
                q = " Program ptrace kullanıyor: kendini veya başka bir programı izliyor. qemu-user bunu desteklemez, çalıştırmak için tam bir ARM Linux sanal makinesi gerekir (Google: `qemu-system-aarch64 debian arm64`)"
            else:
                q = f" Linux'ta denemek için: `sudo apt install qemu-user-static` sonra `chmod +x '{(y := i.yol if i.zincir and i.yol else i.yer)}' && qemu-{q}-static '{y if y.startswith('/') else './' + y}'`" if q else ""
            self.not_al(f"{i.kisa()}: {k.mimari} işlemcisi için derlenmiş, sanal işlemcide yürütülemedi. Yalnızca içindeki yazılara ve dizilere bakıldı. Ghidra ile aç.{q}")
            self._veri_dizileri(i, k)
            self._ghidra(i)
            return
        from . import statik
        if statik.cs is None:
            self.not_al("python3-capstone kurulu değil: makine kodu okunamadı. Kurmak için: sudo apt install -y python3-capstone")
            return
        if "Go" in dil and not any(x.ad.startswith("main.") for x in k.sembol):
            k.sembol = list(k.sembol) + ikili.go_sembol(k)
        buyuk = "Go" in dil or "Rust" in dil or "Haskell" in dil
        st = statik.Statik(k, 1_500_000 if self.derin or not buyuk else 600_000)
        self._veri_dizileri(i, k, st)
        self._fonksiyonlar(i, k, st, buyuk)
        if "Rust" in dil or "Go" in dil and _go_yurur(k):       # sanal işlemcide yürür; Haskell'in çalışma ortamı çok büyük
            buyuk = False
        self.rust = "Rust" in dil or "Go" in dil
        if not buyuk and i.derinlik == 0:
            from . import pwn
            pwn.karne(self, i, k, st)
            pwn.sabit_kiyas(self, i, k, st)
        try:
            from . import cozum
        except ImportError:
            self.not_al("python3-unicorn kurulu değil: program sanal işlemcide yürütülemedi. Kurmak için: sudo apt install -y python3-unicorn")
            return
        if buyuk:
            self.not_al(f"{i.kisa()}: {dil} programı, sanal işlemcide yürütülmedi (çalışma ortamı çok büyük). Fonksiyonlara ve yazılara bakıldı.")
            self._ghidra(i, st)
            return
        try:
            c = cozum.Cozucu(self, i, k, st)
        except ValueError as h:
            self.not_al(f"{i.kisa()}: {h}")
            self._ghidra(i, st)
            return
        c.coz()
        self._yurutme(i, c, st, paket)
        from . import sifreleyici
        sifreleyici.coz(self, i, c)

    def _veri_dizileri(self, i, k, st=None):
        n = 0
        if st is not None:
            for f, v in st.gomulu:
                if len(v) >= 4 and (not getattr(k, 'statik', False) or f.ad == "main" or f.ad.startswith("main.") or "::main" in f.ad):
                    from .statik import dizi_halleri
                    for ad, y in dizi_halleri(v):
                        z = y.strip(b"\0")
                        for x in re.findall(rb"[\x20-\x7e\xc3-\xc5\x80-\xbf]{4,}", z):
                            if len(set(x)) > 2 and re.search(rb"[A-Za-z0-9_{}]{3}", x):
                                self.metin(x, i, f"{f.ad} fonksiyonunda koda gömülü yazı" + (f" ({ad})" if ad else ""), sozcuk=True)
                                if len(x) >= 6 and not re.fullmatch(rb"[AUVWSH\x20-\x40\\\]\[^_]+", x):
                                    r_ = x.decode("utf-8", "replace")
                                    self.r.ekle("KODA GÖMÜLÜ YAZILAR", f"{f.ad}: {r_}")
                    n += self.diziler(v, i, f"{f.ad} fonksiyonunda", "koda gömülü diziyi al")
        for b in k.bolum:
            if b.calis or b.ad.startswith((".eh_", ".dyn", ".gnu", ".rel", ".hash", ".idata", ".edata", ".pdata", ".xdata", ".symtab", ".strtab", ".rsrc", ".gopclntab", ".note", ".interp", ".debug", "/", ".zdebug", ".comment")) or not b.veri or len(b.veri) > 3_000_000:
                continue
            if self.vakit() and n < 5:
                n += self.diziler(bytes(b.veri), i, f"{b.ad} bölümünde", f"{b.ad} bölümündeki veriyi al")
        return n

    def _fonksiyonlar(self, i, k, st, buyuk):
        r = self.r
        fs = st.kullanici()
        if buyuk:
            fs = [f for f in fs if f.ad.startswith("main.") or "::main" in f.ad] or fs[:30]
        an = {}
        for f in fs[:60]:
            c = [x if isinstance(x, str) else st.adlar.get(x, f"sub_{x:x}") for x in f.cagri]
            c = [x.split("@")[0] for x in c]
            y = [x[2] for x in f.yazi if len(x[2]) >= 3]
            s = f"{f.ad}  (0x{f.adres:x}, {f.adet} komut)"
            if c:
                s += "  çağırdıkları: " + ", ".join(list(dict.fromkeys(c))[:8])
            if y:
                s += "  yazıları: " + " | ".join(repr(x[:40]) for x in list(dict.fromkeys(y))[:4])
            r.ekle("ÖNEMLİ FONKSİYONLAR", s)
            an[f.adres] = f
            if not buyuk and st.main and f.adres != st.main and f.adres not in st.ulasilan and not getattr(k, 'statik', False) and not f.cagiran and f.adet >= 8:
                r.ekle("HİÇ ÇAĞRILMAYAN FONKSİYONLAR", f"{f.ad}  (0x{f.adres:x}): programın içinde ama main'den çağrılmıyor")
            for y in sabit_yazi(f):
                r.ekle("KARŞILAŞTIRILAN DEĞERLER", f"{f.ad}: kod girdiyi şu yazıyla karşılaştırıyor olabilir: {y}")
            for a, x, o in f.sabit:
                if x > 255 and x not in (0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF) and f.adres in st.ulasilan and "xor" not in o:
                    r.ekle("KARŞILAŞTIRILAN DEĞERLER", f"{f.ad}, 0x{a:x}: {x} (0x{x:x}) sayısıyla karşılaştırıyor")
        for s in k.sembol:                              # fonksiyon ve değişken adları da ipucu olabilir
            if s.ad and len(s.ad) > 3 and not s.dis and ilginc(s.ad) and self.b.desen.search(s.ad.encode()):
                self.metin(s.ad, i, "Sembol adı")

    def _yurutme(self, i, c, st, paket):
        from .cozum import BOS_GOVDE
        r = self.r
        y = bytes(c.cikti0).decode("utf-8", "replace").strip()
        if y:
            r.ekle("PROGRAMIN YAZDIKLARI", f"{i.kisa()}: {y[:500]}")
            self.parca.append((i, y, getattr(c.k, "tarih", None) or None))
        for (tur, s) in c.olay:
            if "Qw7zKx1" in s or "Jd4pVn2" in s or BOS_GOVDE.search(s.strip().encode("utf-8", "replace")):    # bizim deneme yazımız
                continue
            ayik = tur.startswith("hata ayıklayıcı") or re.search(r"(?i)debug|ptrace|sanal makine|LD_PRELOAD|vmware|vbox|qemu|cpuid", tur + s)
            r.ekle("HATA AYIKLAYICI VE SANAL MAKİNE KONTROLLERİ" if ayik else "PROGRAMIN YAPTIKLARI", f"{tur}: {s}")
            if len(s) >= 4:
                self.metin(s, i, f"sanal işlemcide yürüt, {tur}", sozcuk=True)
        for (ad, s) in c.kiyas:
            r.ekle("KARŞILAŞTIRILAN DEĞERLER", f"{ad}: yazdığın girdi şununla karşılaştırılıyor: {s.decode('utf-8', 'replace')}")
        for tur, g, yanit in c.kabul + [(t, o + g, x) for t, g, o, x in c.zayif[:5] if not c.kabul]:
            s = " , ".join(x.decode("utf-8", "replace") for x in g if x)
            kesin = (tur, g, yanit) in c.kabul
            r.ekle("PROGRAMIN KABUL ETTİĞİ GİRDİ", f"{s}   → program şunu yazıyor: {yanit.decode('utf-8', 'replace')[:200]}" + ("" if kesin else "   (doğru olduğundan emin değilim)"))
            if kesin:
                self.kabul.append((i.kisa(), s, yanit.decode("utf-8", "replace")[:120]))
                print(f"  Programın kabul ettiği girdi: {s}", flush=True)
                self._kaliba_yaz(i, s, yanit.decode("utf-8", "replace") + "\n" + y)
            for x in g:
                self.t.sozcukler.setdefault(x.decode("utf-8", "replace"), 0)
        dogru = {x.decode("utf-8", "replace").strip() for _, g, _ in c.kabul for x in g if self.b.desen.fullmatch(x.strip())}
        if dogru:                                       # program flag'in kendisini doğruladı: içinde açık yazan diğerleri yem
            kok = i.kisa().split(" ▸ ")[0]
            for f, b in self.t.flagler.items():
                if f not in dogru and b.guven == "kesin" and b.yer.startswith(kok):
                    self.t.yem.add(f)
                    b.guven, b.kontrol = "olasi", "Programın içinde yazıyor ama program bunu kabul etmiyor: yem (sahte flag)"
        for s in c.not_:
            r.ekle("KARŞILAŞTIRILAN DEĞERLER" if "girdi" in s else "ELLE DEVAM ET", s[0].upper() + s[1:])
        if not c.bulunan and not c.kabul:
            h = HAMLE.search(i.v) if oyun_mu(i.v) or b"replay" in i.v.lower() else None
            if h:
                self.hamle = h.group(0).decode("latin-1").strip()
                for x in [x for x in yazilar(i.v) if re.search(r"(?i)usage:|replay|objective|exactly \d+|rotation|must be", x) and 14 <= len(x) < 300][:25]:
                    r.ekle("PROGRAMIN KULLANIMI", x)
                r.ekle("ELLE DEVAM ET", f"{i.kisa()}: hamleleri dosyadan okuyan bir oyun ({self.hamle}). Skoru değiştirmek yetmeyebilir, program doğru hamle dizisini arıyor olabilir")
            elif oyun_mu(i.v):
                r.ekle("ELLE DEVAM ET", f"{i.kisa()}: oyuna benziyor. Cheat Engine ile skor, can veya altın değerini bul ve yükselt (Reverse.md, Oyunlar bölümü). Gereken sayı KARŞILAŞTIRILAN DEĞERLER bölümünde olabilir")
            self._ghidra(i, st, c)

    def _kaliba_yaz(self, i, parola, yazi):
        """Program "flag{password} biçiminde gönder" diyorsa bulunan parolayı oraya yaz"""
        for m in re.finditer(r"(\w{2,20})\{([^{}\n]{1,40})\}", yazi):
            if (KALIP.fullmatch(m.group(2).strip()) or re.fullmatch(r"\.{2,}|<.*>|x{3,}|…", m.group(2).strip(), re.I)) and parola and not parola.startswith(m.group(1) + "{"):
                self.t.flag(f"{m.group(1)}{{{parola}}}", "kesin", f"{i.kisa()}, programın kabul ettiği girdi", i.zincir + ("doğru parolayı bul", f"programın söylediği gibi {m.group(0)} kalıbına yaz"), dosya=i.yol if i.zincir else "")
                return

    def _ghidra(self, i, st=None, c=None):
        """Çözülemedi: öğrenciye hazır sonraki adım"""
        y = i.yol or i.yer
        self.elle.setdefault(i.kisa(), (y, st, c))

    def son(self):
        from . import angr_, parcalar
        parcalar.dene(self)
        for ad, (y, st, c) in list(self.elle.items())[:3]:
            angr_.hazirla(self, ad, y, st, c)


def _go_yurur(k):
    try:
        from . import gocalis
    except ImportError:                                 # unicorn kurulu değil
        return False
    return gocalis.go_mu(k)


def sabit_yazi(f):
    """Karşılaştırma komutlarının içine gömülü yazı: cmp dword 'g0ph', cmp word 'er'"""
    c, y, son = [], b"", 0
    for a, x, o in f.sabit:
        m = re.match(r"(byte|word|dword|qword) ptr", o)
        n = {"byte": 1, "word": 2, "dword": 4, "qword": 8}[m.group(1)] if m else 0
        b = (x & (1 << 8 * n) - 1).to_bytes(n, "little").rstrip(b"\0") if n and "xor" not in o else b""
        if b and all(33 <= z < 127 for z in b) and (n > 1 or y) and (not y or a - son < 60):
            y += b
        else:
            if len(y) >= 3:
                c.append(y.decode())
            y = b if len(b) > 1 and all(33 <= z < 127 for z in b) else b""
        son = a
    return c + ([y.decode()] if len(y) >= 3 else [])


def ad_ver(k):
    m = {"x86": "32 bit (x86)", "x64": "64 bit (x64)", "arm": "ARM", "arm64": "ARM64"}.get(k.mimari, k.mimari)
    return {"ELF": "Linux programı (ELF)", "PE": "Windows programı (EXE)" if not getattr(k, 'dll', False) else "Windows kitaplığı (DLL)", "Mach-O": "macOS programı"}[k.tur] + ", " + m


def yazilar(v, en=5):
    """ASCII, UTF-8 (Türkçe) ve UTF-16 yazılar"""
    c = [m.group(0).decode("utf-8", "replace") for m in re.finditer(rb"(?:[\x20-\x7e\t]|\xc3[\x87\x96\x9c\xa7\xb6\xbc]|\xc4[\x9e\x9f\xb0\xb1]|\xc5[\x9e\x9f]){%d,}" % en, v)]
    c += [m.group(0).decode("utf-16-le", "replace") for m in re.finditer(rb"(?:(?:[\x20-\x7e\xc7\xd6\xdc\xe7\xf6\xfc]\0)|(?:[\x1e\x1f\x30\x31\x5e\x5f]\x01)){%d,}" % en, v)]
    return list(dict.fromkeys(c))


GURULTU = re.compile(r"^[_.]?(?:_|\.|lib|GLIBC|GCC|std::|St\d|N?S[taso]|Z[NSTL]|runtime|crtstuff|\w+@@|/usr|/build|\w+\.c$|\w+\.s$|\w+\.o$)|^[A-Z\[\\\]^_$ \t\d]{1,7}$|^\W+$|^(?:Unknown|VirtualQuery|VirtualProtect|Mingw|Address|Argument|Overflow|Partial|Total loss|The result|Microsoft|Runtime Error|!This program)")


def ilginc(s):
    s = s.strip()
    return 5 <= len(s) <= 400 and not GURULTU.match(s) and len(set(s)) > 3
