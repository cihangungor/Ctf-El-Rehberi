"""Disk imajını açar: E01, parçalı imaj, VMDK, VHD, QCOW2, VDI → ham disk; bölümleri ve dosya listesini çıkarır."""
import os
import re
import shutil
import struct
import subprocess
import zlib

from stegolens.araclar import calistir, var

SEKTOR = 512


class ImajHatasi(Exception):
    pass


# ==================== tür ====================

def dosya_sistemi(b):
    """Bölümün ilk 70 KB'ına bakıp dosya sistemini söyler."""
    if b[3:11] == b"NTFS    ":
        return "NTFS"
    if b[3:11] == b"EXFAT   ":
        return "exFAT"
    if b[3:11] == b"-FVE-FS-" or b[424:440] == bytes.fromhex("3bd66749292ed84a8399f6a339e3d001"):
        return "BitLocker"
    if b[510:512] == b"\x55\xaa" and b[:1] in (b"\xeb", b"\xe9") and (b[54:59] in (b"FAT12", b"FAT16", b"FAT  ") or b[82:87] == b"FAT32" or b[11:13] in (b"\0\2", b"\0\4", b"\0\x08", b"\0\x10") and b[16:17] in (b"\1", b"\2") and b[21:22] in (b"\xf0", b"\xf8") and b[13:14] and b[13] in (1, 2, 4, 8, 16, 32, 64, 128)):
        return "FAT"
    if b[1080:1082] == b"\x53\xef" and struct.unpack("<I", b[1048:1052])[0] <= 6:
        return "ext"
    if b[:4] == b"XFSB":
        return "XFS"
    if b[:6] == b"LUKS\xba\xbe":
        return "LUKS"
    if b[1024:1026] in (b"H+", b"HX", b"BD"):
        return "HFS"
    if b[32:36] == b"NXSB":
        return "APFS"
    if b[32769:32774] == b"CD001":
        return "ISO9660"
    if b[65600:65608] == b"_BHRfS_M":
        return "Btrfs"
    if b[512:520] == b"LABELONE" or b[:8] == b"LABELONE":
        return "LVM"
    if b[8192 + 1372:8192 + 1376] == b"\x54\x19\x01\0" or b[65536 + 1372:65536 + 1376] == b"\x19\x01\x54\x19":
        return "UFS"
    return ""


def tur(yol):
    """disk, ram, dosya: büyük dosyaya bütününü okumadan bakar. (tür, ayrıntı)"""
    n = os.path.getsize(yol)
    with open(yol, "rb") as f:
        b = f.read(70_000)
        f.seek(max(0, n - 512))
        son = f.read(512)
    ad = yol.lower()
    if b[:8] in (b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\r\n\x81\0"):
        return "disk", "E01"
    if b[:8] in (b"LVF\x09\x0d\x0a\xff\x00", b"LEF2\r\n\x81\0"):
        return "disk", "E01"
    if b[:4] == b"KDMV" or b[:21] == b"# Disk DescriptorFile":
        return "disk", "VMDK"
    if b[:4] == b"QFI\xfb":
        return "disk", "QCOW2"
    if b[64:68] == b"\x7f\x10\xda\xbe":
        return "disk", "VDI"
    if b[:8] == b"vhdxfile":
        return "disk", "VHDX"
    if b[:8] == b"conectix" or son[:8] == b"conectix":
        return "disk", "VHD"
    if b[:8] == b"ADSEGMEN":
        return "disk", "AD1"
    if b[:4] == b"AFF1" or b[:3] == b"AFF" and b[3:5] == b"10":
        return "disk", "AFF"
    if son[:4] == b"koly" or b[:4] == b"sprs" or b[:8] == b"encrcdsa":
        return "disk", "DMG"
    if b[:4] == b"EMiL" or b[:8] in (b"PAGEDUMP", b"PAGEDU64") or b[:4] in (b"\xd0\xbe\xd2\xbe", b"\xd1\xba\xd1\xba", b"\xd2\xbe\xd2\xbe", b"\xd3\xbe\xd3\xbe"):
        return "ram", "bellek dökümü"
    if b[:4] in (b"hibr", b"HIBR", b"wake", b"WAKE") and n > 1_000_000:
        return "ram", "hiberfil.sys (uyku dosyası)"
    if b[:4] == b"\x7fELF" and b[16:18] == b"\4\0" and n > 20_000_000:
        return "ram", "bellek dökümü (ELF core)"
    if dosya_sistemi(b) or b[512:520] == b"EFI PART" or b[4096:4104] == b"EFI PART":
        return "disk", "ham imaj"
    if b[510:512] == b"\x55\xaa" and n >= 65536 and n % 512 == 0 and mbr(b[:512]):
        return "disk", "ham imaj"
    if re.search(r"\.(?:mem|vmem|lime|dmp|mdmp|core)$", ad) and n > 10_000_000:
        return "ram", "bellek dökümü"
    if re.search(r"\.(?:img|dd|001|raw|bin|iso|vhd|vmdk|image|disk)$", ad) and n > 1_000_000:
        return ("ram" if n >= 200_000_000 and bellek_mi(yol) else "disk"), "ham imaj"
    if n >= 200_000_000:
        return ("ram" if bellek_mi(yol) else "disk"), "ham imaj"
    if n >= 200_000 and son[:8] == b"EFI PART" and n % 512 == 0:
        return "disk", "ham imaj (baştaki bölüm tablosu silinmiş)"
    return "dosya", ""


BELLEK_IZ = re.compile(rb"KDBG\x40|PsActiveProcessHead|ntkrnlmp\.pdb|ntkrnlpa\.pdb|ntkrpamp\.pdb|Linux version \d+\.\d+[^\n]{10,200}#\d|\\SystemRoot\\system32\\ntoskrnl|BOOT_IMAGE=/|swapper/0\0|kworker/[\d:uH]+\0|S\0y\0s\0t\0e\0m\0R\0o\0o\0t\0=\0C\0:\0|Idle\0{11}")


def bellek_mi(yol):
    """RAM dökümlerinde görülen çekirdek izlerini arar (ilk 1,5 GB)."""
    say, son = set(), b""
    with open(yol, "rb") as f:
        for _ in range(96):
            b = f.read(16 << 20)
            if not b:
                break
            say |= {x[:7] for x in BELLEK_IZ.findall(son + b)}
            son = b[-300:]
            if len(say) >= 3:
                return True
    return len(say) >= 2


# ==================== E01 ====================

class Seyrek:
    """Sıfır dolu blokları diske yazmadan atlayan yazıcı."""

    def __init__(self, yol):
        self.f, self.n = open(yol, "wb"), 0

    def yaz(self, b):
        if b.count(0) == len(b):
            self.f.seek(len(b), 1)
        else:
            self.f.write(b)
        self.n += len(b)

    def kapat(self, boy=None):
        self.f.truncate(boy or self.n)
        self.f.close()


def ewf_parcalari(yol):
    """image.E01 → [image.E01, image.E02, ...]"""
    kok, son = os.path.splitext(yol)
    c = [yol]
    if not re.fullmatch(r"\.[EeLlSs]01", son):
        return c
    h, kucuk = son[1], son[1].islower()
    adlar = [f"{n:02d}" for n in range(2, 100)] + [chr(a) + chr(b) for a in range(65, 91) for b in range(65, 91)]
    for a in adlar:
        y = f"{kok}.{h}{a.lower() if kucuk else a}"
        if not os.path.exists(y):
            break
        c.append(y)
    return c


def ewf_ac(yol, hedef, kontrol=lambda: True):
    """EnCase E01 imajını ham diske çevirir. Vaka bilgilerini döndürür."""
    bilgi, boy, yaz = {}, 0, Seyrek(hedef)
    parca_boy, sek = 32768, 512
    for y in ewf_parcalari(yol):
        n = os.path.getsize(y)
        with open(y, "rb") as f:
            if f.read(8) != b"EVF\x09\x0d\x0a\xff\x00":
                raise ImajHatasi("bu tür (Ex01, L01) desteklenmiyor. FTK Imager ile aç, Ex01 ise sağ tıkla 'Export Disk Image' ile Raw (dd) kaydet; L01 ise 'Export Files' ile dosyaları bir klasöre çıkar, klasörü tarat")
            k, veri_son = 13, 0
            while k + 76 <= n:
                f.seek(k)
                b = f.read(76)
                ad = b[:16].rstrip(b"\0").decode("latin-1")
                sonraki, uz = struct.unpack("<QQ", b[16:32])
                if ad in ("header", "header2") and ad not in bilgi:
                    try:
                        z = zlib.decompress(f.read(uz - 76))
                        bilgi[ad] = z.decode("utf-16" if ad == "header2" else "latin-1", "replace")
                    except zlib.error:
                        pass
                elif ad in ("volume", "disk"):
                    v = f.read(94)
                    _, _, sp, sek, toplam = struct.unpack("<IIIIQ", v[:24])
                    parca_boy, boy = sp * sek, toplam * sek
                elif ad == "sectors":
                    veri_son = k + uz
                elif ad == "table":
                    say, _, taban = struct.unpack("<IIQ", f.read(16))
                    f.read(8)
                    t = struct.unpack(f"<{say}I", f.read(4 * say))
                    for j, o in enumerate(t):
                        if j % 256 == 0 and not kontrol():
                            yaz.kapat(boy)
                            raise ImajHatasi("süre yetmedi, imajın tamamı açılamadı")
                        bas = taban + (o & 0x7FFFFFFF)
                        bit = taban + (t[j + 1] & 0x7FFFFFFF) if j + 1 < say else veri_son if veri_son > bas else k
                        f.seek(bas)
                        p = f.read(bit - bas)
                        if o >> 31:
                            try:
                                p = zlib.decompressobj().decompress(p)
                            except zlib.error:
                                p = b"\0" * parca_boy
                        elif len(p) > 4:
                            p = p[:parca_boy] if len(p) >= parca_boy else p[:-4]
                        yaz.yaz(p)
                elif ad == "hash":
                    bilgi["MD5"] = f.read(16).hex()
                elif ad == "digest":
                    v = f.read(36)
                    bilgi["MD5"] = v[:16].hex()
                    if v[16:36].strip(b"\0"):
                        bilgi["SHA1"] = v[16:36].hex()
                elif ad in ("done", "next"):
                    break
                if sonraki <= k:
                    break
                k = sonraki
    yaz.kapat(boy)
    return bilgi


EWF_AD = {"a": "Açıklama", "c": "Vaka no", "n": "Delil no", "e": "İnceleyen", "t": "Not", "av": "Program sürümü", "ov": "İşletim sistemi", "m": "Alındığı tarih", "u": "Sistem saati", "md": "Disk modeli", "sn": "Disk seri no", "l": "Etiket"}


def ewf_bilgi(b):
    c = []
    t = b.get("header2") or b.get("header") or ""
    s = [x.split("\t") for x in t.replace("\r", "").split("\n")]
    for a, d in zip(s, s[1:]):
        if "c" in a and "e" in a and len(d) >= len(a) - 2:
            for x, y in zip(a, d):
                if x in EWF_AD and y.strip():
                    if x in ("m", "u"):
                        from .zaman import tarih
                        y = tarih(int(y)) if y.isdigit() else y
                    c.append(f"{EWF_AD[x]}: {y.strip()}")
            break
    return c


# ==================== ham diske çevirme ====================

def ham_yap(yol, bicim, gecici, kontrol=lambda: True):
    """(ham dosya yolu, ek bilgi satırları)"""
    bos = shutil.disk_usage(gecici).free
    if bicim == "E01":
        h = os.path.join(gecici, "disk.raw")
        b = ewf_ac(yol, h, kontrol)
        return h, ewf_bilgi(b) + [f"E01 içinde yazan {a}: {b[a]}" for a in ("MD5", "SHA1") if a in b]
    if bicim in ("VMDK", "QCOW2", "VDI", "VHDX", "VHD", "DMG"):
        h = os.path.join(gecici, "disk.raw")
        for ad, komut in (("qemu-img", ["qemu-img", "convert", "-O", "raw", yol, h]),):
            if var(ad):
                try:
                    r = subprocess.run(komut, stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
                    if r.returncode == 0 and os.path.getsize(h) > 512:
                        return h, []
                    hata = r.stderr.decode("utf-8", "replace").strip()[-200:]
                except (OSError, subprocess.SubprocessError) as e:
                    hata = str(e)[:200]
                if bicim == "VHD" and os.path.getsize(yol) % 512 == 0:
                    return yol, []                      # sabit boyutlu VHD zaten ham disktir
                if bicim != "DMG":
                    raise ImajHatasi(f"{bicim} açılamadı: {hata}" + (f" (diskte {bos >> 30} GB boş yer var)" if bos < 5 << 30 else ""))
        if bicim == "DMG" and var("7z"):
            d = os.path.join(gecici, "dmg")
            calistir(["7z", "x", "-y", "-o" + d, yol], 300)
            c = [os.path.join(k, x) for k, _, z in os.walk(d) for x in z]
            if c:
                return max(c, key=os.path.getsize), []
            return yol, []
        if bicim == "VHD":
            return yol, []
        raise ImajHatasi(f"{bicim} açmak için qemu-img gerekir: sudo apt install -y qemu-utils")
    if bicim == "AD1":
        raise ImajHatasi("AD1 desteklenmiyor. FTK Imager'da File > Add Evidence Item > Image File ile aç, soldaki en üst klasöre sağ tıkla, 'Export Files' ile bir klasöre çıkar, sonra klasörü tarat: forensicslens quick klasor stmctf")
    if bicim == "AFF":
        raise ImajHatasi("AFF desteklenmiyor. FTK Imager ile aç, sağ tıkla, 'Export Disk Image' ile Raw (dd) olarak kaydet")
    m = re.fullmatch(r"(.*\.)(0*)([01])", yol)
    if m and os.path.exists(f"{m.group(1)}{int(m.group(3)) + 1:0{len(m.group(2)) + 1}d}"):   # challenge.001, .002, ...
        h, n, g = os.path.join(gecici, "disk.raw"), int(m.group(3)), len(m.group(2)) + 1
        with open(h, "wb") as f:
            while os.path.exists(f"{m.group(1)}{n:0{g}d}"):
                with open(f"{m.group(1)}{n:0{g}d}", "rb") as p:
                    shutil.copyfileobj(p, f, 8 << 20)
                n += 1
        return h, [f"{n - int(m.group(3))} parça birleştirildi"]
    return yol, []


# ==================== bölümler ====================

class Bolum:
    def __init__(self, bas, boy, ad, fs="", silik=False):
        self.bas, self.boy, self.ad, self.fs, self.silik = bas, boy, ad, fs, silik      # bayt cinsinden
        self.etiket, self.dosyalar, self.no, self.ek, self.blok = "", [], 0, [], 512


def mbr(b):
    """[(tür, başlangıç sektörü, sektör sayısı)] veya geçersizse []"""
    c = []
    if b[510:512] != b"\x55\xaa":
        return c
    for i in range(4):
        e = b[446 + i * 16:462 + i * 16]
        if e[0] not in (0, 0x80):
            return []
        bas, n = struct.unpack("<II", e[8:16])
        if e[4] and n:
            c.append((e[4], bas, n))
    return c


MBR_TUR = {1: "FAT12", 4: "FAT16", 5: "genişletilmiş", 6: "FAT16", 7: "NTFS/exFAT", 11: "FAT32", 12: "FAT32", 14: "FAT16", 15: "genişletilmiş", 0x27: "Windows kurtarma", 0x82: "Linux takas (swap)", 0x83: "Linux", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xAF: "Mac HFS+", 0xEE: "GPT", 0xEF: "EFI"}
GPT_TUR = {"c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI sistem", "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft ayrılmış", "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Windows veri", "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux", "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows kurtarma", "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux takas (swap)", "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM"}


def guid(b):
    a, c, d = struct.unpack("<IHH", b[:8])
    return f"{a:08x}-{c:04x}-{d:04x}-{b[8:10].hex()}-{b[10:16].hex()}"


def bolumler(f, n):
    """Bölüm tablosunu okur, tabloda olmayan (silinmiş) bölümleri de arar. (bölümler, notlar)"""
    def oku(k, m):
        f.seek(k)
        return f.read(m)
    b, c, notlar = oku(0, 70_000), [], []
    fs = dosya_sistemi(b)
    if fs:
        c = [Bolum(0, n, "Bölüm tablosu yok, tek parça", fs)]
        if fs == "LVM":
            c += [Bolum(bas, boy, "LVM içindeki bölüm", t) for bas, boy, t, _ in kayip_bolumler(f, n, c)]
        return c, notlar
    sek = 512
    gpt = None
    for s in (512, 4096):
        for k in (s, n - s):
            if k > 0 and gpt is None and oku(k, 8) == b"EFI PART":
                gpt, sek = k, s
    if gpt is not None:
        h = oku(gpt, 92)
        tablo, say, uz = struct.unpack("<QII", h[72:88])
        if gpt != sek:
            notlar.append("Diskin başındaki bölüm tablosu (GPT) silinmiş veya bozuk, sondaki yedeğinden okundu")
        for i in range(min(say, 256)):
            e = oku(tablo * sek + i * uz, uz)
            if len(e) >= 128 and e[:16].strip(b"\0"):
                bas, bit = struct.unpack("<QQ", e[32:48])
                ad = e[56:128].decode("utf-16-le", "replace").split("\0")[0]
                c.append(Bolum(bas * sek, (bit - bas + 1) * sek, (GPT_TUR.get(guid(e[:16]), "") + (f" '{ad}'" if ad else "")).strip() or "GPT bölümü"))
    else:
        for t, bas, uz in mbr(b[:512]):
            if t in (5, 15, 0x85):                      # genişletilmiş bölüm: zincirleme
                k, g = bas, 0
                while g < 64:
                    e = mbr(oku(k * 512, 512))
                    g += 1
                    ic = [x for x in e if x[0] not in (5, 15, 0x85)]
                    for t2, b2, u2 in ic[:1]:
                        c.append(Bolum((k + b2) * 512, u2 * 512, MBR_TUR.get(t2, f"tür 0x{t2:02x}")))
                    son = [x for x in e if x[0] in (5, 15, 0x85)]
                    if not son:
                        break
                    k = bas + son[0][1]
            elif t != 0xEE:
                c.append(Bolum(bas * 512, uz * 512, MBR_TUR.get(t, f"tür 0x{t:02x}")))
    c = [x for x in c if x.bas < n]
    for x in c:
        x.fs = dosya_sistemi(oku(x.bas, 70_000))
    # tabloda olmayan veya önyükleme sektörü bozulmuş bölümler
    for bas, boy, fs, ek in kayip_bolumler(f, n, c):
        ay = next((x for x in c if x.bas == bas), None)
        if ay:
            if not ay.fs:
                ay.fs, ay.ek = fs, ek
        else:
            c.append(Bolum(bas, boy, "TABLODA YOK, silinmiş bölüm olabilir", fs, True))
            c[-1].ek = ek
    return sorted(c, key=lambda x: x.bas), notlar


def kayip_bolumler(f, n, bilinen):
    """Diski tarayıp tabloda olmayan dosya sistemlerini bulur: [(başlangıç, boy, tür, ek)]"""
    dolu = [(x.bas, x.bas + (4096 if x.fs == "LVM" else x.boy)) for x in bilinen if x.fs]      # LVM'in içindeki dosya sistemini de ara
    c, k, adim = [], 0, 1 << 20
    kapali = lambda q: any(a <= q < b for a, b in dolu) or any(a <= q < a + b for a, b, _, _ in c)
    # boş alanlarda her sektöre, dolu alanlarda hiç bakma
    while k < n and k < 1 << 43:
        for a, b in dolu + [(a, a + b) for a, b, _, _ in c]:
            if a <= k < b:
                k = b
                break
        else:
            f.seek(k)
            b = f.read(adim + 4096)
            if not b:
                break
            if b.count(0) != len(b):
                for m in re.finditer(rb"NTFS    |EXFAT   |-FVE-FS-|FAT(?:12|16|32)   |LUKS\xba\xbe|XFSB\0\0", b[:adim + 90]):
                    q, i = m.group(0), m.start()
                    e = i - (3 if q[:1] in b"NE-" and q != b"NTFSB" else 82 if q == b"FAT32   " else 54 if q[:3] == b"FAT" else 0)
                    if e < 0 or (k + e) % 512 or kapali(k + e) or e >= adim:
                        continue
                    s = b[e:e + 512]
                    fs = dosya_sistemi(s + b"\0" * 2000)
                    if not fs:
                        continue
                    boy = _boy(s, fs) or n - k - e
                    yedek = fs == "NTFS" and k + e >= boy - 512 and _ntfs_mi(f, k + e + 512 - boy, s) or fs == "FAT" and e >= 6 * 512 and s[82:87] == b"FAT32" and not kapali(k + e - 6 * 512) and _kopya(f, k + e, 6)
                    if yedek:                           # yedek önyükleme sektörü: asıl bölüm daha önce başlıyor
                        bas = k + e + 512 - boy if fs == "NTFS" else k + e - 6 * 512
                        if bas >= 0 and not kapali(bas):
                            c.append((bas, boy, fs, ["Önyükleme sektörü bozuk, yedeğinden onarıldı", (bas, s)]))
                        continue
                    c.append((k + e, boy, fs, []))
                for e in range(1024 if k == 0 else 0, len(b) - 100, 512):      # ext: sihirli sayı 1080. baytta
                    if b[e + 56:e + 58] == b"\x53\xef" and k + e >= 1024 and not kapali(k + e - 1024):
                        s = b[e:e + 100]
                        blk, ilk, lg = struct.unpack("<I", s[4:8])[0], struct.unpack("<I", s[20:24])[0], struct.unpack("<I", s[24:28])[0]
                        grup = struct.unpack("<H", s[90:92])[0]
                        if lg <= 6 and blk and ilk <= 1 and grup == 0 and struct.unpack("<I", s[32:36])[0]:
                            c.append((k + e - 1024, blk * (1024 << lg), "ext", []))
            k += adim
    return c


def _boy(s, fs):
    if fs == "NTFS":
        return (struct.unpack("<Q", s[40:48])[0] + 1) * struct.unpack("<H", s[11:13])[0]
    if fs == "exFAT":
        return struct.unpack("<Q", s[72:80])[0] << s[108]
    if fs == "FAT":
        return (struct.unpack("<H", s[19:21])[0] or struct.unpack("<I", s[32:36])[0]) * struct.unpack("<H", s[11:13])[0]
    if fs == "BitLocker":
        return 0
    return 0


def _ntfs_mi(f, bas, s):
    """Yedek NTFS sektörünün gösterdiği yerde gerçekten $MFT var mı?"""
    if bas < 0:
        return False
    kume = struct.unpack("<H", s[11:13])[0] * s[13]
    f.seek(bas + struct.unpack("<Q", s[48:56])[0] * kume)
    return f.read(4) in (b"FILE", b"BAAD")


def _kopya(f, k, n):
    f.seek(k - n * 512)
    a = f.read(512)
    return a[510:512] != b"\x55\xaa" or a[82:87] != b"FAT32"


# ==================== dosya listesi ====================

class Dosya:
    """Diskteki bir dosya (silinmiş olabilir)."""
    __slots__ = ("yol", "no", "silik", "boy", "ez", "dz", "cz", "oz", "bolum", "klasor", "hedef", "akis", "yeniden")

    def __init__(self, yol, no, boy, zaman, bolum):
        self.silik = self.yeniden = False
        self.hedef = ""
        for son, a in ((" (deleted-realloc)", True), (" (deleted)", False)):
            if yol.endswith(son):
                yol, self.silik, self.yeniden = yol[:-len(son)], True, a
        if " -> " in yol:
            yol, self.hedef = yol.split(" -> ", 1)
        self.yol, self.no, self.boy, self.bolum = yol.lstrip("/"), no, boy, bolum
        self.ez, self.dz, self.cz, self.oz = zaman          # erişim, değişiklik, kayıt değişikliği, oluşturma
        self.klasor = False
        ad = self.yol.rsplit("/", 1)[-1]
        self.akis = ad.split(":", 1)[1] if ":" in ad and re.search(r"-128-\d+$", no) and not ad.startswith("$") else ""

    @property
    def ad(self):
        return self.yol.rsplit("/", 1)[-1]

    @property
    def uzanti(self):
        return os.path.splitext(self.ad.split(":")[0].lower())[1].lstrip(".")


def _tsk(komut, sure):
    try:
        p = subprocess.run(komut, stdin=subprocess.DEVNULL, capture_output=True, timeout=max(2, sure))
        return p.stdout, p.stderr
    except (OSError, subprocess.SubprocessError):
        return b"", b""


TSK_FS = {"NTFS": "ntfs", "FAT": "fat", "exFAT": "exfat", "ext": "ext", "HFS": "hfs", "ISO9660": "iso9660", "UFS": "ufs"}


def listele(ham, b, sure):
    """Bölümdeki bütün dosyalar, silinenler dahil. Hata yazısını döndürür."""
    if b.fs not in TSK_FS or not var("fls"):
        return "" if b.fs in TSK_FS else "desteklenmiyor"
    konum = ["-o", str(b.bas // SEKTOR)]
    o, h = _tsk(["fls", "-r", "-p", "-m", "", "-f", TSK_FS[b.fs], *konum, ham], sure)
    if not o:
        o, h = _tsk(["fls", "-r", "-p", "-m", "", *konum, ham], sure)
    for s in o.decode("utf-8", "replace").split("\n"):
        p = s.rsplit("|", 9)
        if len(p) != 10 or not p[0].startswith("0|"):
            continue
        yol = p[0][2:]
        if " ($FILE_NAME)" in yol:
            continue
        try:
            z = tuple(int(x) for x in p[6:10])
            d = Dosya(yol, p[1], int(p[5]), z, b)
        except ValueError:
            continue
        d.klasor = p[2][2:3] == "d" or p[2][:1] == "d"
        b.dosyalar.append(d)
    f, _ = _tsk(["fsstat", "-o", str(b.bas // SEKTOR), ham], 30)
    f = f.decode("utf-8", "replace")
    m = re.search(r"^(?:Volume (?:Name|Label \(Root Directory\)|Label \(Boot Sector\))|Volume Identifier|Volume Name)[^:\n]*: *(\S.*)$", f, re.M)
    b.etiket = m.group(1).strip() if m and m.group(1).strip() != "NO NAME" else ""
    m = re.search(r"^(?:Volume Serial Number|Volume ID|Volume Id)[^:\n]*: *(\S.*)$", f, re.M | re.I)
    if m:
        b.ek = b.ek + [f"Seri no: {m.group(1).strip()}"]
    m = re.search(r"^(?:Block Size|Cluster Size|Sector Size)[^:\n]*: *(\d+)", f, re.M)
    for a in ("Block Size", "Cluster Size"):
        m = re.search(rf"^{a}[^:\n]*: *(\d+)", f, re.M) or m
    b.blok = int(m.group(1)) if m else 512
    if b.fs == "FAT":
        b.blok = 512
    return "" if b.dosyalar or o else h.decode("utf-8", "replace").strip()[:200]


def icerik(ham, d, sure=60, n=200_000_000):
    """Dosyanın içeriği (silinmişse kurtarılabilen kısmı)."""
    o, _ = _tsk(["icat", *(["-r"] if d.silik else []), "-o", str(d.bolum.bas // SEKTOR), ham, d.no], sure)
    return o[:n]


def dosya_bul(ham, b, konum, sure=60):
    """Diskteki bir baytın hangi dosyada olduğunu bulur."""
    o, _ = _tsk(["ifind", "-o", str(b.bas // SEKTOR), "-d", str((konum - b.bas) // b.blok), ham], sure)
    m = re.match(rb"(\d+)", o.strip())
    if not m:
        return None
    no = m.group(1).decode()
    if no == "0" and b.fs == "NTFS":
        return "mft"
    return next((d for d in b.dosyalar if d.no.split("-")[0] == no and not d.akis), None)
