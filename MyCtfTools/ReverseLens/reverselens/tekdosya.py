"""Tek dosyalık .NET (Core) programı: exe'nin içine paketlenmiş asıl .dll dosyalarını çıkarır."""
import re
import struct
import zlib

IMZA = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
CERCEVE = re.compile(r"(?i)^(?:System\.|Microsoft\.|WindowsBase|mscorlib|netstandard|PresentationCore|PresentationFramework|UIAutomation|ReachFramework|DirectWriteForwarder|WindowsFormsIntegration|Accessibility|clr|coreclr|hostfxr|hostpolicy|mscordaccore|Newtonsoft\.Json|.*\.r2r\.dll$|.*\.resources\.dll$)")
TUR = {1: "assembly", 2: "native", 3: "deps", 4: "runtimeconfig", 5: "sembol"}


def bas(v):
    """Paket başlığının yeri; 0: yalnızca başlatıcı (asıl .dll yanında ayrı dosya), None: .NET başlatıcısı değil"""
    i = v.find(IMZA)
    if i < 8:
        return None
    b, = struct.unpack("<q", v[i - 8:i])
    return b if 0 <= b < len(v) - 12 else None


def dosyalar(v, b):
    """[(ad, tür, içerik)]"""
    surum, _, n = struct.unpack("<IIi", v[b:b + 12])
    p = b + 12

    def yazi():
        nonlocal p
        k = u = 0
        while True:
            x = v[p]
            p += 1
            u |= (x & 127) << k
            k += 7
            if x < 128:
                break
        s = v[p:p + u].decode("utf-8", "replace")
        p += u
        return s
    yazi()
    if surum >= 2:
        p += 40
    c = []
    for _ in range(min(n, 5000)):
        yer, boy = struct.unpack("<qq", v[p:p + 16])
        p += 16
        sik = 0
        if surum >= 6:
            sik, = struct.unpack("<q", v[p:p + 8])
            p += 8
        t = v[p]
        p += 1
        c.append((yazi(), TUR.get(t, "diğer"), yer, boy, sik))
    return c


def ac(m, i):
    """Bulunduysa asıl programı incelemeye verir → True: başlatıcının kendisine bakmaya gerek yok"""
    b = bas(i.v)
    if b is None:
        return False
    if b == 0:
        m.not_al(f"{i.kisa()}: bu dosya .NET başlatıcısı, asıl program aynı adlı .dll dosyasında. .dll dosyasını da aynı klasöre koy, klasörü ver")
        return False
    try:
        d = dosyalar(i.v, b)
    except (struct.error, IndexError):
        return False
    m.r.ekle("PROGRAM", f"  Tek dosyalık .NET programı: içinde {len(d)} dosya var. Asıl program cikan_dosyalar/ klasörüne çıkarıldı, dnSpy veya ILSpy ile açılır")
    m.durum(f"{i.kisa()}: tek dosyalık .NET programı, içindeki {len(d)} dosyadan asıl program çıkarılıyor")
    ana = next((a[:-len(".runtimeconfig.json")] for a, t, *_ in d if a.endswith(".runtimeconfig.json")), "")
    say = 0
    for ad, t, yer, boy, sik in sorted(d, key=lambda x: x[0] != ana + ".dll"):
        kendi = ad == ana + ".dll" or t not in ("deps", "runtimeconfig") and not CERCEVE.match(ad.rsplit("/", 1)[-1])
        if not kendi or say >= 12 or boy > 50_000_000:
            continue
        x = i.v[yer:yer + (sik or boy)]
        if sik:
            try:
                x = zlib.decompressobj(-15).decompress(x, 100_000_000)
            except zlib.error:
                continue
        say += 1
        m.dosya(x, i, f"Tek dosyalık .NET programının içindeki {ad}", ad=ad.rsplit("/", 1)[-1], goster=60 if ad == ana + ".dll" else 0)
    return say > 0
