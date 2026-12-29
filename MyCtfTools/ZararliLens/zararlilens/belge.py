"""Zararlı belge ve betikler: Office makrosu, PDF, kısayol (LNK), RTF, gizlenmiş PowerShell."""
import base64
import re
import struct
import zlib

MAKRO = [(r"(?i)\b(?:Auto_?Open|AutoExec|Document_Open|Workbook_Open|AutoClose|Document_Close|DocumentOpen)\b", "belge açılınca kendiliğinden çalışıyor"), (r"(?i)\bShell\b|WScript\.Shell|Shell\.Application", "komut çalıştırıyor"), (r"(?i)XMLHTTP|WinHttpRequest|URLDownloadToFile|InternetExplorer\.Application", "internete bağlanıyor"), (r"(?i)ADODB\.Stream|SaveToFile|CreateTextFile", "diske dosya yazıyor"), (r"(?i)\bpowershell", "PowerShell çalıştırıyor"), (r"(?i)CreateObject", "Windows nesnesi oluşturuyor"), (r"(?i)Environ\(", "ortam değişkenine bakıyor"), (r"(?i)\bLib \"", "Windows işlevlerini doğrudan çağırıyor"), (r"(?i)StrReverse|Chr\(\d+\)|Xor ", "yazılarını gizlemiş")]


def makro(m, i, ad, kod):
    y = m.t.cikti(f"makro_{i.guvenli()}_{ad}.vba", kod)
    m.zr.ekle("MAKRO VE BETİK", f"Makro bulundu: {ad} ({kod.count(chr(10)) + 1} satır). Kodu: {y}")
    for d, a in MAKRO:
        if re.search(d, kod):
            m.zr.ekle("MAKRO VE BETİK", f"  makro {a}")
    from reverselens import betik
    b = kod.encode("utf-8", "replace")
    m.metin(b, i, f"Office makrosunu oku ({ad})")
    betik.temizle(m, i, b, "vbs", f"Office makrosunu oku ({ad})")
    # Chr(104) & Chr(116)... ve StrReverse("...")
    w = re.sub(r'"\s*[&+]\s*(?:_\s*\n\s*)?"', "", re.sub(r"(?i)chrw?\$?\((\d{1,3})\)", lambda x: '"' + chr(int(x.group(1))) + '"', kod))
    w = re.sub(r'(?i)StrReverse\(\s*"([^"]*)"\s*\)', lambda x: '"' + x.group(1)[::-1] + '"', w)
    if w != kod:
        m.metin(w, i, f"Office makrosunu oku ({ad})", "parçalı yazıları birleştir")
    for x in re.findall(r"(?:\d{2,3}\s*,\s*){8,}\d{2,3}", kod):
        d = [int(q) for q in re.findall(r"\d+", x)]
        if max(d) < 256:
            m.metin(bytes(d), i, f"Office makrosunu oku ({ad})", "sayı dizisini yazıya çevir")


def pdf(m, i):
    v = i.v
    nes = [v]
    for x in list(re.finditer(rb"stream\r?\n", v))[:2000]:
        e = v.find(b"endstream", x.end())
        d = v[x.end():e if e > 0 else None]
        try:
            y = zlib.decompressobj().decompress(d, 5_000_000)
        except zlib.error:
            continue
        nes.append(y)
    t = b"\n".join(nes)
    for d, a in ((rb"/OpenAction|/AA\b", "açılınca bir eylem yapıyor (OpenAction)"), (rb"/Launch", "program başlatıyor (Launch)"), (rb"/JavaScript|/JS\b", "JavaScript içeriyor"), (rb"/EmbeddedFile", "içine dosya gömülmüş"), (rb"/ObjStm", "nesnelerini sıkıştırarak gizlemiş"), (rb"/JBIG2Decode|/RichMedia", "açık barındırabilen içerik var")):
        if re.search(d, t):
            m.zr.ekle("MAKRO VE BETİK", f"PDF {a}")
    for x in re.finditer(rb"/(?:JS|URI|F|Win)\s*\(((?:\\.|[^\\)])*)\)", t):
        y = re.sub(rb"\\([()\\])", rb"\1", x.group(1))
        m.metin(y, i, "PDF içindeki eylem")
    for x in re.finditer(rb"/JS\s*<([0-9A-Fa-f\s]+)>", t):
        m.metin(bytes.fromhex(re.sub(rb"\s", b"", x.group(1)).decode().ljust(2, "0")), i, "PDF içindeki JavaScript")
    for y in nes[1:]:
        if re.search(rb"(?i)eval\(|unescape\(|app\.|this\.exportDataObject|function", y[:200_000]):
            z = m.t.cikti(f"pdf_{i.guvenli()}.js", y)
            m.zr.ekle("MAKRO VE BETİK", f"PDF içindeki JavaScript: {z}")
            m.metin(y, i, "PDF içindeki JavaScript")


def kisayol(m, i):
    from forensicslens.izler import lnk
    try:
        c = lnk(i.v)
    except (struct.error, IndexError, ValueError):
        return
    if not c:
        return
    k = f"{c.get('hedef', '')} {c.get('args', '')}".strip()
    m.zr.ekle("ÇALIŞTIRDIĞI KOMUTLAR", f"Kısayol (LNK) şunu çalıştırıyor: {k}")
    for a, ad in (("simge", "Simgesini aldığı yer"), ("aciklama", "Açıklaması"), ("pc", "Yapıldığı bilgisayar"), ("mac", "MAC adresi")):
        if c.get(a):
            m.zr.ekle("DİĞER İPUÇLARI", f"Kısayol, {ad}: {c[a]}")
    m.metin(k, i, "Kısayoldaki komut")


def rtf(m, i):
    for x in re.finditer(rb"\\objdata\s*((?:[0-9a-fA-F\s]|\\\w+\s?|\{|\})+)", i.v):
        h = re.sub(rb"\\\w+\s?|[^0-9a-fA-F]", b"", x.group(1))
        d = bytes.fromhex(h[:len(h) // 2 * 2].decode())
        m.zr.ekle("MAKRO VE BETİK", f"RTF içine gömülü nesne var ({len(d)} bayt)")
        if b"\x02\xce\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F" in d or b"Equation.3" in d:
            m.zr.ekle("MAKRO VE BETİK", "Equation Editor nesnesi: CVE-2017-11882 açığını kullanıyor olabilir")
        k = d.find(b"\xd0\xcf\x11\xe0")
        m.dosya(d[k:] if k >= 0 else d, i, "RTF içindeki nesneyi al")
        m.metin(d, i, "RTF içindeki nesneyi al", sozcuk=False)


def powershell(m, i, y, *islem):
    """-EncodedCommand ve FromBase64String katmanları → çıkan yazılar"""
    c, gor, kuy = [], set(), [y]
    while kuy and len(gor) < 60:
        s = kuy.pop()
        if s in gor:
            continue
        gor.add(s)
        for x in re.finditer(r"(?i)(?:-e(?:nc?|ncodedcommand|c)?\s+|FromBase64String\(\s*['\"]|atob\(\s*['\"]|b64decode\(\s*b?['\"])([A-Za-z0-9+/=]{16,})", s):
            try:
                d = base64.b64decode(x.group(1) + "===")
            except ValueError:
                continue
            ad = "Base64"
            for f, a in ((lambda b: zlib.decompress(b, 31), "Gzip"), (lambda b: zlib.decompress(b, -15), "Deflate"), (lambda b: zlib.decompress(b), "Zlib")):
                try:
                    d, ad = f(d), f"Base64 → {a}"
                    break
                except zlib.error:
                    pass
            if d[:2] == b"MZ" or d[:4] == b"\x7fELF":
                m.dosya(d, i, *islem, f"Betikteki {ad} verisini aç")
                continue
            if d.count(b"\0") > len(d) * 0.3:
                w = d.decode("utf-16-le", "replace")
            else:
                w = d.decode("utf-8", "replace")
            if w and sum(q.isprintable() or q in "\r\n\t" for q in w) > len(w) * 0.95:
                m.metin(w, i, *islem, f"Betikteki {ad} verisini aç")
                m.zr.ekle("MAKRO VE BETİK", f"Gizlenmiş komut ({ad}): {w[:600]}")
                c.append(w)
                kuy.append(w)
            elif len(d) >= 32:
                m.kabuk_kodu_bak(d, i, f"Betikteki {ad} verisi")
    return c
