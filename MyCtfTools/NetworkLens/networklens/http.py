"""TCP konuşmasından HTTP isteklerini, cevaplarını ve gövdelerini ayırır."""
import re
import subprocess
import zlib

ISTEK = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|[A-Z]{3,12}) (\S+) HTTP/1\.[01]\r?\n")
CEVAP = re.compile(rb"HTTP/1\.[01] (\d{3})([^\r\n]*)\r?\n")


def _bas(v, p):
    """(başlıklar, gövdenin başladığı yer)"""
    m = re.compile(rb"\r?\n\r?\n").search(v, max(0, p - 2))
    if not m:
        return None, len(v)
    c = []
    for s in v[p:m.start()].split(b"\n"):
        a, _, b = s.partition(b":")
        if b:
            c.append((a.strip().decode("latin-1"), b.strip()))
    return c, m.end()


def _al(c, ad):
    return next((b for a, b in c if a.lower() == ad), b"")


def _govde(c, v, p, cevap):
    """(gövde, bittiği yer)"""
    if b"chunked" in _al(c, "transfer-encoding").lower():
        g = b""
        while True:
            m = re.compile(rb"\s*([0-9a-fA-F]+)[^\r\n]*\r?\n").match(v, p)
            if not m:
                break
            n = int(m.group(1), 16)
            p = m.end()
            if n == 0:
                e = v.find(b"\n", p)
                p = e + 1 if e >= 0 else len(v)
                break
            g += v[p:p + n]
            p += n
    elif _al(c, "content-length").isdigit():
        n = int(_al(c, "content-length"))
        g, p = v[p:p + n], p + n
    elif cevap:
        m = CEVAP.search(v, p)
        e = m.start() if m else len(v)
        g, p = v[p:e], e
    else:
        g = b""
    k = _al(c, "content-encoding").lower()
    if k in (b"gzip", b"deflate", b"x-gzip"):
        for w in (47, 15, -15):
            try:
                g = zlib.decompressobj(w).decompress(g)
                break
            except zlib.error:
                pass
    elif k in (b"br", b"zstd") and g:
        try:
            r = subprocess.run([{"br": "brotli", "zstd": "zstd"}[k.decode()], "-dc"], input=g, capture_output=True, timeout=20)
            g = r.stdout if r.returncode == 0 and r.stdout else g
        except (OSError, subprocess.SubprocessError):
            pass
    return g, p


def istekler(v):
    """[(yöntem, adres, başlıklar, gövde, konum)]"""
    c, p = [], 0
    while True:
        m = ISTEK.search(v, p)
        if not m:
            return c
        b, g = _bas(v, m.end())
        if b is None:
            c.append((m.group(1).decode(), m.group(2), [], b"", m.start()))
            return c
        govde, p = _govde(b, v, g, False)
        c.append((m.group(1).decode(), m.group(2), b, govde, m.start()))
        p = max(p, m.end())


def cevaplar(v, yontemler=()):
    """[(kod, başlıklar, gövde, konum)]"""
    c, p = [], 0
    while True:
        m = CEVAP.search(v, p)
        if not m:
            return c
        b, g = _bas(v, m.end())
        if b is None:
            c.append((int(m.group(1)), [], b"", m.start()))
            return c
        kod = int(m.group(1))
        n = len([x for x in c if x[0] >= 200])
        if kod in (204, 304) or kod < 200 or n < len(yontemler) and yontemler[n] == "HEAD":
            govde, p = b"", g
        else:
            govde, p = _govde(b, v, g, True)
        c.append((kod, b, govde, m.start()))
        p = max(p, m.end())


def coklu(tur, govde):
    """multipart/form-data ile yüklenen dosyalar: [(alan, dosya adı, içerik)]"""
    m = re.search(rb"boundary=\"?([^\";\s]+)", tur)
    if not m:
        return
    for p in govde.split(b"--" + m.group(1))[1:]:
        b, _, i = p.partition(b"\r\n\r\n")
        if not i:
            continue
        i = i[:-2] if i.endswith(b"\r\n") else i
        ad = re.search(rb'name="([^"]*)"', b)
        dosya = re.search(rb'filename="([^"]*)"', b)
        yield (ad.group(1) if ad else b"").decode("utf-8", "replace"), dosya.group(1).decode("utf-8", "replace") if dosya else None, i
