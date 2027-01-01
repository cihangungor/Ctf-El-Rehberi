"""Gizlenmiş PowerShell: ters yazılmış, parçalara bölünmüş, Base64 ve sıkıştırma katmanlı komutları açar (çalıştırmaz)."""
import base64
import binascii
import re
import zlib

IZ = re.compile(r"(?i)\biex\b|invoke-expression|frombase64string|\[char(?:\[\])?\]|-join\s*['\"(]|encodedcommand|new-object|\$env:|powershell|gnirts46esabmorf|noisserpxe-ekovni|tcejbo-wen")
B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _tirnak(s):
    return "'" + s.replace("'", "''") + "'"


def temizle(s):
    """Aynı anlama gelen daha okunur hâli"""
    s = re.sub(r"`(?=[^\n0abfnrtv])", "", s)
    sayi = lambda g: [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", g)]
    harf = lambda q: "".join(chr(x) for x in q if x < 0x110000)
    s = re.sub(r"(?i)\(?\s*\[char\[\]\]\s*\(\s*((?:0x[0-9a-f]+|\d+)(?:\s*,\s*(?:0x[0-9a-f]+|\d+))*)\s*\)\s*(?:-join\s*(?:''|\"\"))?\)?", lambda m: _tirnak(harf(sayi(m.group(1)))), s)
    s = re.sub(r"(?i)\(?\s*(?:\[string\]\s*)?\[char\]\s*\(?(0x[0-9a-f]+|\d+)\)?(?:\s*\+\s*\[char\]\s*\(?(?:0x[0-9a-f]+|\d+)\)?)*\s*\)?", lambda m: _tirnak(harf(sayi(re.sub(r"(?i)\[\w+\]", "", m.group(0))))), s)
    for _ in range(3):
        s = re.sub(r"(?<!')'\s*\+\s*'(?!')|\"\s*\+\s*\"", "", s)

    def bicim(m):
        p = [a or b for a, b in re.findall(r"'((?:[^']|'')*)'|\"([^\"]*)\"", m.group(2))]
        try:
            return _tirnak(re.sub(r"\{(\d+)\}", lambda g: p[int(g.group(1))], m.group(1)))
        except IndexError:
            return m.group(0)
    s = re.sub(r"""(?i)\(?\s*["']((?:[^"'{}]*\{\d+\})+[^"'{}]*)["']\s*-f\s*((?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))*)\s*\)?""", bicim, s)
    for m in list(re.finditer(r"(?i)(?:\.replace\s*\(|-c?replace\s*\(?)\s*\(?'([^'\n]{1,30})'\)?\s*,\s*\(?'((?:''|[^'\n]){0,30})'\)?", s))[:20]:
        bas = s[:m.start()].replace(m.group(1), m.group(2).replace("''", "'"))
        s = bas + s[len(s) - len(s[m.start():]):] if len(bas) == m.start() else bas + s[m.end():]
        break
    return s


def _sikismis(t):
    for a in range(0, 8):
        x = t[a:].rstrip("=")
        x = x[:len(x) // 4 * 4]
        if len(x) < 32:
            return
        try:
            v = base64.b64decode(x)
        except binascii.Error:
            continue
        for w in (-15, 31, 15):
            try:
                d = zlib.decompressobj(w).decompress(v, 5_000_000)
            except zlib.error:
                continue
            if len(d) >= 20 and sum(32 <= c < 127 or c in b"\r\n\t" or c >= 0xC2 for c in d[:3000]) > 0.95 * len(d[:3000]):
                yield d
                return


def ac(yazi, derin=0):
    """[(açıklama, açık yazı)], en son katman en sonda"""
    if derin > 6 or len(yazi) > 2_000_000 or not IZ.search(yazi):
        return []
    c, ters = [], yazi[::-1]
    say = lambda s: len(IZ.findall(s))
    for on, s in (("", yazi), ("ters çevir, ", ters)):
        t = temizle(s)
        duz = re.sub(r"['\"]\s*\+\s*['\"]", "", s)
        for w in dict.fromkeys((t, duz, duz[::-1] if on else duz)):
            for g in sorted(B64.findall(w), key=len, reverse=True)[:5]:
                for d in _sikismis(g):
                    y = d.decode("utf-8", "replace")
                    if y not in [x[1] for x in c] and y != yazi:
                        c.append((f"PowerShell: {on}Base64 ve sıkıştırmayı aç", y))
                        c += ac(y, derin + 1)
                        return c
        if t != s and (not on or say(t) > say(yazi)):
            c.append((f"PowerShell: {on}gizlenmiş harfleri aç", t))
    return c
