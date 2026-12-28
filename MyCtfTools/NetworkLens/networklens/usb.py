"""USB kaydı: klavyede basılan tuşlar, farenin çizdiği yol, USB belleğe yazılan dosyalar."""
import struct

import numpy as np

TUS = {**{k: (chr(93 + k), chr(61 + k)) for k in range(4, 30)}, **{30 + k: (a, b) for k, (a, b) in enumerate(zip("1234567890", "!@#$%^&*()"))},
       44: (" ", " "), 45: ("-", "_"), 46: ("=", "+"), 47: ("[", "{"), 48: ("]", "}"), 49: ("\\", "|"), 50: ("#", "~"), 51: (";", ":"), 52: ("'", '"'), 53: ("`", "~"), 54: (",", "<"), 55: (".", ">"), 56: ("/", "?"), 100: ("\\", "|"),
       84: ("/", "/"), 85: ("*", "*"), 86: ("-", "-"), 87: ("+", "+"), 88: ("\n", "\n"), 40: ("\n", "\n"), 43: ("\t", "\t"), 99: (".", "."), **{88 + k: (c, c) for k, c in enumerate("1234567890", 1)}}
# Türkçe Q klavyede yeri değişen tuşlar
TR = {30: ("1", "!"), 31: ("2", "'"), 32: ("3", "^"), 33: ("4", "+"), 34: ("5", "%"), 35: ("6", "&"), 36: ("7", "/"), 37: ("8", "("), 38: ("9", ")"), 39: ("0", "="), 45: ("*", "?"), 46: ("-", "_"), 47: ("ğ", "Ğ"), 48: ("ü", "Ü"), 49: (",", ";"), 50: (",", ";"),
      51: ("ş", "Ş"), 52: ("i", "İ"), 53: ('"', "é"), 54: ("ö", "Ö"), 55: ("ç", "Ç"), 56: (".", ":"), 12: ("ı", "I"), 100: ("<", ">")}
TR_ALTGR = {36: "{", 37: "[", 38: "]", 39: "}", 20: "@", 45: "\\", 100: "|", 32: "#", 33: "$", 48: "~", 49: "`"}


def ayir(tur, d):
    """(cihaz, uç nokta, yön: içeri mi, veri)"""
    if tur == 249 and len(d) >= 27:                          # USBPcap
        h = struct.unpack("<H", d[:2])[0]
        bus, cih, uc, aktarim, n = struct.unpack("<HHBBI", d[17:27])
        return (bus, cih), uc, bool(uc & 128), aktarim, d[h:h + n]
    if tur in (189, 220) and len(d) >= 48:                   # Linux usbmon
        tip, aktarim, uc, cih, bus = d[8], d[9], d[10], d[11], struct.unpack("<H", d[12:14])[0]
        n = struct.unpack("<I", d[36:40])[0]
        h = 64 if tur == 220 else 48
        if tip == ord("S") and uc & 128 or tip == ord("C") and not uc & 128:
            return None
        return (bus, cih), uc, bool(uc & 128), {1: 1, 2: 2, 3: 3, 0: 0}.get(aktarim, 9), d[h:h + n]
    return None


def klavye(raporlar):
    """HID klavye raporları (8 bayt) → {'yazi', 'tr', 'ham'}"""
    c, tr, ham, onceki, caps = [], [], [], set(), False
    for r in raporlar:
        mod, t = r[0], [x for x in r[2:8] if x > 3]
        ust, altgr = bool(mod & 0x22), bool(mod & 0x40)
        for x in t:
            if x in onceki:
                continue
            if x == 57:
                caps = not caps
                ham.append("[CAPS]")
            elif x == 42:
                ham.append("[SİL]")
                if c:
                    c.pop()
                if tr:
                    tr.pop()
            elif x in TUS:
                a, b = TUS[x]
                h = b if ust != (caps and a.isalpha()) else a
                c.append(h)
                a, b = TR.get(x, TUS[x])
                tr.append(TR_ALTGR.get(x, a) if altgr else b if ust != (caps and a.isalpha()) else a)
                ham.append(h if h != "\n" else "[ENTER]\n")
            else:
                ham.append({41: "[ESC]", 79: "[SAĞ]", 80: "[SOL]", 81: "[AŞAĞI]", 82: "[YUKARI]", 74: "[HOME]", 77: "[END]", 76: "[DEL]"}.get(x, f"[{x}]"))
        onceki = set(t)
    return "".join(c), "".join(tr), "".join(ham)


def fare(raporlar):
    """Farenin yolu: (sol tuş basılıyken çizilenler, tüm yol) resimleri"""
    from PIL import Image, ImageDraw
    n = max(set(map(len, raporlar)), key=[len(r) for r in raporlar].count)
    r = np.array([list(x) for x in raporlar if len(x) == n], np.uint8)
    if n == 4 or n == 3:
        bir = [(0, 1, 2, 1)]
    else:
        bir = [(0, 1, 2, 1), (1, 2, 3, 1), (0, 2, 4, 2), (1, 2, 4, 2), (1, 3, 5, 2)]    # (tuş, x, y, bayt sayısı)
    en = None
    for t, x, y, b in bir:
        if y + b > n:
            continue
        if b == 1:
            dx, dy = r[:, x].astype(np.int8).astype(int), r[:, y].astype(np.int8).astype(int)
        else:
            dx, dy = ((r[:, k].astype(int) | r[:, k + 1].astype(int) << 8) for k in (x, y))
            dx, dy = ((d + 32768) % 65536 - 32768 for d in (dx, dy))
        if (r[:, t] & 0xF8).any() or np.abs(dx).max() > 2000 or np.abs(dy).max() > 2000 or not dx.any() or not dy.any():
            continue
        puan = (np.abs(np.diff(dx)).mean() + np.abs(np.diff(dy)).mean()) / (np.abs(dx).mean() + np.abs(dy).mean() + 1e-9)
        if en is None or puan < en[0]:
            en = (puan, r[:, t] & 1, np.cumsum(dx), np.cumsum(dy))
    if en is None:
        return
    _, bas, X, Y = en
    for ad, sec in (("sol tuş basılıyken çizilenler", bas > 0), ("bütün hareketler", np.ones(len(X), bool))):
        if sec.sum() < 10:
            continue
        a, b = X[sec].min(), Y[sec].min()
        w, h = np.ptp(X[sec]) + 1, np.ptp(Y[sec]) + 1
        o = min(8.0, 1800 / max(w, h))
        im = Image.new("L", (int(w * o) + 80, int(h * o) + 80), 255)
        c = ImageDraw.Draw(im)
        for j in range(1, len(X)):
            if sec[j]:
                c.line([(X[j - 1] - a) * o + 40, (Y[j - 1] - b) * o + 40, (X[j] - a) * o + 40, (Y[j] - b) * o + 40], fill=0, width=5)
        yield ad, np.asarray(im)


def incele(m, i, ham):
    grup = {}
    for _, tur, d in ham:
        a = ayir(tur, d)
        if a and a[4]:
            grup.setdefault((a[0], a[1], a[3]), []).append(a[4])
    for (cih, uc, aktarim), g in grup.items():
        kisa = [x for x in g if len(x) <= 16]
        if aktarim == 1 or len(kisa) > len(g) * 0.9 and len(g) > 6 and aktarim != 0:
            # klavye: 8 bayt (bazılarında başta rapor numarası), ikinci bayt 0
            for bas in (0, 1):
                k = [x[bas:bas + 8] for x in kisa if len(x) >= 8 + bas]
                if len(k) > 4 and sum(x[1] == 0 and all(y <= 0xE7 for y in x[2:]) and x[3:].count(0) >= 3 for x in k) > len(k) * 0.95 and any(x[2] for x in k) and all(x[2] < 104 or x[2] > 223 for x in k):
                    y, tr, h = klavye(k)
                    if len(y) >= 3:
                        m.metin(y, i, "USB klavyede basılan tuşlar")
                        m.metin(tr, i, "USB klavyede basılan tuşlar (Türkçe Q klavye)")
                        m.t.cikti("usb_klavye.txt", "Basılan tuşlar (silinenler dahil):\n" + h + "\n\nSonuç:\n" + y + "\n\nTürkçe Q klavyeyse:\n" + tr)
                        m.bilgi("USB KLAVYEDE YAZILANLAR", h.replace("\n", " ")[:300])
                        break
            else:
                f = [x for x in kisa if 3 <= len(x) <= 9]
                if len(f) > 30:
                    from stegolens.resim import goruntu_bak
                    for no, (ad, g_) in enumerate(fare(f)):
                        from PIL import Image, ImageFilter
                        kalin = np.asarray(Image.fromarray(g_).filter(ImageFilter.MinFilter(7)))
                        goruntu_bak(m, i, [(95 - no, f"USB farenin çizdiği yol, {ad}", g_), (40, f"USB farenin çizdiği yol, {ad} (kalın)", kalin)], 2, 1)
        else:
            v = b"".join(g)
            if len(v) >= 16:
                for k, x, d in __import__("stegolens.yapi", fromlist=["x"]).gomulu(b"\0" + v, None):
                    m.dosya(d, i, f"USB aktarımından çıkan {x.upper()} dosyası")
                m.metin(v, i, f"USB cihazıyla aktarılan veri (cihaz {cih[1]}, uç {uc & 15})")
