"""Ses incelemesi: spektrogram, Mors, telefon tuşları (DTMF), alt bitler, modem, SSTV."""
import io
import re
import struct
import wave

import numpy as np
from PIL import Image, ImageFilter, ImageOps

from . import psk, sstv
from .araclar import calistir, var
from .bitler import bit_dizisi, paketle

MORS = {v: k for k, v in zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789{}_.,?!-/:=+@", ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. -.--. -.--.- ..--.- .-.-.- --..-- ..--.. -.-.-- -....- -..-. ---... -...- .-.-. .--.-.".split())}
TUS = {(l, h): c for r, l in zip(("123A", "456B", "789C", "*0#D"), range(4)) for c, h in zip(r, range(4))}
T9 = {"2": "ABC", "3": "DEF", "4": "GHI", "5": "JKL", "6": "MNO", "7": "PQRS", "8": "TUV", "9": "WXYZ"}


def wav_oku(v):
    """(örnekler [n x kanal], hız, bayt/örnek, ham baytlar)"""
    try:
        with wave.open(io.BytesIO(v)) as w:
            k, b, hz = w.getnchannels(), w.getsampwidth(), w.getframerate()
            h = w.readframes(w.getnframes())
    except (wave.Error, EOFError, struct.error):
        return None
    h = h[:len(h) // (k * b) * (k * b)]
    if not h:
        return None
    if b == 1:
        x = np.frombuffer(h, np.uint8).astype(np.int32)
    elif b == 2:
        x = np.frombuffer(h, "<i2").astype(np.int32)
    elif b == 3:
        t = np.frombuffer(h, np.uint8).reshape(-1, 3).astype(np.int32)
        x = t[:, 0] | t[:, 1] << 8 | (t[:, 2] ^ 128) - 128 << 16
    else:
        x = np.frombuffer(h, "<i4").astype(np.int64)
    return x.reshape(-1, k), hz, b, h


def wav_yaz(x, hz):
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(int(hz))
        t = np.abs(x).max() or 1
        w.writeframes((x / t * 30000).astype("<i2").tobytes())
    return b.getvalue()


def lsb(m, i, x, b):
    n = x.shape[1]
    s = [("bütün kanallar", x.reshape(-1))] + ([(f"{k + 1}. kanal", x[:, k]) for k in range(n)] if n > 1 else [])
    for ad, d in s:
        d = d[:30_000_000]
        # kay=8: bazı araçlar (stego-lsb) örneğin ikinci baytının alt bitine yazar
        for bit, cok, kay in ((0, 1, 0), (1, 1, 0), (0, 2, 0), (2, 1, 0), (0, 4, 0)) + (((0, 1, 8 * b - 8), (0, 2, 8 * b - 8), (0, 4, 8 * b - 8)) if b > 1 else ()):
            if not m.vakit():
                return
            z = bit_dizisi(d >> kay, bit, cok)
            for sira, msb in (("msb", True), ("lsb", False)):
                for t, v in m.ara.bak(paketle(z, msb)):
                    if t == "imza":
                        continue
                    (m.metin if t == "metin" else m.dosya)(v, i, f"Ses LSB: {'alttaki ' + str(cok) + ' bit' if cok > 1 else str(bit + 1) + '. bit'}{' (üst bayt)' if kay else ''}, {ad}, {sira}")
        dusuk = (d & 255).astype(np.uint8).tobytes()
        for t, v in m.ara.bak(dusuk, False):
            if t == "imza":
                continue
            (m.metin if t == "metin" else m.dosya)(v, i, f"Ses örneklerinin alt baytlarını oku ({ad})")


# ==================== spektrogram ====================

def spektrum(x, hz, n=1024, adim=None):
    adim = adim or max(64, min(n // 2, len(x) // 1800))
    if len(x) < n * 2:
        return None
    k = (len(x) - n) // adim + 1
    if k > 6000:
        adim = (len(x) - n) // 6000 + 1
        k = (len(x) - n) // adim + 1
    p = np.hanning(n).astype(np.float32)
    c = np.empty((k, n // 2), np.float32)
    x = x.astype(np.float32)
    for j in range(0, k, 512):
        s = np.stack([x[q * adim:q * adim + n] * p for q in range(j, min(k, j + 512))])
        c[j:j + 512] = np.abs(np.fft.rfft(s, axis=1))[:, :n // 2]
    return c.T[::-1], adim


def spektro_resim(s):
    g = np.log10(s + 1e-3)
    a, b = np.percentile(g, 25), np.percentile(g, 99.7)
    return ((g - a) / max(1e-6, b - a) * 255).clip(0, 255).astype(np.uint8)


def ugultu_sil(s):
    """Sabit tonlar yatay çizgi olur ve aralarına yazılmış yazıyı örter: her frekanstan kendi ortancasını çıkar, yazının olduğu bandı kes"""
    g = np.log10(s + 1e-3)
    m = np.median(g, axis=1)
    d = g - m[:, None]
    e, tepe = np.median(np.abs(d), axis=1), np.percentile(np.abs(d), 98, axis=1)
    ust, alt = np.percentile(m, 95), np.percentile(m, 10)
    gur = m > (ust + alt) / 2
    yapi_ = np.flatnonzero(gur & (e < 0.25) & (tepe > 0.6))
    if ust - alt < 1.5 or (gur & (e < 0.1)).sum() < 30 or len(yapi_) < 8:
        return None
    a, b = max(0, int(np.percentile(yapi_, 3)) - 6), int(np.percentile(yapi_, 97)) + 7
    d = d[a:b]
    if np.percentile(d, 99.5) > -np.percentile(d, 0.5):
        d = -d                                              # yazı hep koyu, zemin beyaz
    return ((1 + d / max(1e-6, -np.percentile(d, 0.5))) * 255).clip(0, 255).astype(np.uint8)


def spektrograma_bak(m, i, x, hz, ek=""):
    from .resim import goruntu_bak
    r = spektrum(x, hz)
    if r is None:
        return
    g = spektro_resim(r[0])
    im = Image.fromarray(g).resize((min(3200, max(1200, g.shape[1])), 640), Image.BILINEAR)
    g = np.asarray(im)
    liste = [(97 if ek else 98, f"spektrogram{ek}", g)]
    t = ugultu_sil(r[0])
    if t is not None:
        buyuk = Image.fromarray(t).resize((g.shape[1], min(400, max(160, t.shape[0] * 3))), Image.LANCZOS)
        kucuk = ImageOps.expand(ImageOps.autocontrast(buyuk.filter(ImageFilter.GaussianBlur(2))).resize((buyuk.width * 2 // 5, buyuk.height * 2 // 5), Image.LANCZOS), 20, 255)
        liste[:0] = [(99, f"spektrogram{ek}, uğultusu silinmiş", np.asarray(buyuk)), (50, f"spektrogram{ek}, uğultusu silinmiş ve yumuşatılmış", np.asarray(kucuk))]
    if g.mean() < 110:                                      # koyu zeminde çizgili (tarama satırlı) parlak harfler: yumuşat, siyah beyaz yap
        y = ImageOps.invert(ImageOps.autocontrast(im.filter(ImageFilter.GaussianBlur(5)), cutoff=(20, 0.5)))
        y = y.resize((im.width * 3 // 10, im.height * 3 // 10), Image.LANCZOS).point(lambda v: 0 if v < 128 else 255)
        liste.insert(len(liste) - 1, (40, f"spektrogram{ek}, yumuşatılmış", np.asarray(ImageOps.expand(y, 20, 255))))
    h = g.shape[0]
    # yazı çoğu zaman tek bir frekans bandındadır: bant bant büyüt
    for a, b, ad in ((0, h // 2, "üst yarı"), (h // 4, 3 * h // 4, "orta"), (h // 2, h, "alt yarı"), (0, h // 4, "en üst")):
        b_ = g[a:b]
        if b_.std() > 12:
            liste.append((30, f"spektrogram{ek}, {ad}", np.asarray(Image.fromarray(b_).resize((g.shape[1], 480), Image.BILINEAR))))
    goruntu_bak(m, i, liste, 5 if m.derin else 4, 1 if t is None else 2)


# ==================== Mors ====================

def _kos(b):
    """[(değer, uzunluk)]"""
    k = np.flatnonzero(np.diff(b)) + 1
    s = np.concatenate([[0], k, [len(b)]])
    return [(int(b[a]), int(z - a)) for a, z in zip(s[:-1], s[1:])]


def _iki_kume(d):
    """Kısa ve uzunları ayıran eşik (logaritmada iki küme)."""
    g = np.log(np.asarray(d, float))
    a, b = g.min(), g.max()
    if b - a < 0.5:
        return None
    for _ in range(30):
        e = (a + b) / 2
        x, y = g[g <= e], g[g > e]
        if not len(x) or not len(y):
            break
        a, b = x.mean(), y.mean()
    return float(np.exp((a + b) / 2)) if b - a > 0.55 else None


def mors(x, hz):
    """Aç/kapa ton → (nokta çizgi yazısı, çözülmüş metin) veya None."""
    n = max(8, int(hz * 0.004))
    x = x.astype(np.float64)
    x = x - x.mean()
    if np.abs(x).max() < 1:
        return None
    r = spektrum(x[:int(hz * 60)], hz, 2048 if hz > 16000 else 1024)
    if r is None:
        return None
    ort = r[0].mean(1)[::-1]
    f = float(ort[3:].argmax() + 3) * hz / (2 * len(ort))
    if not 150 < f < 5000:
        return None
    t = np.arange(len(x))
    z = x * np.exp(-2j * np.pi * f * t / hz)                 # yalnızca o frekansın gücü
    w = max(n, int(hz / max(100, min(f / 3, 220))))
    k = np.cumsum(np.concatenate([[0], z]))
    e = np.abs(k[w:] - k[:-w])[::n] / w
    if len(e) < 40:
        return None
    a, b = np.percentile(e, 8), np.percentile(e, 97)
    if b < a * 2.2:
        return None
    acik = e > a + (b - a) * 0.45
    ks = _kos(acik.astype(np.int8))
    ks = [q for q in ks if q[1] > 1] or ks                    # tek pencerelik sıçramalar
    s = []
    for v, u in ks:
        if s and s[-1][0] == v:
            s[-1][1] += u
        else:
            s.append([v, u])
    while s and s[0][0] == 0:
        s.pop(0)
    while s and s[-1][0] == 0:
        s.pop()
    ton = [u for v, u in s if v]
    if len(ton) < 6:
        return None
    esik = _iki_kume(ton)
    if esik is None:
        return None
    kisa = np.median([u for u in ton if u <= esik])
    uzun = np.median([u for u in ton if u > esik])
    if not 1.9 < uzun / kisa < 5.5 or np.std([u for u in ton if u <= esik]) > kisa * 0.45:
        return None
    sus = [u for v, u in s if not v]
    ic = np.median([u for u in sus if u < kisa * 2]) if any(u < kisa * 2 for u in sus) else kisa
    y = ""
    for v, u in s:
        if v:
            y += "." if u <= esik else "-"
        elif u > max(5 * ic, 4.6 * kisa):
            y += " / "
        elif u > 1.9 * ic:
            y += " "
    return y, mors_coz(y)


def mors_coz(y):
    return " ".join("".join(MORS.get(h, "?") for h in k.split()) for k in y.split("/")).strip()


def mors_dene(m, i, x, hz):
    for d, ad in ((x, "Mors sesini çöz"), (x[::-1], "Sesi ters çevir → Mors sesini çöz")):
        r = mors(d, hz)
        if not r:
            continue
        y, t = r
        h = re.sub(r"\s", "", t)
        if len(h) >= 12 and sum(k in "EISH5T?" for k in h) > len(h) * 0.7:
            continue                                        # hep kısa işaret: Mors değil, müzik veya uğultu
        if len(h) >= 3 and h.count("?") <= len(h) * 0.25 and len(set(h)) >= 3:
            m.metin(t, i, *ad.split(" → "))
            m.metin(y, i, *ad.split(" → ")[:-1], "Mors sesini yaz")
            m.bilgi("SESTE MORS VAR", f"{i.kisa()}: {t[:200]}" + (" (ters çevrilmiş)" if d is not x else ""))


# ==================== DTMF ====================

def dtmf(x, hz):
    """[(tuş, kaç pencere, önceki boşluk)]"""
    n = int(hz * 0.02)
    k = len(x) // n
    if n < 60 or k < 4:
        return []
    f = np.array([697, 770, 852, 941, 1209, 1336, 1477, 1633])
    t = np.arange(n * 2)
    q = np.exp(-2j * np.pi * f[:, None] * t / hz) * np.hanning(n * 2)
    x = x.astype(np.float64)
    c, son, bos = [], "", 0
    for j in range(k - 1):
        p = x[j * n:j * n + n * 2]
        g = np.abs(q @ p) ** 2
        top = (p * p).sum() * n * 2 * 0.375 / 2 + 1
        l, h = g[:4].argmax(), g[4:].argmax()
        a, b = g[l], g[4 + h]
        d = np.sort(g[:4])[-2], np.sort(g[4:])[-2]
        ok = a + b > top * 0.55 and min(a, b) > max(a, b) * 0.06 and a > d[0] * 3 and b > d[1] * 3
        s = TUS[(int(l), int(h))] if ok and (p * p).mean() > 400 else ""
        if s and s == son:
            c[-1][1] += 1
        elif s:
            c.append([s, 1, bos])
        bos = 0 if s else bos + 1
        son = s
    return [z for z in c if z[1] >= 2]


def dtmf_dene(m, i, x, hz):
    r = dtmf(x, hz)
    if len(r) < 3:
        return
    y = "".join(z[0] for z in r)
    m.bilgi("SESTE TELEFON TUŞLARI VAR", f"{i.kisa()}: {y[:200]}")
    m.metin(y, i, "Telefon tuşlarını (DTMF) oku")
    for a in "#*0":
        if y.count(a) >= 3 and a in y[1:-1]:
            m.metin(" ".join(p for p in y.split(a) if p), i, "Telefon tuşlarını (DTMF) oku", f"'{a}' tuşunu ayırıcı say")
    b = [z[2] for z in r[1:]]
    grup = [r[0][0]]
    esik = np.median(b) * 1.8 if b else 0
    for z in r[1:]:
        if z[2] > esik + 1 or z[0] != grup[-1][-1]:
            grup.append(z[0])
        else:
            grup[-1] += z[0]
    m.metin(" ".join(grup), i, "Telefon tuşlarını (DTMF) grupla")
    if all(q[0] in "23456789#*0" for q in grup):
        t = "".join(" " if q[0] == "0" else T9[q[0]][(len(q) - 1) % len(T9[q[0]])] if q[0] in T9 else q for q in grup)
        if max(map(len, grup)) > 1:
            m.metin(t, i, "Telefon tuşlarını (DTMF) oku", "Eski telefon tuş yazısı (2=A, 22=B, 222=C)")


# ==================== modem, telsiz ====================

def modem(m, i, v):
    if not var("minimodem"):
        m.eksik("minimodem")
    else:
        y = m.gecici.yaz(v, ".wav")
        for hiz in (1200, 300, 2400, 600, 110, "rtty", 4800, 9600) if m.derin else (1200, 300, 2400, "rtty"):
            if not m.vakit():
                return
            o, h, _ = calistir(["minimodem", "--rx", str(hiz), "-f", y], 15)
            g = re.search(rb"confidence=([\d.]+)", h)
            if len(o.strip()) >= 4 and sum(32 <= c < 127 or c in b"\r\n\t" for c in o) > len(o) * 0.9 and (g is None or float(g.group(1)) > 1.8):
                m.metin(o, i, f"Modem sesini çöz (minimodem --rx {hiz})")
                m.bilgi("SESTE MODEM VERİSİ VAR", f"{i.kisa()}, hız {hiz}: {o[:150].decode('latin-1').strip()!r}")
                break
    if not var("multimon-ng"):
        m.eksik("multimon-ng")
        return
    r = wav_oku(v)
    if r:
        x, hz = r[0].mean(1), r[1]
        n = int(len(x) * 22050 / hz)
        d = np.interp(np.linspace(0, len(x) - 1, n), np.arange(len(x)), x)
        d = (d / (np.abs(d).max() or 1) * 28000).astype("<i2").tobytes()
        y = m.gecici.yaz(d, ".raw")
        o = calistir(["multimon-ng", "-q", "-t", "raw", "-a", "POCSAG512", "-a", "POCSAG1200", "-a", "POCSAG2400", "-a", "AFSK1200", "-a", "AFSK2400", "-a", "FSK9600", "-a", "EAS", "-a", "ZVEI1", "-a", "FLEX", y], 40)[0]
        if len(o.strip()) > 12:
            m.metin(o, i, "Telsiz sesini çöz (multimon-ng)")
            m.bilgi("SESTE TELSİZ VERİSİ VAR", f"{i.kisa()}: {o[:200].decode('utf-8', 'replace').strip()}")


# ==================== ana akış ====================

def incele(m, i, t):
    v = i.v
    r = wav_oku(v) if t == "wav" else None
    if r is None:
        if not var("ffmpeg"):
            m.eksik("ffmpeg")
            return
        y = m.gecici.yaz(v, "." + t)
        o = y + ".wav"
        calistir(["ffmpeg", "-loglevel", "error", "-y", "-i", y, "-vn", "-c:a", "pcm_s16le", o], 90)
        try:
            with open(o, "rb") as f:
                w = f.read()
        except OSError:
            w = b""
        r = wav_oku(w)
        if r is None:
            m.not_al(f"{i.yer}: ses açılamadı, bozuk olabilir.")
            return
    else:
        w = v
    x, hz, b, _ = r
    m.durum(f"{i.kisa()}: {t.upper()} ses, {len(x) / hz:.0f} saniye, {x.shape[1]} kanal")
    if t in ("wav", "flac", "au"):
        lsb(m, i, x, b)
    uzun = x[:hz * 1200].mean(1)
    for tr, im in sstv.coz(np.asarray(uzun, float), hz):     # resim 7 dakika sürebilir: hepsine bak
        m.durum(f"{i.kisa()}: seste SSTV resmi var ({tr})")
        p = io.BytesIO()
        Image.fromarray(im).save(p, "PNG")
        m.dosya(p.getvalue(), i, f"SSTV sesini resme çevir ({tr})", goster=99)
        if not m.derin:
            return
    for tr, y in psk.coz(uzun[:hz * 600], hz):
        m.durum(f"{i.kisa()}: seste {tr} yayını var")
        m.bilgi("SESTE TELSİZ YAZISI VAR", f"{i.kisa()} ({tr}): {' '.join(y.split())[:300]}")
        m.metin(y, i, f"Telsiz yazısını ({tr}) çöz")
    x = x[:hz * (1200 if m.derin else 300)]
    mono = x.mean(1)
    kanallar = [("", mono)]
    if x.shape[1] == 2 and (x[:, 0] != x[:, 1]).any():
        f = (x[:, 0] - x[:, 1]).astype(np.float64)
        kanallar = [(", iki kanalın farkı", f), (", sol kanal", x[:, 0]), (", sağ kanal", x[:, 1])]
    for ad, d in kanallar:
        if np.abs(d).max() < 1:
            continue
        spektrograma_bak(m, i, d, hz, ad)
        mors_dene(m, i, d, hz)
        dtmf_dene(m, i, d, hz)
        for tr, im in sstv.coz(np.asarray(d, float), hz) if ad else ():
            m.durum(f"{i.kisa()}: seste SSTV resmi var ({tr})")
            p = io.BytesIO()
            Image.fromarray(im).save(p, "PNG")
            m.dosya(p.getvalue(), i, f"SSTV sesini resme çevir ({tr})", goster=99)
    if t == "wav" and w is v:
        modem(m, i, w)
    else:
        modem(m, i, wav_yaz(mono, hz))
    if m.derin:
        y = m.yaz("dinle/" + i.guvenli() + "_ters.wav", wav_yaz(mono[::-1], hz))
        m.yaz("dinle/" + i.guvenli() + "_yavas.wav", wav_yaz(mono, hz / 2))
        m.yaz("dinle/" + i.guvenli() + "_hizli.wav", wav_yaz(mono, hz * 2))
        m.not_al(f"Sesin ters, yavaş ve hızlı halleri hazır, kulakla dinle: {y.rsplit('/', 1)[0]}/")
