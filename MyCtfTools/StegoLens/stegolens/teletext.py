"""Teletekst kaydı (.t42): 42 baytlık satırlardan sayfaları kurar. Ekranda görünmeyen (conceal) yazıları ve blok çizimleri ortaya çıkarır."""
import numpy as np

from flaglens.sonraki import SON, Durum

HAM = {0x15: 0, 0x02: 1, 0x49: 2, 0x5E: 3, 0x64: 4, 0x73: 5, 0x38: 6, 0x2F: 7, 0xD0: 8, 0xC7: 9, 0x8C: 10, 0x9B: 11, 0xA1: 12, 0xB6: 13, 0xFD: 14, 0xEA: 15}
RENK = [(0, 0, 0), (255, 60, 60), (60, 255, 60), (255, 255, 60), (90, 90, 255), (255, 60, 255), (60, 255, 255), (255, 255, 255)]


def mi(v):
    """Teletekst kaydı mı: her 42 baytın ilk ikisi Hamming kodlu"""
    if len(v) < 42 * 20 or len(v) % 42:
        return False
    a = np.frombuffer(v[:42 * 2000], np.uint8).reshape(-1, 42)
    return np.isin(a[:, :2], list(HAM)).mean() > 0.9


class Sayfa:
    def __init__(self, no, baslik):
        self.no, self.baslik, self.satir, self.bag = no, baslik, {}, []


def sayfalar(v):
    acik, c = {}, []
    for k in range(0, len(v) - 41, 42):
        p = v[k:k + 42]
        a, b = HAM.get(p[0]), HAM.get(p[1])
        if a is None or b is None:
            continue
        d, y = a & 7, (a >> 3) | b << 1
        if y == 0:
            bir, on = HAM.get(p[2], 15), HAM.get(p[3], 15)
            acik[d] = s = Sayfa(f"{d or 8}{on:X}{bir:X}", bytes(x & 127 for x in p[10:42]))
            c.append(s)
        elif d in acik:
            if 1 <= y <= 24:
                acik[d].satir[y] = bytes(x & 127 for x in p[2:42])
            elif y == 27 and HAM.get(p[2]) == 0:        # renkli tuş bağlantıları
                for j in range(6):
                    q = [HAM.get(x, 15) for x in p[3 + 6 * j:9 + 6 * j]]
                    m = (d ^ (q[3] >> 3 | (q[5] >> 1 & 6))) & 7
                    acik[d].bag.append(f"{m or 8}{q[1]:X}{q[0]:X}")
    return c


def coz(s):
    """Bir satır → (görünen yazı, gizli yazı, 2x3 blok çizimi, çizim gizli mi)"""
    gor, giz, ciz, blok, sakli, var = [], [], np.zeros((3, 80), np.uint8), False, False, False
    for j, x in enumerate(s):
        if x < 32:
            if x < 8:
                blok, sakli = False, False
            elif 16 <= x < 24:
                blok, sakli = True, False
            elif x == 24:
                sakli = True
            gor.append(" ")
            giz.append(" ")
            continue
        if blok and (x < 64 or x >= 96):
            for bit, (r, c) in {0: (0, 0), 1: (0, 1), 2: (1, 0), 3: (1, 1), 4: (2, 0), 6: (2, 1)}.items():
                if x >> bit & 1:
                    ciz[r, 2 * j + c] = 2 if sakli else 1
                    var = True
            gor.append(" ")
            giz.append(" ")
        else:
            (giz if sakli else gor).append(chr(x))
            (gor if sakli else giz).append(" ")
    return "".join(gor).rstrip(), "".join(giz).strip(), ciz if var else None


def bak(m, i):
    if not mi(i.v):
        return False
    from PIL import Image, ImageDraw
    p = sayfalar(i.v)
    m.durum(f"{i.kisa()}: teletekst kaydı, {len(p)} sayfa yayını")
    yazi, gizli, panel, gor = [], [], [], {}
    for s in p:
        k = (s.no, tuple(sorted(s.satir.items())))
        saat = "".join(chr(x) if 32 <= x < 127 else " " for x in s.baslik).strip()
        if k in gor:
            gor[k][2].append(saat[-8:])
            continue
        r = {y: coz(x) for y, x in sorted(s.satir.items())}
        gor[k] = (s, r, [saat[-8:]])
    for (no, _), (s, r, saat) in gor.items():
        bas = f"Sayfa {no}, yayın saati {', '.join(saat[:6])}{'...' if len(saat) > 6 else ''}"
        yazi += ["=" * 50, bas + (f", renkli tuşlar: kırmızı {s.bag[0]}, yeşil {s.bag[1]}, sarı {s.bag[2]}, mavi {s.bag[3]}" if len(s.bag) > 3 else "")]
        yazi += [g for g, _, _ in r.values() if g]
        for y, (_, h, _) in r.items():
            if h:
                gizli.append(f"{bas}, {y}. satır: {h}")
                yazi.append(f"[GİZLİ] {h}")
        c = {y: x[2] for y, x in r.items() if x[2] is not None and (x[2] == 2).any()}
        if c:
            a = np.zeros((3 * (max(c) - min(c) + 1), 80), bool)
            for y, x in c.items():
                a[3 * (y - min(c)):3 * (y - min(c)) + 3] = x == 2
            panel.append((bas, a))
    b = [f"{i.kisa()}: teletekst kaydı, {len(gor)} farklı sayfa görüntüsü. Bütün yazılar: {m.t.cikti('teletekst.txt', chr(10).join(yazi))}"]
    b += [f"GİZLİ YAZI (kumandada REVEAL tuşu): {x}" for x in gizli[:100]]
    m.t.bilgi.append(("TELETEKST", b))
    m.t.metin("\n".join(yazi), i.yer, i.zincir + ("Teletekst sayfalarını oku",))
    if gizli:
        m.t.metin("".join(x.rsplit(": ", 1)[1] for x in gizli), i.yer, i.zincir + ("Teletekst sayfalarındaki gizli (conceal) yazıları birleştir",))
    if panel:
        tek = {}
        for ne, a in panel:
            tek.setdefault(a.tobytes(), (ne, a))
        g = list(tek.values())[:120]
        kat, en = 5, 80 * 5 + 20
        boy = [a.shape[0] * kat + 34 for _, a in g]
        sut = 2 if len(g) > 4 else 1
        yuk = [sum(boy[j::sut]) for j in range(sut)]
        im = Image.new("RGB", (en * sut, max(yuk) + 10), (18, 18, 24))
        d, y0 = ImageDraw.Draw(im), [6] * sut
        for n, (ne, a) in enumerate(g):
            x = (n % sut) * en + 10
            d.text((x, y0[n % sut]), ne.replace("ı", "i").replace("ğ", "g")[:66], fill=(140, 200, 255))
            im.paste(Image.fromarray((np.kron(a, np.ones((kat, kat), np.uint8)) * 255).astype(np.uint8)).convert("RGB"), (x, y0[n % sut] + 16))
            y0[n % sut] += boy[n]
        y = m.sakla(np.asarray(im), i, "teletekst gizli cizimler", 99)
        b.append(f"GİZLİ ÇİZİM (REVEAL): {len(tek)} farklı gizli resim var, hepsi tek sayfada: {y}")
        m.t.adim.append(Durum(SON + 0.02, f"Teletekst kaydını okudum: {len(gor)} sayfa görüntüsü, {len(tek)} tanesinde ekranda görünmeyen (REVEAL ile açılan) çizim var", "Birden çok gizli çizim var, hangisinin istendiğini soru belirliyor", f"Gizli çizimleri aç: `{y}`", "Soruda geçen sayfa numarasını ve saati bul. Kumanda kaydı varsa SİNYAL KAYDI bölümünde tuşlar yazıyor: HOLD'a basılan saniyede yayında olan sayfa doğrudur"))
        b.append("Hangisinin doğru olduğunu sayfa numarası ve yayın saati söyler. Kumanda kaydı verildiyse HOLD tuşuna basılan saniyedeki sayfaya bak")
    return True
