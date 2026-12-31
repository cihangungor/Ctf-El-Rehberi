"""Video: tek karelik gizli görüntü, altyazı, ek dosya, ses."""
import json
import os

import numpy as np

from .araclar import calistir, oku, var


def incele(m, i, t):
    from .resim import ac, kare_bak
    if not var("ffmpeg"):
        m.eksik("ffmpeg")
        return
    y = m.gecici.yaz(i.v, "." + t)
    try:
        b = json.loads(calistir(["ffprobe", "-loglevel", "error", "-print_format", "json", "-show_streams", "-show_format", y], 30)[0] or b"{}")
    except ValueError:
        b = {}
    akis = b.get("streams", [])
    et = [f"{k}: {v}" for s in [b.get("format", {})] + akis for k, v in s.get("tags", {}).items()]
    m.metin("\n".join(et), i, "Video bilgileri (ffprobe)")
    vid = [s for s in akis if s.get("codec_type") == "video"]
    m.durum(f"{i.kisa()}: video, {float(b.get('format', {}).get('duration', 0) or 0):.0f} saniye, " + ", ".join(s.get("codec_type", "?") for s in akis))
    n = {"audio": 0, "subtitle": 0}
    for s in akis:
        tip = s.get("codec_type")
        if tip == "subtitle":
            o = calistir(["ffmpeg", "-loglevel", "error", "-i", y, "-map", f"0:s:{n[tip]}", "-f", "srt", "-"], 60)[0]
            m.metin(o, i, f"Videodaki {n[tip] + 1}. altyazıyı çıkar")
            n[tip] += 1
        elif tip == "audio":
            w = y + f".{n[tip]}.wav"
            calistir(["ffmpeg", "-loglevel", "error", "-y", "-i", y, "-map", f"0:a:{n[tip]}", "-c:a", "pcm_s16le", w], 120)
            if os.path.exists(w):
                m.dosya(oku(w), i, f"Videonun {n[tip] + 1}. sesini çıkar", ad="videonun_sesi.wav")
            n[tip] += 1
        elif tip == "attachment":
            d = m.gecici.klasor()
            calistir(["ffmpeg", "-loglevel", "error", "-y", "-dump_attachment:t", "", "-i", y], 60, cwd=d)
            for a in sorted(os.listdir(d)):
                m.dosya(oku(os.path.join(d, a)), i, f"Videoya eklenmiş dosya: {a}", ad=a)
    if not vid or not m.vakit():
        return
    s = vid[0]
    w, h = int(s.get("width", 0)), int(s.get("height", 0))
    if not w or not h:
        return
    # bütün kareleri çok küçük oku, benzeri olmayanları bul
    a, c = 48, 32
    o = calistir(["ffmpeg", "-loglevel", "error", "-i", y, "-map", "0:v:0", "-vf", f"scale={a}:{c}:flags=area", "-pix_fmt", "gray", "-fps_mode", "passthrough", "-f", "rawvideo", "-"], max(30, min(m.kalan(), 400)))[0]
    if not o:
        o = calistir(["ffmpeg", "-loglevel", "error", "-i", y, "-map", "0:v:0", "-vf", f"scale={a}:{c}:flags=area", "-pix_fmt", "gray", "-vsync", "0", "-f", "rawvideo", "-"], max(30, min(m.kalan(), 400)))[0]
    k = np.frombuffer(o[:len(o) // (a * c) * a * c], np.uint8).reshape(-1, a * c).astype(np.int16)
    if not len(k):
        return
    n = len(k)
    if siyah_beyaz(m, i, y, w, h, n, k):
        return
    fark = np.abs(np.diff(k, axis=0)).mean(1) if n > 1 else np.zeros(0)
    # sahne: birbirine benzeyen ardışık kareler. Kısa sahneler (1-5 kare) en şüphelisi.
    kes = [0] + [int(x) + 1 for x in np.flatnonzero(fark > 6)] + [n]
    sahne = [(x, z) for x, z in zip(kes, kes[1:])]
    kisa = [(z - x, x) for x, z in sahne if z - x <= 5]
    sec = [x for _, x in sorted(kisa)][:200 if m.derin else 30]
    sec += [(x + z) // 2 for x, z in sahne if z - x > 5][:200 if m.derin else 25]
    if m.derin or n <= 150:
        sec += list(range(0, n, max(1, n // (400 if m.derin else 40))))
    sec = sorted(dict.fromkeys([0, n - 1] + sec))
    d = m.gecici.klasor()
    kare = []
    for j in range(0, len(sec), 50):
        if not m.vakit():
            break
        p = sec[j:j + 50]
        f = "select='" + "+".join(f"eq(n\\,{x})" for x in p) + "'"
        for ek in (["-fps_mode", "passthrough"], ["-vsync", "0"]):      # yeni ve eski ffmpeg'de seçeneğin adı farklı
            calistir(["ffmpeg", "-loglevel", "error", "-y", "-i", y, "-map", "0:v:0", "-vf", f, *ek, os.path.join(d, f"k{j:05d}_%03d.png")], 120)
            if any(x.startswith(f"k{j:05d}_") for x in os.listdir(d)):
                break
    adlar = sorted(os.listdir(d))
    for q, x in zip(adlar, sec):
        kare.append((x + 1, np.asarray(ac(oku(os.path.join(d, q))).convert("RGB"))))
    if kisa:
        m.bilgi("VİDEODA ÇOK KISA GÖRÜNEN SAHNELER", f"{i.kisa()}: " + ", ".join(f"{x + 1}. kare" for _, x in sorted(kisa, key=lambda z: z[1])[:15]))
        sk = {x + 1 for _, x in kisa}
        for no, g in kare:
            if no in sk and len(sk) <= 12:
                m.sakla(g, i, f"{no}. kare", 97)
    if len(kare) == 1:
        from .resim import goruntu_bak
        from PIL import Image
        goruntu_bak(m, i, [(50, "tek kare", np.asarray(Image.fromarray(kare[0][1]).convert("L")))], 1, 1)
    else:
        kare_bak(m, i, [g for _, g in kare], "kare", [x for x, _ in kare])


def _ham(y, w, h, m, kare=None):
    """Kareler, gri tonlu ham baytlar"""
    for ek in (["-fps_mode", "passthrough"], ["-vsync", "0"]):
        o = calistir(["ffmpeg", "-loglevel", "error", "-i", y, "-map", "0:v:0", *(["-frames:v", str(kare)] if kare else []), "-pix_fmt", "gray", *ek, "-f", "rawvideo", "-"], max(30, min(m.kalan(), 300)))[0]
        if o:
            return np.frombuffer(o[:len(o) // (w * h) * w * h], np.uint8).reshape(-1, h, w)
    return np.zeros((0, h, w), np.uint8)


def siyah_beyaz(m, i, y, w, h, n, k):
    """Yalnızca siyah ve beyazdan oluşan video: her nokta (veya her kare) bir bit olabilir. Çıkan dosyayı döndürür."""
    uc = lambda g: ((g < 70) | (g > 185)).mean()
    # her kare tek renk: kare başına bir bit
    if n >= 24 and np.abs(k - k.mean(1, keepdims=True)).max() < 25 and uc(k) > 0.97 and 0.1 < (k.mean(1) > 128).mean() < 0.9:
        b = "".join("1" if x > 128 else "0" for x in k.mean(1))
        m.metin(b, i, "Her kareyi bir bit say (beyaz 1, siyah 0)")
        kisa = min(len(x) for x in b.replace("01", "0 1").replace("10", "1 0").split())
        if kisa > 1:
            m.metin(b[kisa // 2::kisa], i, f"Her {kisa} kareyi bir bit say (beyaz 1, siyah 0)")
        return
    if w * h > 400_000 or w * h * n > 1_500_000_000:
        return
    g = _ham(y, w, h, m, 12)
    if not len(g) or uc(g) < 0.9 or not 0.05 < (g > 128).mean() < 0.95:
        return
    from . import yapi
    from flaglens.bicim import yazdirilabilir
    boy = [z for z in (20, 16, 10, 8, 5, 4, 2, 1) if w % z == 0 == h % z]
    for z in boy:                                       # bir bit kaç noktalık kareyle çizilmiş?
        q = g[:, :h, :w].reshape(len(g), h // z, z, w // z, z) > 128
        o = q.mean((2, 4))
        if ((o < 0.1) | (o > 0.9)).mean() > 0.97:
            break
    al = lambda g: (g[:, z // 2::z, z // 2::z] > 128).reshape(-1)
    bas = al(g)
    if (bas[1:] != bas[:-1]).mean() < 0.12:              # düz siyah beyaz çizgi film: veri değil
        return
    for ters, ad in ((True, "siyah 1, beyaz 0"), (False, "beyaz 1, siyah 0")):
        for sira in ("big", "little"):
            v = np.packbits(bas != ters, bitorder=sira).tobytes()
            if yapi.tur(v) or yazdirilabilir(v[:200]) > 0.97:
                v = np.packbits(al(_ham(y, w, h, m)) != ters, bitorder=sira).tobytes()
                nasil = f"Videodaki noktaları bit olarak oku ({ad}" + (f", bir bit {z}x{z} nokta" if z > 1 else "") + (", bitler ters sırada" if sira == "little" else "") + ")"
                if yapi.tur(v):
                    m.dosya(v, i, nasil, ad="videodan_cikan." + yapi.tur(v), goster=99)
                else:
                    m.metin(v.rstrip(b"\0\xff"), i, nasil)
                return True
    m.bilgi("VİDEO SİYAH BEYAZ NOKTALARDAN OLUŞUYOR", f"{i.kisa()}: her nokta bir bit olabilir ama tanıdık bir dosya çıkmadı")
