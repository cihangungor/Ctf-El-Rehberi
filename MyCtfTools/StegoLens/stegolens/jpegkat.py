"""JPG'nin sıkıştırılmış katsayılarını (DCT) okur: jsteg gibi yöntemler veriyi bunların alt bitine yazar."""
import struct

import numpy as np


def katsayilar(v, blok_siniri):
    """Temel (baseline) JPG'nin katsayıları, dosyadaki sırayla: blok x 64 dizi. Diğer türlerde None."""
    k, dc, ac, sof, ri = 2, {}, {}, None, 0
    while k + 4 <= len(v):
        if v[k] != 0xFF:
            return None
        m, n = v[k + 1], struct.unpack(">H", v[k + 2:k + 4])[0]
        d = v[k + 4:k + 2 + n]
        if m == 0xC0:
            sof = [(d[6 + 3 * j], d[7 + 3 * j] >> 4, d[7 + 3 * j] & 15) for j in range(d[5])]
        elif m in (0xC1, 0xC2, 0xC3, 0xC9, 0xCA):
            return None
        elif m == 0xDD:
            ri = struct.unpack(">H", d[:2])[0]
        elif m == 0xC4:
            i = 0
            while i < len(d):
                t, say = d[i], d[i + 1:i + 17]
                i += 17
                tablo, kod = {}, 0
                for u in range(16):
                    for _ in range(say[u]):
                        tablo[(u + 1, kod)] = d[i]
                        kod += 1
                        i += 1
                    kod <<= 1
                hizli = [None] * 65536                  # 16 bitlik önekten doğrudan (uzunluk, simge)
                for (u, kod), s in tablo.items():
                    bas = kod << 16 - u
                    hizli[bas:bas + (1 << 16 - u)] = [(u, s)] * (1 << 16 - u)
                (ac if t >> 4 else dc)[t & 15] = hizli
        elif m == 0xDA:
            if sof is None:
                return None
            sec = {d[1 + 2 * j]: (d[2 + 2 * j] >> 4, d[2 + 2 * j] & 15) for j in range(d[0])}
            k += 2 + n
            break
        k += 2 + n
    else:
        return None
    if len(sec) == 1:
        sof = [(sof[0][0], 1, 1)] if len(sof) == 1 else [(c, 1, 1) for c, _, _ in sof if c in sec]
    veri = v[k:k + 60 + blok_siniri * 200].replace(b"\xff\x00", b"\xff")
    if ri:                                              # yeniden başlatma işaretleri: basitlik için ilk bölüm
        for r in range(8):
            q = v[k:].find(bytes([255, 0xD0 + r]))
            if q > 0:
                veri = v[k:k + q].replace(b"\xff\x00", b"\xff")
                break
    c, tampon, kac, p, son = [], 0, 0, 0, len(veri)
    plan = [(dc[sec[a][0]], ac[sec[a][1]]) for a, h, w in sof for _ in range(h * w)]

    def bitir():
        """DC katsayıları dosyada bir öncekinden fark olarak durur; gerçek değerlerine çevir."""
        k = np.array(c, np.int32)
        if len(k):
            no = [j for j, (_, h, w) in enumerate(sof) for _ in range(h * w)]
            no = np.resize(no, len(k))
            for j in range(len(sof)):
                k[no == j, 0] = np.cumsum(k[no == j, 0])
        return k
    while len(c) < blok_siniri:
        for td, ta in plan:
            b = [0] * 64
            j = 0
            while j < 64:
                while kac < 32 and p < son:
                    tampon = (tampon << 8 | veri[p]) & 0xFFFFFFFFFFFF
                    kac += 8
                    p += 1
                if kac < 16:
                    if p >= son and kac <= 7:
                        return bitir()
                    e = (tampon << 16 - kac) & 0xFFFF
                else:
                    e = tampon >> kac - 16 & 0xFFFF
                x = (ta if j else td)[e]
                if x is None or x[0] > kac:
                    return bitir()
                kac -= x[0]
                s = x[1]
                r, u = (s >> 4, s & 15) if j else (0, s & 15)
                if j and u == 0:
                    if r == 15:
                        j += 16
                        continue
                    break
                j += r
                if j > 63 or u > kac:
                    return bitir()
                if u:
                    kac -= u
                    d = tampon >> kac & (1 << u) - 1
                    b[j] = d if d >> u - 1 else d - (1 << u) + 1
                j += 1
            c.append(b)
    return bitir()


def bitler(k):
    """jsteg: 0 ve 1 dışındaki katsayıların alt biti."""
    d = k.reshape(-1)
    for ad, s in (("jsteg: JPG katsayılarının alt bitleri", d[(d != 0) & (d != 1)]), ("JPG AC katsayılarının alt bitleri", (lambda e: e[(e != 0) & (e != 1)])(k[:, 1:].reshape(-1))),
                  ("JPG katsayılarının alt bitleri (0 dışındakiler)", d[d != 0]), ("JPG DC katsayılarının alt bitleri", k[:, 0])):
        b = (np.abs(s) & 1).astype(np.uint8)
        for y, n in (("msb", "big"), ("lsb", "little")):
            yield f"{ad} ({y})", np.packbits(b, bitorder=n).tobytes()
