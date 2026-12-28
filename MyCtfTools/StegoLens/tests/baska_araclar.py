"""Başkalarının yazdığı gizleme araçlarıyla üretilmiş örnekler (stegano, stegpy, stego-lsb, jpeglib, pysstv gerekir)."""
import os
import subprocess
import sys

import numpy as np
from PIL import Image

import ornekler as O


def uret(d):
    os.makedirs(d, exist_ok=True)
    p = lambda a: os.path.join(d, a)
    f = lambda a: "STMCTF{" + a + "}"
    A = Image.fromarray(O.foto(640, 416, 21))
    A.save("/tmp/_k.png")
    A.save("/tmp/_k.jpg", quality=88)
    from stegano import lsb, red, exifHeader
    from stegano.lsb import generators
    lsb.hide("/tmp/_k.png", f("stegano_lsb")).save(p("stegano_lsb.png"))
    lsb.hide("/tmp/_k.png", f("stegano_asal"), generators.eratosthenes()).save(p("stegano_asal.png"))
    red.hide("/tmp/_k.png", f("stegano_red")).save(p("stegano_red.png"))
    exifHeader.hide("/tmp/_k.jpg", p("stegano_exif.jpg"), f("stegano_exif"))
    with open("/tmp/_g.txt", "w") as h:
        h.write(f("stegolsb_resim") + "\n")
    subprocess.run(["stegolsb", "steglsb", "-h", "-i", "/tmp/_k.png", "-s", "/tmp/_g.txt", "-o", p("stegolsb_resim.png"), "-n", "2"], check=True, capture_output=True)
    for ad, n in (("stegolsb_ses", "2"), ("stegolsb_ses_bir", "1")):
        with open("/tmp/_g.txt", "w") as h:
            h.write(f(ad) + "\n")
        with open("/tmp/_s.wav", "wb") as h:
            h.write(O.ses(O.muzik()))
        subprocess.run(["stegolsb", "wavsteg", "-h", "-i", "/tmp/_s.wav", "-s", "/tmp/_g.txt", "-o", p(ad + ".wav"), "-n", n, "-b", "2000"], check=True, capture_output=True)
    os.system(f"cd /tmp && cp _k.png _sp.png && stegpy '{f('stegpy')}' _sp.png >/dev/null 2>&1 && mv __sp.png {p('stegpy.png')}")
    # jsteg: katsayıların alt biti (0 ve 1 dışındakiler)
    import jpeglib
    for ad, ac_ in (("jsteg", False), ("jsteg_ac", True)):
        j = jpeglib.read_dct("/tmp/_k.jpg")
        y = j.Y
        zz = sorted(((a, b) for a in range(8) for b in range(8)), key=lambda q: (sum(q), q[0] if sum(q) % 2 else q[1]))
        bit = list(O.bitler(f(ad).encode() + b"\0" * 6))
        n = 0
        # 4:2:0 JPG'de dosya sırası: her MCU'da dört Y bloğu, sonra Cb, Cr
        for my in range(0, y.shape[0], 2):
            for mx in range(0, y.shape[1], 2):
                for dz, by, bx in [(y, my, mx), (y, my, mx + 1), (y, my + 1, mx), (y, my + 1, mx + 1), (j.Cb, my // 2, mx // 2), (j.Cr, my // 2, mx // 2)]:
                    for k, (a, b) in enumerate(zz):
                        if by >= dz.shape[0] or bx >= dz.shape[1] or n >= len(bit) or ac_ and k == 0:
                            continue
                        c = int(dz[by, bx, a, b])
                        if c in (0, 1):
                            continue
                        s = c & ~1 | int(bit[n])
                        n += 1
                        dz[by, bx, a, b] = s
        j.write_dct(p(ad + ".jpg"))
    import pysstv.color as c
    for ad, k in (("sstv_martin", c.MartinM1), ("sstv_scottie", c.ScottieS2), ("sstv_robot", c.Robot36), ("sstv_pd", c.PD90)):
        im = Image.new("RGB", (k.WIDTH, k.HEIGHT), "white")
        im.paste(O.qr(f(ad), 6).convert("RGB").resize((220, 220)), (30, 10))
        k(im, 11025, 16).write_wav(p(ad + ".wav"))


if __name__ == "__main__":
    uret(sys.argv[1])
