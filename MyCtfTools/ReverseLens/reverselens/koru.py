"""Sanal işlemci (unicorn) bozuk bir koda denk gelince bütün Python'u çökertebilir.
Araç bir alt süreçte çalışır. Çökerse hangi programın hangi adımında kaldığı bilinir, o adım atlanarak yeniden başlatılır.
"""
import os
import subprocess
import sys
import tempfile

IZ = "LENS_KORUMA_IZI"


def basla():
    """Ana süreçte: alt süreci yürüt ve onun koduyla çık. Alt süreçte: hiçbir şey yapma"""
    if os.environ.get(IZ) or len(sys.argv) < 2 or sys.argv[1] in ("identify", "check", "help", "yardim") or sys.argv[1].startswith("-") or not getattr(sys, "orig_argv", None) or os.name != "posix":
        return
    f, iz = tempfile.mkstemp(prefix="lens_")
    os.close(f)
    try:
        for deneme in range(6):
            sys.stdout.flush()
            try:
                p = subprocess.Popen([sys.executable] + sys.orig_argv[1:], env={**os.environ, IZ: iz})
            except OSError:
                return
            while True:
                try:
                    k = p.wait()
                    break
                except KeyboardInterrupt:               # Ctrl+C alt sürece de gider, raporunu yazmasını bekle
                    continue
            if k not in (-11, -7, -4, -6, -8):
                sys.exit(k if k >= 0 else 128 - k)
            with open(iz, encoding="utf-8") as f:
                s = f.read().splitlines()
            if not s or not s[-1].startswith("> "):
                break
            with open(iz, "a", encoding="utf-8") as f:
                f.write("x " + s[-1][2:] + "\n")
            print("\nSanal işlemci bu adımda çöktü. O adımı atlayıp baştan başlıyorum.\n", flush=True)
        sys.exit("Sanal işlemci üst üste çöktü. Dosyayı Ghidra ile aç: Reverse.md, 6. bölüm")
    finally:
        os.unlink(iz)


def adim(k, ad):
    """Bu adım daha önce çökmediyse True; çökerse bilinsin diye adını yaz"""
    y = os.environ.get(IZ)
    if not y:
        return True
    a = f"{len(k.v)}-{hash_(k.v)}:{ad}"
    try:
        with open(y, encoding="utf-8") as f:
            s = f.read().splitlines()
            if "x " + a in s or ad == "ilk" and "x " + a[:-3] + "ara" in s:
                return False
        with open(y, "a", encoding="utf-8") as f:
            f.write("> " + a + "\n")
    except OSError:
        pass
    return True


def hash_(v):
    import zlib
    return f"{zlib.crc32(v):08x}"
