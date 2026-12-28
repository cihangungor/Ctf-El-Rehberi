"""Kali araçlarını çalıştırır. Kurulu değilse atlar ve raporda söyler."""
import os
import resource
import shutil
import subprocess
import tempfile

ARACLAR = {  # araç: (apt paketi, ne işe yarar)
    "exiftool": ("libimage-exiftool-perl", "gizli bilgi (EXIF) okuma"), "zbarimg": ("zbar-tools", "QR ve barkod okuma"), "tesseract": ("tesseract-ocr", "resimdeki yazıyı okuma"),
    "steghide": ("steghide", "JPG/WAV/BMP içindeki steghide verisi"), "stegseek": ("stegseek", "steghide parolasını rockyou ile bulma"), "outguess": ("outguess", "JPG içindeki outguess verisi"),
    "zsteg": ("gem install zsteg", "PNG/BMP ek kontrol"), "stegsnow": ("stegsnow", "metin sonundaki boşluklara gizlenmiş yazı"), "ffmpeg": ("ffmpeg", "ses ve video açma"),
    "minimodem": ("minimodem", "modem sesi çözme"), "multimon-ng": ("multimon-ng", "telsiz ve çağrı cihazı sesi çözme"), "7z": ("7zip", "arşiv açma"),
    "john": ("john", "arşiv parolasını rockyou ile kırma"), "keepassxc-cli": ("keepassxc-minimal", "KeePass parola kasasını açma"),
    "pdftotext": ("poppler-utils", "PDF yazısı"), "file": ("file", "dosya türü")}


def var(ad):
    return shutil.which(ad) is not None


def _sinirla():
    """Araçların diski doldurmasını önler: tek dosya en çok 1 GB."""
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (1_000_000_000, 1_000_000_000))
    except (ValueError, OSError):
        pass


def calistir(komut, sure=30, girdi=None, cwd=None, env=None):
    """(çıktı bayt, hata bayt, dönüş kodu). Araç yoksa veya takılırsa (b"", b"", None)."""
    if not var(komut[0]):
        return b"", b"", None
    try:
        p = subprocess.run(komut, input=girdi, stdin=subprocess.DEVNULL if girdi is None else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=max(1, sure), cwd=cwd, env=env, preexec_fn=_sinirla)
        return p.stdout, p.stderr, p.returncode
    except (subprocess.TimeoutExpired, OSError, ValueError):     # ValueError: parola adayında boş bayt
        return b"", b"", None


class Gecici:
    """Araçlara verilecek geçici klasör; iş bitince silinir."""

    def __init__(self):
        self.d = tempfile.mkdtemp(prefix="stegolens_")
        self.n = 0

    def yaz(self, v, son=""):
        self.n += 1
        y = os.path.join(self.d, f"g{self.n}{son}")
        with open(y, "wb") as f:
            f.write(v)
        return y

    def klasor(self):
        self.n += 1
        y = os.path.join(self.d, f"k{self.n}")
        os.makedirs(y)
        return y

    def sil(self):
        shutil.rmtree(self.d, ignore_errors=True)


def oku(y, n=200_000_000):
    try:
        with open(y, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def rockyou(gecici):
    for y in ("/usr/share/wordlists/rockyou.txt", "/usr/share/wordlists/rockyou.txt.gz"):
        if os.path.isfile(y) and y.endswith(".txt"):
            return y
        if os.path.isfile(y):                       # Kali'de ilk açılışta sıkıştırılmış durur
            import gzip
            h = os.path.join(gecici.d, "rockyou.txt")
            if not os.path.exists(h):
                with gzip.open(y, "rb") as f, open(h, "wb") as g:
                    shutil.copyfileobj(f, g)
            return h
    return None
