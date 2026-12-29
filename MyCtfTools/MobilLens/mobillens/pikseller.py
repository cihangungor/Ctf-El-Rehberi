"""Uygulama resmin piksellerini okuyorsa: Bitmap, BitmapFactory, Drawable, Canvas ve Color sınıflarının taklidi."""
import io

from PIL import Image

from reverselens.jbcl import dz
from reverselens.jvm import F4
from reverselens.netvm import Dizi, Nesne, w32

BM, BD = "android/graphics/Bitmap", "android/graphics/drawable/BitmapDrawable"
RENK = {"BLACK": 0xFF000000, "WHITE": 0xFFFFFFFF, "RED": 0xFFFF0000, "GREEN": 0xFF00FF00, "BLUE": 0xFF0000FF, "YELLOW": 0xFFFFFF00, "CYAN": 0xFF00FFFF, "MAGENTA": 0xFFFF00FF, "GRAY": 0xFF888888, "DKGRAY": 0xFF444444, "LTGRAY": 0xFFCCCCCC, "TRANSPARENT": 0}


def _bitmap(r):
    o = Nesne(BM)
    o.d.update(resim=r, px=r.load())
    return o


def _ac(vm, v, ad):
    """Dosya içeriği → Bitmap; aynı resim bir kez açılır"""
    ara = vm.__dict__.setdefault("resimler", {})
    r = ara.get(ad)
    if r is None and v:
        try:
            r = Image.open(io.BytesIO(v))
            r = r.convert("RGBA") if r.width * r.height <= 30_000_000 else None
        except Exception:                           # bozuk veya desteklenmeyen resim
            r = None
        ara[ad] = r
    if r is None:
        return None
    vm.s.olay.append(("resmin piksellerini okuma", ad))
    return _bitmap(r.copy())


def kaynak(vm, kim):
    """R.drawable.x veya R.raw.x → Bitmap"""
    R = vm.apk.res
    y = R.al(int(kim)) if R else None
    if isinstance(y, str) and y.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif")):
        return _ac(vm, vm.apk.oku(y), y)
    return None


def cizim(vm, kim):
    b = kaynak(vm, kim)
    o = Nesne(BD if b else "android/graphics/drawable/Drawable")
    o.d["bitmap"] = b
    return o


def _argb(p):
    return w32(p[3] << 24 | p[0] << 16 | p[1] << 8 | p[2])


def _rgba(x):
    return x >> 16 & 255, x >> 8 & 255, x & 255, x >> 24 & 255


def renk(u, o, a, q, dn):
    """android.graphics.Color"""
    if isinstance(o, Nesne):
        x = o.d.get("renk", 0)
        if u == "toArgb":
            return w32(x)
        if u in ("red", "green", "blue", "alpha"):
            return F4(_rgba(x)["red green blue alpha".split().index(u)] / 255)
        return 0
    if u in ("red", "green", "blue", "alpha"):
        y = _rgba(a[0])["red green blue alpha".split().index(u)]
        return F4(y / 255) if dn == "F" else y
    if u in ("rgb", "argb"):
        p = [int(z * 255 + 0.5) if h == "F" else z & 255 for z, h in zip(a, q)]
        return _argb((*p, 255) if u == "rgb" else (*p[1:], p[0]))
    if u == "valueOf":
        n = Nesne("android/graphics/Color")
        n.d["renk"] = a[0] if isinstance(a[0], int) else 0
        return n
    if u == "parseColor":
        y = a[0].lstrip("#")
        try:
            return w32(int(y, 16) | (0xFF000000 if len(y) == 6 else 0))
        except ValueError:
            return w32(RENK.get(y.upper(), 0))
    return 0


def cagir(vm, k, u, o, a, q, dn, YOK):
    x = a[0] if a else None
    if k == "Color":
        return renk(u, o, a, q, dn)
    if k == "BitmapFactory":
        if u == "decodeResource":
            return kaynak(vm, a[1])
        if u == "decodeByteArray":
            v = bytes(z & 255 for z in x[a[1]:a[1] + a[2]])
        elif u == "decodeStream":
            v = x.d["giris"][0][x.d["giris"][1]:] if isinstance(x, Nesne) and "giris" in x.d else b""
        else:
            return None
        return _ac(vm, v, f"bellekteki resim {len(v)} bayt, {hash(v) & 0xFFFFFF:06x}")
    if k == "Canvas" and isinstance(o, Nesne):
        b = o.d.get("bitmap")
        if u in ("getWidth", "getHeight"):
            return getattr(b.d["resim"], u[3:].lower()) if b else 0
        if u == "drawBitmap" and b and isinstance(x, Nesne) and "resim" in x.d:
            s = [int(z) for z in a[1:3] if isinstance(z, (int, float))]
            b.d["resim"].paste(x.d["resim"], tuple(s) if len(s) == 2 else (0, 0))
            b.d["px"] = b.d["resim"].load()
        return None if dn == "V" else 0
    if not isinstance(o, Nesne) and k != "Bitmap":
        return YOK
    if k in ("Drawable", "BitmapDrawable"):
        b = o.d.get("bitmap")
        if u == "getBitmap":
            return b
        if u in ("getIntrinsicWidth", "getIntrinsicHeight", "getMinimumWidth", "getMinimumHeight"):
            return getattr(b.d["resim"], "width" if "Width" in u else "height") if b else -1
        if u == "draw" and b and isinstance(x, Nesne) and x.d.get("bitmap"):
            h = x.d["bitmap"]
            r = b.d["resim"]
            h.d["resim"].paste(r if r.size == h.d["resim"].size else r.resize(h.d["resim"].size))
            h.d["px"] = h.d["resim"].load()
        return None if dn == "V" else YOK
    if k != "Bitmap":
        return YOK
    if o is None or "resim" not in o.d:
        if u in ("createBitmap", "createScaledBitmap") and a:
            s = [z for z in a if isinstance(z, int)]
            if isinstance(x, Nesne) and "resim" in x.d:
                r = x.d["resim"]
                return _bitmap(r.resize((a[1], a[2]), Image.BILINEAR if len(a) > 3 and a[3] else Image.NEAREST) if u[6] == "S" else r.crop((s[0], s[1], s[0] + s[2], s[1] + s[3])) if len(s) >= 4 else r.copy())
            if isinstance(x, Dizi):
                r = Image.new("RGBA", (s[-2], s[-1]))
                r.putdata([_rgba(z) for z in x[:s[-2] * s[-1]]])
                return _bitmap(r)
            if len(s) >= 2 and 0 < s[0] * s[1] <= 30_000_000:
                return _bitmap(Image.new("RGBA", (s[0], s[1])))
        return YOK
    r, p = o.d["resim"], o.d["px"]
    if u in ("getWidth", "getHeight"):
        return getattr(r, u[3:].lower())
    if u in ("getPixel", "getColor", "setPixel"):
        i, j = a[0], a[1]
        if not (0 <= i < r.width and 0 <= j < r.height):
            vm.hata("java/lang/IllegalArgumentException", "x must be < bitmap.width()" if i >= r.width else "y must be < bitmap.height()")
        if u == "setPixel":
            p[i, j] = _rgba(a[2])
            return None
        y = _argb(p[i, j])
        return y if u == "getPixel" else renk("valueOf", None, [y], ["I"], dn)
    if u in ("getPixels", "setPixels"):
        v, bas, adim, i, j, w, h = a
        for m in range(h):
            for n in range(w):
                if u == "getPixels":
                    v[bas + m * adim + n] = _argb(p[i + n, j + m])
                else:
                    p[i + n, j + m] = _rgba(v[bas + m * adim + n])
        return None
    if u == "copy":
        return _bitmap(r.copy())
    if u == "getByteCount":
        return r.width * r.height * 4
    if u == "getRowBytes":
        return r.width * 4
    if u in ("copyPixelsToBuffer",) and isinstance(x, Nesne) and "tampon" in x.d:
        v = r.tobytes()
        t = x.d["tampon"]
        t[:len(v)] = dz([z - 256 if z > 127 else z for z in v], "B")[:len(t)]
        return None
    return None if dn == "V" else 0 if dn in "IZ" else o if dn.endswith("Bitmap;") else YOK
