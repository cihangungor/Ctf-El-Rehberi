"""Godot oyunları: .pck paketi açılır, derlenmiş betikler (.gdc) okunur koda çevrilir. Hiçbir şey çalıştırılmaz."""
import os
import re
import struct

from flaglens.sonraki import YOL, Durum
from stegolens import yapi

T3 = ("EMPTY ID CONST self TYPE FUNC in == != < <= > >= and or not + - * / % << >> = += -= *= /= %= <<= >>= &= |= ^= & | ^ ~ if elif else for while break continue pass return match "
      "func class class_name extends is onready tool static export setget const var as void enum preload assert yield signal breakpoint remote sync master slave puppet remotesync mastersync puppetsync "
      "[ ] { } ( ) , ; . ? : $ -> NL PI TAU _ INF NAN ERROR EOF CURSOR").split()
TIP3 = "Nil bool int float String Vector2 Rect2 Vector3 Transform2D Plane Quat AABB Basis Transform Color NodePath RID Object Dictionary Array PoolByteArray PoolIntArray PoolRealArray PoolStringArray PoolVector2Array PoolVector3Array PoolColorArray".split()
ISLEV3 = ("sin cos tan sinh cosh tanh asin acos atan atan2 sqrt fmod fposmod posmod floor ceil round abs sign pow log exp is_nan is_inf is_equal_approx is_zero_approx ease decimals step_decimals stepify lerp lerp_angle inverse_lerp range_lerp smoothstep "
          "move_toward dectime randomize randi randf rand_range seed rand_seed deg2rad rad2deg linear2db db2linear polar2cartesian cartesian2polar wrapi wrapf max min clamp nearest_po2 weakref funcref convert typeof type_exists char ord str print printt prints "
          "printerr printraw print_debug push_error push_warning var2str str2var var2bytes bytes2var range load inst2dict dict2inst validate_json parse_json to_json hash Color8 ColorN print_stack get_stack instance_from_id len is_instance_valid deep_equal").split()
# Godot 4 (2. tür bayt kodu, 100 ve 101)
T4 = ("EMPTY ANNOTATION ID LITERAL < <= > >= == != and or not && || ! & | ~ ^ << >> + - * ** / % = += -= *= **= /= %= <<= >>= &= |= ^= if elif else for while break continue pass return match when as assert await breakpoint class class_name const enum extends func in is namespace preload self signal static super trait var void yield "
      "[ ] { } ( ) , ; . .. ... : $ -> _ NL INDENT DEDENT PI TAU INF NAN VCS ` ? ERROR EOF").split()


class Oku:
    def __init__(self, v, k=0):
        self.v, self.k = v, k

    def u(self, n=4):
        x = int.from_bytes(self.v[self.k:self.k + n], "little")
        if self.k + n > len(self.v):
            raise ValueError("bitti")
        self.k += n
        return x

    def al(self, n):
        y = self.v[self.k:self.k + n]
        if len(y) < n:
            raise ValueError("bitti")
        self.k += n
        return y

    def yazi(self):
        n = self.u()
        y = self.al(n)
        self.k += -n % 4
        return y.decode("utf-8", "replace").rstrip("\0")

    def deger(self, ic=0):
        """Godot'nun encode_variant biçimi (3 ve 4'ün ortak temel türleri)"""
        t = self.u()
        b64, t = t >> 16 & 1, t & 0xFF
        if ic > 20:
            raise ValueError("derin")
        if t == 0:
            return None
        if t == 1:
            return bool(self.u())
        if t == 2:
            return int.from_bytes(self.al(8 if b64 else 4), "little", signed=True)
        if t == 3:
            return struct.unpack("<d" if b64 else "<f", self.al(8 if b64 else 4))[0]
        if t == 4:
            return self.yazi()
        if t in (5, 6, 7):
            return tuple(round(x, 4) for x in struct.unpack(f"<{(2, 4, 3)[t - 5]}f", self.al((8, 16, 12)[t - 5])))
        raise ValueError(f"tür {t}")


def _coz3(v):
    o = Oku(v, 4)
    surum = o.u()
    n_id, n_c, n_s, n_t = o.u(), o.u(), o.u(), o.u()
    if max(n_id, n_c, n_t) > 1_000_000:
        raise ValueError("bozuk")
    ids = []
    for _ in range(n_id):
        ids.append(bytes(b ^ 0xB6 for b in o.al(o.u())).rstrip(b"\0").decode("utf-8", "replace"))
    sab = [o.deger() for _ in range(n_c)]
    o.k += 8 * n_s
    tok = []
    for _ in range(n_t):
        b = v[o.k]
        x = o.u() & ~0x80 if b & 0x80 else o.u(1)
        tok.append((x & 0x7F, x >> 8))
    p = []
    for t, i in tok:
        a = T3[t] if t < len(T3) else "?"
        p.append(ids[i] if a == "ID" and i < len(ids) else _yaz(sab[i]) if a == "CONST" and i < len(sab) else TIP3[i] if a == "TYPE" and i < len(TIP3) else (ISLEV3[i] if i < len(ISLEV3) else f"islev{i}") if a == "FUNC" else "\n" + "\t" * i if a == "NL" else "" if a in ("EOF", "EMPTY", "CURSOR") else a)
    return surum, ids, sab, _dik(p)


def _coz4(v):
    surum, boy = struct.unpack("<II", v[4:12])
    g = v[12:]
    if boy:
        import importlib
        for ad in ("compression.zstd", "zstandard", "pyzstd"):
            try:
                z = importlib.import_module(ad)
                g = z.ZstdDecompressor().decompress(g, max_output_size=boy) if ad == "zstandard" else z.decompress(g)
                break
            except ImportError:
                continue
        else:
            import shutil
            import subprocess
            if not shutil.which("zstd"):
                raise LookupError("zstd")
            g = subprocess.run(["zstd", "-dc"], input=g, capture_output=True, timeout=30).stdout
    o = Oku(g)
    n_id, n_c, n_s = o.u(), o.u(), o.u()
    o.k += 4 if surum < 101 else 0
    n_t = o.u()
    ids = []
    for _ in range(n_id):
        n = o.u()
        ids.append(bytes(b ^ 0xB6 for b in o.al(4 * n)).decode("utf-32-le", "replace"))
    sab = [o.deger() for _ in range(n_c)]
    o.k += 16 * n_s
    p, gir = [], 0
    for _ in range(n_t):
        b = g[o.k]
        x = o.u() & ~0x80 if b & 0x80 else o.u(1)
        o.k += 4
        t, i = x & 0x7F, x >> 7 if surum < 101 else x >> 8
        a = T4[t] if t < len(T4) else "?"
        gir += (a == "INDENT") - (a == "DEDENT")
        if a == "INDENT" and p and p[-1][:1] == "\n":
            p[-1] = "\n" + "\t" * gir
        elif a == "DEDENT" and p and p[-1][:1] == "\n":
            p[-1] = "\n" + "\t" * max(0, gir)
        else:
            p.append(ids[i] if a in ("ID", "ANNOTATION") and i < len(ids) else _yaz(sab[i]) if a == "LITERAL" and i < len(sab) else "\n" + "\t" * max(0, gir) if a == "NL" else "" if a in ("EOF", "EMPTY", "INDENT", "DEDENT") else a)
    return surum, ids, sab, _dik(p)


def _yaz(x):
    return '"' + x.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"' if isinstance(x, str) else "null" if x is None else str(x).lower() if isinstance(x, bool) else str(x)


def _dik(p):
    c = ""
    for x in p:
        if not x:
            continue
        if x[0] == "\n" or not c or c[-1] in "\n\t([{.$~" or x in (")", "]", "}", ",", ".", ":", ";", "(", "["):
            c += " " + x if x in ("(", "[", "{") and re.search(r"[=,+\-*/<>&|%]$|\b(?:in|and|or|not|return|if|elif|while)$", c) else x
        else:
            c += " " + x
    return re.sub(r"[ \t]+\n", "\n", c).strip() + "\n"


def coz(v):
    """.gdc → (sürüm, adlar, sabitler, kod)"""
    return (_coz3 if int.from_bytes(v[4:8], "little") < 100 else _coz4)(v)


def paket(v):
    """.pck (veya sonuna paket eklenmiş program) → [(ad, içerik)]. Şifreliyse ValueError"""
    k = 0
    if v[:4] != b"GDPC":
        if v[-4:] != b"GDPC":
            return []
        k = len(v) - 12 - int.from_bytes(v[-12:-4], "little")
        if k < 0 or v[k:k + 4] != b"GDPC":
            return []
    o = Oku(v, k + 4)
    bic = o.u()
    o.k += 12
    bayrak, taban = 0, 0
    if bic >= 2:
        bayrak, taban = o.u(), o.u(8)
        if bayrak & 1:
            raise ValueError("dizin şifreli")
        taban += k if bayrak & 2 or k and taban < k else 0
        if bic >= 3:
            o.k = k + o.u(8)
        else:
            o.k += 64
    else:
        o.k += 64
    c = []
    for _ in range(min(o.u(), 50_000)):
        ad = o.al(o.u()).rstrip(b"\0").decode("utf-8", "replace").replace("res://", "")
        yer, boy = o.u(8), o.u(8)
        o.k += 16
        f = o.u() if bic >= 2 else 0
        if f & 1:
            raise ValueError("dosyalar şifreli")
        yer += taban if bic >= 2 else 0
        c.append((ad, v[yer:yer + boy]))
    return c


def betik(m, i):
    """.gdc dosyası"""
    b = "OYUN KODU (GODOT)"
    try:
        s, ids, sab, kod = coz(i.v)
    except LookupError:
        m.not_al(f"{i.kisa()}: Godot 4 betiği sıkıştırılmış, açmak için zstd gerekli: sudo apt install -y zstd")
        return True
    except (ValueError, IndexError, struct.error):
        m.not_al(f"{i.kisa()}: Godot betiği okunamadı. GDRE Tools ile dene: github.com/GDRETools/gdsdecomp")
        return True
    y = m.t.cikti(re.sub(r"\.gdc$", "", i.guvenli()) + ".gd", kod)
    m.durum(f"{i.kisa()}: Godot oyun betiği, koda çevrildi")
    m.r.ekle(b, f"{i.kisa()}: okunur kodu {y}")
    for x in sab:
        if isinstance(x, str) and len(x) > 3:
            m.metin(x, i, "Godot betiğindeki yazı")
            if re.search(r"(?i)https?://|flag|secret|pass|key", x):
                m.r.ekle(b, f"  yazı: {x[:300]}")
    m.metin(kod.encode(), i, "Godot betiğini (.gdc) koda çevir", sozcuk=False)
    m.godot = getattr(m, "godot", 0) + 1
    if m.godot == 1:
        m.t.adim.append(Durum(YOL + 0.1, "Bu bir Godot oyunu. Derlenmiş betiklerini okunur koda çevirdim", "Kodda flag biçiminde bir yazı çıkmadı", f"Kodları oku (.gd dosyaları): {os.path.dirname(y)}/", "flag, secret, win, points kelimelerini ara: hangi koşulda ne oluyor?", "Kod bir adrese istek atıyorsa (HTTPRequest) flag sunucudan geliyordur: aynı isteği doğru puanla sen gönder", "Sahneler ve resimler: GDRE Tools (github.com/GDRETools/gdsdecomp) ile projeyi bütünüyle aç", uzun=False))
    return True


def dosya(m, i):
    """.gdc, .pck veya paket eklenmiş program. İşlediyse True"""
    if i.v[:4] == b"GDSC":
        return betik(m, i)
    if i.v[:4] != b"GDPC" and i.v[-4:] != b"GDPC":
        return False
    try:
        p = paket(i.v)
    except ValueError as h:
        m.not_al(f"{i.kisa()}: Godot paketi şifreli ({h}). 32 baytlık anahtar oyunun EXE'sinin içindedir: GDRE Tools (github.com/GDRETools/gdsdecomp) ve 'godot key extract' araması yardımcı olur.")
        return True
    if not p:
        return False
    m.durum(f"{i.kisa()}: Godot oyun paketi, {len(p)} dosya")
    m.r.ekle("OYUN KODU (GODOT)", f"{i.kisa()}: pakette {len(p)} dosya var: " + ", ".join(a for a, _ in p[:60]))
    for a, v in p[:3000]:
        if v and not re.search(r"\.(?:import|md5)$", a) and (len(v) < 3_000_000 or yapi.tur(v)):
            if a.lower().endswith((".stex", ".ctex")) and (k := v.find(b"\x89PNG", 0, 200)) > 0 or (k := v.find(b"RIFF", 0, 200)) > 0:
                v = v[k:]
            m.dosya(v, i, f"Godot paketindeki {a}", ad=a.replace("/", "_"))
    return True
