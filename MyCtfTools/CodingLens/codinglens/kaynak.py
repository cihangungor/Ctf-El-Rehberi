"""Kaynak kodu tanıma, derleme ve sanal makinede yürütme. Verilen kod bilgisayarda çalıştırılmaz, yalnızca derlenir."""
import os
import re
import subprocess

from reverselens import betik
from zararlilens.sanaldisk import Disk

AD = {**betik.AD, "cpp": "C++", "c": "C", "go": "Go", "rs": "Rust", "sno": "?"}
UZ = {"c": ".c", "cpp": ".cpp", "py": ".py", "java": ".java", "cs": ".cs", "asm": ".asm", "go": ".go", "rs": ".rs", "js": ".js"}
ORTAK_C = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <ctype.h>\n#include <math.h>\n#include <time.h>\n#include <unistd.h>\n"
ORTAK_CPP = "#include <iostream>\n#include <fstream>\n#include <sstream>\n#include <string>\n#include <vector>\n#include <map>\n#include <algorithm>\n#include <iomanip>\n#include <cstring>\n#include <cstdint>\n#include <cmath>\n#include <cstdlib>\n#include <cstdio>\nusing namespace std;\n"


def dil(v, ad):
    a = ad.lower()
    for son, t in ((".cpp", "cpp"), (".cc", "cpp"), (".cxx", "cpp"), (".hpp", "cpp"), (".go", "go"), (".rs", "rs")):
        if a.endswith(son):
            return t
    y = v[:30000]
    if not re.search(r"\.\w{1,5}$", a) or a.endswith((".txt", ".code", ".src")):
        if re.search(rb"(?m)^\s*#\s*include\s*<(?:iostream|string|vector|fstream|bits/stdc\+\+\.h|sstream|map)>|\bstd::|\bcout\s*<<", y):
            return "cpp"
        if re.search(rb"(?m)^\s*#\s*include\s*[<\"]|\bint\s+main\s*\(", y):
            return "c"
        if re.search(rb"(?m)^package\s+\w+\s*$", y) and b"func " in y:
            return "go"
        if re.search(rb"\bfn\s+main\s*\(\)|\blet\s+mut\s", y):
            return "rs"
        if re.search(rb"(?m)^\s*using\s+System\b", y):
            return "cs"
        if re.search(rb"public\s+static\s+void\s+main\s*\(\s*String", y):
            return "java"
        if re.search(rb"(?m)^\s*(?:push|mov|xor|cmp|add|sub)l?\s+(?:DWORD PTR|[re]?[abcd]x|%[re])", y, re.I) or re.search(rb"(?m)^\s*<\+\d+>:\s+\w+", y):
            return "asm"
    if a.endswith(".s"):
        return "asm"
    if a.endswith(".c") and re.search(rb"#\s*include\s*<iostream>|\bcout\s*<<|using namespace std", y):
        return "cpp"
    return betik.tur(v, ad)


def cagir(cmd, sure=60, d=None, girdi=None):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=sure, cwd=d, input=girdi, stdin=subprocess.DEVNULL if girdi is None else None, env={**os.environ, "LC_ALL": "C", "GOFLAGS": "-mod=mod", "CGO_ENABLED": "0"})
        return p.returncode, (p.stdout + b"\n" + p.stderr).decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as h:
        return None, str(h)


class Calisan:
    """Derlenmiş kod: her çağrıda sahte disk ve girdiyle sanal makinede yürütülür"""
    def __init__(self, tur, k, sure=6.0):
        self.tur, self.sure, self.say, self.yama = tur, sure, 0, {}
        self.ek_modul, self.rasgele, self.saat = {}, None, 0
        if tur == "makine":
            from reverselens import ikili
            from zararlilens import api, cppakis
            assert cppakis
            self.k = ikili.ac(k)
            if self.k is None:
                raise ValueError("okunamadı")
            self.t, self._d = api.ZTaklit(self.k), api.disk
        elif tur == "python":
            from reverselens import pykod
            from . import pyek
            self.k = k
            self.t, self._d = pykod.PyVm(k), pyek.disk
        elif tur == "net":
            from reverselens import netvm
            from zararlilens import netortam
            self.k = k
            self.t, self._d = netvm.NetVm(*k), netortam.disk
        else:
            from reverselens.java import vm_kur
            self.k = k
            self.t, self._d = vm_kur(*k), None

    def kos(self, girdi=b"", arg=(), dosya=None, sure=None, izle=False, **ek):
        """→ (ekran çıktısı, [(ad, içerik)] yazılan dosyalar, Sonuc)"""
        self.say += 1
        t = self.t
        t.disk = Disk(dosya or {}, self.saat)
        if self.tur == "makine":
            ek.setdefault("kip", "hizli" if not izle else "izle")
            if self.yama:
                ek["yama"] = {**self.yama, **(ek.get("yama") or {})}
        if self.tur == "python":
            t.ek_modul, t.rasgele = self.ek_modul, self.rasgele
        s = t.calis(girdi, [x if isinstance(x, bytes) else x.encode() for x in arg], sure=sure or self.sure, sinir=300_000_000, **ek)
        self.disk = self._d(t) if self._d else None
        c = self.disk.ciktilar() if self.disk is not None else [("yazılan", y) for y in s.yazi]
        return bytes(s.cikti), c, s


class Derleyici:
    """Kaynak kodu → Calisan"""
    def __init__(self, gecici):
        self.g, self.n = gecici, 0

    def klasor(self):
        return self.g.klasor()

    def yap(self, v, tur, sure=6.0, ek=None):
        """→ (Calisan veya None, hata iletisi)"""
        v = v.encode("utf-8", "surrogatepass") if isinstance(v, str) else v
        f = getattr(self, "_" + tur, None)
        if f is None:
            return None, "desteklenmiyor"
        k, h = f(v, ek or {})
        if k is None:
            return None, h
        try:
            return Calisan(*k, sure), h
        except (ValueError, KeyError, IndexError) as e:
            return None, str(e)

    def elf(self, v, tur, en="-O0", ek=()):
        """C / C++ → ELF baytları"""
        v = v.encode("utf-8", "surrogatepass") if isinstance(v, str) else v
        d = self.klasor()
        a, o = os.path.join(d, "kod" + UZ[tur]), os.path.join(d, "kod.out")
        with open(a, "wb") as f:
            f.write(v)
        der = "gcc" if tur == "c" else "g++"
        k = ["-w", en, "-fno-stack-protector", *(["-std=gnu11", "-fcommon"] if tur == "c" else ["-fpermissive"]), a, "-o", o, *ek, "-lm"] + [x for x, y in (("-lcrypto", rb"openssl/"), ("-lpthread", rb"pthread\.h")) if re.search(y, v)]
        r, h = cagir([der, *k], 40, d)
        if r is None:
            return None, f"{der} kurulu değil"
        if r == 0:
            with open(o, "rb") as f:
                return f.read(), h
        return None, h.replace(a, "kod" + UZ[tur])

    def _c(self, v, ek, tur="c"):
        e, h = self.elf(v, tur)
        return (("makine", e), h) if e else (None, h)

    def _cpp(self, v, ek):
        return self._c(v, ek, "cpp")

    def _py(self, v, ek):
        from reverselens import pykod
        k = pykod.derle(v)
        if k is None:
            return None, "SyntaxError"
        return ("python", k), ""

    def _java(self, v, ek):
        d = self.klasor()
        m = re.search(rb"public\s+(?:final\s+|abstract\s+)*(?:class|enum)\s+(\w+)", v)
        ad = m.group(1).decode() if m else "Kod"
        a = os.path.join(d, ad + ".java")
        with open(a, "wb") as f:
            f.write(re.sub(rb"(?m)^\s*package\s+[\w.]+\s*;", b"", v))
        r, h = cagir(["javac", "-proc:none", "-nowarn", "-encoding", "UTF-8", "-g:none", "-d", d, a], 60, d)
        if r is None:
            return None, "javac kurulu değil"
        if r:
            return None, h
        from reverselens.java import Sinif
        L = []
        for x in sorted(os.listdir(d)):
            if x.endswith(".class"):
                with open(os.path.join(d, x), "rb") as f:
                    L.append(Sinif(f.read()))
        return ("java", (L, "")), h

    def _cs(self, v, ek):
        d = self.klasor()
        a, o = os.path.join(d, "kod.cs"), os.path.join(d, "kod.exe")
        with open(a, "wb") as f:
            f.write(v)
        r, h = cagir(["mcs", "-nologo", "-warn:0", "-unsafe", "-r:System.Core", "-r:System.Numerics", "-out:" + o, a], 60, d)
        if r is None:
            return None, "mcs kurulu değil"
        if r:
            return None, h
        from reverselens import ikili
        from reverselens.dotnet import Meta
        with open(o, "rb") as f:
            M = Meta(ikili.ac(f.read()))
        return ("net", (M, M.giris & 0xFFFFFF if M.giris >> 24 == 6 else 0)), h

    def _asm(self, v, ek):
        from .assembly import derle
        return derle(self, v)
