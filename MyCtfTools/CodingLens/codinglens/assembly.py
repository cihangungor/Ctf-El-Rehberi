"""Assembly kaynağı: NASM, AT&T (gcc -S), Intel (gcc -masm=intel) ve gdb/objdump çıktısı"""
import os
import re

from .kaynak import cagir


def tani(s):
    if re.search(r"(?m)^\s*<\+\d+>:|^\s*(?:0x)?[0-9a-f]+\s*<[\w.+]+>:", s):
        return "dokum"
    if re.search(r"%[re]?[abcds][xpi]\b|%r\d+", s) and re.search(r"\$", s) or re.search(r"(?m)^\s*(?:movl|pushl|leal|cmpl|movq|pushq|subq)\s", s):
        return "att"
    if re.search(r"(?im)^\s*(?:section|segment)\s+\.\w+|^\s*global\s+\w+|^\s*(?:\w+:?\s+)?(?:db|dw|dd|dq|resb|resd|resq|equ)\s", s) and not re.search(r"(?i)\bPTR\b", s):
        return "nasm"
    if re.search(r"(?i)\b(?:DWORD|BYTE|WORD|QWORD)\s+PTR\b|\.intel_syntax|\.globl|\.text\b|\.string\b|\.LC\d", s):
        return "intel"
    return "nasm"


def dokumden(s):
    """gdb / objdump çıktısı → GAS Intel yazımı"""
    c, hedef = [], set()
    sat = []
    for x in s.split("\n"):
        m = re.match(r"\s*(?:0x)?(?:[0-9a-f]+\s*)?<(?:([\w.]+?))?\+?(\d+)?>:\s*(.*)$", x)
        if m and (m.group(3) or m.group(1)):
            if m.group(1) and not m.group(2) and not m.group(3).strip():
                sat.append(("ad", m.group(1)))
                continue
            k = re.sub(r"^(?:[0-9a-f]{2}\s)+\s*", "", m.group(3)).strip()
            sat.append((int(m.group(2) or 0), k))
        elif re.match(r"\s*(\w+):\s*$", x):
            sat.append(("ad", x.strip()[:-1]))
        else:
            m = re.match(r"\s*([0-9a-f]+):\s+(?:(?:[0-9a-f]{2}\s)+)\s*(.*)$", x)
            if m and m.group(2):
                sat.append((int(m.group(1), 16), m.group(2)))
    for a, k in sat:
        if a != "ad":
            for n in re.findall(r"<[\w.]*\+(\d+)>", k):
                hedef.add(int(n))
    ilk = True
    for a, k in sat:
        if a == "ad":
            c.append(f".globl {k}\n{k}:")
            ilk = False
            continue
        if ilk:
            c.append(".globl fonksiyon\nfonksiyon:")
            ilk = False
        if a in hedef:
            c.append(f".Ly{a}:")
        k = re.sub(r"(?:0x[0-9a-f]+|[0-9a-f]+)?\s*<[\w.]*\+(\d+)>", lambda m: f".Ly{m.group(1)}", k)
        k = re.sub(r"(?:0x)?[0-9a-f]+ <([\w.@]+)>", r"\1", k)
        k = re.sub(r"\s*[#;].*$", "", k)
        k = re.sub(r"(?i)\bPTR ([cdefgs]s):", r"PTR \1:", k)
        c.append("  " + k)
    return "\n".join(c) + "\n"


def derle(D, v):
    s = v.decode("utf-8", "replace")
    t = tani(s)
    d = D.klasor()
    b64 = bool(re.search(r"(?i)\b(?:r[a-d]x|r[sd]i|r[sb]p|r(?:8|9|1[0-5])[dwb]?|syscall|bits 64)\b", s))
    if t == "nasm":
        from reverselens import ikili
        from reverselens.betik import nesne
        a = os.path.join(d, "kod.asm")
        with open(a, "wb") as f:
            f.write(v)
        h = ""
        for bic in ("elf64", "elf32") if b64 else ("elf32", "elf64"):
            o = os.path.join(d, bic + ".o")
            r, h = cagir(["nasm", "-f", bic, "-o", o, a], 20, d)
            if r is None:
                return None, "nasm kurulu değil"
            if r == 0:
                with open(o, "rb") as f:
                    y = f.read()
                k = nesne(ikili, y)
                if k is None:                       # printf gibi dış işlev: gcc ile bağla
                    p = os.path.join(d, "kod.out")
                    r, h = cagir(["gcc", "-no-pie", "-z", "noexecstack", *(["-m32"] if bic == "elf32" else []), o, "-o", p], 30, d)
                    if r == 0:
                        with open(p, "rb") as f:
                            k = f.read()
                if k:
                    return ("makine", k), ""
        return None, h
    if t == "dokum":
        s = ".intel_syntax noprefix\n.text\n" + (dokumden(s) if not re.search(r"%[re]?[abcds][xpi]\b", s) else dokumden(s))
        if re.search(r"%[re]?[abcds][xpi]\b", s):
            s = s.replace(".intel_syntax noprefix\n", "")
    elif t == "intel" and ".intel_syntax" not in s:
        s = ".intel_syntax noprefix\n" + s
    s = re.sub(r"(?m)^(\s*)(?!\.)(\w+)\s*:(?=\s*$)", r"\1\2:", s)
    ad = [x for x in re.findall(r"(?m)^\s*([A-Za-z_]\w*):", s) if not re.match(r"part_|loop|L\d", x)]
    s = "".join(f".globl {x}\n" for x in ad) + s + ("\n" if not s.endswith("\n") else "")
    if not re.search(r"(?m)^\s*main\s*:", s):
        s += "\n.text\n.globl main\nmain:\n  ret\n"
    a, o = os.path.join(d, "kod.s"), os.path.join(d, "kod.out")
    with open(a, "w", encoding="utf-8") as f:
        f.write(s)
    h = ""
    for bit in (["-m64"], ["-m32"]) if b64 else (["-m32"], ["-m64"]):
        r, h = cagir(["gcc", *bit, "-no-pie", "-nostartfiles" if "_start:" in s else "-w", a, "-o", o], 30, d)
        if r == 0:
            with open(o, "rb") as f:
                return ("makine", f.read()), ""
        if r is None:
            return None, "gcc kurulu değil"
    return None, h


def islev(q, ad, arg, dizi=None):
    """Derlenmiş kodda tek bir işlevi çağır → dönüş değeri"""
    s = next((x for x in q.k.sembol if x.ad.lstrip("_") == ad.lstrip("_") and x.tur in ("fonk", "") and not x.dis), None) or next((x for x in q.k.sembol if x.ad.lstrip("_") == ad.lstrip("_")), None)
    if s is None:
        return None
    t = q.t
    from zararlilens.sanaldisk import Disk
    t.disk = Disk({})
    a, o = [], 0x71080000 + 0x40000
    # yazı argümanları belleğe konur
    t.sifirla()
    yer = []
    for x in arg:
        if isinstance(x, (bytes, str)):
            x = x.encode() if isinstance(x, str) else x
            yer.append((o, x + b"\0"))
            a.append(o)
            o += len(x) + 16
        else:
            a.append(x & (1 << 8 * t.n) - 1)
    r = t.calis(b"", [], sure=20, sinir=300_000_000, basla=s.adres, basla_arg=a, kip="hizli", yama={y - t.kayma: z for y, z in yer})
    if not r.neden.startswith("bitti"):
        return None
    return t.r("a")
