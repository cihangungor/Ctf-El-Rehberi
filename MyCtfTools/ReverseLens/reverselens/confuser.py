"""ConfuserEx "anti tamper": yöntemlerin kodu dosyada şifreli durur, program açılırken kendisi çözer. Çözen yöntemi sanal bellekte yürütüp açılmış dosyayı üretir."""
import struct
import time

M32 = 0xFFFFFFFF
BAS = 0x10000000


def _komutlar(kod):
    from .dotnet import IL
    i, c = 0, {}
    while i < len(kod):
        bas, b = i, kod[i]
        i += 1
        if b == 0xFE:
            b = 0xFE00 | kod[i]
            i += 1
        ad, _, t = IL.get(b, "?").partition(":")
        x = None
        if t in ("B", "b", "r"):
            x = struct.unpack_from("<B" if t == "B" else "<b", kod, i)[0]
            i += 1
        elif t in ("i", "T", "R", "H", "q", "f", "d"):
            f = {"i": "<i", "T": "<I", "R": "<i", "H": "<H", "q": "<q", "f": "<f", "d": "<d"}[t]
            x = struct.unpack_from(f, kod, i)[0]
            i += struct.calcsize(f)
        elif t == "S":
            n = struct.unpack_from("<I", kod, i)[0]
            x = struct.unpack_from(f"<{n}i", kod, i + 4)
            i += 4 + 4 * n
            x = [i + y for y in x]
        if t in ("r", "R"):
            x += i
        c[bas] = (ad, x, i)
        if ad == "?":
            raise ValueError("bilinmeyen komut")
    return c


class _Bitti(Exception):
    pass


def _yurut(M, no, bel, son, der=0):
    """Yalnızca sayı, dizi ve işaretçi kullanan yöntemi yürüt"""
    if der > 4:
        raise ValueError("çok derin")
    kod = _komutlar(M.govde(no)[0])
    yer, y, i, say = [0] * 256, [], 0, 0
    u4 = lambda a: struct.unpack_from("<I", bel, a - BAS)[0]
    isle = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b, "mul": lambda a, b: a * b, "and": lambda a, b: a & b, "or": lambda a, b: a | b, "xor": lambda a, b: a ^ b, "shl": lambda a, b: a << (b & 31), "shr.un": lambda a, b: (a & M32) >> (b & 31),
            "shr": lambda a, b: ((a & M32) - ((a & 0x80000000) << 1)) >> (b & 31), "rem.un": lambda a, b: (a & M32) % (b & M32), "div.un": lambda a, b: (a & M32) // (b & M32), "rem": lambda a, b: a % b, "div": lambda a, b: a // b}
    isr = lambda a: (a & M32) - ((a & 0x80000000) << 1)
    kar = {"beq": lambda a, b: a == b, "bne.un": lambda a, b: a != b, "blt.un": lambda a, b: a < b, "ble.un": lambda a, b: a <= b, "bgt.un": lambda a, b: a > b, "bge.un": lambda a, b: a >= b, "blt": lambda a, b: isr(a) < isr(b), "ble": lambda a, b: isr(a) <= isr(b), "bgt": lambda a, b: isr(a) > isr(b), "bge": lambda a, b: isr(a) >= isr(b)}
    while True:
        say += 1
        if say & 0xFFFF == 0 and time.time() > son:
            raise ValueError("süre")
        ad, x, s = kod[i]
        i = s
        if ad.startswith("ldloc.") and ad[6:].isdigit():
            y.append(yer[int(ad[6:])])
        elif ad.startswith("stloc.") and ad[6:].isdigit():
            yer[int(ad[6:])] = y.pop()
        elif ad in ("ldloc.s", "ldloc"):
            y.append(yer[x])
        elif ad in ("stloc.s", "stloc"):
            yer[x] = y.pop()
        elif ad in ("ldloca.s", "ldloca"):
            y.append(("yerel", x))
        elif ad.startswith("ldc.i4"):
            y.append((x if x is not None else -1 if ad.endswith("m1") else int(ad[7:])) & M32)
        elif ad in isle:
            b, a = y.pop(), y.pop()
            y.append(isle[ad](a, b) & M32)
        elif ad == "not":
            y.append(~y.pop() & M32)
        elif ad == "neg":
            y.append(-y.pop() & M32)
        elif ad in ("ceq", "cgt.un", "clt.un", "cgt", "clt"):
            b, a = y.pop(), y.pop()
            y.append(int(a == b if ad == "ceq" else a > b if ad == "cgt.un" else a < b if ad == "clt.un" else isr(a) > isr(b) if ad == "cgt" else isr(a) < isr(b)))
        elif ad.startswith("conv."):
            a = y.pop()
            y.append(a & 0xFF if ad.endswith("u1") else a & 0xFFFF if ad.endswith("u2") else a & M32)
        elif ad == "dup":
            y.append(y[-1])
        elif ad == "pop":
            y.pop()
        elif ad in ("ldind.u4", "ldind.i4"):
            y.append(u4(y.pop()))
        elif ad == "ldind.u2":
            y.append(struct.unpack_from("<H", bel, y.pop() - BAS)[0])
        elif ad == "ldind.u1":
            y.append(bel[y.pop() - BAS])
        elif ad == "stind.i4":
            v, a = y.pop(), y.pop()
            struct.pack_into("<I", bel, a - BAS, v & M32)
        elif ad == "stind.i1":
            v, a = y.pop(), y.pop()
            bel[a - BAS] = v & 255
        elif ad == "newarr":
            y.append([0] * min(y.pop(), 1 << 20))
        elif ad in ("ldelem.u4", "ldelem.i4"):
            b, a = y.pop(), y.pop()
            y.append(a[b])
        elif ad == "stelem.i4":
            v, b, a = y.pop(), y.pop(), y.pop()
            a[b] = v & M32
        elif ad in ("br", "br.s", "leave", "leave.s"):
            i = x
        elif ad in ("brtrue.s", "brtrue"):
            i = x if y.pop() else i
        elif ad in ("brfalse.s", "brfalse"):
            i = i if y.pop() else x
        elif ad.removesuffix(".s") in kar:
            b, a = y.pop(), y.pop()
            i = x if kar[ad.removesuffix(".s")](a, b) else i
        elif ad == "switch":
            a = y.pop()
            i = x[a] if a < len(x) else i
        elif ad == "ldtoken":
            y.append(1)
        elif ad in ("call", "callvirt"):
            t, n, tip, f, im = M.uye(x)[:5]
            if f == "GetTypeFromHandle" or f == "get_Module" or f == "op_Explicit":
                pass
            elif f == "get_FullyQualifiedName":
                y[-1] = "C:\\a.exe"
            elif f == "get_Length":
                y[-1] = len(y[-1])
            elif f == "get_Chars":
                b, a = y.pop(), y.pop()
                y.append(ord(a[b]))
            elif f == "GetHINSTANCE":
                y[-1] = BAS
            elif t == 6 and M.T[6][n - 1][2] & 0x2000:      # pinvoke: VirtualProtect
                a = [y.pop() for _ in range(im[1])]
                if isinstance(a[0], tuple):
                    yer[a[0][1]] = 0x20
                y.append(1)
            elif t == 6 and not im[1]:
                _yurut(M, n, bel, son, der + 1)
            else:
                raise ValueError(f"desteklenmeyen çağrı: {f}")
        elif ad == "ret":
            return
        elif ad in ("nop", "volatile", "unaligned"):
            pass
        else:
            raise ValueError(f"desteklenmeyen komut: {ad}")


def ac(v, M, sure=40):
    """→ açılmış EXE veya None"""
    e = struct.unpack_from("<I", v, 60)[0]
    n, o = struct.unpack_from("<H", v, e + 6)[0], struct.unpack_from("<H", v, e + 20)[0]
    if struct.unpack_from("<H", v, e + 24)[0] not in (0x10B, 0x20B):
        return None
    boy, bas = struct.unpack_from("<I", v, e + 24 + 56)[0], struct.unpack_from("<I", v, e + 24 + 60)[0]
    if boy > 200_000_000:
        return None
    S = [struct.unpack_from("<IIII", v, e + 24 + o + 40 * i + 8) for i in range(n)]
    ilk = bytearray(boy + 0x1000)
    ilk[:bas] = v[:bas]
    for vb, va, rb, ra in S:
        d = v[ra:ra + rb]
        ilk[va:va + len(d)] = d
    # <Module>..cctor: ilk çağrılardan GetHINSTANCE kullanan yöntem
    ct = next((j for j in range(1, len(M.T[6]) + 1) if M.yontem_ad(j) == "<Module>::.cctor"), 0)
    if not ct or not M.T[6][ct - 1][0]:
        return None
    try:
        k = _komutlar(M.govde(ct)[0])
    except (ValueError, TypeError, struct.error):
        return None
    for yer, (ad, x, _) in list(k.items())[:12]:
        if ad != "call" or x >> 24 != 6:
            continue
        no = x & 0xFFFFFF
        try:
            g = M.govde(no)[0]
            if not any(a in ("call", "callvirt") and M.uye(j)[3] == "GetHINSTANCE" for a, j, _ in _komutlar(g).values()):
                continue
            bel = bytearray(ilk)
            _yurut(M, no, bel, time.time() + sure)
        except (ValueError, TypeError, struct.error, IndexError, KeyError, ZeroDivisionError, AttributeError):
            continue
        if bel == ilk:
            continue
        c = bytearray(v)
        for vb, va, rb, ra in S:
            c[ra:ra + rb] = bel[va:va + min(rb, len(v) - ra)]
        rva = M.T[6][ct - 1][0]
        rva += 1 if bel[rva] & 3 == 2 else 12
        for vb, va, rb, ra in S:
            if va <= rva < va + rb:
                c[ra + rva - va + yer:ra + rva - va + yer + 5] = b"\0" * 5      # açılmış dosya kendini bir daha çözmeye kalkmasın
        return bytes(c)
    return None
