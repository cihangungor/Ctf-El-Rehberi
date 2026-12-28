"""identify testleri: beklenen tür ilk sırada mı?"""
import base64 as b
import codecs
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testler import C, E, F, S, bacon, bf, bit, cit, iki, mors, sezar, taban, uu, vig, xr  # noqa: E402
from flaglens.tanima import tani  # noqa: E402

ING = "the quick brown fox jumps over the lazy dog and then runs back into the forest because the hunter was near the river in the evening"
TR = "bugun hava cok guzel oldugu icin arkadaslarimla birlikte sahile gidip denize girdik sonra aksam olunca hep birlikte eve donduk"
k = dict(zip("abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm"))
T = [("Base64", b.b64encode(E).decode()), ("Base64", b.b64encode(ING.encode()).decode()), ("Base32", b.b32encode(E).decode()), ("Hex", E.hex()), ("Hex", E.hex(" ")), ("Base58", taban(E, C.A58)), ("ASCII85", b.a85encode(E, adobe=True).decode()), ("Base85", b.b85encode(ING.encode()).decode()),
     ("Hash: MD5", "5f4dcc3b5aa765d61d8327deb882cf99"), ("Hash: SHA-1", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"), ("Hash: SHA-256", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"), ("Hash: bcrypt", "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"), ("Hash: Linux SHA-512", "$6$tuz$" + "a1B2" * 21 + "ab"),
     ("Mors", mors("STMCTF GIZLI")), ("Binary", bit), ("Binary", " ".join(bit[i:i + 8] for i in range(0, len(bit), 8))), ("Bacon", iki(bacon, "A", "B")), ("A1Z26", "19-20-13-3-20-6"), ("Ondalık", " ".join(map(str, E))), ("Sekizlik", " ".join("%o" % c for c in E)), ("Polybius", "23 15 31 31 34 11 42"),
     ("Brainfuck", bf(E)), ("URL", "".join("%%%02x" % c for c in E)), ("HTML", "&#83;&#84;&#77;"), ("Unicode", "\\u0053\\u0054\\u004d"), ("Quoted", "=53=54=4D=43"), ("JWT", "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpIn0.abc123"), ("UUEncode", uu(E)),
     ("ROT13", codecs.encode(ING, "rot13")), ("ROT13", "SYNT{EBG13}"), ("Sezar", sezar(TR, 5)), ("Atbash", ING.translate(S.HARF_T[25][1].decode("latin-1"))), ("Vigenere", vig(ING * 2, "pendik")), ("Tek alfabeli", "".join(k.get(c, c) for c in ING * 2)), ("Yer değiştirme", cit((ING * 2).replace(" ", ""), 5)),
     ("Ters çevrilmiş Base64", b.b64encode(E + b"a").decode()[::-1]), ("ROT47", "".join(chr(33 + (ord(c) + 14) % 94) if c != " " else c for c in F)), ("RSA", "n = 123456789\ne = 65537\nc = 987654"), ("Hex (içi şifreli", xr(E, b"\x9a").hex()), ("UUID", "550e8400-e29b-41d4-a716-446655440000"),
     ("Sezar, 29", S._tr_cevir("Bugün hava çok güzel olduğu için dışarı çıkıp şöyle uzun bir yürüyüş yaptık", lambda i: i + 7)), ("Ters yazılmış", F[::-1]), ("Büyük sayı", str(int.from_bytes(E, "big"))), ("Braille", "⠎⠞⠍⠉⠞⠋"), ("Harf şifresi", vig(F, "pendik")), ("ADFGVX", "ADFGVXXAGDFFAVXG"), ("Düz yazı", ING)]
if __name__ == "__main__":
    ok = 0
    for bek, v in T:
        s = tani(v)
        if s and s[0][1].startswith(bek):
            ok += 1
        else:
            print("YANLIS", bek, "|", v[:40], "->", [(p, t) for p, t, *_ in s][:3])
    print(f"identify: {ok} / {len(T)}")
    sys.exit(ok != len(T))
