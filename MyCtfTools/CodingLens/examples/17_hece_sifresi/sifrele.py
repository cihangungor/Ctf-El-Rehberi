HARFLER = "abcdefghijklmnopqrstuvwxyz{}_0123456789"
HECE = ["ka", "le", "mi", "to", "bur", "sen", "do", "gir", "ay", "nil", "su", "tek", "ra", "pol", "zi", "us",
        "van", "yel", "ce", "fin", "goz", "hu", "ilk", "jet", "kum", "lam", "mor", "nar", "oba", "pas", "rey",
        "sag", "tan", "ufuk", "vis", "yan", "zar", "bel", "cam"]


def sifrele(yazi):
    c = ""
    for h in yazi.lower():
        if h in HARFLER:
            c += HECE[(HARFLER.index(h) * 5 + 3) % len(HECE)] + "-"
    return "".join(chr(ord(x) ^ 0x15) for x in c)


with open("sifreli.txt", "w") as f:
    f.write(sifrele("stmctf{ornek}"))
print("Bitti")
