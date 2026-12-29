sifre = [56, 49, 41, 42, 63, 35, 31, 26, 52, 12, 15, 0, 52, 13, 5, 29, 10, 24]
anahtar = "kedi"
flag = ''
for i, c in enumerate(sifre):
    flag += chr(c ^ ord(anahtar[i / len(anahtar)]))
print("Flag: " + flg)
