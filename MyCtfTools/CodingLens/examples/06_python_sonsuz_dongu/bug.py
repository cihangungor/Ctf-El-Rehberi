enc = [90, 91, 84, 74, 91, 77, 130, 112, 102, 112, 117, 109, 112, 117, 112, 123, 108, 132]
i = 0
flag = ""
while i < len(enc):
    flag += chr(enc[i] - 7)
print(flag)
