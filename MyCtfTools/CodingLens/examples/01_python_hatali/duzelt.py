data = [68, 67, 90, 84, 67, 81, 108, 127, 72, 103, 110, 72, 110, 118, 109, 126, 122, 106]
flag = ""
for x in data
    flag += chr(x ^ 0x17
print(flag)
