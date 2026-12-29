from secret import FLAG

def encrypt(m):
    r = []
    onceki = 0x42
    for i in range(len(m)):
        x = (m[i] * 5 + onceki + i) % 256
        r.append(x)
        onceki = x
    return r

print("enc =", encrypt(FLAG))
