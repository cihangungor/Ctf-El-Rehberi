import struct
flag = b"REDACTED"
K = (0x11, 0x2222, 0x333333, 0x44444444)
def enc(v0, v1):
    s = 0
    for _ in range(32):
        v0 = (v0 + (((v1 << 4 ^ v1 >> 5) + v1) ^ (s + K[s & 3]))) & 0xffffffff
        s = (s + 0x9E3779B9) & 0xffffffff
        v1 = (v1 + (((v0 << 4 ^ v0 >> 5) + v0) ^ (s + K[s >> 11 & 3]))) & 0xffffffff
    return v0, v1
flag += b"\x00" * (-len(flag) % 8)
out = b""
for i in range(0, len(flag), 8):
    out += struct.pack(">II", *enc(*struct.unpack(">II", flag[i:i+8])))
print(out.hex())
