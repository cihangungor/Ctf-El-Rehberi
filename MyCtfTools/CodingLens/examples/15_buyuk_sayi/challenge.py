flag = b"REDACTED"
p = 2**521 - 1
x = int.from_bytes(flag, "big")
x = (x * 65537 + 31337) % p
x = pow(x, 7, p)
print(hex(x))
