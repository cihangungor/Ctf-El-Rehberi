import os
flag = b"REDACTED"
key = os.urandom(5)
print("sifreli:", bytes([c ^ key[i % 5] for i, c in enumerate(flag)]))
