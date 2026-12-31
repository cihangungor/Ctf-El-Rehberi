from os import urandom

from Crypto.Util.number import bytes_to_long, getPrime

from gizli import BAS, SON

bas, son = bytes_to_long(BAS), bytes_to_long(SON)
x, y = getPrime(512), getPrime(512)
k = getPrime(256)
N = x * y
z = getPrime(512)
M = z ** 3
r = bytes_to_long(urandom(25))
c1 = pow(bas, k, N)
c2 = pow(son, 65537, M)
print(f"N = {N}")
print(f"M = {M}")
print(f"{x*x + y*y = }")
print(f"{r*N + 3*k = }")
print(f"c1 = {c1}")
print(f"c2 = {c2}")
