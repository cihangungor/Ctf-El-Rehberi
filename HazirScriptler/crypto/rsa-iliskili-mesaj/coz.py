#!/usr/bin/env python3
"""RSA: aynı N ve e ile şifrelenmiş iki ilişkili mesaj (Franklin-Reiter)

Ne zaman: Soruda aynı N ve e ile iki şifreli sayı var ve ikinci mesaj birinciden
elde edilmiş:   m2 = a * m1 + b     (a ve b biliniyor)

    c1 = pow(m, e, N)
    c2 = pow(m + d, e, N)      ->  a = 1, b = d
    c2 = pow(3*m + 7, e, N)    ->  a = 3, b = 7

Kurulum:   pip install python-flint --break-system-packages
Kullanım:  aşağıdaki sayıları sorudakilerle değiştir, sonra:  python3 coz.py
Süre:      e küçükse hemen, e = 65537 ise 512 bit N ile yarım dakika, büyük N ile birkaç dakika
"""
import sys

# ---- BURAYI DOLDUR (örnek sayılar hazır, önce böyle çalıştırıp dene) ----
N = 5325898405504633810099751087384820076042164886775817109461631481898917725764383112943809919922173257913764236612775395448120823909845052291178258935607587
e = 257
a = 1
b = 20262026
c1 = 4475081840349715048515321062269249992987084857404493654788789858325215020400574578916096553680929161249366983382488328271797756540741355894233150036009145
c2 = 2986974807109816573988887627553877350275963204348633554802774667935695109114354414645676236970118683616527728592915446080654140107730172146031593155125527
# -------------------------------------------------------------------------

try:
    from flint import fmpz_mod_ctx, fmpz_mod_poly_ctx
except ImportError:
    sys.exit("Önce kur: pip install python-flint --break-system-packages")

sys.setrecursionlimit(10_000)
R = fmpz_mod_poly_ctx(fmpz_mod_ctx(N))
x, bir, sifir = R.gen(), R.one(), R.zero()


def bol(f, g):
    t = pow(int(g.leading_coefficient()), -1, N)
    q, r = divmod(f, g * t)
    return q * t, r


def adim(M, f, g):
    q, r = bol(f, g)
    return (M[2], M[3], M[0] - q * M[2], M[1] - q * M[3]), g, r


def yari(f, g):
    """Hızlı ortak bölen: işi her seferinde ikiye böler"""
    n = f.degree()
    orta = (n + 1) // 2
    M = (bir, sifir, sifir, bir)
    if g.degree() < orta:
        return M
    if n <= 40:
        while g.degree() >= orta:
            M, f, g = adim(M, f, g)
        return M
    M = yari(f.right_shift(orta), g.right_shift(orta))
    f, g = M[0] * f + M[1] * g, M[2] * f + M[3] * g
    if g.degree() < orta:
        return M
    M, f, g = adim(M, f, g)
    if g.degree() < orta:
        return M
    k = 2 * orta - f.degree()
    P = yari(f.right_shift(k), g.right_shift(k))
    return (P[0] * M[0] + P[1] * M[2], P[0] * M[1] + P[1] * M[3], P[2] * M[0] + P[3] * M[2], P[2] * M[1] + P[3] * M[3])


def ortak_bolen(f, g):
    while not g.is_zero():
        M = yari(f, g)
        f, g = M[0] * f + M[1] * g, M[2] * f + M[3] * g
        if not g.is_zero():
            f, g = g, bol(f, g)[1]
    return f


# m, iki denklemin de köküdür: x^e - c1 ve (a*x + b)^e - c2. Ortak bölenleri (x - m) çıkar
f = x ** e - c1 % N
g = (x * a + b) ** e - c2 % N
g = g - f * int(g.leading_coefficient())
h = ortak_bolen(f, g)
if h.degree() != 1:
    sys.exit("Olmadı. a ve b doğru mu? Sıra ters olabilir: c1 ile c2'nin yerini değiştirip dene.")
m = -int(h[0]) * pow(int(h[1]), -1, N) % N
print("m =", m)
print(m.to_bytes((m.bit_length() + 7) // 8, "big"))
