"""Tersine çevirme: şifreleyen kodu defalarca yürütüp, elimizdeki şifreli sonucu veren girdiyi bulur.
Kodun ne yaptığını bilmesi gerekmez: hangi harfin sonucun neresini değiştirdiğine bakar."""
import random
import time
from fractions import Fraction

HARF = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}!?@-+$#%&*().,:;=/<>[]^~|'\"\\` "
SIK = b"eaionrtlskdmuybz_{}0134567892cghpfvwjxqEAIONRTLSKDMUYBZCGHPFVWJXQ!?@-+$#%&*().,:;=/<>[]^~|'\"\\` "


class Ters:
    """E(girdi baytları) → sayı demeti (hata: None). T: elimizdeki sonuç."""
    def __init__(self, E, T, onekler, son, puan=None, anahtar=0, en=80, sondaki=b"}"):
        self.E0, self.T, self.onekler, self.son, self.anahtar = E, tuple(T), list(onekler), son, anahtar
        self.puan, self.en, self.sondaki = puan or (lambda b: 0), en, sondaki
        self.bel, self.kosu, self.nasil, self.kod_say = {}, 0, "", ()
        self.ciftli = True                              # iki bilinmeyeni birlikte denemek pahalı: ilk turda kapalı

    def vakit(self):
        return time.time() < self.son

    def E(self, x):
        x = bytes(x)
        y = self.bel.get(x, 0)
        if y == 0:
            self.kosu += 1
            y = self.E0(x)
            if len(self.bel) * (len(self.T) + 8) > 3_000_000:
                self.bel.clear()
            self.bel[x] = y
        return y

    # ------------------------------------------------------------ boy
    def boylar(self):
        """Çıktısı hedefle aynı boyda olan girdi boyları"""
        n = len(self.T)
        c = []
        g = random.Random(5)
        on = [b""] + [p for p in self.onekler]
        def boy(p, L):
            y = self.E(self.kalip(p, L, g))
            return None if y is None else len(y)
        for p in on:
            a, b = max(len(p) + 2, 10), 34          # iki boydan doğrusal tahmin: çoğu kodda çıktı boyu girdiyle orantılı
            u, w = boy(p, a), boy(p, b)
            tah = abs(n)
            if u is not None and w is not None and w > u:
                tah = round(a + (n - u) * (b - a) / (w - u))
                o = boy(p, (a + b) // 2)            # tam doğrusalsa yalnızca o boya bak
                if o is not None and (o - u) * (b - a) == (w - u) * ((a + b) // 2 - a) and (w - u) % (b - a) == 0:
                    if (n - u) % ((w - u) // (b - a)) == 0 and 0 < tah <= self.en and tah >= len(p) and boy(p, tah) == n:
                        c.append((p, tah))
                        c += [(p, L) for k in (1, 2, 3, 4) for L in (tah - k, tah + k) if len(p) < L <= self.en and boy(p, L) == n] if boy(p, tah - 1) == n or boy(p, tah + 1) == n else []
                        break
                    continue
            for L in sorted(range(max(1, len(p)), self.en + 1), key=lambda L: (abs(tah - L), L)):
                if not self.vakit() or c and abs(tah - L) > 6:
                    break
                if boy(p, L) == n:
                    c.append((p, L))
            if c:
                break
        return c

    def kalip(self, p, L, g=None):
        """Bilinen önek + harfler + }"""
        s = self.sondaki if p and L > len(p) else b""
        n = L - len(p) - len(s)
        return bytes(self.anahtar) + p + (bytes(g.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(n)) if g else b"a" * n) + s

    # ------------------------------------------------------------ ana
    def coz(self):
        """→ çözülen girdi veya None"""
        bl = self.boylar()
        if not bl:
            return None
        # bir boya karşılık gelen çok sayıda aday varsa (bloklu çıktı) büyükten küçüğe
        for p, L in bl[:20]:
            for q in ([p] if p else [b""] + self.onekler):
                if L < len(q) or not self.vakit():
                    continue
                r = self._boyda(q, L)
                if r is not None:
                    return r
        return None

    def _boyda(self, onek, L):
        E, T, K = self.E, self.T, self.anahtar
        N = K + L
        bilinen = {K + i: c for i, c in enumerate(onek)}
        if onek and self.sondaki:
            bilinen[N - 1] = self.sondaki[0]
        taban = bytearray(b"k" * N)
        for i in range(K):
            taban[i] = 0
        for i, c in bilinen.items():
            taban[i] = c
        t0 = E(taban)
        if t0 is None or len(t0) != len(T):
            return None
        M = len(T)
        # bağımlılık: hangi girdi hangi çıktıyı etkiler
        R = [set() for _ in range(M)]
        az = len(set(T) | set(t0)) <= 6             # bit dizisi gibi az çeşitli çıktı: tek denemede değişmeyebilir
        for j in range(N):
            if not self.vakit():
                return None
            for c in ((77, 116, 33) if j >= K else (1, 170, 255)) + ((48, 95, 122, 90, 53, 97, 52, 114, 64) if az else ()):
                x = bytearray(taban)
                x[j] = c
                y = E(x)
                if y is None or len(y) != M:
                    continue
                for i in range(M):
                    if y[i] != t0[i]:
                        R[i].add(j)
        if not any(R):
            return None
        bos = set(range(N)) - set(bilinen)
        for i in range(M):                          # bilinenlerle zaten belli olan çıktılar tutmalı
            if not (R[i] - set(bilinen)) and t0[i] != T[i]:
                return None
        agir = sum(1 for r in R if len(r & bos) <= 1)
        r = None
        if agir or any(len(r_) <= 2 for r_ in R) or self._zincir_mi(R, bos):
            r = self._ara(onek, taban, R, set(bilinen), bos, N)
        if r is None and self.vakit():
            r = self._dogrusal(taban, t0, bos, N)
        return r

    @staticmethod
    def _zincir_mi(R, bos):
        """Sırayla çözülebilir mi: her adımda yalnızca bir bilinmeyeni olan çıktı kalıyor mu?"""
        bil = set()
        while True:
            y = {next(iter(r & bos - bil)) for r in R if len(r & bos - bil) == 1}
            if not y:
                return not bos - bil
            bil |= y

    # ------------------------------------------------------------ sırayla, dallanarak arama
    def _ara(self, onek, taban, R, bil, bos, N):
        E, T, K = self.E, self.T, self.anahtar
        M = len(T)
        dal = [bytes(taban)]
        bil = set(bil)
        kalan = set(bos)
        etkisiz = {j for j in kalan if not any(j in r for r in R)}
        kalan -= etkisiz
        bas = set(bil)
        genis = 400
        while kalan:
            if not self.vakit():
                return None
            # yalnızca tek bilinmeyene bağlı çıktısı olan girdiler: hepsi aynı anda denenebilir
            J = {}
            for i in range(M):
                f = R[i] - bil
                if len(f) == 1:
                    J.setdefault(next(iter(f)), []).append(i)
            J = {j: i_ for j, i_ in J.items() if (j < K) == (next(iter(J)) < K)}
            grup, yeni = None, []
            if not J:                               # iki girdiyi birlikte dene
                w = min((tuple(sorted(r - bil)) for r in R if r - bil), key=len, default=None)
                if w is None or len(w) > 2 or len(dal) > 3 or not self.ciftli:
                    return None
                grup = w
                i_ = [i for i in range(M) if R[i] - bil and not (R[i] - bil - set(w))]
            else:
                if len(J) > 1:                      # birden çok adayı olanlar tek tek, komşudan başlayarak
                    a0 = self._adaylar(dal[0], J, M)
                    tek = {j: J[j] for j in J if len(a0[j]) == 1}
                    if len(tek) == len(J) or tek and len(dal) == 1:
                        J = tek
                    elif all(a0.values()):
                        j = min(J, key=lambda j: (-len(J[j]), -sum(k in bil and k not in bas for k in (j - 1, j + 1)), len(a0[j]), -j))
                        J = {j: J[j]}
                grup = tuple(J)
            for d in dal:
                x = bytearray(d)
                if J:
                    aday = self._adaylar(d, J, M)
                    if not all(aday.values()):
                        continue
                    par = [bytes(d)]
                    for j in sorted(aday):
                        par = [q[:j] + bytes([c]) + q[j + 1:] for q in par for c in aday[j]]
                        if len(par) > genis:
                            b_ = {z for z in aday if z <= j} | bil
                            par = sorted(par, key=lambda q: -self.puan(bytes(c for i, c in enumerate(q[K:]) if i + K in b_)))[:genis]
                    yeni += par
                else:
                    for c in (range(256) if grup[0] < K else SIK):
                        x[grup[0]] = c
                        for e in (range(256) if grup[1] < K else SIK):
                            x[grup[1]] = e
                            y = E(x)
                            if y is not None and len(y) == M and all(y[i] == T[i] for i in i_):
                                yeni.append(bytes(x))
                        if not self.vakit():
                            return None
                if len(yeni) > genis * 8:
                    break
            if not yeni:
                return None
            bil |= set(grup)
            kalan -= set(grup)
            dal = list(dict.fromkeys(yeni))
            if len(dal) > genis:
                dal = sorted(dal, key=lambda b: -self.puan(bytes(c for i, c in enumerate(b[K:]) if i + K in bil)))[:genis]
        iyi = [d for d in dal if E(d) == T]
        if not iyi:
            return None
        self.nasil = "her harf ayrı ayrı denendi" if all(len(r & bos) <= 1 for r in R) else "harfler sırayla denendi, her adımda sonuç karşılaştırıldı"
        self.kod_say = [d[K:] for d in sorted(iyi, key=lambda b: -self.puan(b[K:]))[:20]]
        self.bulunan_anahtar = max(iyi, key=lambda b: self.puan(b[K:]))[:K]
        return self.kod_say[0]

    def _adaylar(self, d, J, M):
        """J'deki her girdi için hedefi tutturan baytlar"""
        E, T = self.E, self.T
        x = bytearray(d)
        aday = {j: [] for j in J}
        for c in (range(256) if next(iter(J)) < self.anahtar else SIK):
            for j in J:
                x[j] = c
            y = E(x)
            if y is not None and len(y) == M:
                for j, i_ in J.items():
                    if all(y[i] == T[i] for i in i_):
                        aday[j].append(c)
            elif len(J) > 1:                        # birlikte hata verdiyse tek tek
                for j, i_ in J.items():
                    z = bytearray(d)
                    z[j] = c
                    y = E(z)
                    if y is not None and len(y) == M and all(y[i] == T[i] for i in i_):
                        aday[j].append(c)
        return aday

    # ------------------------------------------------------------ doğrusal denklemler
    def _dogrusal(self, taban, t0, bos, N):
        """Sonuçlar girdinin doğrusal bileşimi mi? Tam sayı, mod m veya bit (XOR) düzeyinde"""
        E, T = self.E, self.T
        B = sorted(bos)
        if not B or not all(isinstance(x, int) for x in t0 + T) or any(abs(x) > 1 << 200 for x in t0 + T):
            return None
        M = len(T)

        def fark(d):
            x = bytearray(taban)
            for j, k in d.items():
                x[j] = x[j] + k & 255
            y = E(x)
            return None if y is None or len(y) != M else y
        S = []
        for j in B:
            y = fark({j: 1})
            if y is None or not self.vakit():
                return None
            S.append([a - b for a, b in zip(y, t0)])
        # tam sayı doğrusal mı?
        a, b = B[0], B[-1]
        y = fark({a: 3, b: 5}) if a != b else fark({a: 3})
        if y is None:
            return None
        hed = [t0[i] + 3 * S[0][i] + (5 * S[-1][i] if a != b else 0) for i in range(M)]
        hata = [u - v for u, v in zip(y, hed)]
        if not any(hata):
            r = self._gauss([[S[k][i] for k in range(len(B))] for i in range(M)], [T[i] - t0[i] for i in range(M)], None)
            if r and self._yerlestir(taban, B, r):
                return self.kod_say[0]
        else:                                       # mod m: hataların ortak böleni
            from math import gcd
            m = 0
            g = random.Random(3)
            for _ in range(12):
                d = {j: g.randrange(1, 9) for j in g.sample(B, min(len(B), 4))}
                y = fark(d)
                if y is None:
                    continue
                for i in range(M):
                    m = gcd(m, y[i] - t0[i] - sum(k * S[B.index(j)][i] for j, k in d.items()))
            if m > 1 and max(max(t0), max(T)) < m * 2:
                r = self._gauss([[S[k][i] % m for k in range(len(B))] for i in range(M)], [(T[i] - t0[i]) % m for i in range(M)], m)
                if r and self._yerlestir(taban, B, r, m):
                    return self.kod_say[0]
        return self._bit(taban, t0, B)

    def _yerlestir(self, taban, B, r, m=None):
        x = bytearray(taban)
        for j, k in zip(B, r):
            if k is None:
                return False
            v = x[j] + k
            if m:
                v %= m
                while v < 32 and v + m < 256:
                    v += m
            if not 0 <= v < 256:
                return False
            x[j] = int(v)
        if self.E(x) != self.T:
            return False
        self.nasil, self.kod_say = "doğrusal denklem sistemi" + (f" (mod {m})" if m else "") + " çözüldü", [bytes(x)[self.anahtar:]]
        return True

    @staticmethod
    def _gauss(A, b, m):
        """Kesirli veya mod m yok etme"""
        n = len(A[0])
        A = [[Fraction(x) if m is None else x % m for x in r] + [Fraction(y) if m is None else y % m] for r, y in zip(A, b)]
        sat, piv = 0, []
        for s in range(n):
            p = None
            for i in range(sat, len(A)):
                if A[i][s]:
                    if m is None:
                        p = i
                        break
                    try:
                        pow(A[i][s], -1, m)
                        p = i
                        break
                    except ValueError:
                        continue
            if p is None:
                return None
            A[sat], A[p] = A[p], A[sat]
            t = 1 / A[sat][s] if m is None else pow(A[sat][s], -1, m)
            A[sat] = [x * t if m is None else x * t % m for x in A[sat]]
            for i in range(len(A)):
                if i != sat and A[i][s]:
                    k = A[i][s]
                    A[i] = [x - k * y if m is None else (x - k * y) % m for x, y in zip(A[i], A[sat])]
            piv.append(s)
            sat += 1
        if any(r[n] for r in A[sat:]):
            return None
        r = [A[i][n] for i in range(n)]
        if m is None:
            return [int(x) if x.denominator == 1 else None for x in r]
        return [x if x <= m // 2 else x - m for x in r]

    def _bit(self, taban, t0, B):
        """GF(2): her çıktı biti, girdi bitlerinin XOR'u mu?"""
        E, T = self.E, self.T
        if any(x < 0 for x in t0 + T):
            return None
        en = max(x.bit_length() for x in t0 + T) or 1
        yaz = lambda y: sum(v << i * en for i, v in enumerate(y))
        K, taban0 = [], bytearray(taban)
        for j in B:
            taban0[j] = 0
        z = E(taban0)
        if z is None:                               # sıfır bayt sorun çıkarıyorsa '@' tabanı
            for j in B:
                taban0[j] = 64
            z = E(taban0)
        if z is None or len(z) != len(T):
            return None
        z0 = yaz(z)
        for j in B:
            for bit in range(8):
                x = bytearray(taban0)
                x[j] ^= 1 << bit
                y = E(x)
                if y is None or len(y) != len(T) or not self.vakit():
                    return None
                K.append((yaz(y) ^ z0, 1 << len(K)))
        g = random.Random(4)
        for _ in range(4):                          # doğrusallık denetimi
            s = g.sample(range(len(K)), min(len(K), 9))
            x, h = bytearray(taban0), z0
            for k in s:
                x[B[k // 8]] ^= 1 << k % 8
                h ^= K[k][0]
            y = E(x)
            if y is None or yaz(y) != h:
                return None
        hed, coz, tab, bos = yaz(T) ^ z0, 0, {}, []
        for v, k in K:
            while v:
                p = v.bit_length() - 1
                if p not in tab:
                    tab[p] = (v, k)
                    break
                v ^= tab[p][0]
                k ^= tab[p][1]
            else:
                bos.append(k)
        while hed:
            p = hed.bit_length() - 1
            if p not in tab:
                return None
            hed ^= tab[p][0]
            coz ^= tab[p][1]
        if len(bos) > 14:
            return None
        en_iyi = []
        for n in range(1 << len(bos)):
            k = coz
            for i in range(len(bos)):
                if n >> i & 1:
                    k ^= bos[i]
            x = bytearray(taban0)
            for i in range(len(K)):
                if k >> i & 1:
                    x[B[i // 8]] ^= 1 << i % 8
            y = bytes(x)[self.anahtar:]
            if all(32 <= c < 127 for c in y):
                en_iyi.append(y)
        if not en_iyi:
            return None
        en_iyi.sort(key=lambda b: -self.puan(b))
        if E(bytes(self.anahtar) + en_iyi[0]) != T:
            return None
        self.nasil, self.kod_say = "bit düzeyinde (XOR) denklem sistemi çözüldü", en_iyi[:20]
        return en_iyi[0]


# ==================== tek büyük sayı: yapılan işlemleri izle, tersini uygula ====================

class Izli(int):
    """Üzerinde yapılan işlemleri hatırlayan tam sayı"""
    iz = ()

    @staticmethod
    def yap(x, iz):
        o = int.__new__(Izli, x)
        o.iz = iz
        return o


def _op(ad, f):
    def d(self, b):
        r = f(int(self), int(b)) if isinstance(b, int) else NotImplemented
        if r is NotImplemented or not isinstance(r, int) or isinstance(b, Izli) and b.iz and self.iz:
            return r if r is NotImplemented or not isinstance(r, int) else int(r)
        return Izli.yap(r, self.iz + ((ad, int(b), False, int(self)),)) if self.iz else int(r)

    def t(self, a):
        r = f(int(a), int(self)) if isinstance(a, int) else NotImplemented
        return r if r is NotImplemented or not isinstance(r, int) or not self.iz else Izli.yap(r, self.iz + ((ad, int(a), True, int(self)),))
    return d, t


for _a, _f, _n in (("+", lambda a, b: a + b, "add"), ("-", lambda a, b: a - b, "sub"), ("*", lambda a, b: a * b, "mul"), ("^", lambda a, b: a ^ b, "xor"), ("%", lambda a, b: a % b, "mod"), ("//", lambda a, b: a // b, "floordiv"), ("<<", lambda a, b: a << b, "lshift"), (">>", lambda a, b: a >> b, "rshift"), ("|", lambda a, b: a | b, "or"), ("&", lambda a, b: a & b, "and")):
    _d, _t = _op(_a, _f)
    setattr(Izli, f"__{_n}__", _d)
    setattr(Izli, f"__r{_n}__", _t)


def _us(self, e, m=None):
    r = pow(int(self), int(e), int(m) if m is not None else None)
    return Izli.yap(r, self.iz + (("**", (int(e), int(m) if m is not None else None), False, int(self)),)) if self.iz else r


Izli.__pow__ = _us
Izli.__neg__ = lambda s: Izli.yap(-int(s), s.iz + (("*", -1, False, int(s)),)) if s.iz else -int(s)
Izli.__invert__ = lambda s: Izli.yap(~int(s), s.iz + (("^", -1, False, int(s)),)) if s.iz else ~int(s)


def geri(iz, y):
    """İşlemleri sondan başa geri al: y → [olası başlangıç değerleri]"""
    d, son = [y], []
    for no in range(len(iz) - 1, -1, -1):
        ad, b, ters, ornek = iz[no]
        yeni = []
        for v in d[:200]:
            if ad == "+":
                yeni.append(v - b)
            elif ad == "-":
                yeni.append(b - v if ters else v + b)
            elif ad == "*":
                if b and v % b == 0:
                    yeni.append(v // b)
            elif ad == "^":
                yeni.append(v ^ b)
            elif ad == "//" and not ters:
                yeni += [v * b + k for k in range(min(abs(b), 3000 if len(d) == 1 else 3))]
            elif ad == "<<" and not ters:
                yeni.append(v >> b)
            elif ad == ">>" and not ters and b < 12:
                yeni += [v << b | k for k in range(1 << b)]
            elif ad == "**" and not ters:
                e, m = b
                if m is None:
                    k = _kok(v, e)
                    if k is not None:
                        yeni.append(k)
                else:
                    from math import gcd
                    f = _fi(m)
                    if f and gcd(e, f) == 1:
                        yeni.append(pow(v, pow(e, -1, f), m))
            elif ad == "%" and not ters:
                yeni.append(v)
                yeni += [v + b * k for k in range(1, 50)]
                w = _mod_geri(iz[:no], v, b)            # öncesindeki +, -, * işlemlerini mod b içinde geri al
                if w is not None:
                    son.append(w)
        d = yeni
        if not d:
            return son
    return son + d


def _mod_geri(iz, v, m):
    """Baştan beri yalnızca +, -, *, mod m kullanılmışsa: başlangıç değeri < m ise tek adaydır"""
    for ad, b, ters, _ in reversed(iz):
        if ad == "+":
            v = v - b
        elif ad == "-":
            v = b - v if ters else v + b
        elif ad == "*":
            try:
                v = v * pow(b, -1, m)
            except ValueError:
                return None
        elif ad == "**" and not ters and (b[1] == m or b[1] is None):
            f = _fi(m)
            try:
                v = pow(v, pow(b[0], -1, f), m) if f else None
            except ValueError:
                return None
            if v is None:
                return None
        elif ad != "%" or b != m:
            return None
        v %= m
    return v


def _kok(v, e):
    if v < 0:
        return None
    a, b = 0, 1 << v.bit_length() // e + 1
    while a < b:
        o = (a + b + 1) // 2
        if o ** e <= v:
            a = o
        else:
            b = o - 1
    return a if a ** e == v else None


def _fi(m):
    """Asal veya küçük çarpanlı sayı için Euler fi"""
    if m < 4:
        return m - 1
    n, f, p = m, 1, 2
    while p < 200_000 and p * p <= n:
        if n % p == 0:
            n //= p
            f *= p - 1
            while n % p == 0:
                n //= p
                f *= p
        p += 1 if p == 2 else 2
    if n == 1:
        return f
    if all(pow(a, n - 1, n) == 1 for a in (2, 3, 5, 7, 11)):
        return f * (n - 1)
    return None


