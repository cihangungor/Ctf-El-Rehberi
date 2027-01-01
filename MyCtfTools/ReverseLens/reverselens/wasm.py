"""WebAssembly (.wasm): yürütülmez, içindekiler okunur: dışa açık fonksiyonlar, ana fonksiyonun çağırdıkları, karşılaştırdığı sayılar ve kullandığı yazılar."""
import re

from flaglens.sonraki import YOL, Durum

MAGIC = b"\0asm\x01\0\0\0"
ETIKET = re.compile(r"^(?:main\.|_?main$|__main|_start$|.*(?:flag|check|verify|valid|secret|parola|kontrol|decrypt|encrypt))", re.I)
SIRADAN = re.compile(r"^(?:runtime|fmt|sync|syscall|internal_|os\.|io\.|reflect|strconv|unicode|errors|type_?\.|go_|__wasm|emscripten|dlmalloc|std\.|core\.|alloc\.|_ZN(?:3std|4core|5alloc)|memcpy|memset|malloc|free|str)")


class Wasm:
    def __init__(self, v):
        self.v = v
        self.ice, self.disa, self.ad, self.kod, self.veri, self.n_ice = [], {}, {}, [], [], 0
        k = 8
        while k < len(v):
            t = v[k]
            n, k = self.leb(k + 1)
            try:
                self.bolum(t, k, k + n)
            except IndexError:
                pass
            k += n
        for a, i in self.disa.items():
            self.ad.setdefault(i, a)

    def leb(self, k, isaret=False):
        r = s = 0
        while True:
            b = self.v[k]
            k += 1
            r |= (b & 127) << s
            s += 7
            if b < 128:
                return (r - (1 << s) if isaret and b & 64 else r), k

    def yazi(self, k):
        n, k = self.leb(k)
        return self.v[k:k + n].decode("utf-8", "replace"), k + n

    def bolum(self, t, k, son):
        v = self.v
        if t == 0:
            a, k = self.yazi(k)
            while a == "name" and k < son:
                t2 = v[k]
                n, k = self.leb(k + 1)
                if t2 == 1:
                    c, q = self.leb(k)
                    for _ in range(c):
                        i, q = self.leb(q)
                        self.ad[i], q = self.yazi(q)
                k += n
            return
        c, k = self.leb(k)
        for _ in range(c if t in (2, 7, 10, 11) else 0):
            if t == 2:
                m, k = self.yazi(k)
                a, k = self.yazi(k)
                tur = v[k]
                k += 1
                if tur == 0:
                    self.ad[self.n_ice] = f"{m}.{a}"
                    self.ice.append(f"{m}.{a}")
                    self.n_ice += 1
                    _, k = self.leb(k)
                elif tur in (1, 2):
                    k += tur == 1
                    f, k = self.leb(k)
                    _, k = self.leb(k)
                    if f & 1:
                        _, k = self.leb(k)
                else:
                    k += 2
            elif t == 7:
                a, k = self.yazi(k)
                tur = v[k]
                i, k = self.leb(k + 1)
                if tur == 0:
                    self.disa[a] = i
            elif t == 10:
                n, k = self.leb(k)
                self.kod.append((k, k + n))
                k += n
            else:
                f, k = self.leb(k)
                if f == 2:
                    _, k = self.leb(k)
                a = 0
                if f != 1:
                    if v[k] not in (0x41, 0x42):
                        return
                    a, k = self.leb(k + 1, True)
                    k += 1
                n, k = self.leb(k)
                self.veri.append((a, k, n))
                k += n

    def oku(self, a, n):
        for b, k, u in self.veri:
            if b <= a < b + u:
                return self.v[k + a - b:k + a - b + min(n, b + u - a)]
        return b""

    def cstr(self, a):
        """Adresteki yazı: C (sıfırla biten) veya Go (adres + uzunluk)"""
        v = self.oku(a, 300)
        for n in (8, 4):
            p, u = int.from_bytes(v[:n], "little"), int.from_bytes(v[n:2 * n], "little")
            if 3 <= u < 300 and p > 255:
                y = self.oku(p, u)
                if len(y) == u and all(32 <= b < 127 or b in (9, 10) for b in y):
                    return y.decode()
        y = v.split(b"\0")[0]
        return y.decode() if 4 <= len(y) < 200 and all(32 <= b < 127 or b in (9, 10) for b in y) else ""

    def dokum(self, i):
        """Fonksiyonun çağrıları, sabitleri ve kullandığı yazılar (sırayla)"""
        if not 0 <= i - self.n_ice < len(self.kod):
            return [], [], []
        k, son = self.kod[i - self.n_ice]
        v, cagri, sayi, yazi, once = self.v, [], [], [], None
        n, k = self.leb(k)
        for _ in range(n):
            _, k = self.leb(k)
            k += 1
        while k < son:
            o = v[k]
            k += 1
            if o in (2, 3, 4, 0xD0):
                k += 1
            elif o in (0x41, 0x42):
                once, k = self.leb(k, True)
                y = self.cstr(once) if once > 255 else ""
                if y and y not in yazi:
                    yazi.append(y)
                continue
            elif o == 0x10:
                f, k = self.leb(k)
                cagri.append(self.ad.get(f, f"fonksiyon {f}"))
            elif o in (0x11,) or 0x28 <= o <= 0x3E:
                _, k = self.leb(k)
                _, k = self.leb(k)
            elif o == 0x0E:
                n, k = self.leb(k)
                for _ in range(n + 1):
                    _, k = self.leb(k)
            elif 0x20 <= o <= 0x26 or o in (0x0C, 0x0D, 0x3F, 0x40, 0xD2):
                _, k = self.leb(k)
            elif o == 0xFC:
                f, k = self.leb(k)
                for _ in range({8: 2, 9: 1, 10: 2, 11: 1, 12: 2, 13: 1, 14: 2}.get(f, 0)):
                    _, k = self.leb(k)
            elif o in (0x43, 0x44):
                k += 4 if o == 0x43 else 8
            elif o in (0x46, 0x47, 0x51, 0x52) and once is not None and once not in (0, 1, -1):
                sayi.append(once)
            elif o == 0xFD:
                return cagri, sayi, yazi
            once = None
        return cagri, sayi, yazi


def incele(m, i):
    w = Wasm(i.v)
    r, b = m.r, "WEBASSEMBLY"
    m.durum(f"{i.kisa()}: WebAssembly programı, {len(w.kod)} fonksiyon")
    r.ekle("PROGRAM", f"{i.kisa()}: WebAssembly (.wasm), {len(w.kod)} fonksiyon")
    wasi = any(x.startswith("wasi") for x in w.ice)
    dis = [x for x in w.disa if not SIRADAN.match(x)]
    if dis:
        r.ekle(b, f"Dışa açık fonksiyonlar: {', '.join(dis[:30])}")
    ana = [(k, a) for k, a in w.ad.items() if ETIKET.match(a) and not SIRADAN.match(a) and k >= w.n_ice] or [(k, a) for a, k in w.disa.items() if not SIRADAN.match(a)]
    saat = False
    for k, a in ana[:25]:
        c, s, y = w.dokum(k)
        c = [x for x in dict.fromkeys(c) if not SIRADAN.match(x) or "print" in x.lower()]
        if c or s or y:
            r.ekle(b, f"{a}: " + "; ".join(x for x in (f"çağırdıkları: {', '.join(c[:25])}" if c else "", f"eşitlik aradığı sayılar: {', '.join(map(str, dict.fromkeys(s)))[:400]}" if s else "", f"kullandığı yazılar: {' | '.join(repr(x)[1:-1] for x in y[:25])}" if y else "") if x))
        saat |= bool(re.search(r"time\.Now|clock|localtime|gettimeofday|Date", " ".join(c)))
    for _, k, n in w.veri[:2000]:
        m.metin(i.v[k:k + n], i, "WebAssembly'nin veri bölümü", sozcuk=False)
    y = i.yol or i.yer
    m.t.adim.append(Durum(YOL + 0.2, f"{i.ad or 'Dosya'}: bu bir WebAssembly programı. Fonksiyonlarını ve kullandığı yazıları okudum", "Kontrol bilgisayarın saatine bakıyor: doğru tarih gelmeden flag'i göstermiyor" if saat else "Programı yürütmedim, kontrolü senin okuman gerekiyor",
        "WEBASSEMBLY bölümünü oku: reverselens_sonuc/inceleme.txt", f"Kodu okunur hale getir: `sudo apt install -y wabt && wasm-decompile '{y}' -o kod.txt`",
        "kod.txt içinde main fonksiyonunu bul: tarihi neyle karşılaştırıyor, flag'i nasıl hesaplıyor? Aynı hesabı o tarihle kendin yap" if saat else "kod.txt içinde kontrol eden fonksiyonu bul (check, verify, main), yaptığı işlemi tersine çevir",
        "" if wasi else "Dosya bir web sayfasından geldiyse sayfayı aç: F12 → Sources → wasm. Durma noktası koyup değerleri izleyebilirsin"))
    return True
