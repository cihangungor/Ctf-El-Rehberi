"""Android çerçevesinin taklidi: ekranlar, düğmeler, kaynaklar, ayarlar. Gerçek telefon ve ağ kullanılmaz."""
import base64
import re

from reverselens import jbcl, jvm
from reverselens.cizge import AKTIF
from reverselens.jbcl import bayt_, bicim, dz, yz
from reverselens.netvm import I8, Dizi, Kutu, NetHata, Nesne
from reverselens.sanal import Bitti

from . import ag, pikseller
from .dalvik import DalvikVm

CERCEVE = re.compile(r"^(?:android|androidx|dalvik|com/google/android/(?:material|gms)|com/scottyab/rootbeer)/")
EKRAN = {"android/app/Activity", "android/app/ListActivity", "androidx/appcompat/app/AppCompatActivity", "android/support/v7/app/AppCompatActivity", "androidx/fragment/app/FragmentActivity", "android/support/v4/app/FragmentActivity", "androidx/activity/ComponentActivity", "android/app/Service", "android/app/Application", "android/content/BroadcastReceiver", "android/app/IntentService"}
YASAM = {"onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy", "attachBaseContext", "onSaveInstanceState", "onPostCreate", "onRestart", "onCreateOptionsMenu", "onBackPressed", "finalize", "onViewCreated", "onAttachedToWindow", "onActivityResult", "onNewIntent"}
GIRDILI = re.compile(r"EditText|AutoComplete|TextInput(?!Layout)|SearchView|PinView|Entry")
TIKLA = ("onClick", "onLongClick", "onCheckedChanged", "onItemClick", "onEditorAction", "onTouch", "onMenuItemClick", "run")


class AndroidVm(DalvikVm):
    def __init__(self, dexler, apk):
        super().__init__(dexler)
        self.apk = apk                              # .res (Arsc), .layout(kimlik), .oku(ad), .manifest, .paket, .ekranlar, .jni
        p = {"/".join(x.split("/")[:3 if len(x.split("/")) > 3 else -1 or None]) for x in [apk.paket.replace(".", "/") + "/x", *apk.ekranlar] if x and self.kendi(x)}
        p = tuple(x + "/" for x in p if x.count("/"))
        self.oz_paket = p if any(a.startswith(p) for a in self.S) else ()
        self.ana_ekran = next((e for e in apk.ekranlar if e in self.S), None) or next((s.ad for s in self.S.values() if self.kendi(s.ad) and self.koku(s.ad) in EKRAN and "Activity" in self.koku(s.ad)), None)
        n = self.yon.get((self.ana_ekran, "onCreate", "(Landroid/os/Bundle;)V")) if self.ana_ekran else None
        self.giris = n
        self.ana = (n or 0) << 20
        self.koku_ = {}
        self.dogrudan, self.yigin = False, []
        self.ag = ag.Ag(self)
        self.istek_kur = self._istek_bul()
        self.arg_iz, self.ekranda = {}, {}

    def koku(self, c):
        """Uygulamanın dışındaki ilk üst sınıf"""
        n = 0
        while c in self.S and c not in EKRAN and not ag.DIS.match(c) and n < 40:
            c, n = self.S[c].ust, n + 1
        return c

    def ekran_ustu(self, c):
        """AppCompatActivity'nin adı karıştırılmış hali: yürütülmez, Activity gibi taklit edilir"""
        y = self.koku_.get(c)
        if y is None:
            y = self.koku_[c] = c in self.S and not CERCEVE.match(c) and bool(self.oz_paket) and not self.oz(c) and self.koku(c) in EKRAN
        return y

    def bul(self, c, u, t):
        """androidx / material APK içinde de olsa yürütülmez, taklit edilir"""
        gor = [c]
        while gor:
            c = gor.pop(0)
            if CERCEVE.match(c) or ag.DIS.match(c) or self.ekran_ustu(c):
                continue
            n = self.yon.get((c, u, t))
            if n is not None and (self.yukle(n) or self.Y[n][1][0] & 0x100):
                return n
            if c in self.S:
                gor += [self.S[c].ust, *self.S[c].arayuz]
        return None

    def _istek_bul(self):
        """Adları karıştırılmış OkHttp'nin Request sınıfı: toString() içinde "Request{method=" yazar"""
        c = set()
        for D in {id(s.D): s.D for s in self.S.values()}.values():
            i = next((i for i in range(D.sn) if D.s(i) == "Request{method="), None)
            if i is None:
                continue
            for s in self.S.values():
                if s.D is D and not s.ad.startswith(("okhttp3/", "com/squareup/")):
                    for y in s.yontem:
                        o = y[3].get("kod")
                        if o and y[2].endswith(")Ljava/lang/String;"):
                            n = int.from_bytes(D.v[o + 12:o + 16], "little")
                            if n < 2000 and any(ad == "const-string" and d[1] == "Request{method=" for _, ad, d, _ in D.komutlar(o)[2]):
                                c |= {n for (a, b, t), n in self.yon.items() if a == s.ad and b == "<init>"}
        return c

    arg_yama = None                                     # (yöntem, eski yazı, yeni yazı): çağrıdaki yazıyı değiştir

    def cagir(self, n, p):
        s, y = self.Y[n]
        if self.oz_paket and (y[0] & 0x100 or n in self.arg_iz):
            for z in p:
                if isinstance(z, str) and 3 <= len(z) <= 200:
                    self.arg_iz.setdefault(n, {})[z] = 1
        if self.arg_yama and self.arg_yama[0] == n:
            p = [self.arg_yama[2] if isinstance(z, str) and z == self.arg_yama[1] else z for z in p]
        if y[0] & 0x100 and not y[3].get("kod"):    # native: .so içindeki kod
            from .jni import cagir
            return cagir(self, s.ad, y, p)
        self.yigin.append(n)
        try:
            y = super().cagir(n, p)
            if n in self.istek_kur and p:
                self.ag.ham_istek(p[0])
            return y
        finally:
            self.yigin.pop()

    # ------------------------------------------------------------ uygulamayı aç, düğmelere bas
    def calis(self, girdi=b"", arg=None, sure=3.0, sinir=1_000_000, yama=None, basla=None, basla_arg=(), izle=False, kip=None):
        self.gorunum, self.yazi_no, self.kuyruk, self.ayar, self.tusla, self.satirlar, self.yazdigi, self.gecmis, self.nesne = {}, 0, [], {}, [], None, [], set(), {}
        self.niyet, self.ekran_nesne, self.basili, self.dogrudan = None, {}, 0, basla is not None
        self.ag.sifirla()
        self.yigin = []
        try:
            return super().calis(girdi, arg, sure, sinir, yama, basla, basla_arg, izle, kip)
        finally:
            self.ag.bitir()

    def disarida(self, c):
        return bool(ag.DIS.match(c))

    def yanit_doldur(self, o, c):
        self.ag.doldur(o, c)

    def kur(self, ad):
        if not ag.DIS.match(ad):
            super().kur(ad)

    def ornek(self, ad, der=0):
        if ad in self.ekran_nesne:
            return self.ekran_nesne[ad]
        o = super().ornek(ad, der)
        if self.koku(ad) in EKRAN:
            self.ekran_nesne[ad] = o
        return o

    def dene(self, n, p):
        """Bir olayı yürüt; uygulama hata verirse kaydet, devam et"""
        try:
            return self.cagir(n, p)
        except NetHata as h:
            y = h.o.d.get("mesaj", "") if h.o else ""
            self.s.cikti += f"{h.o.tip.replace('/', '.')}: {y}\n".encode("utf-8", "replace")
            self.hatalar = getattr(self, "hatalar", 0) + 1

    def baslat(self, n, p):
        self._ana()

    def _ana(self):
        """onCreate → düğmeler → sıradaki ekranlar"""
        uyg = self.apk.uygulama
        if uyg in self.S:
            o = self.ornek(uyg)
            for ad in ("attachBaseContext", "onCreate"):
                for t in ("(Landroid/content/Context;)V", "()V"):
                    n = self.bul(uyg, ad, t)
                    if n is not None:
                        self.dene(n, [o] + [o] * (t != "()V"))
        self.ekran_ac(self.ana_ekran, None)
        for _ in range(6):
            if not self.kuyruk:
                break
            self.ekran_ac(*self.kuyruk.pop(0))
        for e in self.apk.ekranlar[:12]:            # normalde açılmayan (gizli) ekranlar
            if all(a != e for a, _ in self.gecmis) and self.kendi(e):
                n = Nesne("android/content/Intent")
                n.d["ek"] = {}
                self.ekran_ac(e, n)
                for _ in range(3):
                    if self.kuyruk:
                        self.ekran_ac(*self.kuyruk.pop(0))

    def ekran_ac(self, ad, niyet):
        if ad is None or ad not in self.S or (ad, id(niyet)) in self.gecmis or len(self.gecmis) > 8:
            return
        self.gecmis.add((ad, id(niyet)))
        eski, self.tusla = self.niyet, []
        self.niyet = niyet
        self.ekran_nesne.pop(ad, None)
        o = self.ornek(ad)
        self.aktif = o
        self.kur(ad)
        for u, t in (("onCreate", "(Landroid/os/Bundle;)V"), ("onStart", "()V"), ("onResume", "()V"), ("onReceive", "(Landroid/content/Context;Landroid/content/Intent;)V"), ("onStartCommand", "(Landroid/content/Intent;II)I")):
            n = self.bul(ad, u, t)
            if n is not None:
                self.dene(n, [o] + [self.niyet_al() if "Intent" in x else o if "Context" in x else 0 if x == "I" else None for x in jvm.tanim(t)[0]])
        self.dugmeler(o)
        self.niyet = eski

    def dugmeler(self, o):
        """Kaydedilmiş dinleyiciler ve layout'taki onClick yöntemleri"""
        yap = 0
        for v in list(self.gorunum.values()):
            ad = v.d.get("onClick")
            if isinstance(ad, str) and yap < 12:
                n = self.bul(o.tip, ad, "(Landroid/view/View;)V")
                if n is not None:
                    yap += 1
                    self.dene(n, [o, v])
        gor = 0
        while gor < len(self.tusla) and yap < 14:
            f, v = self.tusla[gor]
            gor += 1
            yap += 1
            self.dinleyici(f, v)

    def dinleyici(self, f, v=None):
        if isinstance(f, jvm.Lam):
            try:
                self.lam(f, [v][:max(0, len(jvm.tanim(f.h[1][2])[0]) - len(f.on) + (1 if f.h[0] != 6 else 0))])
            except NetHata as h:
                self.s.cikti += f"{h.o.tip.replace('/', '.')}: {h.o.d.get('mesaj', '')}\n".encode()
            return
        if not isinstance(f, Nesne):
            return
        c = f.tip
        while c in self.S:
            for ad in TIKLA:
                n = next((n for (a, b, t), n in self.yon.items() if a == c and b == ad and not self.Y[n][1][0] & 0x1040), None)
                if n is not None:
                    t = self.yukle(n)
                    if t:
                        self.dene(n, [f] + [v if x.startswith("L") and "View" in x or "Button" in x else 0 if x in "IZJ" else Nesne(x.strip("L;")) if x.startswith("Landroid/") else None for x in t[5][0]])
                        return
            c = self.S[c].ust

    # ------------------------------------------------------------ kitaplık çağrıları
    def cagri(self, c, u, t, o, ar, q, dn, ad):
        if isinstance(o, jvm.Lam):
            return super().cagri(c, u, t, o, ar, q, dn, ad)
        if ad == "invokestatic":
            self.kur(c)
        if isinstance(o, Nesne) and "yanit" in o.d and c in self.S:
            self.ag.doldur(o, c)
        if ag.DIS.match(c) or isinstance(o, Nesne) and "vekil" in o.d:
            y = self.ag.cagir(c, u, t, o, ar, dn)
            if y is not ag.YOK:
                return y
            if ad == "invokespecial" or c in self.S and not (isinstance(o, Nesne) and o.tip in self.S):
                return None if dn[0] in "V[" or dn.endswith("String;") else 0 if dn in "ZBCSI" else I8(0) if dn == "J" else 0.0 if dn in "FD" else o if isinstance(o, Nesne) and o.tip == dn.strip("L;") else Nesne(dn.strip("L;"))
        if c == "kotlin/io/TextStreamsKt" and u in ("readBytes", "readText") and ar and isinstance(ar[0], Nesne) and "adres" in ar[0].d:
            self.ag.kaydet(ag.Istek(ar[0].d["adres"], nasil="URL.readText"))
            return ag.YANIT if u == "readText" else dz(ag.YANIT.encode())
        if ad == "invokespecial" and u in YASAM and self.koku(c) in EKRAN and (CERCEVE.match(c) or c not in self.S or not self.oz(c)):
            return 1 if dn == "Z" else None
        n = self.bul(o.tip if isinstance(o, Nesne) and ad not in ("invokespecial", "invokestatic") and o.tip in self.S else c, u, t)
        if n is not None:
            return self.cagir(n, ([] if ad == "invokestatic" else [o]) + ar)
        k = c
        while k in self.S and self.S[k].ust and not CERCEVE.match(k) and not ag.DIS.match(k) and not self.ekran_ustu(k):
            k = self.S[k].ust
        k = "android/app/Activity" if self.ekran_ustu(k) else k
        if k != c and ag.DIS.match(k):
            y = self.ag.cagir(k, u, t, o, ar, dn)
            if y is not ag.YOK:
                return y
        y = self.android(k, u, t, o, ar, q, dn)
        if y is YOK:
            return jbcl.cagir(self, k, u, o, ar, q, dn)
        if AKTIF[0] is not None:
            from reverselens.izle_vm import _yeniden
            y = _yeniden(y, (o, *ar))
        return y

    def niyet_al(self):
        if self.niyet is None:
            self.niyet = Nesne("android/content/Intent")
            self.niyet.d["ek"] = {}
        return self.niyet

    def yazdir(self, s):
        s = yz(self, s)
        self.yaz(s + "\n")
        self.uret(s, self.s.yer)

    def metni(self, x):
        """setText(int) kaynak kimliği de olabilir"""
        if isinstance(x, int) and not isinstance(x, bool):
            y = self.apk.res.al(int(x)) if self.apk.res else None
            return y if isinstance(y, str) else str(int(x))
        return "" if x is None else yz(self, x)

    def gor(self, kim, sinif="android/view/View"):
        """findViewById"""
        v = self.gorunum.get(kim)
        if v is None:
            v = self.gorunum[kim] = Nesne(sinif)
            v.d.update(kim=kim, yazi="")
        return v

    def yerlesim(self, kim):
        """setContentView / inflate: layout'taki öğeleri kur"""
        k = self.apk.layout(kim)
        if k is None:
            return self.gor(-1)
        ilk = None
        for d in k.hepsi():
            i = d.al("id")
            i = i[1] if isinstance(i, tuple) else -2 - len(self.gorunum)
            if d.ad == "include" and isinstance(d.al("layout"), tuple):
                self.yerlesim(d.al("layout")[1])
                continue
            ad = d.ad if "." in d.ad else "android/widget/" + d.ad
            v = self.gorunum.get(i)
            if v is None:
                v = self.gor(i, ad.replace(".", "/"))
            for x in (d.al("src"), d.al("srcCompat")):
                if isinstance(x, tuple):
                    v.d["kaynak_resim"] = x[1]
            m = d.al("text")
            m = self.apk.res.coz(m) if isinstance(m, tuple) and self.apk.res else m
            v.d["yazi"] = str(m) if m is not None and not isinstance(m, tuple) else v.d.get("yazi", "")
            if d.al("onClick"):
                x = d.al("onClick")
                v.d["onClick"] = self.apk.res.coz(x) if isinstance(x, tuple) else x
            ilk = ilk or v
        return ilk or self.gor(-1)

    def girdi_al(self, v):
        """EditText'e yazılan metin: her kutu girdinin ayrı satırı"""
        if "elle" in v.d:
            return v.d["yazi"]
        if self.satirlar is None:
            self.satirlar = self.girdi.split(b"\n")[:-1] if self.girdi.endswith(b"\n") else self.girdi.split(b"\n") if self.girdi else []
        if "sira" not in v.d:
            v.d["sira"] = self.yazi_no
            self.yazi_no += 1
        self.s.okunan += 1
        L = self.satirlar
        y = L[min(v.d["sira"], len(L) - 1)].decode("utf-8", "replace") if L else ""
        if y:
            kim = v.d.get("kim")
            ad = self.apk.res.adi(kim) if self.apk.res and isinstance(kim, int) and kim > 0xFFFFFF else ""
            self.ag.girdi[y] = re.sub(r"(?i)^(?:et|edt|edit_?text|input|txt|tv)_?(?=\w{3})", "", ad.split("/")[-1]) if ad else f"girdi{v.d['sira'] + 1}"
        return y

    def android(self, c, u, t, o, a, q, dn):
        s, k = self.s, c.split("/")[-1]
        x = a[0] if a else None
        if isinstance(o, str) and (c.startswith("android/text/") or c in ("java/lang/CharSequence", "java/lang/Object")):
            return jbcl.cagir(self, "java/lang/String", u, o, a, q, dn) if u not in ("clear", "append") else o
        if c.startswith("kotlin/jvm/internal/Intrinsics"):
            if u == "areEqual":
                return int(jbcl.esit(self, a[0], a[1]))
            if u == "stringPlus":
                return yz(self, a[0]) + yz(self, a[1])
            return None
        if not CERCEVE.match(c) and k not in ("Context", "Activity"):
            return YOK
        if k == "Resources" and u.startswith("getDrawable") or u == "getDrawable" and isinstance(a[-1], int):
            return pikseller.cizim(self, next(z for z in a if isinstance(z, int)))
        if c.startswith("android/graphics/"):
            y = pikseller.cagir(self, k, u, o, a, q, dn, YOK)
            if y is not YOK:
                return y
        if u in ("setImageResource", "setBackgroundResource", "setImageBitmap", "setImageDrawable") and isinstance(o, Nesne):
            o.d["cizim"] = pikseller.cizim(self, x) if isinstance(x, int) else x
            return None
        if u in ("getDrawable", "getBackground") and isinstance(o, Nesne) and not a:
            y = o.d.get("cizim") or o.d.get("kaynak_resim")
            if isinstance(y, int):
                y = pikseller.cizim(self, y)
            if isinstance(y, Nesne) and y.tip == pikseller.BM:
                z = Nesne(pikseller.BD)
                z.d["bitmap"] = y
                return z
            return y
        if k == "Log":
            self.yazdir(f"{yz(self, a[0])}: {yz(self, a[1])}" if len(a) > 1 else yz(self, x))
            s.olay.append(("log", yz(self, a[1]) if len(a) > 1 else ""))
            return 0
        if k in ("Toast", "Snackbar"):
            if u in ("makeText", "make"):
                y = Nesne(c)
                y.d["yazi"] = self.metni(a[1])
                return y
            if u == "show" and isinstance(o, Nesne):
                self.yazdir(o.d.get("yazi", ""))
            if u == "setText":
                o.d["yazi"] = self.metni(x)
            return o if dn[0] == "L" else None
        if k == "Base64":
            b = x.encode("utf-8", "replace") if isinstance(x, str) else bayt_(x)
            f = a[-1] if isinstance(a[-1], int) else 0
            if u == "decode":
                b = re.sub(rb"[^A-Za-z0-9+/_-]", b"", b).replace(b"-", b"+").replace(b"_", b"/")
                try:
                    return dz(base64.b64decode(b + b"=" * (-len(b) % 4)))
                except ValueError:
                    self.hata("IllegalArgumentException", "bad base-64")
            y = base64.b64encode(b).decode()
            y = y.replace("+", "-").replace("/", "_") if f & 8 else y
            y = y.rstrip("=") if f & 1 else y
            y = y if f & 2 else "".join(y[i:i + 76] + "\n" for i in range(0, len(y), 76))
            return y if u == "encodeToString" else dz(y.encode())
        if k == "TextUtils":
            if u == "isEmpty":
                return int(not x)
            if u == "equals":
                return int(jbcl.esit(self, a[0], a[1]))
            if u == "join":
                return yz(self, x).join(yz(self, y) for y in jbcl.hep(self, a[1]))
        if k == "Html" and u == "fromHtml":
            return re.sub(r"<[^>]+>", "", x or "")
        if k in ("Bundle", "Intent", "BaseBundle"):
            return self._ek(k, u, o, a, dn)
        if k in ("SharedPreferences", "Editor", "SharedPreferences$Editor"):
            if u.startswith("get") and len(a) == 2:
                s.olay.append(("ayar okuma (SharedPreferences)", f"{x} (yoksa {yz(self, a[1])!r})"))
                return self.ayar.get(x, a[1])
            if u.startswith("put"):
                self.ayar[x] = a[1]
                s.olay.append(("ayar yazma (SharedPreferences)", f"{x} = {yz(self, a[1], q[1])}"))
                return o
            if u == "contains":
                return int(x in self.ayar)
            return Nesne("android/content/SharedPreferences$Editor") if u == "edit" else 1 if dn == "Z" else o if dn[0] == "L" else None
        if k == "Resources" or u in ("getString", "getText", "getStringArray", "openRawResource", "getInteger", "getColor", "getIdentifier", "getResources", "getResourceEntryName", "getBoolean") and ("Context" in c or "Activity" in c or "Fragment" in c or c in EKRAN):
            return self._kaynak(u, a, dn)
        if k == "AssetManager" or u == "getAssets":
            if u == "open":
                v = self.apk.oku("assets/" + x)
                s.olay.append(("dosya okuma (assets)", x))
                if v is None:
                    self.hata("java/io/FileNotFoundException", x)
                return akis(v)
            if u == "list":
                return dz([n[7 + len(x) + bool(x):] for n in self.apk.adlar if n.startswith("assets/" + x)], "Ljava/lang/String;")
            return Nesne("android/content/res/AssetManager")
        if "Builder" in k and ("AlertDialog" in k or "Dialog" in k) or k in ("AlertDialog", "Dialog"):
            if u in ("setMessage", "setTitle"):
                self.yazdir(self.metni(x))
            elif u in ("setPositiveButton", "setNegativeButton", "setNeutralButton") and len(a) > 1 and a[-1] is not None:
                self.tusla.append((a[-1], None))
            elif u == "setView" and isinstance(x, Nesne):
                self.gorunum.setdefault(id(x), x)
            elif u == "findViewById":
                return self.gor(int(x))
            return o if dn[0] == "L" else None
        if u in ("setContentView", "inflate") or k == "LayoutInflater":
            if isinstance(x, int):
                if getattr(self, "aktif", None) is not None:
                    self.ekranda.setdefault(self.aktif.tip, {})[int(x)] = 1
                return self.yerlesim(int(x))
            return Nesne("android/view/LayoutInflater") if k == "LayoutInflater" and u in ("from", "getLayoutInflater") else self.gor(-1) if dn[0] == "L" else None
        if u in ("findViewById", "requireViewById", "findChildViewById", "findViewWithTag"):
            y = a[-1]
            if isinstance(y, int):
                return self.gor(int(y))
            return self.gor(str(y))
        if u in ("getLayoutInflater",):
            return Nesne("android/view/LayoutInflater")
        if u == "getText" or u == "getEditableText":
            if isinstance(o, Nesne):
                if GIRDILI.search(o.tip) or "Edit" in c or dn == "Landroid/text/Editable;" or "elle" not in o.d and not o.d.get("yazi") and "TextView" not in o.tip:
                    return self.girdi_al(o)
                return o.d.get("yazi", "")
            return ""
        if u in ("setText", "append", "setError", "setTitle", "setSubtitle", "setHint") and a and isinstance(o, Nesne):
            y = self.metni(x)
            if u in ("setText", "append"):
                y = o.d.get("yazi", "") + y if u == "append" else y
                o.d.update(yazi=y, elle=True)
            self.yazdir(y)
            return None
        if re.fullmatch(r"set(?:On)?\w*Listener|addTextChangedListener|setOnClickListener", u) and a:
            y = a[-1]
            if y is not None and "TextChanged" not in u:
                self.tusla.append((y, o if isinstance(o, Nesne) else None))
                if u == "setOnClickListener" and isinstance(o, Nesne):
                    o.d["dinle"] = y
            return None
        if u in ("performClick", "callOnClick"):
            self.dinleyici(o.d.get("dinle"), o)
            return 1
        if u in ("post", "postDelayed", "runOnUiThread", "execute", "submit", "postAtTime") and isinstance(x, (Nesne, jvm.Lam)):
            self.dinleyici(x)
            return 1 if dn == "Z" else None
        if k == "AsyncTask" and u in ("execute", "executeOnExecutor") and isinstance(o, Nesne):
            y = None
            for ad in ("onPreExecute", "doInBackground", "onPostExecute"):
                n = next((n for (b, z, t), n in self.yon.items() if b == o.tip and z == ad and not self.Y[n][1][0] & 0x1000), None)
                if n is not None:
                    tn = self.yukle(n)[5][0]
                    y = self.cagir(n, [o] + ([a[-1] if ad == "doInBackground" else y] if tn else []))
            return o
        if u in ("startActivity", "startActivityForResult", "startService", "sendBroadcast", "startForegroundService"):
            self._niyet_git(x)
            return None
        if u == "getIntent":
            return self.niyet_al()
        if u in ("getSharedPreferences", "getPreferences", "getDefaultSharedPreferences"):
            return Nesne("android/content/SharedPreferences")
        if u == "getPackageName":
            return self.apk.paket
        if u in ("getApplicationContext", "getBaseContext", "getContext", "requireContext", "getActivity", "requireActivity", "getApplication"):
            return getattr(self, "aktif", None) or Nesne("android/content/Context")
        if u == "getFilesDir" or u == "getCacheDir" or u.startswith("getExternal"):
            y = Nesne("java/io/File")
            y.d["dosya"] = f"/data/data/{self.apk.paket}/files"
            return y
        if u in ("openFileOutput", "openFileInput"):
            s.olay.append((f"dosya {'yazma' if 'Out' in u else 'okuma'}", yz(self, x)))
            if "Input" in u:
                self.hata("java/io/FileNotFoundException", yz(self, x))
        if k == "SQLiteDatabase" or k == "SQLiteOpenHelper":
            if a and isinstance(x, str):
                s.olay.append(("SQL", x[:500]))
                self.uret(x, s.yer)
            return Nesne("android/database/Cursor") if dn.endswith("Cursor;") else Nesne("android/database/sqlite/SQLiteDatabase") if dn[0] == "L" else 0 if dn != "V" else None
        if k == "ContentValues":
            if u == "put":
                s.olay.append(("veritabanına yazma", f"{yz(self, x)} = {yz(self, a[1])}"))
            return None if dn == "V" else 0 if dn in "IZ" else None
        if k in ("WebView",) and a and isinstance(x, str):
            s.olay.append(("web sayfası açma", x[:500]))
            if u in ("loadUrl", "postUrl") and re.match("(?i)https?://", x):
                i = ag.Istek(x, "POST" if u == "postUrl" else "GET", "WebView")
                if u == "postUrl":
                    i.govde, i.tur = bayt_(a[1]).decode("utf-8", "replace"), ag.FORM
                elif len(a) > 1:
                    i.baslik = self.ag.harita(a[1])
                self.ag.kaydet(i)
            return None
        if k in ("SystemClock", "Process", "Debug") or u in ("isDebuggerConnected",):
            if "Debug" in u:
                s.olay.append(("hata ayıklayıcı kontrolü", u))
            return I8(5000) if dn == "J" else 0 if dn in "IZ" else None
        if k == "Uri" and u == "parse":
            y = Nesne("android/net/Uri")
            y.d["dosya"] = x
            s.olay.append(("adres", yz(self, x)))
            return y
        if k in ("Handler", "Looper") and dn[0] == "L":
            return Nesne(dn.strip("L;"))
        if u in ("isConnected", "isConnectedOrConnecting", "isAvailable", "hasCapability", "hasTransport"):
            return 1                                    # internet var
        if k == "PackageManager":
            if u in ("getPackageInfo", "getApplicationInfo", "getPackageUid") and isinstance(x, str) and x != self.apk.paket:     # root uygulaması aranıyor: kurulu değil
                self.hata("android/content/pm/PackageManager$NameNotFoundException", x)
            if u == "getLaunchIntentForPackage":
                return None
        if dn == "V":
            return None
        if dn in "ZBCSI":
            return 1 if u in ("moveToFirst", "isShown", "isEnabled") and k != "Cursor" else 0
        if dn == "J":
            return I8(0)
        if dn in "FD":
            return 0.0
        if dn in ("Ljava/lang/String;", "Ljava/lang/CharSequence;", "Landroid/text/Editable;"):
            return ""
        if isinstance(o, Nesne) and (o.tip == dn.strip("L;") or "Builder" in k):
            return o
        if dn[0] == "[":
            return dz([], dn[1:])
        return Nesne(dn.strip("L;"))

    def _ek(self, k, u, o, a, dn):
        x = a[0] if a else None
        e = o.d.setdefault("ek", {}) if isinstance(o, Nesne) else {}
        if u.startswith("put"):
            if isinstance(x, str) and len(a) > 1:
                e[x] = a[1]
            elif isinstance(x, Nesne):
                e.update(x.d.get("ek", {}))
            return o if dn[0] == "L" else None
        if u in ("getExtras",):
            return o
        if u in ("hasExtra", "containsKey"):
            return int(x in e)
        if u in ("setClass", "setClassName", "setComponent"):
            y = next((z for z in a[::-1] if isinstance(z, (str, Nesne))), None)
            o.d["hedef"] = y.d.get("sinif") if isinstance(y, Nesne) else (y or "").replace(".", "/")
            return o
        if u.startswith("get") and a:
            if x in e:
                return e[x]
            self.s.olay.append(("Intent'ten okuma", f"{x}"))
            if dn in ("Ljava/lang/String;", "Ljava/lang/CharSequence;"):
                if len(a) > 1:
                    return a[1]
                v = self.nesne.setdefault(("intent", x), Nesne("android/widget/EditText"))
                return self.girdi_al(v) if self.girdi else None      # dışarıdan verilen değer de girdidir
            return a[1] if len(a) > 1 else 0 if dn in "IZ" else None
        if u in ("getAction", "getDataString"):
            return None
        return o if dn[0] == "L" and dn.endswith(("Intent;", "Bundle;")) else None if dn[0] in "LV[" else 0

    def _niyet_git(self, x):
        if not isinstance(x, Nesne):
            return
        h = x.d.get("hedef")
        if h:
            self.s.olay.append(("ekran açma", h.replace("/", ".") + (f"  {({k: yz(self, v) for k, v in x.d.get('ek', {}).items()})}" if x.d.get("ek") else "")))
            self.kuyruk.append((h, x))
        for v in x.d.get("ek", {}).values():
            if isinstance(v, str):
                self.uret(v, self.s.yer)

    def _kaynak(self, u, a, dn):
        x = a[0] if a else None
        R = self.apk.res
        if u == "getResources":
            return Nesne("android/content/res/Resources")
        if u == "getIdentifier" and R:
            y = yz(self, x).split("/")[-1]
            t = a[1] if len(a) > 1 and a[1] else yz(self, x).split("/")[0].split(":")[-1]
            return R.ad.get((t, y), 0)
        if u in ("openRawResource", "openRawResourceFd"):
            v = R.al(int(x)) if R else None
            v = self.apk.oku(v) if isinstance(v, str) else None
            self.s.olay.append(("dosya okuma (res/raw)", R.adi(int(x)) if R else ""))
            return akis(v or b"")
        if u in ("getString", "getText", "getStringArray", "getTextArray", "getIntArray", "getInteger", "getBoolean", "getColor", "getQuantityString") and isinstance(x, int):
            v = R.al(int(x)) if R else None
            if u.endswith("Array"):
                y = [R.coz(z) for z in v] if isinstance(v, list) else []
                return dz(y, "I" if "Int" in u else "Ljava/lang/String;")
            if u in ("getInteger", "getBoolean", "getColor"):
                return int(v) if isinstance(v, (int, bool)) else int(v[1:], 16) if isinstance(v, str) and v[:1] == "#" else 0
            v = "" if v is None else str(v)
            y = bicim(self, v, list(a[-1])) if len(a) > 1 and isinstance(a[-1], Dizi) else v
            self.uret(y, self.s.yer)
            return y
        if u in ("getResourceEntryName", "getResourceName") and R:
            return R.adi(int(x)).split("/")[-1]
        return "" if dn.endswith("String;") else 0 if dn in "IZ" else Nesne(dn.strip("L;"))

    def yerli_kur(self, c, o, ar, q):
        """Kitaplık sınıfı kurucuları"""
        if ag.DIS.match(c) and o is not None and self.ag.kurucu(c, o, ar):
            return None if o.tip in self.S and not ag.DIS.match(o.tip) else o
        k = c.split("/")[-1]
        if k == "Intent" and o is not None:
            y = next((x for x in ar if isinstance(x, Nesne) and x.tip == "java/lang/Class"), None)
            o.d["hedef"] = y.d.get("sinif") if y else None
            o.d["ek"] = dict(ar[0].d.get("ek", {})) if ar and isinstance(ar[0], Nesne) and "ek" in ar[0].d else {}
        elif k == "Bundle" and o is not None:
            o.d["ek"] = {}
        elif k in ("Canvas", "BitmapDrawable") and o is not None:
            o.d["bitmap"] = next((x for x in ar if isinstance(x, Nesne) and x.tip == pikseller.BM), None)
        elif c.startswith("android/widget/") or c.startswith("androidx/appcompat/widget/"):
            o.d.update(yazi="", kim=id(o))
        return None

    def sabit_alan(self, c, u, t):
        if ag.DIS.match(c) and t[0] == "L":
            return Nesne(t.strip("L;"))
        if c == "android/util/Patterns":                # e-posta, telefon denetimi: hepsini kabul et
            y = Nesne("java/util/regex/Pattern")
            y.d["re"] = re.compile("(?s).*")
            return y
        if c == "android/os/Build$VERSION":
            return {"SDK_INT": 30, "RELEASE": "11", "SDK": "30"}.get(u, self.sifir(t) if t in "IJZ" else "")
        if c == "android/os/Build":
            return {"MODEL": "Pixel 4", "MANUFACTURER": "Google", "BRAND": "google", "PRODUCT": "flame", "DEVICE": "flame", "HARDWARE": "flame", "FINGERPRINT": "google/flame/flame:11/RQ3A/1:user/release-keys", "TAGS": "release-keys", "BOARD": "flame", "SERIAL": "unknown", "ID": "RQ3A"}.get(u, "")
        if c == "android/graphics/Color":
            return pikseller.w32(pikseller.RENK.get(u, 0))
        if c == "kotlin/Unit" and c not in self.S:
            return Nesne("kotlin/Unit")
        if c.split("/")[-1].startswith("R$") and self.apk.res:                 # R sınıfı DEX'te yoksa ad ile bul
            return self.apk.res.ad.get((c.split("$")[-1], u), 0)
        return super().sabit_alan(c, u, t)


def akis(v):
    o = Nesne("java/io/ByteArrayInputStream")
    o.d["giris"], o.d["metin"] = [v, 0], v.decode("latin-1")
    return o


YOK = object()
__all__ = ["AndroidVm", "Bitti", "Kutu"]
