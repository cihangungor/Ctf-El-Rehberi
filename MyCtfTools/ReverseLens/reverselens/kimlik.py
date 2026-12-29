"""identify: program hakkında kısa bilgi."""
from . import ikili, python_
from .motor import ad_ver


def tani(v, yol):
    """[(başlık, değer)]"""
    c = []
    k = ikili.ac(v) if v[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe") or v[:2] == b"MZ" else None
    if v[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(v[4:8], "big") >= 20:
        k = None
        c = [("Tür", f"Java sınıfı (.class), Java {int.from_bytes(v[6:8], 'big') - 44}"), ("Elle", "jadx-gui " + yol)]
    elif k is not None:
        dil, der, paket = ikili.tani(k)
        c.append(("Tür", ad_ver(k)))
        if dil:
            c.append(("Dil", dil))
        if der:
            c.append(("Derleyici", der))
        if paket:
            c.append(("Paket", paket + (" (açmak için: upx -d " + yol + ")" if paket == "UPX" else "")))
        if k.tur == "ELF":
            c.append(("Semboller", "duruyor" if any(s.tur == "fonk" and not s.dis for s in k.sembol) else "silinmiş (stripped)"))
        c.append(("Elle", "dnSpy (Windows) veya ilspycmd" if getattr(k, "net", False) else "pyinstxtractor, sonra pycdc" if "PyInstaller" in dil else "ghidra"))
    elif python_.pyc_mi(v):
        c = [("Tür", f"derlenmiş Python (.pyc), Python {'.'.join(map(str, python_.surum(v)))}"), ("Elle", "pycdc " + yol)]
    elif v[:4] == b"dex\n":
        c = [("Tür", "Android kodu (dex)"), ("Elle", "jadx-gui " + yol)]
    elif v[:4] == b"PK\x03\x04":
        c = [("Tür", "Android uygulaması (APK)" if b"AndroidManifest.xml" in v else "Java programı (JAR)" if b".class" in v else "ZIP arşivi")]
        c.append(("Elle", ("unzip " if "ZIP" in c[0][1] else "jadx-gui ") + yol))
    else:
        from . import betik
        t = betik.tur(v, yol) if b"\0" not in v[:4000] else ""
        c = [("Tür", betik.AD[t] + " kaynak kodu" if t else "program değil. Yazı ise: flaglens; resim, ses, belge ise: stegolens; ağ kaydı ise: networklens; disk veya RAM ise: forensicslens")]
        if not t:
            return c
    c.append(("Yap", f"{'mobillens' if 'Android' in c[0][1] else 'reverselens'} quick {yol} stmctf"))
    return c
