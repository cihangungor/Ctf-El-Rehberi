"""StegoLens'in örnek üretme yardımcıları (resim, QR, ZIP, ses)."""
import importlib.util
import os

_y = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "StegoLens", "tests", "ornekler.py")
_s = importlib.util.spec_from_file_location("stego_yardimci", _y)
_m = importlib.util.module_from_spec(_s)
_s.loader.exec_module(_m)
foto, yazi, qr, lsb, png, zp, mors_ses, HZ = _m.foto, _m.yazi, _m.qr, _m.lsb, _m.png, _m.zp, _m.mors_ses, _m.HZ


def xor(m, k):
    return bytes(c ^ k[i % len(k)] for i, c in enumerate(m.encode()))
