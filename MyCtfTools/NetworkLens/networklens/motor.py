"""NetworkLens motoru: ağ kaydından çıkan her dosya ve yazıyı StegoLens ve FlagLens motorlarıyla inceler."""
from stegolens import motor as sm
from stegolens.araclar import ARACLAR

from . import ag, gunluk
from .analiz import Analiz

ARACLAR.setdefault("tshark", ("tshark", "TLS açma, SMB ve TFTP dosyaları"))
ARACLAR.setdefault("aircrack-ng", ("aircrack-ng", "Wi-Fi parolası"))
SONUC = "networklens_sonuc"


class Motor(sm.Motor):
    ag_bilir = True

    def __init__(self, *a):
        super().__init__(*a)
        self.an = Analiz()

    def ag(self, i):
        ag.incele(self, i)

    def gunluk(self, i):
        gunluk.incele(self, i)

    def _calis(self):
        super()._calis()
        if self.t.ayir()[0] or not self.vakit():
            return
        for y, v in self.dosyalar:                      # hiçbir şey çıkmadıysa ham kaydın kendisine bak
            if sm.yapi.tur(v) in ("pcap", "pcapng"):
                self.t.metin(v[:60_000_000], y, (), asil=True)
        for v, yer, z in self.t.tara(max(10, min(self.kalan(), 240 if self.derin else 30))):
            self.dosya(v, sm.Is(b"", yer, z[:-1], len(z) - 1), z[-1])
        if self.kuyruk:
            super()._calis()
