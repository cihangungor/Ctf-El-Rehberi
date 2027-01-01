"""Uygulama raporu: izinler, ekranlar, adresler, yaptıkları. Flag önermez."""
from reverselens import rapor as rr

DOSYA = "uygulama_raporu.txt"
NOT = """NOT: Bu sorularda uygulamanın içinde hazır flag olmayabilir. Flag olarak senden aşağıdaki
bilgilerden biri istenebilir: paket adı, izin, gizli ekranın adı, sunucu adresi, API anahtarı,
doğru parola... Soruyu dikkatle oku, istenen bilgiyi buradan bul, flag'i yarışmanın istediği
biçimde KENDİN yaz. Bu rapor flag önermez."""
SIRA = ["UYGULAMA", "UYGULAMANIN KABUL ETTİĞİ GİRDİ", "KARŞILAŞTIRILAN DEĞERLER", "OYUN KODU (GODOT)", "API İSTEKLERİ", "ÇÖZÜLEN ŞİFRELİ YAZILAR", "UYGULAMANIN YAZDIKLARI", "EKRANLARDA GÖRÜNENLER", "UYGULAMANIN YAPTIKLARI", "HATA AYIKLAYICI, ROOT VE EMÜLATÖR KONTROLLERİ", "İZİNLER", "EKRANLAR", "SERVİSLER VE ALICILAR", "GÜVENLİK AYARLARI", "ADRESLER VE ANAHTARLAR", "KAYNAKLARDAKİ YAZILAR", "ÖNEMLİ FONKSİYONLAR", "HİÇ ÇAĞRILMAYAN FONKSİYONLAR", "KİTAPLIKLAR (.so)", "KAYNAK KOD", "DİKKAT ÇEKEN YAZILAR", "ELLE DEVAM ET"]
YENI = {"PROGRAM": "UYGULAMA", "PROGRAMIN KABUL ETTİĞİ GİRDİ": "UYGULAMANIN KABUL ETTİĞİ GİRDİ", "PROGRAMIN YAZDIKLARI": "UYGULAMANIN YAZDIKLARI", "PROGRAMIN YAPTIKLARI": "UYGULAMANIN YAPTIKLARI", "HATA AYIKLAYICI VE SANAL MAKİNE KONTROLLERİ": "HATA AYIKLAYICI, ROOT VE EMÜLATÖR KONTROLLERİ"}


class URapor(rr.Rapor):
    def ekle(self, bolum, s):
        super().ekle(YENI.get(bolum, bolum), s.replace('{"SUNUCU_YANITI": 1}', "<sunucunun yanıtı>"))

    def yaz(self, t):
        c = []
        for ad in SIRA + [x for x in self.b if x not in SIRA]:
            l_ = self.b.get(ad)
            if l_:
                c += ["", ad, "-" * 60] + list(l_) + ([f"... {self.fazla[ad]} satır daha var"] if ad in self.fazla else [])
        if not c:
            return []
        with open(t.yol(DOSYA), "w", encoding="utf-8") as f:
            f.write("MOBILLENS UYGULAMA RAPORU\n" + "=" * 60 + "\n" + NOT + "\n" + "\n".join(c) + "\n")
        return c[1:]
