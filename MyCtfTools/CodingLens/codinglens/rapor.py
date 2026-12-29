"""Kod raporu: düzeltilen hatalar, programın çıktısı, fonksiyon sonuçları. Flag önermez."""
import re

DOSYA = "kod_raporu.txt"
NOT = """NOT: Soru bazen flag değil bir sonuç ister: "düzeltilmiş programın çıktısı", "fonksiyonun
döndürdüğü değer", "hangi satır hatalı" gibi. İstenen bilgiyi buradan bul, flag'i yarışmanın
istediği biçimde KENDİN yaz. Bu rapor flag önermez."""
SIRA = ["KOD", "DÜZELTİLEN HATALAR", "PROGRAMIN ÇIKTISI", "FONKSİYONUN SONUCU", "ŞİFRELEME", "FONKSİYONLAR", "ELLE DEVAM ET"]


class KRapor:
    def __init__(self):
        self.b = {}

    def ekle(self, bolum, s):
        s = re.sub(r"\r", "", str(s)).rstrip()[:3000]
        l_ = self.b.setdefault(bolum, [])
        if s and s not in l_ and len(l_) < 60:
            l_.append(s)

    def yaz(self, t):
        c = []
        for ad in SIRA + [x for x in self.b if x not in SIRA]:
            if self.b.get(ad):
                c += ["", ad, "-" * 60] + self.b[ad]
        if not c:
            return []
        with open(t.yol(DOSYA), "w", encoding="utf-8") as f:
            f.write("CODINGLENS KOD RAPORU\n" + "=" * 60 + "\n" + NOT + "\n" + "\n".join(c) + "\n")
        return "\n".join(c[1:]).split("\n")
