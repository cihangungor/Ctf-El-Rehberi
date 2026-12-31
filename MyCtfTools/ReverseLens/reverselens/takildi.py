"""Program sorusunda flag çıkmadıysa: nerede kalındı, sıradaki adım ne?"""
import re

from flaglens.sonraki import SON, YOK, YOL, Durum, sec, toplayicidan


def adaylar(m, rapor):
    """ReverseLens bulgularından adaylar. ZararliLens ve CodingLens de kullanır"""
    b, c = m.r.b, []
    al = lambda bo: list(b.get(bo, {}))
    kabul = list(dict.fromkeys(g for _, g, _ in m.kabul))
    pwn = "\n".join(al("PWN KARNESİ"))
    tur = re.search(r"SORU TÜRÜ \(tahmin\): (.+)", pwn)
    if m.apk:
        c.append(Durum(YOL, "Dosyanın bir Android uygulaması olduğunu buldum", "Android uygulamasını MobilLens inceler", f"Şunu çalıştır: `mobillens quick {m.apk[0] if isinstance(m.apk[0], str) else 'challenge.apk'}`"))
    if tur and "belirsiz" not in tur.group(1):
        r = re.search(r"REHBER: (.+?), (\S+)", pwn)
        c.append(Durum(YOL, f"Programın açığını buldum ({tur.group(1).rstrip('.')})" + (f", doğru parola: {kabul[0]}" if kabul else ""), "Program flag'i kendisi göstermiyor. Soruda 'nc adres port' varsa flag sunucudadır, araç sunucuya bağlanmaz", f"PWN KARNESİ bölümünü oku (kaç bayt, hangi adres): {rapor}", f"{r.group(1)} rehberinde {r.group(2)} numaralı bölümü uygula" if r else "", f"Soru yalnızca parolayı istiyorsa cevap: {kabul[0]}. Yarışmanın formatına kendin yaz" if kabul else "'nc' verilmediyse bu bir pwn sorusu değildir: Reverse.md, 6. bölüm (Ghidra)", uzun=False))
    elif kabul:
        c.append(Durum(SON, f"Programın kabul ettiği parolayı buldum: {kabul[0]}", "Program doğru parolada flag göstermiyor", "Soruda 'bulduğun parolayı flag{...} içine yaz' deniyorsa cevap bu parola. Yarışmanın formatına kendin yaz", "Denmiyorsa programı sanal makinede aç, bu parolayı yaz, ne gösterdiğine bak", f"Soru parola değil bir bilgi (kayıt defteri, mutex, adres) istiyorsa rapordan bul: {rapor}"))
    if m.gecit:
        d, n = m.gecit
        c.append(Durum(YOL + 0.15, "Programı yürüttüm, bir yerde 32 bitten 64 bit koda geçtiğini buldum (Heaven's Gate)", "Araç o kısmı yürütemiyor, Ghidra da yanlış gösteriyor", f"O kısmın kodunu 64 bit olarak göster: `objdump -D -b binary -m i386:x86-64 -M intel '{d}' --start-address={n} --stop-address={n + 160}`", "Çıkan kodda cmp satırlarını oku: parolanın harfleri onlarla karşılaştırılıyor, bazılarında önce toplama veya çıkarma var. 0x21 gibi sayılar harfin kodudur, CyberChef ile harfe çevir", uzun=False))
    el = al("ELLE DEVAM ET")
    s = next((x for x in el if "yazdığını şifreleyip gösteriyor" in x), None)
    if s:
        c.append(Durum(YOL + 0.3, "Programın yazdığın metni şifreleyip gösterdiğini buldum", "Geri çözmem için sorudaki şifreli metin gerekli", "Soruda verilen şifreli metni mesaj.txt adıyla programın yanına kaydet, klasörü araca ver"))
    s = next((x for x in el if "Zararlı yazılım gibi" in x), None)
    if s:
        c.append(Durum(YOL + 0.4, "Program zararlı yazılım gibi davranıyor", "Bu tür sorularda flag çoğu zaman programın içinde yazmaz, C2 adresi gibi bir bilgi sorulur", "ZararliLens ile incele: `" + s.split(": ", 1)[-1] + "`"))
    if any("oyuna benziyor" in x for x in el):
        c.append(Durum(YOL + 0.45, "Programın bir oyun olduğunu buldum", "Skoru veya canı değiştirerek flag çıkaramadım", "Cheat Engine ile skor, can veya altın değerini bul ve yükselt: Reverse.md, 9. bölüm"))
    k = al("KARŞILAŞTIRILAN DEĞERLER")
    if k:
        c.append(Durum(YOL + 0.6, "Programın girdini neyle karşılaştırdığına baktım, gördüklerimi rapora yazdım", "Doğru girdiyi bütünüyle bulamadım", f"KARŞILAŞTIRILAN DEĞERLER bölümünü oku: {rapor}", "Karşılaştırmayı Ghidra'da bul (Reverse.md, 6. bölüm) veya kontrolü tersine çevir (7. bölüm)"))
    return c


def durum(m, klasor, dosya, tek, mod):
    c = toplayicidan(m.t) + adaylar(m, f"{klasor}/{dosya}")
    if not m.r.b and not m.apk:
        c.append(Durum(YOK, "Dosyadaki yazılara baktım", "İçinde inceleyebileceğim bir program bulamadım", f"Dosyanın türüne bak: `file '{m.dosyalar[0][0]}'`" if m.dosyalar else "", "Resim, ses, belge ise StegoLens; yazı ise FlagLens ile dene"))
    y = [x for x in m.r.b.get("ELLE DEVAM ET", {}) if re.search(r"dnSpy|jadx-gui", x)]
    c.append(Durum(YOK, "Programın yazılarına baktım, sanal ortamda yürüttüm ve parola aradım", "Flag veya kabul edilen bir parola çıkmadı", y[0] if y else "Programı Ghidra ile aç, main fonksiyonundan başla: Reverse.md, 6. bölüm", f"Programın yaptıkları ve fonksiyonları raporda: {klasor}/{dosya}"))
    return sec(c, m.t.eksik, f"reverselens deep {tek}" if mod == "quick" else "", m.b.verildi)
