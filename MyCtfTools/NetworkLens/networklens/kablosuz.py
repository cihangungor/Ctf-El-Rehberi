"""Wi-Fi kaydı: ağ adları, el sıkışma, parolası bulunursa şifreyi açma."""
import os
import re

from stegolens.araclar import calistir, oku, rockyou, var


def wifi(m, i, p):
    ad = {}
    for x in p:
        if x.proto != "wifi":
            continue
        d = x.veri
        if x.dst or x.sport in (127, 119) and len(d) > 4:            # radiotap / prism başlığını atla
            h = int.from_bytes(d[2:4], "little") if x.sport == 127 else 144
            d = d[h:]
        if len(d) < 36 or d[0] & 0x0C:
            continue
        tur = d[0] >> 4
        bas = {8: 36, 5: 36, 4: 24, 0: 28, 2: 34}.get(tur)
        if bas is None:
            continue
        q = d[bas:]
        while len(q) >= 2 and len(q) >= 2 + q[1]:
            if q[0] == 0 and q[1] and q[1] <= 32:
                ad.setdefault(q[2:2 + q[1]], d[10:16])
                break
            q = q[2 + q[1]:]
    if ad:
        m.metin(b"\n".join(ad), i, "Wi-Fi ağ adları (SSID)")
        m.metin(b"".join(ad), i, "Wi-Fi ağ adlarını birleştir")
        m.bilgi("WI-FI AĞLARI", ", ".join(repr(a.decode("utf-8", "replace")) + " (" + ":".join(f"{c:02x}" for c in b) + ")" for a, b in list(ad.items())[:20]))
    if b"\x88\x8e" not in i.v:
        return
    if not var("aircrack-ng"):
        m.eksik("aircrack-ng")
        return
    y = m.gecici.yaz(i.v, ".cap")
    if i.v[:4] == b"\x0a\x0d\x0d\x0a" and var("editcap"):
        calistir(["editcap", "-F", "pcap", y, y + "2"], 30)
        y = y + "2" if os.path.exists(y + "2") else y
    parola = None
    liste = m.gecici.yaz("\n".join(w for w in m.parolalar(5000) if 8 <= len(w) <= 63).encode() + b"\n", ".txt")
    r = rockyou(m.gecici)
    for a, b in list(ad.items())[:8]:
        bssid = ":".join(f"{c:02x}" for c in b)
        for dosya, sure in ((liste, 20), (r, min(600, m.kalan()) if m.derin else 25)):
            if parola or not dosya or not m.vakit():
                continue
            o = calistir(["aircrack-ng", "-q", "-w", dosya, "-b", bssid, y], sure)[0]
            g = re.search(rb"KEY FOUND! \[ (.+?) \]", o)
            if g:
                parola, ssid = g.group(1).decode("utf-8", "replace"), a.decode("utf-8", "replace")
    if not parola:
        m.not_al(f"{i.yer}: Wi-Fi el sıkışması (WPA) var. Parolayı kırmak için: aircrack-ng -w /usr/share/wordlists/rockyou.txt challenge.cap")
        return
    m.bilgi("WI-FI PAROLASI BULUNDU", f"{ssid}: {parola}")
    m.metin(parola, i, f"Wi-Fi parolasını kır (aircrack-ng, {ssid})")
    if var("airdecap-ng"):
        calistir(["airdecap-ng", "-e", ssid, "-p", parola, y], 60)
        d = os.path.splitext(y)[0] + "-dec.cap"
        v = oku(d)
        if len(v) > 24:
            m.dosya(v, i, f"Wi-Fi şifresini parolayla aç ({parola})", ad="wifi_cozulmus.cap")
