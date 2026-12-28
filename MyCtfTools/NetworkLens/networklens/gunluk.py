"""Sunucu ve güvenlik kayıtları (access.log, auth.log, Suricata, Zeek...): kim, ne yapmış?"""
import json
import re
from collections import Counter
from urllib.parse import unquote_plus

from . import sqli
from .analiz import ARACLAR, SALDIRI, cogu, isletim

WEB = re.compile(r'^(?:\S+:\d+ )?(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?')
KABUK = re.compile(r"(?i)(?:shell|cmd|c99|r57|backdoor|wso|b374k|alfa)\w*\.(?:php\d?|phtml|jsp|aspx?)")
BASARISIZ = re.compile(r"(?i)failed password for (?:invalid user )?(\S+) from (\S+?)(?: port (\d+))?(?:\s|$)|authentication failure.*?rhost=(\S+)(?:\s+user=(\S+))?")
BASARILI = re.compile(r"(?i)accepted (\S+) for (\S+) from (\S+)(?: port (\d+))?")
SAAT = re.compile(r"^([A-Z][a-z]{2}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\d[T ][\d:.]+\S*)")


def incele(m, i):
    y = i.v.decode("utf-8", "replace")
    s = y.split("\n")
    if len(s) < 5:
        return
    w = [(no, q) for no, q in ((no, WEB.match(x)) for no, x in enumerate(s[:500_000], 1)) if q]
    b, oz = [], []
    if len(w) > min(len([x for x in s if x.strip()]), 500_000) * 0.5:
        web(m, i, w, b, oz)
    else:
        giris(s, b, oz)
        if s[0].startswith("{"):
            uyari(s, b, oz)
    if b:
        m.an.gunluk.append((i.kisa(), b, oz))


def giris(s, b, oz):
    """auth.log, secure: parola denemeleri, başarılı girişler, sudo, yeni kullanıcı."""
    kotu, iyi, diger = {}, [], []
    for no, x in enumerate(s[:500_000], 1):
        t = SAAT.match(x)
        t = t.group(1) if t else "?"
        q = BASARISIZ.search(x)
        if q:
            d = kotu.setdefault(q.group(2) or q.group(4), [0, no, t, no, t, Counter()])
            d[0] += 1
            d[3:5] = no, t
            d[5][q.group(1) or q.group(5) or "?"] += 1
        q = BASARILI.search(x)
        if q:
            iyi.append((no, t, q.group(2), q.group(3), q.group(4), q.group(1)))
        elif re.search(r"(?i)sudo:.*COMMAND=|useradd|new user|usermod|groupadd|passwd.*password changed|session opened for user root|su(?:\[\d+\])?:.*root", x) and len(diger) < 200:
            diger.append(f"{no}. satır: {x.strip()[:220]}")
    if kotu:
        c = []
        for a, d in sorted(kotu.items(), key=lambda z: -z[1][0])[:20]:
            g = [z for z in iyi if z[3] == a]
            c += [f"{a}   {d[0]} başarısız deneme", f"    İlk: {d[2]} ({d[1]}. satır)   Son: {d[4]} ({d[3]}. satır)", f"    Denediği kullanıcı adları ({len(d[5])}): {cogu(d[5], 15)}"] + [f"    GİRMEYİ BAŞARMIŞ: {z[2]} kullanıcısı, {z[1]} ({z[0]}. satır)" for z in g[:5]]
        b.append(("PAROLA DENEMELERİ (brute force)", c))
        a, d = max(kotu.items(), key=lambda z: z[1][0])
        g = [z for z in iyi if z[3] == a]
        oz.append(f"{a}  {d[0]} başarısız giriş denemesi" + (f", sonra {g[0][2]} olarak girmiş ({g[0][0]}. satır)" if g else ""))
    if iyi:
        b.append(("BAŞARILI GİRİŞLER", [f"{no}. satır: {t}  {k}  ←  {a}" + (f" port {p}" if p else "") + f"  ({y})" for no, t, k, a, p, y in iyi[:100]]))
    if diger:
        b.append(("YETKİ VE KULLANICI İŞLEMLERİ (sudo, yeni kullanıcı)", diger))


def uyari(s, b, oz):
    """Suricata eve.json ve benzeri JSON kayıtları."""
    u, alan, dosya = {}, Counter(), {}
    for no, x in enumerate(s[:300_000], 1):
        try:
            d = json.loads(x)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        if isinstance(d.get("alert"), dict):
            k = (d["alert"].get("signature"), f"{d.get('src_ip')}:{d.get('src_port')}", f"{d.get('dest_ip')}:{d.get('dest_port')}", d["alert"].get("category"), d["alert"].get("signature_id"))
            u.setdefault(k, [0, no, d.get("timestamp")])[0] += 1
        for a in ("dns", "http", "tls"):
            if isinstance(d.get(a), dict):
                z = d[a].get("rrname") or d[a].get("hostname") or d[a].get("sni")
                if z:
                    alan[f"{z}{d[a].get('url', '') if a == 'http' else ''}"] += 1
        f = d.get("fileinfo")
        if isinstance(f, dict) and f.get("filename"):
            dosya.setdefault(f["filename"], ", ".join(f"{h.upper()} {f[h]}" for h in ("md5", "sha1", "sha256") if f.get(h)) + f"   {d.get('src_ip')} → {d.get('dest_ip')} ({no}. satır)")
    if u:
        c = []
        for (ad, k, h, tur, sid), (n, no, t) in sorted(u.items(), key=lambda z: -z[1][0])[:60]:
            c += [f"{ad}   ({n} kez)", f"    {k} → {h}, {t}, {no}. satır" + (f", tür: {tur}" if tur else "") + (f", kural no: {sid}" if sid else "")]
        b.append(("GÜVENLİK UYARILARI", c))
        oz.append(f"{len(u)} farklı güvenlik uyarısı, en çok: {max(u.items(), key=lambda z: z[1][0])[0][0]}")
    if dosya:
        b.append(("DOSYALAR", [f"{a}   {z}" for a, z in list(dosya.items())[:100]]))
    if alan:
        b.append(("GİDİLEN SİTELER", [f"{a}   ({n} kez)" for a, n in alan.most_common(150)]))


def web(m, i, w, b, oz):
    ip, ajan, kor, sup, ajan_ip = {}, Counter(), [], {}, {}
    for no, q in w:
        a, z, yon, adres, kod, boy, ref, ua = q.groups()
        e = ip.setdefault(a, {"n": 0, "ilk": (no, z), "son": None, "kod": Counter(), "ua": Counter(), "yon": Counter(), "iz": Counter(), "post": Counter()})
        e["n"] += 1
        e["son"] = (no, z)
        e["kod"][kod] += 1
        e["yon"][yon] += 1
        if yon == "POST":
            e["post"][adres.split("?")[0]] += 1
        if ua and ua != "-":
            e["ua"][ua] += 1
            ajan[ua] += 1
            ajan_ip.setdefault(ua, set()).add(a)
        d = unquote_plus(unquote_plus(adres))
        kor.append((adres.encode(), int(kod), int(boy) if boy.isdigit() else 0, 0))
        tur = next((ad for ad, k in SALDIRI if k.search(f"{d} \0 {ua or ''} \0 {unquote_plus(ref or '')}")), None) or ("Web shell" if KABUK.search(d) else None)
        if tur:
            sup.setdefault((tur, a), []).append((no, a, yon, d, kod, z, ua))
            e["iz"][tur] += 1
    for a, e in ip.items():                             # çok sayıda 404: gizli sayfa taraması
        if e["kod"]["404"] + e["kod"]["403"] >= 40:
            e["iz"]["Gizli sayfa tarama (çok sayıda 404/403)"] += e["kod"]["404"] + e["kod"]["403"]
        for u in e["ua"]:
            g = ARACLAR.search(u)
            if g and not re.match(r"(?i)curl|wget|python-req|go-http|powershell", g.group(1)):
                e["iz"][f"Araç: {g.group(0).strip()}"] += e["ua"][u]
        for u, n in e["post"].items():
            if n >= 20:
                e["iz"][f"Aynı sayfaya çok sayıda POST (parola denemesi olabilir): {u}"] += n
    c = [f"{len(w)} istek, {len(ip)} farklı IP", f"İlk istek: {w[0][1].group(2)}   Son istek: {w[-1][1].group(2)}"]
    b.append(("KAYIT", c))
    izli = sorted((x for x in ip.items() if x[1]["iz"]), key=lambda x: -sum(x[1]["iz"].values()))
    if izli:
        c = ["Yalnızca yaptıklarına bakarak söylenmiştir, yanılabilir. Satır numaralarından doğrula.", ""]
        for a, e in izli[:15]:
            c += [a, f"    {e['n']} istek, ilk {e['ilk'][1]} ({e['ilk'][0]}. satır), son {e['son'][1]} ({e['son'][0]}. satır)"] + [f"    - {t}: {n} istek" for t, n in e["iz"].most_common(8)] + [f"    Program: {cogu([u[:150] for u in e['ua']], 3)}"] + ([f"    İşletim sis.: {isletim(e['ua'])} (tarayıcı bilgisinden)"] if isletim(e["ua"]) else [])
        b.append(("SALDIRGAN OLABİLECEK IP'LER", c))
        for a, e in izli[:3]:
            oz.append(f"{a}  SALDIRGAN olabilir: {cogu([f'{t} ({n})' for t, n in e['iz'].most_common(3)])}")
    if sup:
        c = []
        for (tur, a), d in sorted(sup.items(), key=lambda x: x[1][0][0]):
            iyi = [x for x in d if x[4].startswith("2")]
            c += [f"{tur}   {a}   {len(d)} istek, {len(iyi)} tanesine 200 dönmüş"]
            c += [f"    {t}: {x[0]}. satır, {x[5]}, {x[2]} {x[3][:300]}  → {x[4]}" for t, x in dict.fromkeys([("İlk ", d[0]), ("Son ", d[-1])] + ([("Son başarılı", iyi[-1])] if iyi else []))]
        b.append(("SALDIRI İSTEKLERİ (tamamı: arac_ciktilari/saldiri_istekleri.txt)", c))
        t = [f"[{tur}] {x[0]}. satır  {x[1]}  {x[2]} {x[3]}  → {x[4]}" for (tur, _), d in sup.items() for x in d]
        m.t.cikti("saldiri_istekleri.txt", "\n".join(t))
        m.metin("\n".join(t), i, "Şüpheli isteklerin adresini çöz (URL Decode)", sozcuk=False)
    iz_ip = {a for a, _ in izli}
    onemli = [(no, q) for no, q in w if q.group(1) in iz_ip and q.group(5) in ("200", "201", "301", "302") and (q.group(3) != "GET" or re.search(r"(?i)\.(?:php|zip|sql|bak|txt|exe|sh|tar|gz|env)|admin|login|upload", q.group(4)))]
    if onemli:
        b.append(("BU IP'LERİN BAŞARILI ÖNEMLİ İSTEKLERİ", [f"{no}. satır: {q.group(1)}  {q.group(2)}  {q.group(3)} {unquote_plus(q.group(4))[:250]}  → {q.group(5)} ({q.group(6)} bayt)" for no, q in onemli[:80]] + ([f"... {len(onemli) - 80} istek daha"] if len(onemli) > 80 else [])))
    b.append(("EN ÇOK İSTEK YAPAN IP'LER", [f"{a}   {e['n']} istek   cevaplar: {cogu([f'{k}={n}' for k, n in e['kod'].most_common(6)])}" for a, e in sorted(ip.items(), key=lambda x: -x[1]["n"])[:25]]))
    if ajan:
        b.append(("PROGRAMLAR (User-Agent), en seyrekten başlayarak", [f"{u[:200]}   ({n} istek, {cogu(ajan_ip[u], 3)})" for u, n in ajan.most_common()[:-26:-1]]))
    c = Counter(q.group(4).split("?")[0] for _, q in w if q.group(5) == "200")
    b.append(("EN ÇOK AÇILAN SAYFALAR (200)", [f"{u[:200]}   ({n})" for u, n in c.most_common(25)]))
    for x in sqli.kor_coz(kor):
        m.metin(x, i, "SQL injection isteklerinden sızan veriyi çöz")
        m.bilgi("SQL INJECTION İLE SIZDIRILAN VERİ", x[:300])
