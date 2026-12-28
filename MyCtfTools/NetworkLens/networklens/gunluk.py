"""Sunucu ve güvenlik kayıtları (access.log, auth.log, Suricata, Zeek...): kim, ne yapmış?"""
import json
import re
from collections import Counter
from urllib.parse import unquote_plus

from . import sqli

WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?')
SALDIRI = [("SQL injection", re.compile(r"(?i)union\s+(?:all\s+)?select|'\s*(?:or|and)\s+['\d]|information_schema|sleep\(|benchmark\(|substr(?:ing)?\(|order\s+by\s+\d|sqlmap")), ("Dosya okuma (LFI)", re.compile(r"(?i)\.\./|etc/passwd|php://|file://|/proc/self")),
           ("XSS", re.compile(r"(?i)<script|onerror=|javascript:")), ("Komut çalıştırma", re.compile(r"(?i)[;|&`]\s*(?:id|ls|cat|whoami|wget|curl|nc|bash|sh|ping)\b|\$\(|cmd=|exec=|/bin/(?:ba)?sh|\$\{jndi:")), ("Web shell", re.compile(r"(?i)(?:shell|cmd|c99|r57|backdoor|wso)\w*\.(?:php|jsp|aspx?)")),
           ("Tarayıcı araç", re.compile(r"(?i)nikto|gobuster|dirbuster|ffuf|wfuzz|nmap|nuclei|feroxbuster|hydra|wpscan"))]
BASARISIZ = re.compile(r"(?i)failed password for (?:invalid user )?(\S+) from (\S+)|authentication failure.*?rhost=(\S+)")
BASARILI = re.compile(r"(?i)accepted (?:password|publickey) for (\S+) from (\S+)")


def incele(m, i):
    y = i.v.decode("utf-8", "replace")
    s = y.split("\n")
    if len(s) < 5:
        return
    w = [q for q in map(WEB.match, s[:500_000]) if q]
    if len(w) > min(len(s), 500_000) * 0.5:
        return web(m, i, w)
    kotu, iyi = Counter(), []
    for no, x in enumerate(s[:500_000], 1):
        q = BASARISIZ.search(x)
        if q:
            kotu[q.group(2) or q.group(3)] += 1
        q = BASARILI.search(x)
        if q:
            iyi.append((no, q.group(1), q.group(2)))
    if kotu:
        m.bilgi("BAŞARISIZ GİRİŞ DENEMELERİ", ", ".join(f"{a} ({n} kez)" for a, n in kotu.most_common(8)))
    for no, k, a in iyi[:30]:
        m.bilgi("BAŞARILI GİRİŞLER", f"{no}. satır: {k}, {a} adresinden" + ("   ← önce defalarca denemiş, parola kırılmış olabilir" if kotu.get(a, 0) > 4 else ""))
    if s[0].startswith("{"):
        uyari, alan = Counter(), Counter()
        for x in s[:300_000]:
            try:
                d = json.loads(x)
            except ValueError:
                continue
            if isinstance(d, dict):
                if isinstance(d.get("alert"), dict):
                    uyari[f"{d['alert'].get('signature')}  ({d.get('src_ip')} → {d.get('dest_ip')})"] += 1
                for a in ("dns", "http", "tls"):
                    if isinstance(d.get(a), dict):
                        z = d[a].get("rrname") or d[a].get("hostname") or d[a].get("sni")
                        if z:
                            alan[z] += 1
        for a, n in uyari.most_common(15):
            m.bilgi("GÜVENLİK UYARILARI", f"{a}, {n} kez")
        if alan:
            m.bilgi("GİDİLEN SİTELER", ", ".join(f"{a} ({n})" for a, n in alan.most_common(20)))


def web(m, i, w):
    ip, ajan, kor, sup = Counter(), Counter(), [], {}
    for no, q in enumerate(w, 1):
        a, z, yon, adres, kod, boy, ref, uA = q.groups()
        ip[a] += 1
        if uA:
            ajan[uA] += 1
        d = unquote_plus(unquote_plus(adres))
        kor.append((adres.encode(), int(kod), int(boy) if boy.isdigit() else 0, 0))
        for ad, k in SALDIRI:
            if k.search(d) or k.search(uA or ""):
                sup.setdefault(ad, []).append((no, a, yon, d, kod))
                break
    m.bilgi("WEB KAYDI", f"{len(w)} istek. En çok istek yapanlar: " + ", ".join(f"{a} ({n})" for a, n in ip.most_common(5)))
    if ajan:
        m.bilgi("WEB KAYDI", "En seyrek görülen tarayıcılar (User-Agent): " + " | ".join(a[:80] for a, n in ajan.most_common()[:-4:-1]))
    c = []
    for ad, d in sup.items():
        k = Counter(x[1] for x in d)
        m.bilgi("SALDIRI İZLERİ", f"{ad}: {len(d)} istek, en çok {k.most_common(1)[0][0]}. İlki {d[0][0]}. satır: {d[0][3][:100]}")
        b = [x for x in d if x[4].startswith("2")]
        if b and len(b) < len(d) * 0.5:
            m.bilgi("SALDIRI İZLERİ", f"{ad}, başarılı (200) olanlardan biri: {b[-1][0]}. satır: {b[-1][3][:100]}")
        c += [f"[{ad}] {x[0]}. satır  {x[1]}  {x[2]} {x[3]}  → {x[4]}" for x in d]
    if c:
        m.t.cikti("saldiri_istekleri.txt", "\n".join(c))
        m.metin("\n".join(c), i, "Şüpheli isteklerin adresini çöz (URL Decode)", sozcuk=False)
    for x in sqli.kor_coz(kor):
        m.metin(x, i, "SQL injection isteklerinden sızan veriyi çöz")
        m.bilgi("SQL INJECTION İLE SIZDIRILAN VERİ", x[:300])
