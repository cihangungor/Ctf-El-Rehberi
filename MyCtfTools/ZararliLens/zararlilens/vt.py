"""VirusTotal: yalnızca dosyanın hash'i sorulur, dosyanın kendisi gönderilmez."""
import json
import os
import re
import urllib.error
import urllib.request

ADRES = os.environ.get("ZARARLILENS_VT_ADRES", "https://www.virustotal.com/api/v3/files/")


def anahtar():
    k = os.environ.get("VT_API_KEY", "").strip()
    if k:
        return k
    for y in ("~/.vt.toml", "~/.vt_api_key"):
        try:
            with open(os.path.expanduser(y), encoding="utf-8") as f:
                s = f.read()
        except OSError:
            continue
        m = re.search(r"apikey\s*=\s*[\"']?([0-9A-Za-z]{32,})", s) or re.fullmatch(r"\s*([0-9A-Za-z]{32,})\s*", s)
        if m:
            return m.group(1)
    return ""


def sor(sha256):
    """→ (satırlar, hata)"""
    k = anahtar()
    if not k:
        return [], "anahtar yok"
    i = urllib.request.Request(ADRES + sha256, headers={"x-apikey": k, "accept": "application/json"})
    try:
        with urllib.request.urlopen(i, timeout=15) as f:
            d = json.load(f)["data"]["attributes"]
    except urllib.error.HTTPError as h:
        return [], {404: "VirusTotal bu dosyayı tanımıyor", 401: "API anahtarı kabul edilmedi", 403: "API anahtarı kabul edilmedi", 429: "günlük veya dakikalık sorgu hakkı doldu, biraz sonra yeniden dene"}.get(h.code, f"VirusTotal hata verdi ({h.code})")
    except (OSError, ValueError, KeyError, TypeError):
        return [], "VirusTotal'a bağlanılamadı (internet kapalı olabilir)"
    c = []
    s = d.get("last_analysis_stats") or {}
    if s:
        c.append(f"Zararlı diyen antivirüs: {s.get('malicious', 0)} / {sum(v for v in s.values() if isinstance(v, int))}")
    p = d.get("popular_threat_classification") or {}
    if p.get("suggested_threat_label"):
        c.append(f"Önerilen ad: {p['suggested_threat_label']}")
    for a, ad in (("popular_threat_category", "Türü"), ("popular_threat_name", "Ailesi")):
        l_ = [str(x.get("value")) for x in p.get(a) or [] if isinstance(x, dict)][:5]
        if l_:
            c.append(f"{ad}: {', '.join(l_)}")
    for ad in ("Microsoft", "Kaspersky", "ESET-NOD32", "BitDefender", "Symantec", "ClamAV"):
        x = (d.get("last_analysis_results") or {}).get(ad) or {}
        if x.get("result"):
            c.append(f"{ad}: {x['result']}")
    if d.get("names"):
        c.append("Bilinen dosya adları: " + ", ".join(map(str, d["names"][:8])))
    import time
    for a, ad in (("creation_date", "Derlenme tarihi"), ("first_submission_date", "VirusTotal'a ilk yüklenme")):
        if isinstance(d.get(a), int):
            c.append(f"{ad}: {time.strftime('%d.%m.%Y %H:%M:%S', time.gmtime(d[a]))} (UTC)")
    if d.get("tags"):
        c.append("Etiketler: " + ", ".join(map(str, d["tags"][:15])))
    return c, ""
