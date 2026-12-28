"""SQLite veritabanları: tarayıcı geçmişi, indirilenler, aramalar, kayıtlı hesaplar, telefon mesajları ve genel döküm."""
import base64
import json
import os
import re
import sqlite3
from urllib.parse import parse_qs, urlsplit

from . import zaman

ZIYARET, INDIR, ARA, HESAP, MESAJ = "ZİYARET EDİLEN SAYFALAR", "İNDİRİLEN DOSYALAR", "İNTERNET ARAMALARI", "KAYITLI HESAPLAR VE FORMLAR", "MESAJLAR VE ARAMALAR"


def arama(u):
    """Arama motoru adresinden aranan söz"""
    try:
        p = urlsplit(u)
        q = parse_qs(p.query)
    except ValueError:
        return ""
    if not re.search(r"(?:^|\.)(?:google|bing|yandex|duckduckgo|yahoo|ecosia|youtube|baidu|startpage|brave|github|amazon|trendyol|hepsiburada|sahibinden)\.|/search", p.netloc + p.path):
        return ""
    for a in ("q", "p", "text", "search_query", "query", "k", "wd"):
        if a in q and re.search(r"/(?:search|results|s|ara|images|arama)?/?$|/search", p.path):
            return q[a][0].strip()
    return ""


class Db:
    def __init__(self, yol):
        self.c = sqlite3.connect(f"file:{yol}?mode=ro", uri=True, timeout=2)
        self.c.text_factory = lambda b: b.decode("utf-8", "replace")
        self.tablo = {}
        for (ad,) in self.c.execute("select name from sqlite_master where type='table'").fetchall():
            try:
                self.tablo[ad] = [x[1] for x in self.c.execute(f'pragma table_info("{ad}")')]
            except sqlite3.Error:
                self.tablo[ad] = []

    def var(self, ad, *alan):
        return ad in self.tablo and all(a in self.tablo[ad] for a in alan)

    def sor(self, s, sinir=50_000):
        try:
            return self.c.execute(s).fetchmany(sinir)
        except sqlite3.Error:
            return []


def ziyaret(r, kim, ne, z, url, baslik="", sayi=None):
    if not url or url.startswith(("chrome-extension:", "about:", "place:", "javascript:", "moz-extension:")):
        return
    r.ekle(ZIYARET, f"{zaman.tr(z)}   {url[:600]}" + (f"   \"{baslik[:150]}\"" if baslik else "") + (f"   {sayi} kez" if sayi and sayi > 1 else "") + f"   ({ne}, {kim})")
    r.olay(z, ne, f"{kim} ziyaret etti: {url[:300]}")
    s = arama(url)
    if s:
        r.ekle(ARA, f"{s}   ({urlsplit(url).netloc}, {kim}, {zaman.tr(z)})")
        r.olay(z, ne, f"{kim} aradı: {s}")


def tani(d, r, kim, yol):
    """Bilinen veritabanlarını yorumlar. Adını döndürür."""
    y = yol.lower()
    ne = next((b for a, b in (("edge", "Edge"), ("brave", "Brave"), ("opera", "Opera"), ("chromium", "Chromium"), ("yandex", "Yandex"), ("vivaldi", "Vivaldi"), ("tor browser", "Tor Browser"), ("firefox", "Firefox"), ("chrome", "Chrome")) if a in y), "")
    if d.var("urls", "url", "last_visit_time"):
        ne = ne or "Chrome"
        v = d.sor("select v.visit_time, u.url, u.title, u.visit_count from visits v join urls u on u.id=v.url order by v.visit_time") if d.var("visits", "visit_time", "url") else []
        gor = set()
        for t, u, b, n in v:
            gor.add(u)
            ziyaret(r, kim, ne, zaman.chrome(t), u, b, n)
        for t, u, b, n in d.sor("select last_visit_time, url, title, visit_count from urls order by last_visit_time"):
            if u not in gor:
                ziyaret(r, kim, ne, zaman.chrome(t), u, b, n)
        if d.var("downloads", "target_path", "start_time"):
            zin = {}
            for i, u in d.sor("select id, url from downloads_url_chains order by id, chain_index") if "downloads_url_chains" in d.tablo else []:
                zin.setdefault(i, []).append(u)
            tab = "tab_url" if d.var("downloads", "tab_url") else "''"
            dan = "danger_type" if d.var("downloads", "danger_type") else "0"
            for i, h, t, n, w, g in d.sor(f"select id, target_path, start_time, total_bytes, {tab}, {dan} from downloads order by start_time"):
                u = zin.get(i, [""])
                r.ekle(INDIR, f"{h}   link: {u[-1]}" + (f"   sayfa: {w}" if w and w != u[-1] else "") + f"   {n} bayt, {zaman.tr(zaman.chrome(t))}   ({ne}, {kim})" + ("   Tarayıcı TEHLİKELİ demiş" if g in (1, 2, 3, 5, 8) else ""), zaman.chrome(t), ne)
        elif d.var("downloads", "full_path", "url"):
            for h, u, t in d.sor("select full_path, url, start_time from downloads"):
                r.ekle(INDIR, f"{h}   link: {u}   {zaman.tr(zaman.unix(t))}   ({ne}, {kim})", zaman.unix(t), ne)
        if d.var("keyword_search_terms", "term"):
            for s, t in d.sor("select k.term, u.last_visit_time from keyword_search_terms k join urls u on u.id=k.url_id order by u.last_visit_time"):
                r.ekle(ARA, f"{s}   (adres çubuğu, {kim}, {zaman.tr(zaman.chrome(t))})")
        return f"{ne} geçmişi"
    if d.var("moz_places", "url"):
        ne = "Tor Browser" if "tor browser" in y else "Firefox"
        for t, u, b, n in d.sor("select h.visit_date, p.url, p.title, p.visit_count from moz_historyvisits h join moz_places p on p.id=h.place_id order by h.visit_date") if "moz_historyvisits" in d.tablo else []:
            ziyaret(r, kim, ne, zaman.unix((t or 0) / 1e6), u, b, n)
        if d.var("moz_annos", "content") and "moz_anno_attributes" in d.tablo:
            for u, c, t in d.sor("select p.url, a.content, a.dateAdded from moz_annos a join moz_places p on p.id=a.place_id join moz_anno_attributes n on n.id=a.anno_attribute_id where n.name in ('downloads/destinationFileURI','downloads/destinationFileName')"):
                r.ekle(INDIR, f"{c}   link: {u}   {zaman.tr(zaman.unix((t or 0) / 1e6))}   ({ne}, {kim})", zaman.unix((t or 0) / 1e6), ne)
        if d.var("moz_bookmarks", "title", "fk"):
            for b, u in d.sor("select b.title, p.url from moz_bookmarks b join moz_places p on p.id=b.fk where b.type=1"):
                if u and not re.search(r"mozilla\.(?:org|com)|^place:|kali\.org|offensive-security|exploit-db", u):
                    r.ekle(HESAP, f"Yer imi: {b}   {u}   ({ne}, {kim})")
        return f"{ne} geçmişi"
    if d.var("moz_downloads", "source", "target"):
        for a, b, t in d.sor("select source, target, startTime from moz_downloads"):
            r.ekle(INDIR, f"{b}   link: {a}   {zaman.tr(zaman.unix((t or 0) / 1e6))}   (Firefox, {kim})", zaman.unix((t or 0) / 1e6), "Firefox")
        return "Firefox indirmeleri"
    if d.var("moz_formhistory", "fieldname", "value"):
        for a, b, t in d.sor("select fieldname, value, lastUsed from moz_formhistory"):
            r.ekle(ARA if a == "searchbar-history" else HESAP, f"{b}   ({'arama kutusu' if a == 'searchbar-history' else 'form alanı ' + a}, Firefox, {kim}, {zaman.tr(zaman.unix((t or 0) / 1e6))})")
        return "Firefox formları"
    if d.var("logins", "origin_url", "username_value"):
        for u, k, p, t in d.sor("select origin_url, username_value, password_value, date_created from logins"):
            a = chrome_parola(p)
            r.ekle(HESAP, f"{u}   kullanıcı: {k}   " + (f"parola: {a}" if a else "parola şifreli (Windows hesabına bağlı)") + f"   ({ne or 'Chrome'}, {kim}, {zaman.tr(zaman.chrome(t))})")
            if a:
                r.ekle("BULUNAN PAROLALAR", f"{u}: {k} : {a}   ({ne or 'Chrome'}, {kim})")
        return "kayıtlı parolalar"
    if d.var("autofill", "name", "value"):
        for a, b in d.sor("select name, value from autofill"):
            r.ekle(HESAP, f"Form: {a} = {b}   ({ne or 'Chrome'}, {kim})")
        return "form bilgileri"
    if d.var("cookies", "host_key", "name"):
        c = d.sor("select distinct host_key from cookies")
        r.ekle(HESAP, f"Çerezi olan siteler ({ne or 'Chrome'}, {kim}): " + ", ".join(sorted(x[0].lstrip(".") for x in c))[:1500])
        return "çerezler"
    if d.var("moz_cookies", "host", "name"):
        r.ekle(HESAP, f"Çerezi olan siteler (Firefox, {kim}): " + ", ".join(sorted({x[0].lstrip(".") for x in d.sor("select distinct host from moz_cookies")}))[:1500])
        return "çerezler"
    if d.var("history_items", "url") and "history_visits" in d.tablo:
        for t, u, b in d.sor("select v.visit_time, i.url, v.title from history_visits v join history_items i on i.id=v.history_item order by v.visit_time"):
            ziyaret(r, kim, "Safari", zaman.mac(t), u, b)
        return "Safari geçmişi"
    if d.var("LSQuarantineEvent", "LSQuarantineDataURLString"):
        for t, u, p in d.sor("select LSQuarantineTimeStamp, LSQuarantineDataURLString, LSQuarantineAgentName from LSQuarantineEvent"):
            r.ekle(INDIR, f"{u}   {zaman.tr(zaman.mac(t))}   (macOS, {p})", zaman.mac(t), "macOS")
        return "macOS indirilenler"
    if d.var("sms", "address", "body"):
        for a, t, tip, b in d.sor("select address, date, type, body from sms order by date"):
            z = zaman.unix((t or 0) / 1000)
            r.ekle(MESAJ, f"SMS {'gelen' if tip == 1 else 'giden'} {a}: {b}   {zaman.tr(z)}", z, "SMS")
        return "Android SMS"
    if d.var("message", "text", "handle_id", "is_from_me"):
        for t, me, b, h in d.sor("select m.date, m.is_from_me, m.text, h.id from message m left join handle h on h.rowid=m.handle_id order by m.date"):
            z = zaman.mac((t or 0) / (1e9 if (t or 0) > 1e12 else 1))
            r.ekle(MESAJ, f"iMessage/SMS {'giden' if me else 'gelen'} {h}: {b}   {zaman.tr(z)}", z, "iMessage")
        return "iPhone mesajları"
    if d.var("messages", "key_remote_jid", "data"):
        for a, me, b, t in d.sor("select key_remote_jid, key_from_me, data, timestamp from messages where data is not null order by timestamp"):
            z = zaman.unix((t or 0) / 1000)
            r.ekle(MESAJ, f"WhatsApp {'giden' if me else 'gelen'} {a}: {b}   {zaman.tr(z)}", z, "WhatsApp")
        return "WhatsApp"
    if d.var("message", "text_data", "chat_row_id") and "chat" in d.tablo and "jid" in d.tablo:
        for a, me, b, t in d.sor("select j.raw_string, m.from_me, m.text_data, m.timestamp from message m left join chat c on c._id=m.chat_row_id left join jid j on j._id=c.jid_row_id where m.text_data is not null order by m.timestamp"):
            z = zaman.unix((t or 0) / 1000)
            r.ekle(MESAJ, f"WhatsApp {'giden' if me else 'gelen'} {a}: {b}   {zaman.tr(z)}", z, "WhatsApp")
        return "WhatsApp"
    if d.var("Messages", "author", "body_xml"):
        for a, b, t, k in d.sor("select author, body_xml, timestamp, dialog_partner from Messages order by timestamp"):
            if b:
                r.ekle(MESAJ, f"Skype {a} → {k}: {re.sub('<[^>]+>', '', str(b))}   {zaman.tr(zaman.unix(t))}", zaman.unix(t), "Skype")
        return "Skype"
    if d.var("Note", "Text") and "Media" in d.tablo:
        for (b,) in d.sor("select Text from Note"):
            r.ekle("KULLANICININ YAZDIKLARI VE ARADIKLARI", f"{kim}: Yapışkan not: {b}")
        return "Yapışkan Notlar"
    say = False
    if d.var("calls", "number", "date", "duration"):
        for a, t, s, tip in d.sor("select number, date, duration, type from calls order by date"):
            z = zaman.unix((t or 0) / 1000)
            r.ekle(MESAJ, f"Telefon görüşmesi {({1: 'gelen', 2: 'giden', 3: 'cevapsız'}).get(tip, '')} {a}, {s} saniye   {zaman.tr(z)}", z, "Arama")
        say = True
    if d.var("data", "data1", "raw_contact_id") and "raw_contacts" in d.tablo:
        k = {}
        for i, a in d.sor("select raw_contact_id, data1 from data where data1 is not null"):
            k.setdefault(i, []).append(str(a))
        for x in k.values():
            r.ekle(MESAJ, "Rehber: " + ", ".join(dict.fromkeys(x))[:300])
        say = True
    return "Android rehber ve aramalar" if say else ""


def chrome_parola(p):
    """Linux'ta anahtar halkası yoksa parola 'peanuts' ile şifrelidir; çok eski sürümlerde açık durur."""
    if not isinstance(p, bytes):
        return p if isinstance(p, str) and p else ""
    if p[:3] == b"v10" and len(p) > 3:
        import hashlib
        from stegolens.araclar import calistir
        k = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)
        o, _, kod = calistir(["openssl", "enc", "-d", "-aes-128-cbc", "-K", k.hex(), "-iv", "20" * 16], 5, p[3:])
        if kod == 0 and o and all(32 <= c for c in o):
            return o.decode("utf-8", "replace")
        return ""
    return p.decode() if p and p.isascii() and all(32 <= c < 127 for c in p) else ""


def dokum(d, sinir=3_000_000):
    """Bütün tablolar yazı olarak + ikili alanlar (resim vb.): (metin, [(ad, veri)])"""
    c, n, ek = [], 0, []
    for ad, alan in d.tablo.items():
        if ad.startswith("sqlite_"):
            continue
        s = d.sor(f'select * from "{ad}"', 20_000)
        if not s:
            continue
        c.append(f"## {ad} ({', '.join(alan)})")
        for i, x in enumerate(s, 1):
            h = []
            for a, y in zip(alan, x):
                if isinstance(y, bytes):
                    if len(y) > 20 and len(ek) < 300:
                        ek.append((f"{ad}_{a}_{i}", y))
                    h.append(y.decode() if y.isascii() and y.decode().isprintable() else f"[{len(y)} bayt]")
                elif y is not None:
                    h.append(str(y))
            t = " | ".join(h)
            c.append(t)
            n += len(t)
            if n > sinir:
                return "\n".join(c), ek
    return "\n".join(c), ek


def silinmis(v, metin):
    """Dosyada duran ama tablolarda görünmeyen yazılar: silinmiş kayıtlar"""
    if len(v) > 60_000_000:
        return []
    c = []
    for m in re.finditer(rb"[\x20-\x7e\x80-\xff]{8,}", v):
        s = m.group(0).decode("utf-8", "replace")
        if "\ufffd" in s:
            s = max(s.split("\ufffd"), key=len)
        if len(s) < 8 or re.match(r"(?i)CREATE |sqlite_|SQLite format|INDEX |TABLE ", s) or "CREATE " in s:
            continue
        if s[2:42] not in metin and s[4:30] not in metin:
            c.append(s[:500])
    return list(dict.fromkeys(c))[:3000]


def yerimi(y, r, kim, ne="Chrome"):
    """Chrome Bookmarks (JSON)"""
    try:
        j = json.loads(y)
    except ValueError:
        return

    def gez(x):
        if isinstance(x, dict):
            if x.get("type") == "url":
                r.ekle(HESAP, f"Yer imi: {x.get('name')}   {x.get('url')}   ({ne}, {kim})")
            for q in x.values():
                gez(q)
        elif isinstance(x, list):
            for q in x:
                gez(q)
    gez(j.get("roots"))


def firefox_logins(y, r, kim):
    try:
        for x in json.loads(y).get("logins", []):
            r.ekle(HESAP, f"{x.get('hostname')}   Firefox'ta kayıtlı parola var (şifreli), {zaman.tr(zaman.unix(x.get('timeCreated', 0) / 1000))}   ({kim}). Açmak için: profil klasörünü firefox_decrypt ile dene")
    except (ValueError, AttributeError):
        pass


def webcache(v, r, kim):
    """Internet Explorer / eski Edge WebCacheV01.dat ve index.dat: ziyaret satırları"""
    c = set()
    for m in re.finditer(rb"(?:V\0i\0s\0i\0t\0e\0d\0:\0 \0|:\0 \0)((?:[\x21-\x7e]\0){4,40}?)@\0((?:h\0t\0t\0p\0|f\0i\0l\0e\0|f\0t\0p\0)(?:[\x20-\x7e]\0){5,600})", v):
        c.add((m.group(1).decode("utf-16-le", "replace"), m.group(2).decode("utf-16-le", "replace")))
    for m in re.finditer(rb"(?:Visited: |:\d{16}: )([\x21-\x7e]{1,40}?)@((?:https?|file|ftp)[\x20-\x7e]{5,600})", v):
        c.add((m.group(1).decode(), m.group(2).decode()))
    for u, a in sorted(c)[:3000]:
        r.ekle(ZIYARET, f"{a}   (Internet Explorer / Windows, {u or kim})")
        s = arama(a)
        if s:
            r.ekle(ARA, f"{s}   ({urlsplit(a).netloc}, {u or kim})")
    return len(c)


__all__ = ["Db", "base64", "os"]
