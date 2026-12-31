"""Ağ kaydı incelemesi: konuşmalar, web, DNS, dosyalar, parolalar, gizli kanallar."""
import base64
import email
import email.policy
import hashlib
import os
import re
from collections import Counter
from urllib.parse import unquote_plus

import numpy as np

from stegolens import yapi
from stegolens.araclar import calistir, oku, var

from . import gizli, http, paket, sqli, usb
from .kablosuz import wifi

PORT = {20: "FTP veri", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS (şifreli)", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP",
        993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5060: "SIP (telefon)", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 6667: "IRC", 8080: "HTTP", 502: "Modbus", 4444: "4444 (ters bağlantı olabilir)"}


def uc(a):
    return f"{a[0]}:{a[1]}"


def yazi(b, n=200):
    return b.decode("utf-8", "replace")[:n]


def incele(m, i):
    k = paket.oku(i.v)
    if not k.ham:
        m.not_al(f"{i.yer}: içinde paket okunamadı.")
        return
    if k.bozuk:
        m.not_al(f"{i.yer}: kayıt bozuk veya yarım, okunabilen {len(k.ham)} paket incelendi.")
    p = paket.coz(k)
    m.durum(f"{i.kisa()}: ağ kaydı, {len(k.ham)} paket")
    for _, y in k.yorumlar:
        m.metin(y, i, "Paket yorumunu (comment) oku")
    if any(x.proto == "usb" for x in p):
        usb.incele(m, i, k.ham)
    if any(x.proto == "wifi" for x in p):
        wifi(m, i, p)
    a = paket.akislar(p)
    m.kyt = m.an.bak(m, i, k, p, a)                     # ag_analizi.txt
    ozet(m, i, a)
    sorgu, cevap, son = [], [], {}
    for x in p:
        if x.proto == "udp" and (53 in (x.sport, x.dport) or 5353 in (x.sport, x.dport) or 5355 in (x.sport, x.dport)):
            d = paket.dns(x.veri)
            if d:
                if not d[0]:
                    iz = str((x.src, x.sport, bytes(x.veri[:2]), d[1][:1]))
                    if x.dport == 53 and x.zaman - son.get(iz, -99) < 60:       # cevap gelmeyince aynı sorgu yeniden gönderilir
                        son[iz] = x.zaman
                        continue
                    son[iz] = x.zaman
                    sorgu += [(x.zaman, x.src, ad, t) for ad, t in d[1]]
                cevap += d[2]
                if d[0] and not any(q[2] == d[1][0][0] for q in sorgu[-300:]):
                    sorgu += [(x.zaman, x.dst, ad, t) for ad, t in d[1]]     # yalnızca cevaplar kaydedilmiş
    if sorgu:
        ad = Counter(b".".join(x[2]).decode("utf-8", "replace") for x in sorgu)
        m.t.cikti("dns_adlari.txt", "\n".join(f"{n:5}  {a}" for a, n in ad.items()))
        m.metin("\n".join(ad), i, "DNS'te sorulan adlar", sozcuk=False)
        gizli.dns(m, i, sorgu, cevap)
    ftp(m, i, a)
    web(m, i, a)
    for x in a:
        if not m.vakit():
            return
        konusma(m, i, x)
    tls(m, i, k)
    tshark_dosyalari(m, i)
    smb_hash(m, i)
    ses(m, i, p)
    udp(m, i, p)
    mac = [x.smac for j, x in enumerate(p) if x.smac and (j == 0 or x.smac != p[j - 1].smac)]
    if 3 <= len(set(mac)) and len(mac) < 5000:
        m.metin(b"".join(mac), i, "Kaynak MAC adreslerinin baytlarını birleştir")
    if m.vakit():
        gizli.numarali(m, i, p)
        gizli.tara(m, i, p)
        s = sorted(p, key=lambda x: x.zaman)
        if [x.no for x in s] != [x.no for x in p]:
            m.not_al(f"{i.yer}: paketlerin sırası karışık. Zamana göre dizilmiş hali de denendi.")
            gizli.tara(m, i, s)


def ozet(m, i, a):
    kon = [f"{uc(x.ist):28} → {uc(x.sun):28} giden {len(x.yon(x.ist)[0]):>8} bayt, gelen {len(x.yon(x.sun)[0]):>8} bayt   paket {x.ilk_no}   {PORT.get(x.sun[1], '')}" for x in a[:20_000]]
    m.t.cikti("tcp_konusmalari.txt", "\n".join(kon))


# ==================== web ====================

def web(m, i, a):
    liste, parola = [], []
    seri = {}
    kor, zor = [], False
    for x in a:
        v = x.yon(x.ist)[0]
        if b"HTTP/1." not in v[:3_000_000] and not http.CEVAP.match(x.yon(x.sun)[0]):
            continue
        q, r = x.web()
        for j, (yon, adres, bas, govde, _) in enumerate(q):
            ev = http._al(bas, "host").decode("utf-8", "replace") or uc(x.sun)
            ce = r[j] if j < len(r) else None
            liste.append(f"{x.ist[0]} → {ev}  {yon} {yazi(adres, 500)}  → {ce[0] if ce else '?'} ({len(ce[2]) if ce else 0} bayt)")
            yer = f"http://{ev}{yazi(adres, 80)}"
            m.metin(adres, i, "Web isteğinin adresi")
            kor.append((adres + (b"&" + govde if len(govde) < 5000 else b""), ce[0] if ce else 0, len(ce[2]) if ce else 0, x.ilk or 0))
            for b, d in bas:
                k = (x.ist[0], ev, b.lower())
                if len(seri) < 3000 or k in seri:
                    seri.setdefault(k, []).append(d)
                if b.lower() == "cookie":
                    for z in d.split(b";"):
                        ad, _, c_ = z.strip().partition(b"=")
                        seri.setdefault((x.ist[0], ev, yazi(ad, 40) + " çerezinin"), []).append(c_)
                if b.lower() == "authorization":
                    if d.lower().startswith(b"basic "):
                        try:
                            z = base64.b64decode(d[6:] + b"==").decode("utf-8", "replace")
                            parola.append(f"{z}   (HTTP Basic, {ev})")
                            m.t.sozcuk_topla(f"parola: {z.split(':', 1)[-1]}")
                        except ValueError:
                            pass
                if b.lower() in ("cookie", "authorization", "referer", "user-agent") or b.lower().startswith("x-"):
                    m.metin(d, i, f"Web isteğinin {b} başlığı")
            seri.setdefault((x.ist[0], ev, "adres"), []).append(adres.split(b"?")[0].rsplit(b"/", 1)[-1])
            for ad, d in re.findall(rb"[?&]([\w\[\]]+)=([^&]*)", adres):
                seri.setdefault((x.ist[0], ev, "adresteki " + ad.decode() + " değeri"), []).append(d)
            if govde:
                tur = http._al(bas, "content-type")
                n = 0
                for alan, dosya, ic in http.coklu(tur, govde):
                    n += 1
                    if dosya:
                        m.dosya(ic, i, f"Siteye yüklenen dosya: {dosya} ({yer})", ad=dosya, goster=60)
                    else:
                        m.metin(ic, i, f"Siteye gönderilen form alanı: {alan}")
                if not n:
                    if yapi.tur(govde):
                        m.dosya(govde, i, f"Siteye gönderilen dosya ({yer})")
                    else:
                        m.metin(govde, i, f"Siteye gönderilen veri ({yer})")
                    for ad, d in re.findall(rb"(?:^|&)([\w\[\]]+)=([^&]*)", govde[:5000]):
                        if re.search(rb"(?i)pass|pwd|parola|sifre|contrase|clave|senha|kennwort|motdepasse|mdp\b", ad):
                            from urllib.parse import unquote_plus
                            z = unquote_plus(d.decode("utf-8", "replace"))
                            parola.append(f"{unquote_plus(yazi(govde))}   (web formu, {ev})")
                            m.t.sozcuk_topla("parola: " + z)
        for j, (kod, bas, govde, _) in enumerate(r):
            adres = q[j][1] if j < len(q) else b""
            if http._al(bas, "content-encoding").lower() in (b"br", b"zstd"):
                zor = True
            for b, d in bas:
                if b.lower() in ("set-cookie", "location", "server", "etag", "www-authenticate") or b.lower().startswith("x-"):
                    m.metin(d, i, f"Web cevabının {b} başlığı")
                    seri.setdefault((x.sun[0], "cevap", b.lower()), []).append(d)
            if govde:
                cd = re.search(rb'filename="?([^";]+)', http._al(bas, "content-disposition"))
                ad = yazi(cd.group(1) if cd else adres.split(b"?")[0].rsplit(b"/", 1)[-1], 80) or "index.html"
                m.dosya(govde, i, f"Siteden inen dosya: {ad} ({uc(x.sun)})", ad=ad)
    if zor and var("tshark"):                           # Brotli / Zstandard sıkıştırmasını tshark açar
        d = m.gecici.klasor()
        calistir(["tshark", "-r", m.gecici.yaz(i.v, ".pcap"), "-q", "--export-objects", "http," + d], 90)
        for x in sorted(os.listdir(d))[:500]:
            m.dosya(oku(os.path.join(d, x)), i, f"Siteden inen dosya: {x}", ad=x)
    if liste:
        m.t.cikti("web_istekleri.txt", "\n".join(liste))
    for s in dict.fromkeys(parola):
        m.bilgi("AÇIK GİDEN KULLANICI ADI VE PAROLALAR", s)
    for (kim, ev, ad), d in seri.items():               # her istekte bir harf veya parça
        t = [z for j, z in enumerate(d) if j == 0 or z != d[j - 1]]
        if 3 <= len(t) <= 20_000 and len(set(t)) >= 3:
            y = m.sanal(f"{i.yer} ({kim} → {ev})")
            y.zincir, y.derinlik = i.zincir, i.derinlik
            v = b"".join(t)
            on = os.path.commonprefix(t)
            if on and len(on) < min(map(len, t)):       # hepsinin başı aynıysa (oturum=...) o bölümü at
                m.metin(b"".join(z[len(on):] for z in t), y, f"Web isteklerindeki {ad} değerlerinin değişen bölümünü birleştir", sozcuk=False)
            if len(v) < 2_000_000:
                m.metin(v, y, f"Web isteklerindeki {ad} değerlerini sırayla birleştir" if not ad.startswith("adres") else f"Web isteklerindeki {ad.replace('adres', 'dosya adlarını' if ad == 'adres' else 'adres')} sırayla birleştir", sozcuk=False)
    for s in sqli.kor_coz(kor):
        m.metin(s, i, "SQL injection isteklerinden sızan veriyi çöz")
        m.bilgi("SQL INJECTION İLE SIZDIRILAN VERİ", s[:300])


# ==================== TCP konuşmaları ====================

def konusma(m, i, x):
    g, s = x.yon(x.ist)[0], x.yon(x.sun)[0]
    if not g and not s:
        return
    kap = x.sun[1]
    y = m.sanal(f"{i.yer} ({uc(x.ist)} → {uc(x.sun)})")
    y.zincir, y.derinlik = i.zincir, i.derinlik
    web_mi = http.ISTEK.match(g) or http.CEVAP.match(s)
    sifreli = g[:2] == b"\x16\x03" or s[:2] == b"\x16\x03" or g[:4] == b"SSH-"
    if not sifreli and not web_mi:
        if len(g) + len(s) < 3_000_000 and sum(32 <= c < 127 or c in b"\r\n\t\x1b" for c in (g + s)[:4000]) > 0.8 * len((g + s)[:4000]):
            m.t.cikti(f"tcp_{x.no:04d}_{x.sun[0]}_{kap}.txt", b">>> GONDEREN " + uc(x.ist).encode() + b"\n" + g + b"\n\n<<< CEVAP VEREN " + uc(x.sun).encode() + b"\n" + s)
        for ad, v, kim in (("gönderilen", g, x.ist), ("gelen", s, x.sun)):
            if len(v) < 3:
                continue
            tur = yapi.tur(v)
            ikili = sum(c < 9 or 13 < c < 32 or c > 126 for c in v[:4000]) > len(v[:4000]) * 0.25
            if tur or ikili and len(v) >= 40 and yapi.onar(v):
                m.dosya(v, y, f"TCP konuşmasında {ad} dosya")
            else:
                if b"\x08" in v or b"\x7f" in v:                # Telnet'te silinen harfler
                    m.metin(geri_al(v), y, f"TCP konuşmasında {ad} veri (silinen harfler çıkarılmış)")
                m.metin(v, y, f"TCP konuşmasında {ad} veri")
                for _, tr, d in yapi.gomulu(b"\0" + v, None)[:20]:
                    m.dosya(d, y, f"TCP konuşmasında {ad} verinin içindeki {tr.upper()} dosyası")
    parolalar(m, x, g, s, kap)
    if kap in (25, 587, 2525) or re.search(rb"(?im)^MAIL FROM:", g[:3000]):
        for d in re.findall(rb"(?ims)^DATA\r?\n(.*?)\r?\n\.\r?\n", g):
            posta(m, y, d, x)
    if kap in (110, 143):
        for d in re.split(rb"\r?\n\.\r?\n", s) if kap == 110 else re.findall(rb"(?s)\{\d+\}\r\n(.*?)\r\n\)", s):
            if b"\nSubject:" in d or b"\nsubject:" in d.lower():
                posta(m, y, re.sub(rb"\A\+OK[^\n]*\n", b"", d), x)


def geri_al(v):
    c = bytearray()
    for b in v:
        if b in (8, 127):
            if c:
                c.pop()
        else:
            c.append(b)
    return bytes(c)


def parolalar(m, x, g, s, kap):
    p = None
    if kap == 21 or kap == 110 or re.match(rb"(?i)USER ", g):
        u, w = re.search(rb"(?im)^USER (.+?)\r?$", g), re.search(rb"(?im)^PASS (.+?)\r?$", g)
        if u or w:
            p = (u.group(1) if u else b"?", w.group(1) if w else b"?", "FTP" if kap == 21 else "POP3" if kap == 110 else "USER/PASS")
    elif kap == 143:
        q = re.search(rb"(?i)LOGIN \"?([^\s\"]+)\"? \"?([^\s\"]+)", g)
        p = (q.group(1), q.group(2), "IMAP") if q else None
    elif kap in (25, 587):
        q = re.search(rb"(?i)AUTH LOGIN(?: (\S+))?\r?\n(\S+)\r?\n(?:(\S+)\r?\n)?", g)
        d = re.search(rb"(?i)AUTH PLAIN\s+(\S+)", g)
        try:
            if q:
                z = [base64.b64decode(w + b"==") for w in q.groups() if w]
                p = (z[0], z[1] if len(z) > 1 else b"?", "SMTP")
            elif d:
                z = base64.b64decode(d.group(1) + b"==").split(b"\0")
                p = (z[-2], z[-1], "SMTP")
        except (ValueError, IndexError):
            pass
    elif kap == 23:
        q = geri_al(re.sub(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0", b"", g, flags=re.S)).replace(b"\0", b"")
        z = [w for w in re.split(rb"[\r\n]+", q) if w.strip()]
        if len(z) >= 2 and (b"assword" in s or b"arola" in s):
            p = (z[0], z[1], "Telnet")
    if p:
        m.bilgi("AÇIK GİDEN KULLANICI ADI VE PAROLALAR", f"{yazi(p[0])} : {yazi(p[1])}   ({p[2]}, {uc(x.sun)})")
        m.t.sozcuk_topla("parola: " + yazi(p[1]) + "\nparola: " + yazi(p[0]))
        m.metin(p[1], m.sanal(uc(x.sun)), f"{p[2]} parolası")


def posta(m, i, d, x):
    d = re.sub(rb"(?m)^\.\.", b".", d)
    try:
        e = email.message_from_bytes(d, policy=email.policy.default)
        m.metin("\n".join(f"{a}: {b}" for a, b in e.items()), i, "E-postanın başlıkları")
        m.kyt.posta += [f"Konu: {e.get('Subject', '')}", f"    Gönderen: {e.get('From', '?')}   Alan: {e.get('To', '?')}" + (f"   Bilgi: {e.get('Cc')}" if e.get("Cc") else ""), f"    Tarih: {e.get('Date', '?')}   {uc(x.ist)} → {uc(x.sun)}, paket {x.ilk_no}"] + ([f"    Program: {e.get('X-Mailer') or e.get('User-Agent')}"] if e.get("X-Mailer") or e.get("User-Agent") else [])
        for p in e.walk():
            if p.is_multipart():
                continue
            v = p.get_payload(decode=True) or b""
            ad = p.get_filename()
            if ad or yapi.tur(v):
                m.kyt.posta.append(f"    Ek: {ad or 'adsız'} ({len(v)} bayt)")
                m.kyt.dosya_ekle(ad or "adsız", v, f"E-posta eki ({e.get('From', '?')} → {e.get('To', '?')})", "", x.ist if x.sun[1] in (25, 587, 2525) else x.sun, x.sun if x.sun[1] in (25, 587, 2525) else x.ist, x.ilk_no)
                m.dosya(v, i, f"E-postanın eki: {ad or 'adsız'}", ad=ad or "", goster=60)
            else:
                m.metin(v, i, "E-postanın yazısı")
    except Exception:
        m.metin(d, i, "E-posta")


def ftp(m, i, a):
    """Veri kanallarını dosya adlarıyla eşleştirir."""
    for x in a:
        if x.sun[1] == 21 or re.match(rb"220[ -].*ftp", x.yon(x.sun)[0][:200], re.I | re.S):
            kap = [int(p) * 256 + int(q) for p, q in re.findall(rb"227[^\r\n]*\((?:\d+,){4}(\d+),(\d+)\)", x.yon(x.sun)[0])]
            kap += [int(p) for p in re.findall(rb"\(\|\|\|(\d+)\|\)", x.yon(x.sun)[0])]
            kap += [int(p) * 256 + int(q) for p, q in re.findall(rb"(?im)^PORT (?:\d+,){4}(\d+),(\d+)", x.yon(x.ist)[0])]
            veri = [y for y in a if y.sun[1] in kap or y.ist[1] == 20 or y.sun[1] == 20 or y.ist[1] in kap]
            komut = re.findall(rb"(?im)^(RETR|STOR|APPE|LIST|NLST|MLSD)(?: (.+?))?\r?$", x.yon(x.ist)[0])
            for y, (k, ad) in zip(sorted(veri, key=lambda y: y.ilk), komut):
                v = y.yon(y.sun)[0] or y.yon(y.ist)[0]
                if k.upper() in (b"RETR", b"STOR", b"APPE") and v:
                    ad = yazi(ad, 80)
                    iki = (x.sun, x.ist) if k.upper() == b"RETR" else (x.ist, x.sun)
                    m.kyt.dosya_ekle(ad.rsplit("/", 1)[-1], v, f"FTP ile {'indirilmiş' if k.upper() == b'RETR' else 'yüklenmiş'}", f"ftp://{x.sun[0]}/{ad.lstrip('/')}", *iki, y.ilk_no, "", "EKSİK: kayıtta kayıp paket var, hash gerçek dosyanınkiyle tutmaz" if y.bosluk else "")
                    m.dosya(v, i, f"FTP ile {'inen' if k.upper() == b'RETR' else 'yüklenen'} dosya: {ad}", ad=ad, goster=60)


# ==================== TLS, tshark ====================

def tls(m, i, k):
    """Anahtar dosyası (sslkeys.log, server.key) aynı klasördeyse veya trafiğin içinden çıktıysa şifreyi açar."""
    s = b"\n".join(k.sirlar)
    anahtar = []
    for _, v in m.dosyalar + [("", b[2]) for b in m.t.belgeler.values() if len(b[2]) < 5_000_000]:
        if b"CLIENT_RANDOM " in v or b"_TRAFFIC_SECRET" in v:
            s += b"\n" + b"\n".join(re.findall(rb"(?:CLIENT_RANDOM|\w+_TRAFFIC_SECRET(?:_0)?|RSA) [0-9a-fA-F]+ [0-9a-fA-F]+", v))
        anahtar += re.findall(rb"-----BEGIN (?:RSA )?PRIVATE KEY-----.+?-----END (?:RSA )?PRIVATE KEY-----", v, re.S)
    if not re.search(rb"\x16\x03[\x00-\x04]..\x01", i.v, re.S):
        return
    if not s.strip() and not anahtar:
        m.not_al(f"{i.yer}: şifreli (TLS/HTTPS) trafik var. Anahtar dosyası (sslkeys.log veya server.key) bulursan bu dosyayla aynı klasöre koy ve klasörü tarat.")
        return
    if not var("tshark"):
        m.eksik("tshark")
        return
    y = m.gecici.yaz(i.v, ".pcap")
    ek = []
    if s.strip():
        ek += ["-o", "tls.keylog_file:" + m.gecici.yaz(s, ".log")]
    for a in list(dict.fromkeys(anahtar))[:5]:
        ek += ["-o", 'uat:rsa_keys:"' + m.gecici.yaz(a + b"\n", ".pem") + '",""']
    d = m.gecici.klasor()
    calistir(["tshark", *ek, "-r", y, "-q", "--export-objects", "http," + d], 90)
    n, nesne = 0, []
    for a in sorted(os.listdir(d))[:500]:
        n += 1
        nesne.append((a, oku(os.path.join(d, a))))
        m.dosya(nesne[-1][1], i, f"TLS şifresini anahtarla aç, siteden inen dosya: {a}", ad=a)
    o = calistir(["tshark", *ek, "-r", y, "-Y", "http || http2", "-T", "fields", "-e", "http.request.full_uri", "-e", "http.request.line", "-e", "http.response.line", "-e", "http.file_data", "-e", "http2.header.value", "-e", "http2.data.data"], 90)[0]
    akis = calistir(["tshark", *ek, "-r", y, "-Y", "tls.app_data", "-T", "fields", "-e", "tcp.stream"], 60)[0].split()
    acik = []
    for a in list(dict.fromkeys(akis))[:60]:
        q = calistir(["tshark", *ek, "-r", y, "-q", "-z", f"follow,tls,raw,{a.decode()}"], 40)[0]
        sat = [z for z in q.split(b"\n") if re.fullmatch(rb"\s*[0-9a-f]+\s*", z) and len(z.strip()) % 2 == 0]
        h = b"".join(bytes.fromhex(z.strip().decode()) for z in sat)
        uc_ = re.findall(rb"Node [01]: (\S+):(\d+)", q)
        if h and len(uc_) == 2:                         # çözülmüş konuşmayı da analize kat: linkin tamamı artık görünür
            ist, sun = ((c.decode(), int(e)) for c, e in uc_)
            t = next((c for c in m.kyt.a if {c.ist, c.sun} == {ist, sun}), None)
            x = paket.Akis(0, ist, sun)
            x.ilk, x.ilk_no = (t.ilk, t.ilk_no) if t else (0, 0)
            x._on = {u: (b"".join(bytes.fromhex(z.strip().decode()) for z in sat if z.startswith(b"\t") == geri), [(0, x.ilk_no)]) for u, geri in ((ist, False), (sun, True))}
            acik.append(x)
        if h:
            n += 1
            m.metin(h, i, f"TLS şifresini anahtarla aç ({a.decode()}. konuşma)")
            m.t.cikti(f"tls_cozulmus_{a.decode()}.txt", h)
    m.kyt.http(acik, "https")
    http2(m, y, ek, nesne)
    if o.strip():
        n += 1
        m.metin(o, i, "TLS şifresini anahtarla aç")
        for z in re.findall(rb"(?:[0-9a-f]{2}){8,}", o):
            m.metin(bytes.fromhex(z.decode()), i, "TLS şifresini anahtarla aç")
    if n:
        m.bilgi("ŞİFRELİ TRAFİK AÇILDI", "Bulunan anahtarla TLS çözüldü, içerikler arac_ciktilari ve cikan_dosyalar klasörlerinde")
    else:
        m.not_al(f"{i.yer}: TLS anahtarı bulundu ama trafik açılmadı. Anahtar başka bir kayda ait olabilir.")


def http2(m, y, ek, nesne):
    """Şifresi açılan HTTP/2 istekleri ve dosyaları da ağ analizine girsin."""
    o = calistir(["tshark", *ek, "-r", y, "-Y", "http2.headers.method || http2.headers.status", "-T", "fields", "-E", "aggregator= ", *[z for a in ("frame.number", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.stream", "http2.streamid", "http2.headers.method", "http2.request.full_uri", "http2.headers.status") for z in ("-e", a)]], 60)[0].decode("utf-8", "replace")
    kod, ist = {}, []
    for t in (z.split("\t") for z in o.split("\n")):
        if len(t) < 10 or not t[2].isdigit() or not t[4].isdigit():
            continue
        akis = t[6].split()
        if t[9]:
            for a, c in zip([a for a in akis if a != "0"], t[9].split()):
                kod.setdefault((t[5], a), int(c) if c.isdigit() else None)
        for a, yon, link in zip([a for a in akis if a != "0"], t[7].split(), t[8].split()):
            ist.append((int(t[0]), (t[1], int(t[2])), (t[3], int(t[4])), yon, link, (t[5], a)))
    for no, a, b, yon, link, k in ist:
        m.kyt.web.append((no, a, b, yon, link, kod.get(k), "", 0))
    var_ = {x.sha256 for x in m.kyt.dosya}
    for ad, v in nesne:                                 # adresi bulunamayan dosya da adı ve hash'iyle yazılsın
        if hashlib.sha256(v).hexdigest() not in var_:
            yalin = re.sub(r"\(\d+\)(?=\.|$)", "", unquote_plus(ad))
            q = next((z for z in ist if unquote_plus(z[4]).split("?")[0].rstrip("/").rsplit("/", 1)[-1] == yalin.split("?")[0]), None)
            m.kyt.dosya_ekle(ad, v, "HTTPS (anahtarla açıldı)", q[4] if q else "", q[2] if q else ("?", 0), q[1] if q else ("?", 0), q[0] if q else None)


def tshark_dosyalari(m, i):
    """SMB ve DICOM: dosya birleştirmeyi tshark yapar."""
    gerek = [(p, d) for p, d in (("smb", (b"\xffSMB", b"\xfeSMB")), ("dicom", (b"DICM",))) if any(x in i.v for x in d)]
    if not gerek:
        return
    if not var("tshark"):
        m.eksik("tshark")
        return
    y = m.gecici.yaz(i.v, ".pcap")
    for p, _ in gerek:
        d = m.gecici.klasor()
        calistir(["tshark", "-r", y, "-q", "--export-objects", f"{p},{d}"], 90)
        for a in sorted(os.listdir(d))[:500]:
            ad = re.sub(r"%5c|%2f", "/", a, flags=re.I).rsplit("/", 1)[-1]
            v = oku(os.path.join(d, a), 100_000_000)
            os.remove(os.path.join(d, a))
            m.dosya(v, i, f"{p.upper()} ile aktarılan dosya: {ad}", ad=ad, goster=60)
            if v.strip(b"\0"):
                x = next((x for x in m.kyt.a if x.sun[1] in (139, 445) and ad.encode("utf-16-le") in x.yon(x.ist)[0]), None) or next((x for x in m.kyt.a if x.sun[1] in (139, 445)), None)
                if x:
                    m.kyt.dosya_ekle(ad, v, f"{p.upper()} paylaşımı üzerinden", f"\\\\{x.sun[0]}\\{ad}", x.sun, x.ist, x.ilk_no)


def smb_hash(m, i):
    """NTLMv2 parola özeti: john/hashcat biçiminde yazar."""
    if b"NTLMSSP\0\x03" not in i.v or not var("tshark"):
        return
    y = m.gecici.yaz(i.v, ".pcap")
    o = calistir(["tshark", "-r", y, "-Y", "ntlmssp", "-T", "fields", "-e", "tcp.stream", "-e", "ntlmssp.ntlmserverchallenge", "-e", "ntlmssp.auth.username", "-e", "ntlmssp.auth.domain", "-e", "ntlmssp.ntlmv2_response.ntproofstr", "-e", "ntlmssp.auth.ntresponse"], 60)[0].decode("utf-8", "replace")
    meydan, c = {}, []
    for s in o.split("\n"):
        p = s.split("\t")
        if len(p) < 6:
            continue
        if p[1]:
            meydan[p[0]] = p[1].split(",")[0]
        if p[2] and p[2] != "NULL" and p[4] and p[0] in meydan:
            r = p[5].split(",")[0]
            c.append(f"{p[2]}::{p[3] if p[3] != 'NULL' else ''}:{meydan[p[0]]}:{p[4]}:{r[len(p[4]):]}")
    if c:
        y = m.t.cikti("ntlmv2_hash.txt", "\n".join(dict.fromkeys(c)))
        for s in dict.fromkeys(x.split(":")[0] for x in c):
            m.bilgi("WINDOWS PAROLA ÖZETİ (NTLMv2)", f"Kullanıcı: {s}. Kırmak için: john --format=netntlmv2 --wordlist=/usr/share/wordlists/rockyou.txt {y}")


# ==================== telefon sesi, UDP ====================

def ses(m, i, p):
    """RTP: telefon görüşmesi. G.711 (PCMU / PCMA) sesini WAV'a çevirir."""
    g = {}
    for x in p:
        v = x.veri
        if x.proto == "udp" and len(v) > 24 and v[0] >> 6 == 2 and v[1] & 127 in (0, 8) and x.sport > 1023:
            g.setdefault((x.src, x.dst, v[8:12], v[1] & 127), []).append((int.from_bytes(v[2:4], "big"), v[12 + 4 * (v[0] & 15):]))
    for (s, d, _, tur), q in g.items():
        if len(q) < 25:
            continue
        b = np.frombuffer(b"".join(z for _, z in q), np.uint8)
        if tur == 0:
            u = ~b
            t = (((u & 15).astype(np.int32) << 3) + 132 << (u >> 4 & 7).astype(np.int32)) - 132
            t = np.where(u & 128, -t, t)
        else:
            u = b ^ 0x55
            e = (u >> 4 & 7).astype(np.int32)
            t = ((u & 15).astype(np.int32) << 4) + 8
            t = np.where(e > 0, t + 256 << np.maximum(e - 1, 0), t)
            t = np.where(u & 128, t, -t)
        from stegolens.ses import wav_yaz
        m.bilgi("TELEFON GÖRÜŞMESİ VAR (dinle)", f"{s} → {d}, {len(b) / 8000:.0f} saniye: cikan_dosyalar klasöründeki telefon.wav")
        m.dosya(wav_yaz(t.astype(np.float64), 8000), i, f"Telefon görüşmesinin sesi (RTP, {s} → {d})", ad="telefon.wav", goster=0)


def udp(m, i, p):
    g = {}
    tftp = {x.sport for x in p if x.proto == "udp" and x.dport == 69}
    adlar, blok = {}, {}
    for x in p:
        if x.proto != "udp" or len(x.veri) < 4:
            continue
        if x.dport == 69 and x.veri[:2] in (b"\0\1", b"\0\2"):
            adlar[(x.src, x.sport)] = yazi(x.veri[2:].split(b"\0")[0], 80)
        elif x.veri[:2] == b"\0\3":
            a = next((z for z in ((x.dst, x.dport), (x.src, x.sport)) if z in adlar), None)
            if a:
                q = blok.setdefault((a, adlar[a]), [])
                no = int.from_bytes(x.veri[2:4], "big")
                if not q or q[-1][0] != no:
                    q.append((no, x.veri[4:]))
    for (a, ad), q in blok.items():
        if len(q) < 65_000:
            q = sorted(dict(q).items())
        t = next(x for x in p if x.dport == 69 and (x.src, x.sport) == a)
        iki = ((t.dst, 69), a) if t.veri[1] == 1 else (a, (t.dst, 69))
        m.kyt.dosya_ekle(ad.rsplit("/", 1)[-1], b"".join(v for _, v in q), "TFTP", f"tftp://{t.dst}/{ad}", *iki, t.no)
        m.dosya(b"".join(v for _, v in q), i, f"TFTP ile aktarılan dosya: {ad}", ad=ad, goster=60)
    p = [x for x in p if not tftp & {x.sport, x.dport} and x.dport != 69]
    for x in p:
        if x.proto == "udp" and x.veri and not {53, 5353, 5355, 137, 67, 68, 1900, 123, 443} & {x.sport, x.dport}:
            g.setdefault((x.src, x.dst, x.dport), []).append(x.veri)
    for (s, d, k), v in list(g.items())[:2000]:
        y = m.sanal(f"{i.yer} ({s} → {d}:{k})")
        y.zincir, y.derinlik = i.zincir, i.derinlik
        hep = b"".join(v)
        if yapi.tur(hep):
            m.dosya(hep, y, "UDP paketlerindeki veriyi birleştir")
        else:
            m.metin(hep, y, "UDP paketlerindeki veriyi birleştir", sozcuk=False)
            for _, tr, z in yapi.gomulu(b"\0" + hep, None)[:10]:
                m.dosya(z, y, f"UDP verisinin içindeki {tr.upper()} dosyası")
        # başında sıra numarası olan parçalar (1-4 bayt)
        for n in (1, 2, 4):
            if len(v) >= 3 and all(len(z) > n for z in v):
                no = [int.from_bytes(z[:n], "big") for z in v]
                if len(set(no)) == len(no) and max(no) - min(no) == len(no) - 1 and no != sorted(no):
                    t = b"".join(z[n:] for _, z in sorted(zip(no, v)))
                    (m.dosya if yapi.tur(t) else m.metin)(t, y, "UDP paketlerini başındaki numaraya göre sırala, birleştir")
