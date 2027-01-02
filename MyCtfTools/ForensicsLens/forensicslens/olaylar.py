"""Windows olaylarını yorumlar: girişler, çalışan programlar, silinen loglar, yeni kullanıcılar..."""
import re

from . import evtx, zaman
from .kayit import SUP_YOL

TIP = {"2": "bilgisayarın başında", "3": "ağdan", "4": "zamanlanmış iş", "5": "servis", "7": "kilit açma", "8": "ağdan, açık parolayla", "9": "başka hesapla çalıştır", "10": "uzak masaüstü (RDP)", "11": "kayıtlı parolayla"}
SEBEP = {"0xc000006a": "parola yanlış", "0xc0000064": "böyle bir kullanıcı yok", "0xc0000234": "hesap kilitli", "0xc0000072": "hesap kapalı", "0xc000006d": "kullanıcı adı veya parola yanlış", "0xc0000071": "parolanın süresi dolmuş", "0xc000015b": "bu şekilde giriş izni yok"}
G, O, K = "GİRİŞLER VE ÇIKIŞLAR", "ÖNEMLİ WINDOWS OLAYLARI", "AÇILIŞTA ÇALIŞANLAR (kalıcılık)"


def _kim(v, a="Target"):
    d, u = v.get(a + "DomainName", ""), v.get(a + "UserName", "")
    return f"{d}\\{u}" if d and d != "-" else str(u)


def incele(v, r, ad, yaz=lambda ad, s: None):
    """Bütün olayları okur. Aranacak yazıları döndürür."""
    n, ilk, son, giris, kotu, yazi, hepsi, pc, blok = 0, None, None, {}, {}, {}, [], "", {}
    say = {}
    for o in evtx.oku(v):
        n += 1
        d, z, i = o.veri, o.zaman, o.id
        ilk = min(ilk or z, z)
        son = max(son or z, z)
        pc = o.pc or pc
        k = o.kaynak.replace("Microsoft-Windows-", "")
        say[(k, i)] = say.get((k, i), 0) + 1
        s = " | ".join(f"{a}={str(b).strip()}" for a, b in d.items() if str(b).strip() not in ("", "-", "0x0"))
        if len(hepsi) < 400_000:
            hepsi.append(f"{zaman.yazi(z)} UTC  {i}  {k}  no={o.no}  {s[:3000]}")
        if i not in (4672, 4634, 4627, 4658, 4656, 4690, 7036, 5156, 5158, 5447, 4670, 4703, 4673, 4674):
            for a, b in d.items():
                b = str(b)
                if len(b) > 7 and (a not in SIRADAN or a == "Binary" and len(b) > 400) and len(yazi) < 60_000 and not re.fullmatch(r"[\d\-:. ]+|\{[0-9a-fA-F-]{36}\}|0x[0-9a-f]+|S-1-[\d-]+", b):
                    yazi.setdefault(b, 1)
        sec = k in ("Security-Auditing", "Eventlog", "Security")
        if sec and i in (4624, 4625):
            u, ip = _kim(d), str(d.get("IpAddress", "")).replace("::ffff:", "")
            t = str(d.get("LogonType", ""))
            if i == 4624 and (t in ("0", "5") or u.lower().endswith(("\\system", "\\anonymous logon", "\\local service", "\\network service")) or re.search(r"\\(?:DWM|UMFD)-\d", u) or u.endswith("$")):
                continue
            q = (giris if i == 4624 else kotu).setdefault((u, ip, t, SEBEP.get(str(d.get("SubStatus", "")).lower(), "") if i == 4625 else ""), [0, z, z, set()])
            q[0] += 1
            q[1], q[2] = min(q[1], z), max(q[2], z)
            if d.get("WorkstationName", "-") not in ("-", ""):
                q[3].add(d["WorkstationName"])
            r.olay(z, "Windows olay kaydı", f"{'giriş' if i == 4624 else 'BAŞARISIZ giriş'}: {u} {ip} ({TIP.get(t, t)})")
        elif sec and i == 4688:
            y = d.get("NewProcessName", "")
            c = d.get("CommandLine", "")
            r.program(y, z, f"olay 4688, {_kim(d, 'Subject')}" + (f", açan {d.get('ParentProcessName')}" if d.get("ParentProcessName") else ""))
            if c and c.strip('" ').lower() != y.lower():
                _komut(r, _kim(d, "Subject"), "Olay 4688", c, z)
        elif k == "Sysmon" and i == 1:
            r.program(d.get("Image", ""), z, f"Sysmon, {d.get('User', '')}, açan {d.get('ParentImage', '')}" + (f", {d.get('Hashes')}" if d.get("Hashes") else ""))
            _komut(r, d.get("User", ""), "Sysmon", d.get("CommandLine", ""), z)
            if re.search(r"(?i)\\(?:utilman|sethc|osk|magnify|narrator)\.exe$", d.get("ParentImage", "")) and not re.search(r"(?i)\\(?:osk|magnify|narrator|atbroker|utilman)\.exe$", d.get("Image", "")):
                r.supheli(f"Oturum açma ekranından komut çalıştırma (yapışkan tuşlar hilesi): {d.get('ParentImage')} → {d.get('Image')}   {zaman.tr(z)}")
        elif k == "Sysmon" and i == 3:
            r.ekle(O, f"Ağ bağlantısı: {d.get('Image')} → {d.get('DestinationIp')}:{d.get('DestinationPort')}" + (f" ({d.get('DestinationHostname')})" if d.get("DestinationHostname") else "") + f", kaynak {d.get('SourceIp')}:{d.get('SourcePort')}, {d.get('User', '')}   {zaman.tr(z)}", z, "Sysmon")
        elif k == "Sysmon" and i in (11, 15) and re.search(r"(?i)\.(?:exe|dll|ps1|bat|vbs|js|hta|scr|lnk|zip|7z|rar|docm|xlsm|iso)(?::|$)", d.get("TargetFilename", "")):
            r.ekle(O, f"Dosya oluşturuldu: {d.get('TargetFilename')}, yapan {d.get('Image')}   {zaman.tr(z)}", z, "Sysmon")
        elif k == "Sysmon" and i == 22:
            r.ekle(O, f"DNS sorgusu: {d.get('QueryName')} → {d.get('QueryResults', '')[:100]}, yapan {d.get('Image')}   {zaman.tr(z)}", z, "Sysmon")
        elif k == "Sysmon" and i == 13 and re.search(r"(?i)\\currentversion\\(?:policies\\explorer\\)?(?:run|runonce)\\|\\winlogon\\(?:shell|userinit)|image file execution options\\[^\\]+\\debugger|\\services\\[^\\]+\\imagepath", d.get("TargetObject", "")):
            if re.search(r"(?i)winlogon|execution options", d["TargetObject"]) or SUP_YOL.search(str(d.get("Details"))):
                r.supheli(f"Açılışta çalışacak şekilde ayarlanmış: {d['TargetObject']} = {d.get('Details')}, yapan {d.get('Image')}   {zaman.tr(z)}")
            r.ekle(K, f"Kayıt defterine yazılmış: {d.get('TargetObject')} = {d.get('Details')}, yapan {d.get('Image')}   {zaman.tr(z)}", z, "Sysmon")
        elif k == "Sysmon" and i == 8:
            r.supheli(f"Başka programa kod enjekte etme (Sysmon 8): {d.get('SourceImage')} → {d.get('TargetImage')}   {zaman.tr(z)}")
        elif k == "Sysmon" and i == 10 and "lsass" in d.get("TargetImage", "").lower() and not re.search(r"(?i)\\windows\\system32\\(?:svchost|csrss|wininit|lsass|services)|windows defender|\\msmpeng", d.get("SourceImage", "")):
            r.supheli(f"lsass belleğine erişim, parola çalma olabilir (Sysmon 10): {d.get('SourceImage')}   {zaman.tr(z)}")
        elif i == 4781 and d.get("OldTargetUserName") == d.get("NewTargetUserName"):
            continue
        elif i in (4720, 4726, 4722, 4725, 4724, 4781) and sec:
            ne = {4720: "Yeni kullanıcı oluşturuldu", 4726: "Kullanıcı silindi", 4722: "Kullanıcı etkinleştirildi", 4725: "Kullanıcı kapatıldı", 4724: "Parola sıfırlandı", 4781: "Kullanıcı adı değiştirildi"}[i]
            r.ekle(O, f"{ne} ({i}): {_kim(d) if i != 4781 else d.get('OldTargetUserName', '') + ' → ' + d.get('NewTargetUserName', '')}, yapan {_kim(d, 'Subject')}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i in (4728, 4732, 4756) and sec:
            r.ekle(O, f"Gruba üye eklendi ({i}): grup {_kim(d)}, üye {d.get('MemberName') if d.get('MemberName', '-') != '-' else d.get('MemberSid')}, yapan {_kim(d, 'Subject')}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i == 1102 or i == 104 and k in ("Eventlog",):
            u = _kim(d, "Subject") or d.get("SubjectUserName", "")
            r.supheli(f"Olay kaydı SİLİNMİŞ ({i}): {d.get('Channel') or 'Security'}, yapan {u}   {zaman.tr(z)}")
            r.olay(z, "Olay kaydı", f"log silindi, yapan {u}")
        elif i == 7045 or i == 4697:
            y = d.get("ImagePath") or d.get("ServiceFileName", "")
            r.ekle(K, f"Yeni servis kuruldu ({i}): {d.get('ServiceName')} = {y}, hesap {d.get('AccountName') or d.get('ServiceAccount', '')}   {zaman.tr(z)}", z, "Olay kaydı")
            if re.search(r"(?i)psexesvc|%comspec%|powershell|cmd\.exe|\\temp\\|\\pipe\\|admin\$|\\users\\", y + d.get("ServiceName", "")) or re.fullmatch(r"[A-Za-z]{4,16}", d.get("ServiceName", "")) and re.search(r"(?i)%systemroot%\\[a-z]{8}\.exe", y):
                r.supheli(f"Şüpheli servis kuruldu: {d.get('ServiceName')} = {y[:300]}   {zaman.tr(z)}")
                r.komut_bak(y, "servis", z)
        elif i in (4698, 4702) and sec or k == "TaskScheduler" and i in (106, 141):
            t = d.get("TaskContent") or d.get("TaskContentNew") or ""
            c = re.search(r"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", t, re.S)
            c = " ".join(x for x in c.groups() if x) if c else ""
            if not re.match(r"\\Microsoft\\", d.get("TaskName", "")) or c and re.search(r"(?i)powershell|cmd|\\users\\|\\temp\\", c):
                r.ekle(K, f"Zamanlanmış görev {'silindi' if i == 141 else 'oluşturuldu veya değişti'} ({i}): {d.get('TaskName')}" + (f" = {c}" if c else "") + f"   {zaman.tr(z)}", z, "Olay kaydı")
                if c:
                    r.komut_bak(c, "zamanlanmış görev", z)
        elif i == 4104 and "PowerShell" in o.kaynak:
            b = blok.setdefault(d.get("ScriptBlockId", o.no), [z, {}, o.sid, d.get("Path", "")])
            b[1][int(d.get("MessageNumber") or 1)] = d.get("ScriptBlockText", "")
        elif o.kaynak == "PowerShell" and i in (400, 600, 800, 403):
            m = re.search(r"HostApplication=(.*?)(?:\r?\n|$)", "\n".join(str(x) for x in d.values()))
            if m and "-" in m.group(1):
                _komut(r, "?", "Olay PowerShell", m.group(1), z)
        elif i in (1116, 1117, 1006, 1015) and "Defender" in o.kaynak:
            r.supheli(f"Windows Defender zararlı buldu ({i}): {d.get('Threat Name') or d.get('Threat Name'.replace(' ', '%20')) or s[:300]} {d.get('Path', '')[:300]}, {d.get('Detection User', '')}   {zaman.tr(z)}")
            r.olay(z, "Defender", f"{d.get('Threat Name')} {d.get('Path', '')[:200]}")
        elif i in (5001, 5010, 5012) and "Defender" in o.kaynak:
            r.supheli(f"Windows Defender koruması KAPATILMIŞ ({i})   {zaman.tr(z)}")
        elif re.search(r"(?i)invoke-expression|frombase64string|downloadstring", s):
            r.supheli(f"Olay {i} ({k}) içinde PowerShell betiği var: {' '.join(s.split())[:400]}   {zaman.tr(z)}")
            r.komut_bak(s, f"Olay {i}", z)
        elif i == 1149 and "TerminalServices" in o.kaynak:
            r.ekle(G, f"Uzak masaüstü bağlantısı (1149): {d.get('Param2', '')}\\{d.get('Param1', '')}, IP {d.get('Param3', '')}   {zaman.tr(z)}", z, "RDP")
        elif i in (21, 24, 25) and "LocalSessionManager" in o.kaynak:
            r.ekle(G, f"Oturum {({21: 'açıldı', 24: 'koptu', 25: 'yeniden bağlandı'})[i]} ({i}): {d.get('User')}, adres {d.get('Address')}   {zaman.tr(z)}", z, "RDP")
        elif i in (6005, 6006, 6008, 1074) and (o.kanal == "System" or o.kaynak in ("EventLog", "User32")):
            r.ekle(G, f"Bilgisayar {({6005: 'açıldı', 6006: 'kapandı', 6008: 'beklenmedik şekilde kapandı', 1074: 'kapatıldı veya yeniden başlatıldı: ' + str(d.get('param7', ''))})[i]}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i == 4648 and sec and d.get("TargetServerName") not in ("localhost", "", None) and not _kim(d).endswith("$"):
            r.ekle(G, f"Başka hesapla bağlanma (4648): {_kim(d, 'Subject')} → {_kim(d)}, hedef {d.get('TargetServerName')}, program {d.get('ProcessName')}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i in (4771, 4776, 4768) and sec and d.get("Status", d.get("ErrorCode", "0x0")) not in ("0x0", "0"):
            q = kotu.setdefault((d.get("TargetUserName", ""), str(d.get("IpAddress") or d.get("Workstation", "")).replace("::ffff:", ""), "Kerberos/NTLM", ""), [0, z, z, set()])
            q[0] += 1
            q[1], q[2] = min(q[1], z), max(q[2], z)
        elif i == 4740:
            r.ekle(O, f"Hesap kilitlendi (4740): {d.get('TargetUserName')}, deneyen bilgisayar {d.get('TargetDomainName')}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i in (5140, 5145) and sec and not str(d.get("ShareName", "")).endswith("IPC$"):
            r.ekle(O, f"Ağ paylaşımına erişim: {_kim(d, 'Subject')} {d.get('IpAddress')} → {d.get('ShareName')} {d.get('RelativeTargetName', '')}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i in (59, 3) and "Bits-Client" in o.kaynak and d.get("url", d.get("RemoteName")):
            r.ekle("İNDİRİLEN DOSYALAR", f"BITS: {d.get('url') or d.get('RemoteName')}   {zaman.tr(z)}", z, "BITS")
        elif i in (1033, 11707) and o.kaynak == "MsiInstaller":
            kur = ", ".join(x.strip() for x in map(str, d.values()) for x in re.sub(r"\(NULL\)(?:, )?|\b[0-9a-fA-F]{40,}\b", "", x).split(", ") if x.strip())
            r.ekle(O, f"Program kuruldu: {kur[:200]}   {zaman.tr(z)}", z, "Olay kaydı")
        elif i in (19, 20, 21, 5861) and ("Sysmon" == k or "WMI" in o.kaynak):
            r.ekle(K, f"WMI ile kalıcılık ({i}): {s[:500]}   {zaman.tr(z)}", z, "WMI")
            r.supheli(f"WMI ile kalıcılık ({i}): {s[:300]}   {zaman.tr(z)}")
    for z, p, sid, yol in blok.values():
        y = "".join(p[x] for x in sorted(p))
        yazi.setdefault(y, 1)
        if yol and re.search(r"(?i)\\windowspowershell\\v1\.0\\modules|\\program files", yol) or len(y) > 20_000 or y.strip() in ("prompt", "exit"):
            continue
        r.komut("PowerShell " + (sid.rsplit("-", 1)[-1] if sid else ""), "Olay 4104" + (f", dosya {yol}" if yol else ""), y, z)
    for q, ne in ((kotu, "BAŞARISIZ giriş"), (giris, "Başarılı giriş")):
        for (u, ip, t, se), (say_, a, b, pcs) in sorted(q.items(), key=lambda x: -x[1][0] if q is kotu else x[1][1].timestamp())[:200]:
            r.ekle(G, f"{ne}: {u}" + (f", IP {ip}" if ip not in ("-", "") else "") + (f", bilgisayar {', '.join(sorted(pcs)[:3])}" if pcs else "") + f", {TIP.get(t, t)}, {say_} kez" + (f", {se}" if se else "") + f"   ilk {zaman.tr(a)}" + (f", son {zaman.yazi(b)}" if b != a else ""))
    ipk = {}
    for (u, ip, _, _), q in kotu.items():
        e = ipk.setdefault(ip, [0, set()])
        e[0] += q[0]
        e[1].add(u)
    for ip, (say_, us) in ipk.items():
        if say_ >= 10:
            ok = sorted((q[1], u) for (u, ip2, _, _), q in giris.items() if ip2 == ip and ip not in ("-", ""))
            r.supheli(f"Parola denemesi (brute force): {ip if ip not in ('-', '') else 'yerel'} adresinden {say_} başarısız giriş, denenen {len(us)} kullanıcı: {', '.join(sorted(us)[:6])}" + (f". Sonra GİRMEYİ BAŞARMIŞ: {ok[0][1]}   {zaman.tr(ok[0][0])}" if ok else ""))
    benzer = {}
    for (k, i), c in say.items():
        benzer.setdefault(k.translate(str.maketrans("lI1|O0", "iiiioo")).lower(), {}).setdefault(k, 0)
        benzer[k.translate(str.maketrans("lI1|O0", "iiiioo")).lower()][k] += c
    for q in benzer.values():
        if len({k.lower() for k in q}) > 1:             # MsiInstaller yerine Msilnstaller (küçük L)
            az = min(q, key=q.get)
            r.supheli(f"Sahte olay kaynağı: '{az}' ({q[az]} olay), gerçeği '{max(q, key=q.get)}'. Harfleri benzetilmiş, içine veri saklanmış olabilir: arac_ciktilari/olaylar_{ad}.txt içinde '{az}' ara")
    if n:
        r.ekle("DELİL", f"Olay kaydı {ad}: {n} olay, {pc}, {zaman.yazi(ilk)} ile {zaman.yazi(son)} UTC arası. En çok: " + ", ".join(f"{i} ({c})" for (_, i), c in sorted(say.items(), key=lambda x: -x[1])[:6]))
        yaz(f"olaylar_{ad}.txt", "\n".join(hepsi))
    return list(yazi)


SIRADAN = {"Hashes", "ProcessGuid", "ParentProcessGuid", "LogonGuid", "UtcTime", "FileVersion", "Company", "Product", "IntegrityLevel", "PrivilegeList", "Binary", "SubjectUserSid", "TargetUserSid", "ImageLoaded", "Signature", "CallTrace", "SourceProcessGUID", "TargetProcessGUID", "ScriptBlockText", "ScriptBlockId"}


def _komut(r, kim, nerede, s, z):
    if s and not re.match(r'(?i)"?(?:%systemroot%|[a-z]:\\windows|\\\?\?\\[a-z]:\\windows|\\systemroot)\\(?:system32|syswow64|servicing|winsxs)\\(?!cmd|powershell|windowspowershell|net1?\b|reg\b|sc\b|schtasks|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|wevtutil|vssadmin|notepad|whoami|ipconfig|systeminfo|tasklist|netsh|nslookup|ping|curl|ftp|msiexec|wmic|at\b)[^"]*"?', s):
        r.komut(kim or "?", nerede, s, z)
