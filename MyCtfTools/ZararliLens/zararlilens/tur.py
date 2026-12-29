"""Zararlının türü (fidye, dropper, RAT, keylogger...) ve bilinen ailesi: neye dayandığını da söyler."""
import re

FIDYE_NOT = re.compile(r"(?i)your (?:files|documents|data)[^\n]{0,60}(?:encrypted|locked)|(?:files|data) (?:have been|has been|are|were) encrypted|decrypt(?:ion)? (?:key|tool|your)|send [\d.]+ ?(?:btc|bitcoin)|ransom|pay [^\n]{0,30}bitcoin|dosyalar[ıi]n[ıi]z[^\n]{0,40}[sş]ifrelen|fidye|HOW[_ ]TO[_ ]DECRYPT|RECOVER[_ ]FILES|bitcoin adres")
UZANTI = re.compile(r"(?i)^\.(?:locked|enc|encrypted|crypt\w*|kilitli|sifreli|locky|wncry|wcry|cerber|zepto|lockbit|ryk|pwned|hacked|ransom\w*|lck|crypto|cry|aes|xor|l0cked)$")

# (tür, puan, bölüm veya "yazi"/"api", desen, açıklama)
KURAL = [
    ("Fidye yazılımı (ransomware)", 5, "yazi", FIDYE_NOT, "içinde fidye notu var"),
    ("Fidye yazılımı (ransomware)", 3, "yazi", re.compile(r"(?i)(?m)^\.(?:locked|encrypted|crypted|kilitli|sifreli|locky|wncry|lockbit|enc|lck)$"), "dosyalara şifreli uzantısı ekliyor"),
    ("Fidye yazılımı (ransomware)", 3, "komut", re.compile(r"(?i)vssadmin.{0,20}delete|shadowcopy|wbadmin delete|recoveryenabled no"), "yedekleri siliyor"),
    ("Dosya indiren zararlı (downloader)", 5, "İNTERNETTEN İNDİRDİKLERİ", re.compile("."), "internetten dosya indiriyor"),
    ("Dosya indiren zararlı (downloader)", 2, "api", re.compile(r"URLDownloadToFile|InternetReadFile|WinHttpReadData"), "indirme işlevleri var"),
    ("Dropper (içindeki dosyayı bırakan)", 5, "İÇİNDEN ÇIKARDIĞI DOSYALAR", re.compile(r"(?i)exe|elf|dll|betik|makro"), "içinden başka program çıkıyor"),
    ("Process injector (başka işleme gizlenen)", 6, "BAŞKA İŞLEME GİZLENME", re.compile(r"bayt yazıyor|kod başlatıyor|hollowing|APC|SUSPENDED"), "başka bir işlemin içine kod yazıyor"),
    ("Process injector (başka işleme gizlenen)", 3, "api", re.compile(r"WriteProcessMemory|NtWriteVirtualMemory"), "WriteProcessMemory kullanıyor"),
    ("Keylogger (tuş kaydedici)", 5, "CASUSLUK VE HIRSIZLIK", re.compile("(?i)tuş"), "klavyeyi dinliyor"),
    ("Keylogger (tuş kaydedici)", 3, "api", re.compile(r"SetWindowsHookEx|GetAsyncKeyState"), "klavye izleme işlevleri var"),
    ("Bilgi çalan zararlı (infostealer)", 5, "CASUSLUK VE HIRSIZLIK", re.compile("(?i)parola|ekran|pano"), "parola, ekran veya pano bilgisini alıyor"),
    ("Bilgi çalan zararlı (infostealer)", 4, "yazi", re.compile(r"(?i)Login Data|cookies\.sqlite|logins\.json|key4\.db|wallet\.dat|Local State|\\Google\\Chrome\\User Data"), "tarayıcı parola dosyalarını arıyor"),
    ("Arka kapı / uzaktan yönetim (backdoor, RAT)", 5, "YETENEKLERİ", re.compile("(?i)kabuk"), "saldırgana komut satırı açıyor"),
    ("Arka kapı / uzaktan yönetim (backdoor, RAT)", 4, "C2 ADRESİ VE PORT", re.compile(r"Bağlandığı adres|Bağlantı bekliyor"), "bir sunucuya bağlanıp komut bekliyor olabilir"),
    ("Arka kapı / uzaktan yönetim (backdoor, RAT)", 4, "yazi", re.compile(r"(?i)reverse ?shell|bind ?shell|meterpreter|/bin/sh -i|/dev/tcp/|New-Object (?:System\.)?Net\.Sockets\.TCPClient"), "kabuk (shell) komutları var"),
    ("Kripto madenci (miner)", 6, "yazi", re.compile(r"(?i)stratum\+tcp|xmrig|minerd|cryptonight|randomx|--donate-level|nicehash"), "madencilik yazıları var"),
    ("Solucan (worm)", 5, "yazi", re.compile(r"(?i)autorun\.inf|\\\\%s\\(?:ipc|admin|c)\$|eternalblue|PSEXESVC"), "kendini başka bilgisayarlara veya USB'ye kopyalıyor olabilir"),
    ("Silici (wiper)", 5, "yazi", re.compile(r"(?i)\\\\\.\\PhysicalDrive0|/dev/sda"), "diskin başına doğrudan yazıyor olabilir"),
    ("Botnet (Mirai benzeri)", 5, "yazi", re.compile(r"(?i)/bin/busybox|MIRAI|dvrHelper|LZRD|GETLOCALIP|\bUDPRAW\b|HTTPFLOOD"), "IoT botnet yazıları var"),
    ("Rootkit", 4, "yazi", re.compile(r"(?i)ld\.so\.preload|init_module|sys_call_table|KeServiceDescriptorTable"), "sistemde gizlenme izleri var"),
]
AILE = [("WannaCry", rb"iuqerfsodp9ifjaposdfj|WNcry@2ol7|WANACRY!|mssecsvc|tasksche\.exe"), ("NotPetya / Petya", rb"perfc\.dat|wowsmith123456"), ("LockBit", rb"(?i)lockbit"), ("Conti", rb"(?i)CONTI_README|conti_v\d"), ("REvil / Sodinokibi", rb"(?i)sodinokibi|expand 32-byte kexpand 16-byte k.{0,2000}\"nbody\""), ("Ryuk", rb"RyukReadMe"), ("GandCrab", rb"(?i)gandcrab"), ("Cerber", rb"(?i)CERBER|_READ_THIS_FILE_"), ("Locky", rb"_Locky_recover|\.locky\b"), ("CryptoLocker", rb"(?i)cryptolocker"), ("Jigsaw", rb"(?i)BitcoinBlackmailer|\bjigsaw\b"), ("HiddenTear", rb"(?i)hidden[-_]?tear"), ("EDA2", rb"(?i)\beda2\b"),
        ("njRAT / Bladabindi", rb"(?i)njrat|n\0j\0R\0A\0T|\|'\|'\||S\0E\0E\0_\0M\0A\0S\0K"), ("AsyncRAT", rb"(?i)asyncrat|A\0s\0y\0n\0c\0R\0A\0T|AsyncMutex_|A\0s\0y\0n\0c\0M\0u\0t\0e\0x"), ("Quasar RAT", rb"(?i)quasar(?:\.client|rat)|Q\0u\0a\0s\0a\0r"), ("DcRat", rb"DcRat|D\0c\0R\0a\0t"), ("NanoCore", rb"(?i)nanocore"), ("Remcos", rb"(?i)\bremcos"), ("DarkComet", rb"(?i)#KCMDDC|DarkComet|DC_MUTEX"), ("Agent Tesla", rb"(?i)agenttesla|I\0E\0L\0i\0b\0r\0a\0r\0y"), ("RedLine Stealer", rb"(?i)\bredline\b|Yandex\\YaAddon"), ("LokiBot", rb"(?i)ckav\.ru|Fuckav\.ru"), ("Formbook", rb"(?i)\bformbook\b"), ("Emotet", rb"(?i)\bemotet\b"), ("TrickBot", rb"(?i)<mcconf>|trickbot"), ("Zeus", rb"(?i)BOTID.{0,40}CONNECTION|zeusbot"), ("Mimikatz", rb"(?i)mimikatz|gentilkiwi|m\0i\0m\0i\0k\0a\0t\0z"), ("Cobalt Strike", rb"ReflectiveLoader|beacon(?:\.x64)?\.dll|%02d/%02d/%02d %02d:%02d:%02d"), ("Metasploit (Meterpreter)", rb"(?i)metsrv|meterpreter|\xfc\xe8[\x82\x89\x8f]\0\0\0\x60|\xfc\x48\x83\xe4[\xf0]\xe8"), ("Mirai", rb"(?i)/bin/busybox MIRAI|\bMIRAI\b"), ("Gafgyt / Bashlite", rb"(?i)gafgyt|bashlite|LizardStresser|REPORT %s:%s:"), ("XMRig", rb"(?i)\bxmrig"), ("Stuxnet", rb"(?i)mrxcls|b:\\myrtus"), ("BlackEnergy", rb"(?i)blackenergy"), ("Gh0st RAT", rb"\bGh0st"), ("PlugX", rb"(?i)plugx|SYSTEM\\Software\\CLASSES\\FAST"), ("Poison Ivy", rb"(?i)poison ?ivy|\)!VoqA\.I4")]


def bul(zr, veri, yazi, api):
    """→ [(tür, puan, [nedenler])] büyükten küçüğe"""
    c = {}
    for tur, p, yer, d, ne in KURAL:
        if yer == "yazi":
            v = d.search(yazi)
        elif yer == "api":
            v = any(d.search(a) for a in api)
        elif yer == "komut":
            v = d.search(yazi) or zr.var("ÇALIŞTIRDIĞI KOMUTLAR", d)
        else:
            v = zr.var(yer, d)
        if v:
            x = c.setdefault(tur, [0, []])
            x[0] += p
            x[1].append(ne)
    return sorted(((t, p, n) for t, (p, n) in c.items() if p >= 3), key=lambda x: -x[1])


def aile(veri):
    return [ad for ad, d in AILE if any(re.search(d, v) for v in veri)]
