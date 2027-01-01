"""İnceleme raporu: programın ne yaptığını, neye baktığını, önemli yerlerini toplar. Flag önermez."""
import re

DOSYA = "inceleme.txt"
NOT = """NOT: Bu tür sorularda programın içinde hazır flag olmayabilir. Flag olarak senden
aşağıdaki bilgilerden biri istenebilir: doğru parola, PIN, kayıt defteri yolu, mutex adı,
IP adresi, derleyici, fonksiyon adı, hash... Soruyu dikkatle oku, istenen bilgiyi buradan
bul, flag'i yarışmanın istediği biçimde KENDİN yaz. Bu bölüm flag önermez."""
SIRA = ["PROGRAM", "OYUN KODU (GODOT)", "WEBASSEMBLY", "PWN KARNESİ", "BEKLENEN BİLGİSAYAR", "PROGRAMIN KABUL ETTİĞİ GİRDİ", "PROGRAMIN KULLANIMI", "KARŞILAŞTIRILAN DEĞERLER", "PROGRAMIN YAZDIKLARI", "PROGRAMIN YAPTIKLARI", "HATA AYIKLAYICI VE SANAL MAKİNE KONTROLLERİ", "ÖNEMLİ FONKSİYONLAR", "HİÇ ÇAĞRILMAYAN FONKSİYONLAR", "KODA GÖMÜLÜ YAZILAR", "KAYNAK KOD", "DİKKAT ÇEKEN YAZILAR", "ÖNEMLİ HAZIR FONKSİYONLAR", "ELLE DEVAM ET"]
SINIR = 60

YAZILAR = [(re.compile(p), ad) for p, ad in (
    (rb"(?i)\b(?:https?|ftp|tcp|ws)://[\x21\x23-\x26\x28-\x3b=\x3f-\x5b\x5d-\x7e]{4,200}", "adres"),
    (rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b(?!\.\d)", "IP"),
    (rb"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|Software)\\[\x20\x21\x23-\x7e]{3,200}", "kayıt defteri"),
    (rb"\b[A-Za-z]:\\[\w .()\\-]{4,200}", "dosya yolu"),
    (rb"/(?:home|tmp|etc|var|root|opt|dev)/[\w./\-]{3,150}", "dosya yolu"),
    (rb"[\w.+-]{2,40}@[\w-]{2,40}\.(?:com|net|org|edu|tr|gov|io|local)\b", "e-posta"),
    (rb"(?i)\b(?:cmd(?:\.exe)? /c|powershell|/bin/(?:ba)?sh)[^\0\r\n]{0,200}", "komut"),
    (rb"\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{32}\b", "hash olabilir"),
    (rb"\bABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[+\-][/_]", "Base64 alfabesi"),
)]
OLAGAN = re.compile(rb"(?i)go\.dev|golang\.org|/usr/(?:lib|share|include)|gnu\.org|/build/|w3\.org|microsoft\.com/(?:win|smi)|schemas\.|github\.com/(?:golang|rust-lang|JetBrains)|/rustc/|mingw|sourceforge|bugs\.|/etc/(?:localtime|ld\.so|nsswitch|resolv|hosts|mime|services|protocols|ssl|pki)|/dev/(?:null|urandom|random|tty|full|zero|console|log)|/var/tmp|127\.0\.0\.1$|0\.0\.0\.0|python\.org|/lib/|openssl\.org|digicert|verisign|symauth|symcb|ocsp|globalsign|thawte|comodo|sectigo|entrust|\.crt|/etc/$|usr/local/go|\.pdb$|^\d\.\d\.\d\.\d$")

ONEMLI = {
    "IsDebuggerPresent": "hata ayıklayıcı var mı diye bakar", "CheckRemoteDebuggerPresent": "hata ayıklayıcı var mı diye bakar", "NtQueryInformationProcess": "hata ayıklayıcı var mı diye bakabilir", "ptrace": "hata ayıklayıcı var mı diye bakar", "OutputDebugStringA": "hata ayıklama yazısı",
    "strcmp": "iki yazıyı karşılaştırır (parola kontrolü olabilir)", "strncmp": "iki yazının başını karşılaştırır", "memcmp": "iki bellek bölgesini karşılaştırır", "lstrcmpA": "iki yazıyı karşılaştırır", "wcscmp": "iki yazıyı karşılaştırır", "strstr": "yazı içinde arar",
    "RegSetValueExA": "kayıt defterine yazar", "RegSetValueExW": "kayıt defterine yazar", "RegOpenKeyExA": "kayıt defterini açar", "RegQueryValueExA": "kayıt defterini okur", "RegCreateKeyExA": "kayıt defteri anahtarı oluşturur",
    "CreateMutexA": "mutex oluşturur (program iki kez çalışmasın diye)", "CreateMutexW": "mutex oluşturur", "VirtualAlloc": "bellek ayırır (kodu sonradan açıyor olabilir)", "VirtualProtect": "belleği çalıştırılabilir yapar (kendini açıyor olabilir)", "WriteProcessMemory": "başka programın belleğine yazar", "CreateRemoteThread": "başka programda kod çalıştırır", "mprotect": "belleği çalıştırılabilir yapar (kendini açıyor olabilir)",
    "URLDownloadToFileA": "internetten dosya indirir", "InternetOpenUrlA": "internet adresi açar", "connect": "ağa bağlanır", "socket": "ağ bağlantısı", "WinExec": "komut çalıştırır", "ShellExecuteA": "komut çalıştırır", "system": "komut çalıştırır", "execve": "program çalıştırır", "popen": "komut çalıştırır",
    "CryptDecrypt": "şifre çözer", "CryptEncrypt": "şifreler", "EVP_DecryptInit_ex": "şifre çözer (OpenSSL)", "AES_set_decrypt_key": "AES çözer", "MD5": "MD5 hesaplar", "SHA256": "SHA-256 hesaplar", "crypt": "parola hash'i hesaplar",
    "srand": "rastgele sayı tohumu", "time": "saate bakar", "GetTickCount": "saate bakar (hata ayıklayıcı kontrolü olabilir)", "sleep": "bekler", "Sleep": "bekler", "getenv": "ortam değişkenine bakar", "FindResourceA": "içindeki kaynağı okur", "LoadResource": "içindeki kaynağı okur", "gets": "sınırsız okur (taşma açığı)", "SetWindowsHookExA": "klavyeyi izler",
}


class Rapor:
    def __init__(self):
        self.b, self.fazla = {}, {}

    def ekle(self, bolum, s):
        l_ = self.b.setdefault(bolum, {})
        s = re.sub(r"[\r\n]+", " ⏎ ", str(s).strip())[:600]
        if s and s not in l_:
            if len(l_) < SINIR * (3 if bolum == "ÖNEMLİ FONKSİYONLAR" else 1):
                l_[s] = 1
            else:
                self.fazla[bolum] = self.fazla.get(bolum, 0) + 1

    def yazilar(self, v, kaynak=""):
        """Adres, IP, kayıt defteri yolu, e-posta, komut..."""
        n = {}
        for w in (v, re.sub(rb"([\x20-\x7e])\0", rb"\1", v) if v.count(0) > len(v) * 0.05 else b""):
            for d, ad in YAZILAR:
                for m in d.finditer(w):
                    s = m.group(0)
                    if OLAGAN.search(s) or ad == "IP" and s.startswith((b"0.", b"1.", b"2.")) and s.count(b".") == 3 and len(s) < 8:
                        continue
                    n[ad] = n.get(ad, 0) + 1
                    if n[ad] <= 25:
                        self.ekle("DİKKAT ÇEKEN YAZILAR", f"{ad}: {s.decode('utf-8', 'replace').strip()}" + (f"   ({kaynak})" if kaynak else ""))

    def yaz(self, t):
        if not self.b:
            return []
        c = []
        for ad in SIRA + [x for x in self.b if x not in SIRA]:
            l_ = self.b.get(ad)
            if l_:
                c += ["", ad, "-" * 60] + [y for x in l_ for y in x.split("\n")] + ([f"... {self.fazla[ad]} satır daha var"] if ad in self.fazla else [])
        with open(t.yol(DOSYA), "w", encoding="utf-8") as f:
            f.write("REVERSELENS İNCELEME RAPORU\n" + "=" * 60 + "\n" + NOT + "\n" + "\n".join(c) + "\n")
        return c[1:]
