Bu repo CTF yarışmalarında ai yasaklayan yarışmalara özel yapılmıştır. Yıl 2026, ai çağı ama olabiliyor böyle durumlar :)


> **⚠️ Yarışma başlamadan flag formatını öğren.** Rehberlerdeki komutlarda `yarismaformati{` yazan yere kendi yarışmanın formatını yaz: `stmctf{`, `bayraksende{`, `mebrobot{` gibi. Değiştirmezsen flag'i gözden kaçırırsın.

## Nasıl kullanılır?

1. Aşağıdaki tabloda **elindekini** bul, rehberi aç.
2. Her rehber aynı şekilde başlar: **Elinde ne var? → İlk 2 dakika → Ne görüyorsun?**
3. Gördüğün satırdaki bağlantıya tıkla, adımları sırayla dene. Açığın veya şifrenin adını bilmen gerekmez.

## Rehberler

| Elindeki | Rehber |
|---|---|
| Anlamsız metin, sayı, sembol, hash, RSA | [Crypto](Crypto.md) |
| Resim, ses, GIF | [Stego](Stego.md) |
| `.exe` veya Linux programı | [Reverse](Reverse.md) |
| Zararlı yazılım, şifrelenmiş dosya (`.locked`, `.enc`), makrolu belge | [ZararliLens](MyCtfTools/ZararliLens/README.md) |
| Kaynak kodu (`.py`, `.c`, `.java`...) ve şifreli çıktısı, hatalı kod | [CodingLens](MyCtfTools/CodingLens/README.md) |
| Program ve `nc adres port` | [Pwn](Pwn.md) |
| Web sitesi adresi | [Web](Web.md) |
| Sitede komut çalışıyor, makineye geçeceğim | [Reverse shell](ReverseShell.md) |
| `.pcap`, `.pcapng` | [Network](Network.md) |
| Disk, bellek, log, veritabanı, belge | [Forensics](Forensics.md) |
| `.apk`, telefon imajı | [Mobil](Mobil.md) |
| Fotoğraf, kullanıcı adı, "burası neresi?" | [OSINT](Osint.md) |
| Sunucuya giriş bilgisi (`ssh`) | [Linux](Linux.md) |
| Linux sanal makine (`.ova`, `.vmdk`) | [VM_Linux](VM_Linux.md) |
| Windows sanal makine (`.ova`, `.vmdk`) | [VM_Windows](VM_Windows.md) |
| Akıllı kontrat, `.sol`, RPC adresi, `0x...` adres | [Blockchain](Blockchain.md) |
| Firmware, sinyal kaydı, MQTT, Arduino, Flipper | [IoT](IoT.md) |
| Bulut adresi (`s3`, `blob`), `AKIA...` anahtarı, Terraform, Kubernetes, Docker imajı | [Cloud](Cloud.md) |
| Windows ağı (domain, DC), BloodHound dosyası, `.ldif` | [Active Directory](AD.md) |
| Sohbet botu, yapay zekâ modeli | [AI](AI.md) |
| Parolalı ZIP, QR kod, diğer her şey | [Misc](Misc.md) |
| İç içe açılan ZIP, RAR, 7z (matruşka) | [Hazır script: icicezip](HazirScriptler/misc/icicezip/README.md) |
| Açılmayan, bozuk, parçalı arşiv | [Hazır script: arsiv](HazirScriptler/misc/arsiv/README.md) |
| Binlerce veya bozuk QR kod | [Hazır script: qr](HazirScriptler/misc/qr/README.md) |
| Videoda gizlenmiş kare, yazı, QR | [Hazır script: video](HazirScriptler/misc/video/README.md) |
| Flag'i kendisi arayan araçlarımız: FlagLens, StegoLens, NetworkLens, ForensicsLens, ReverseLens, ZararliLens, CodingLens, MobilLens | [MyCtfTools](MyCtfTools/README.md) |
| Parola, gizli sayfa ve web payload listeleri | [Wordlistler](Wordlistler/README.md) |
