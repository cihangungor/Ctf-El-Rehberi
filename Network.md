# Network (Ağ Trafiği) — CTF El Rehberi

Sana `.pcap` veya `.pcapng` dosyası verilir. Bu, kaydedilmiş ağ trafiğidir. Flag bu konuşmaların içindedir.

> Örnek dosya adı `challenge.pcap`. Kendi dosyanın adıyla değiştir.

## Sırayla yap

1. [Düz yazı ara](#1-düz-yazı-ara) (10 saniye)
2. [A-Packets'e yükle](#2-a-packets-internet-varsa) (internet varsa)
3. [Wireshark ile aç](#3-wireshark), konuşmaları oku, dosyaları çıkar
4. Hâlâ yoksa [tabloya bak](#4-ne-görüyorsun)

## 1. Düz yazı ara

```bash
strings challenge.pcap | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

Flag çıkmadıysa ipucu ara:

```bash
strings challenge.pcap | grep -iE 'flag|pass|user|login|key|secret'
```

## 2. A-Packets (internet varsa)

[apackets.com](https://apackets.com/) sitesine dosyayı yükle. Parolaları, ziyaret edilen siteleri, DNS kayıtlarını ve aktarılan dosyaları kendisi listeler.

- Ücretsiz sınır 25 MB.
- **Ücretsiz yüklemeler herkese açık olur.** Yarışma kuralı izin veriyorsa kullan.

## 3. Wireshark

```bash
sudo apt install wireshark
wireshark challenge.pcap
```

**Üç hareket çoğu soruyu çözer:**

1. **Kelime ara:** `Ctrl+F` → soldaki listeden `Packet bytes`, yandakinden `String` seç → yarışmanın flag formatını, sonra `flag` yaz.
2. **Konuşmayı oku:** Bir pakete sağ tıkla → `Follow` → `TCP Stream`. Alttaki `Stream` numarasını artırarak hepsine bak.
3. **Dosyaları çıkar:** `File` → `Export Objects` → `HTTP` → `Save All`. FTP, SMB ve TFTP için de aynı menü vardır.

**Filtreler** (üstteki çubuğa yaz, `Enter`):

| Aradığın | Filtre |
|---|---|
| İçinde kelime geçen paket | `frame contains "STMCTF{"` (kendi yarışmanın formatını yaz) |
| Ziyaret edilen sayfalar | `http.request` |
| Forma yazılan kullanıcı adı ve parola | `http.request.method == "POST"` |
| FTP parolası | `ftp` |
| FTP ile giden dosya | `ftp-data` |
| Telnet, e-posta | `telnet`, `smtp`, `pop`, `imap` |
| DNS sorguları | `dns` |
| Ping | `icmp` |
| Belirli bir bilgisayar | `ip.addr == 192.168.1.10` |

**FTP dosyasını kaydetme:** `ftp-data` filtresi → sağ tık `Follow > TCP Stream` → altta `Show data as: Raw` → `Save as`.

## 4. Ne görüyorsun?

| Gördüğün | Yap |
|---|---|
| Aynı siteye çok sayıda garip DNS sorgusu: `4354467b.site.com` | [5. DNS içinde gizli veri](#5-dns-veya-ping-içinde-gizli-veri) |
| Çok sayıda ping, içleri dolu | [5. Ping içinde gizli veri](#5-dns-veya-ping-içinde-gizli-veri) |
| Her şey TLS / HTTPS, okunmuyor | [6. HTTPS](#6-https-şifreli-trafik) |
| `USB`, `URB_INTERRUPT` yazıyor | [7. USB klavye](#7-usb-klavye) |
| `802.11`, `EAPOL` yazıyor | [8. Wi-Fi](#8-wi-fi) |
| `Authorization: Basic ...` | Sonrasındaki metni Base64 çöz |
| `RTP`, `SIP` | Telefon görüşmesi: `Telephony > VoIP Calls > Play Streams` |
| Anlamsız metin | [Crypto rehberi](Crypto.md) |
| Çıkan resim veya ses | [Stego rehberi](Stego.md) |

## 5. DNS veya ping içinde gizli veri

**DNS:** Önce sorguları listele.

```bash
tshark -r challenge.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
```

Baştaki parçaları birleştir (`site.com` yerine kendi gördüğünü yaz):

```bash
tshark -r challenge.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name | grep site.com | cut -d. -f1 | tr -d '\n'
```

**Ping:**

```bash
tshark -r challenge.pcap -Y 'icmp.type == 8' -T fields -e data.data | tr -d '\n'
```

Çıkan uzun metni CyberChef `Magic` ile çöz. Ping çıktısı Hex'tir: `From Hex`.

## 6. HTTPS (şifreli trafik)

İçini okumak için anahtar dosyası gerekir. Soruda `keys.log`, `sslkeylog.txt` gibi bir dosya verildiyse:

1. Wireshark: `Edit > Preferences > Protocols > TLS`
2. `(Pre)-Master-Secret log filename` kutusunda o dosyayı seç, `OK`.
3. Filtreye `http` veya `http2` yaz, artık okunur.

Anahtar yoksa yalnızca hangi siteye girildiği görünür:

```bash
tshark -r challenge.pcap -Y 'tls.handshake.extensions_server_name' -T fields -e tls.handshake.extensions_server_name | sort -u
```

## 7. USB klavye

Kayıtta basılan tuşlar vardır. [ctf-usb-keyboard-parser](https://github.com/TeamRocketIst/ctf-usb-keyboard-parser) ile yazıya çevir:

```bash
git clone https://github.com/TeamRocketIst/ctf-usb-keyboard-parser
tshark -r challenge.pcap -Y 'usb.capdata && usb.data_len == 8' -T fields -e usb.capdata | sed 's/../:&/g2' > tuslar.txt
python3 ctf-usb-keyboard-parser/usbkeyboard.py tuslar.txt
```

`tuslar.txt` boşsa `usb.capdata` yazan iki yere `usbhid.data` yaz.

## 8. Wi-Fi

Parolayı bulmak için:

```bash
sudo apt install aircrack-ng wordlists
aircrack-ng -w /usr/share/wordlists/rockyou.txt challenge.pcap
```

`KEY FOUND!` satırındaki parola flag olabilir. Dosya `.pcapng` ise önce çevir: `editcap -F pcap challenge.pcapng challenge.pcap`

## 9. "Saldırgan ne yaptı?" soruları

Flag gizli değildir, cevabı sen bulup formatına yazarsın:

| Soru | Nereye bak |
|---|---|
| Saldırganın IP adresi | `Statistics > Conversations > IPv4`, en çok paket gönderen |
| Hangi portlar açık? | Filtre: `tcp.flags.syn == 1 and tcp.flags.ack == 1` (kaynak port) |
| Hangi araç kullanıldı? | HTTP paketinde `User-Agent` satırı |
| Hangi dosya indirildi? | `File > Export Objects` |
| Ne zaman oldu? | `View > Time Display Format > UTC Date and Time` |
| Hangi parola denendi? | POST paketleri veya `ftp` filtresi |

## Takıldım

- [ ] Bütün TCP konuşmalarını sırayla okudum (`Stream` 0, 1, 2...).
- [ ] UDP konuşmalarına da baktım (`udp.stream eq 0`).
- [ ] `Export Objects` içindeki her türü denedim.
- [ ] `Statistics > Protocol Hierarchy` ile az görülen protokole baktım.
- [ ] Çıkan dosyalara `file` ve `strings` uyguladım.
- [ ] Parolalı ZIP çıktıysa parolasını başka bir konuşmada aradım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
