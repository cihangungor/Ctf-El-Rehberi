# Network (Ağ Trafiği) — CTF El Rehberi

Sana `.pcap` veya `.pcapng` dosyası verilir. Bu, kaydedilmiş ağ trafiğidir. Flag bu konuşmaların içindedir.

> Örnek dosya adı `challenge.pcap`. Kendi dosyanın adıyla değiştir.

## Elinde ne var?

| Elindeki | Yap |
|---|---|
| Yalnızca `.pcap` veya `.pcapng` | Aşağıdaki ilk 2 dakika |
| Kayıt ve yanında `keys.log`, `sslkeylog.txt`, `.key` | İkisini aynı klasöre koy, klasörü [NetworkLens](MyCtfTools/NetworkLens/README.md)'e ver. Elle: [6](#6-https-şifreli-trafik) |
| Kayıt ve "saldırgan kim, ne yaptı?" gibi sorular | [9](#9-saldırgan-ne-yaptı-soruları) |
| `access.log`, `auth.log` | [Forensics rehberi](Forensics.md#4-linux-logları) |

### Her soruda: ilk 2 dakika

- [ ] **NetworkLens'e ver.** Konuşmaları birleştirir, dosyaları çıkarır, flag arar: `networklens quick challenge.pcap yarismaformati` ([NetworkLens](MyCtfTools/NetworkLens/README.md))
- [ ] **Düz yazı ara** → [1](#1-düz-yazı-ara)
- [ ] **Ne konuşulmuş?** Wireshark'ta aç → `Statistics` → `Protocol Hierarchy`. Listedeki adları aşağıdaki tabloda bul.

### Ne görüyorsun?

| Wireshark'ta gördüğün | Git |
|---|---|
| `HTTP` | Sayfaları oku, dosyaları çıkar → [3](#3-wireshark), [4](#4-dosyaları-çıkar) |
| `FTP`, `FTP-DATA`, `SMB`, `TFTP` | Aktarılan dosyayı çıkar → [4](#4-dosyaları-çıkar) |
| `Telnet`, `SMTP`, `POP`, `IMAP` | Konuşmayı oku: `Follow` → `TCP Stream` → [3](#3-wireshark) |
| Aynı siteye çok sayıda garip DNS sorgusu: `4354467b.site.com` | [5](#5-dns-veya-ping-içinde-gizli-veri) |
| Çok sayıda ping (`ICMP`), içleri dolu | [5](#5-dns-veya-ping-içinde-gizli-veri) |
| Her şey `TLS`, okunmuyor | [6](#6-https-şifreli-trafik) |
| `USB`, `URB_INTERRUPT` | [7](#7-usb-klavye) |
| `802.11`, `EAPOL` | [8](#8-wi-fi) |
| `RTP`, `SIP` | Telefon görüşmesi: `Telephony` → `VoIP Calls` → `Play Streams`. Tuş sesi varsa NetworkLens çözer |
| `MQTT`, `Modbus`, `BTATT`, `ZigBee` | [IoT rehberi](IoT.md#6-pcap-içinde-iot) |
| `Authorization: Basic ...` | Sonrasındaki metni Base64 çöz: `kullanıcı:parola` çıkar |
| Parolalı bir ZIP çıktı | Parola başka bir konuşmadadır, hepsini oku. Olmazsa [Misc rehberi](Misc.md#2-parolalı-dosyalar) |
| Resim veya ses çıktı | [Stego rehberi](Stego.md) |
| Anlamsız metin | [Crypto rehberi](Crypto.md) |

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

## 4. Dosyaları çıkar

1. `File` → `Export Objects` → `HTTP` → `Save All`. Aynı menüden `SMB`, `TFTP` ve `FTP-DATA` türlerini de dene.
2. Listede yoksa elle: `ftp-data` filtresi → sağ tık `Follow` → `TCP Stream` → altta `Show data as: Raw` → `Save as`.
3. Çıkan her dosyaya `file dosya` yaz, uzantısına güvenme.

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
