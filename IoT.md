# IoT ve Donanım — CTF El Rehberi

Sana bir cihazın yazılımı (firmware), kaydedilmiş bir sinyal veya bağlanılacak bir cihaz verilir. Donanım bilgisi çoğu soruda gerekmez; dosyayı doğru programla açman yeter.

## Elinde ne var?

| Elindeki | Ne bu? | Git |
|---|---|---|
| `.bin`, `.img`, `.trx`, `.chk` | Cihaz yazılımı (router, kamera) | [1](#1-firmware) |
| `.sal`, `.logicdata`, `.sr`, `.vcd`, `Time` ile başlayan `.csv` | Kablodan kaydedilmiş sinyal | [2](#2-sinyal-kaydı) |
| `1883` kapısı, "MQTT" | Cihazların mesajlaştığı sunucu | [3](#3-mqtt) |
| `.hex`, `.uf2`, `.elf`, `.ino` | Arduino, ESP32, Pico yazılımı | [4](#4-arduino-ve-esp) |
| `.sub`, `.nfc`, `.rfid`, `.ir` | Flipper Zero kaydı | [5](#5-flipper-zero-ve-kart-kopyaları) |
| `.mfd`, `.dump` (1 KB veya 4 KB) | Kart kopyası | [5](#5-flipper-zero-ve-kart-kopyaları) |
| `.pcap` | Ağ veya Bluetooth kaydı | [6](#6-pcap-içinde-iot) |
| `.wav`, `.iq`, `.cfile`, `.cu8` | Radyo kaydı | [7](#7-radyo-kaydı) |
| `candump`, `can0 123#...` | Araba (CAN) kaydı | [8](#8-can-araba-kaydı) |
| Devre kartı fotoğrafı | | [9](#9-devre-kartı-fotoğrafı) |

### Her soruda: ilk 2 dakika

- [ ] Firmware ise `forensicslens quick challenge.bin stmctf`, sinyal kaydı ise `stegolens quick challenge.sr stmctf`. `stmctf` yerine yarışmanın flag formatını yaz
- [ ] `file challenge.bin`: tanıdığı bir tür mü?
- [ ] `strings challenge.bin | grep -iE 'yarismaformati{|flag{'`: flag düz yazı mı?
- [ ] Uzantıyı yukarıdaki tabloda bul. Yoksa Google: `.uzanti dosyası nedir`

### Ne görüyorsun?

| Gördüğün | Git |
|---|---|
| `binwalk` çıktısında `Squashfs`, `LZMA`, `gzip` | Firmware, içi açılır → [1](#1-firmware) |
| `.bin` ama `binwalk` bir şey bulmadı | ESP yazılımı olabilir → [4](#4-arduino-ve-esp). 1 KB veya 4 KB ise kart kopyası → [5](#5-flipper-zero-ve-kart-kopyaları) |
| `file` sonucu `ASCII text` | Aç, oku. Flipper kaydı → [5](#5-flipper-zero-ve-kart-kopyaları), `can0` yazıyorsa → [8](#8-can-araba-kaydı) |
| `file` sonucu `Zip archive` (`.sal`, `.sr`) | Sinyal kaydı → [2](#2-sinyal-kaydı) |
| Sinyali açtım, yazı bozuk çıkıyor | `Bit Rate` yanlış → [2](#2-sinyal-kaydı) |
| `:10000000...` ile başlayan satırlar | `.hex` dosyası → [4](#4-arduino-ve-esp) |
| Çıkan yazı okunmuyor | [Crypto rehberi](Crypto.md) |

## 1. Firmware

**En kolayı: [ForensicsLens](MyCtfTools/ForensicsLens/README.md).** Dosyanın içindeki klasörleri çıkarır, hepsinde flag arar. Router yazılımı, çipten okunmuş NAND dökümü ve ESP32 dosyası olabilir:

```bash
forensicslens quick challenge.bin stmctf
less forensicslens_sonuc/inceleme.txt
```

Çıkan dosyalar `forensicslens_sonuc/cikan_dosyalar/` klasöründedir. Bulamazsa veya kurulu değilse elle devam et.

**1. Önce düz yazı ara:**

```bash
file challenge.bin
strings challenge.bin | grep -iE 'yarismaformati{|flag{'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

**2. Otomatik aç:**

```bash
sudo apt install binwalk squashfs-tools
binwalk -e challenge.bin
ls
```

`extractions` veya `_challenge.bin.extracted` adlı bir klasör oluşur. İçinde `squashfs-root` ararsın; bu, cihazın bütün dosyalarıdır.

**Klasör boşsa:** `binwalk challenge.bin` çıktısında `Squashfs` satırının başındaki sayıyı al, `1048576` yerine yaz:

```bash
dd if=challenge.bin of=dosyalar.sqfs bs=1M iflag=skip_bytes skip=1048576
unsquashfs dosyalar.sqfs
```

**3. Çıkan klasörün içinde ara:**

```bash
cd squashfs-root
grep -raiE 'yarismaformati{|flag{' .
grep -rniE 'passw|parola|secret|api_?key|token' etc www 2>/dev/null | head -40
find . -name '*.conf' -o -name '*.cfg' -o -name '*.pem' -o -name '*.key' -o -name '*.db'
```

**4. Elle bakılacak yerler:**

| Yer | Ne var? |
|---|---|
| `etc/passwd`, `etc/shadow` | Kullanıcılar ve parola hash'leri → [Crypto rehberi, Hash](Crypto.md#5-hash-md5-sha-1-sha-256) |
| `etc/init.d`, `etc/rc.local` | Açılışta çalışan betikler, gizli telnet |
| `etc/config` | Wi-Fi adı ve parolası |
| `www`, `htdocs`, `cgi-bin` | Cihazın web sayfası → [Web rehberi](Web.md) |
| `usr/bin`, `bin` içinde farklı bir program | [Reverse rehberi](Reverse.md) |

**Hiç anlamlı bir şey çıkmıyorsa** dosya şifreli veya XOR'lu olabilir → [Crypto rehberi, XOR](Crypto.md#4-xor)

## 2. Sinyal kaydı

**En kolayı: [StegoLens](MyCtfTools/StegoLens/README.md).** `.sr`, `.vcd` ve `.csv` dosyalarını okur; UART, I2C, SPI, kumanda ve HDMI-CEC sinyallerini kendisi çözer:

```bash
stegolens quick challenge.sr stmctf
```

Çözülen yazı `stegolens_sonuc/rapor.txt` içinde **SİNYAL KAYDI** başlığındadır. Elindeki `.sal` ise ve açamazsa Logic 2'de `File` → `Export Data` → `CSV` ile kaydet, CSV'yi ver. Elle yapmak için:

`.sal` dosyası için [Saleae Logic 2](https://www.saleae.com/downloads/) programını kur (Windows ve Linux). Cihaz gerekmez.

1. Dosyayı Logic 2 ile aç. Hareketli olan kanalı (çizgiyi) bul.
2. Sağdan `Analyzers` → `+` → **`Async Serial`** seç.
3. `Input Channel`: hareketli kanal. `Bit Rate`: `115200`.
4. Alttaki tabloda veya `Terminal` görünümünde yazı belirir.

**Yazı bozuksa** `Bit Rate` değerini değiştir. Sırayla: `9600`, `115200`, `57600`, `38400`, `19200`, `4800`.

**Tek kanal değil, birkaç kanal hareketliyse:**

| Hareketli kanal | Analyzer |
|---|---|
| 1 veya 2 | `Async Serial` (UART) |
| 2, biri düzenli saat gibi | `I2C` |
| 3 veya 4, biri düzenli saat gibi | `SPI` |

`.sr` ve `.vcd` dosyaları için: `sudo apt install pulseview`, sonra `pulseview challenge.sr` → `Add protocol decoder` → `UART`.

Çıkan metin Hex ise CyberChef `From Hex`.

## 3. MQTT

Cihazlar bu sunucuya mesaj bırakır. Bütün mesajları dinlemek için (`10.0.2.5` yerine sana verilen adres):

```bash
sudo apt install mosquitto-clients
mosquitto_sub -h 10.0.2.5 -t '#' -v
```

`#` "bütün konular" demektir. 1-2 dakika bekle, mesajları oku.

**Mesaj göndermek** (soru bir şeyi açmanı istiyorsa):

```bash
mosquitto_pub -h 10.0.2.5 -t 'ev/kapi' -m 'ac'
```

- `ev/kapi` yerine dinlerken gördüğün konu adını yaz.
- Parola isterse sonuna ekle: `-u kullanici -P parola`
- Garip mesajları CyberChef `Magic` ile çöz.
- Gizli konular için: `mosquitto_sub -h 10.0.2.5 -t '$SYS/#' -v`

## 4. Arduino ve ESP

| Dosya | Yap |
|---|---|
| `.ino` | Metin dosyasıdır, aç ve oku |
| `.hex` | Önce çevir (aşağıda), sonra `strings` |
| `.elf` | `strings`, sonra Ghidra → [Reverse rehberi](Reverse.md#6-ghidra-windows-ve-linux) |
| `.bin` (ESP32, ESP8266) | `strings` ile Wi-Fi adı, parola ve adres ara |
| `.uf2` (Pico) | `strings challenge.uf2` |

```bash
objcopy -I ihex -O binary challenge.hex challenge.bin
strings -n 5 challenge.bin
```

ESP dosyalarında Wi-Fi parolası çoğu zaman ağ adının hemen yanındadır.

## 5. Flipper Zero ve kart kopyaları

`.sub`, `.nfc`, `.rfid`, `.ir` **metin dosyasıdır**:

```bash
cat challenge.nfc
```

| Satır | Yap |
|---|---|
| `Key:`, `Data:`, `Block 4:` | Hex değerlerini CyberChef `From Hex` ile çöz |
| `RAW_Data:` (yalnızca sayılar) | [Flipper Lab, Pulse Plotter](https://lab.flipper.net/pulse-plotter) sayfasına yükle |
| `Protocol:` | Protokolün adını Google'da ara |

**Kart kopyası (`.mfd`, `.dump`, `.bin`):**

```bash
strings challenge.mfd
xxd challenge.mfd | less
```

Sağ sütundaki yazılara bak. İki kopya verildiyse farkını bul: `cmp -l bir.mfd iki.mfd`

## 6. PCAP içinde IoT

Wireshark ile aç, filtreye yaz:

| Filtre | Ne? | Nereye bak? |
|---|---|---|
| `mqtt` | Cihaz mesajları | `Topic` ve `Message` satırları. Mesaj Hex görünüyorsa çevir |
| `coap` | Cihaz mesajları | `Payload` |
| `modbus` | Fabrika cihazları | `Register` değerleri: sayıları yazıya çevir (CyberChef `From Decimal`) |
| `btatt` | Bluetooth | `Value` satırları |
| `zbee_nwk` | Zigbee | Google: `zigbee wireshark key ctf` |

Hepsini tek seferde gör:

```bash
tshark -r challenge.pcap -Y mqtt.msg -T fields -e mqtt.topic -e mqtt.msg
```

Devamı: [Network rehberi](Network.md)

## 7. Radyo kaydı

- `.wav` ise önce [Stego rehberi, Ses analizi](Stego.md#9-ses-analizi-spektrogram-ve-morse) adımlarını dene: spektrogram ve Morse.
- `.iq`, `.cfile`, `.cu8`, `.complex`: [Universal Radio Hacker](https://github.com/jopohl/urh) ile aç. `Autodetect parameters` düğmesine bas, altta 0 ve 1'ler çıkar. CyberChef `From Binary` ile çöz.

```bash
sudo apt install urh
urh
```

- Yalnızca spektrogram görmek için `sudo apt install inspectrum`.

## 8. CAN (araba) kaydı

Satırlar şöyledir: `(1650000000.1) can0 244#0000003C`. `#` öncesi mesaj numarası, sonrası veridir.

Hangi mesaj kaç kez geçiyor?

```bash
grep -oE 'can0 [0-9A-F]+' challenge.log | sort | uniq -c | sort -n | head
```

**Az geçen** numaralar ilginçtir. Örneğin `7DF` numarasının verilerini birleştirip oku:

```bash
grep ' 7DF#' challenge.log | cut -d'#' -f2 | tr -d '\n' | xxd -r -p
```

## 9. Devre kartı fotoğrafı

1. Çipin üstündeki yazıyı oku, Google'da `datasheet` ile ara.
2. Yan yana 4 delik veya iğne genelde seri bağlantıdır: `GND`, `TX`, `RX`, `VCC`.
3. Kartta `FCC ID` yazıyorsa [fccid.io](https://fccid.io/) sitesinde ara; cihazın adı ve iç fotoğrafları çıkar.
4. Direnç renkleri sorulursa Google: `resistor color code calculator`

## 10. Cihaza bağlanman gerekirse

- `nc adres port` veya `telnet adres`: `help`, `?`, `root:root`, `admin:admin` dene.
- USB ile bağlı cihaz: `sudo screen /dev/ttyUSB0 115200` (çıkış: `Ctrl+A`, `K`, `Y`)
- Kamera veya router sayfası: Markasını Google'da `default password` ile ara.

## Takıldım

- [ ] Dosyanın uzantısını Google'da `ctf writeup` ile arattım.
- [ ] `strings` ve `binwalk` çalıştırdım.
- [ ] Firmware klasöründe `etc` ve `www` içine tek tek baktım.
- [ ] Sinyalde bütün `Bit Rate` değerlerini denedim.
- [ ] Hex ve Binary sonuçları CyberChef `Magic` ile denedim.
- [ ] MQTT'de en az 2 dakika bekledim.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
