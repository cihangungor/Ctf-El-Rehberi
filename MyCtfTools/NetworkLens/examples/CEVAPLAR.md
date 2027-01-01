# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `acil_isaret.pcap` | `STMCTF{acil_isaret}` | Paketlerin TCP acil işaretçisi sırayla oku |
| `bayrak_bit.pcap` | `STMCTF{bayrak_bit}` | Paketlerin TCP bayrakları 0 ve 1 olarak oku (0 ile 1 yer değiştirmiş) |
| `bozuk_kayit.pcap` | `STMCTF{bozuk_kayit}` | Siteden inen dosya: z (10.0.2.5:80)  →  Base64 |
| `dns_base32.pcap` | `STMCTF{dns_base32}` | DNS sorgularındaki yalnızca ilk parçaları birleştir  →  Base32 |
| `dns_numarali_hex.pcap` | `STMCTF{dns_numarali_hex}` | DNS sorgularını numarasına göre sırala, birleştir  →  Hex |
| `dns_resim.pcap` | `STMCTF{dns_resim}` | DNS sorgularındaki yalnızca ilk parçaları birleştir  →  Hex  →  QR kodu oku |
| `dns_tekrar.pcap` | `STMCTF{dns_tekrar}` | Yeniden gönderilen DNS sorgularını at, adların başındaki parçaları birleştir  →  Hex |
| `dns_txt.pcap` | `STMCTF{dns_txt}` | DNS TXT cevaplarını birleştir  →  Base64 |
| `eposta_eki.pcap` | `STMCTF{eposta_eki}` | E-postanın eki: r.zip  →  ZIP içindeki not.txt |
| `ftp_resim.pcap` | `STMCTF{ftp_resim}` | FTP ile inen dosya: resim.png  →  LSB: b1,rgb,msb,xy |
| `icmp_boy.pcap` | `STMCTF{icmp_boy}` | Paketlerin taşınan verinin boyu sırayla oku |
| `icmp_dosya.pcap` | `STMCTF{icmp_dosya}` | ICMP paketlerinin taşıdığı veriyi birleştir  →  ZIP içindeki f.txt |
| `icmp_harf.pcap` | `STMCTF{icmp_harf}` | ICMP paketlerinin 1. baytlarını birleştir |
| `ip_parcali.pcap` | `STMCTF{ip_parcali}` | UDP paketlerindeki veriyi birleştir  →  Base64 |
| `ipid_harf.pcap` | `STMCTF{ipid_harf}` | Paketlerin IP kimlik (ID) alanını sırayla oku |
| `ipid_ust.pcap` | `STMCTF{ipid_ust}` | Paketlerin IP kimlik (ID) alanını sırayla oku (üst baytı) |
| `kor_sqli.pcap` | `STMCTF{kor_sqli}` | SQL injection isteklerinden sızan veriyi çöz |
| `log_base64.log` | `STMCTF{log_base64}` | Base64 |
| `log_kor_sqli.log` | `STMCTF{log_kor_sqli}` | SQL injection isteklerinden sızan veriyi çöz |
| `mac_harf.pcap` | `STMCTF{mac_harf}` | Kaynak MAC adreslerinin baytlarını birleştir |
| `numarali_parcalar.pcap` | `STMCTF{numarali_parcalar}` | ICMP paketlerindeki 16 numaralı parçayı (parca 0-15) sırayla birleştir  →  Base64  →  QR kodu oku |
| `paket_yorumu.pcapng` | `STMCTF{paket_yorumu}` | Paket yorumunu (comment) oku  →  Base64 |
| `port_harf.pcap` | `STMCTF{port_harf}` | Paketlerin hedef port sırayla oku |
| `SESLIMESAJ.pcap` | `STMCTF{SESLIMESAJ}` | Telefon görüşmesinin sesi (RTP, 10.0.2.4  →  10.0.2.5)  →  Mors sesini çöz |
| `syn_port.pcap` | `STMCTF{syn_port}` | Paketlerin hedef port sırayla oku |
| `tcp_karisik_zip.pcap` | `STMCTF{tcp_karisik_zip}` | TCP konuşmasında gönderilen dosya  →  Bozulmuş dosya başlığını onar  →  ZIP içindeki a/f.txt |
| `tcp_pencere.pcap` | `STMCTF{tcp_pencere}` | Paketlerin TCP pencere boyu sırayla oku |
| `tcp_ortak_xor.pcap` | `STMCTF{tcp_ortak_xor}` | Aynı anahtarla XOR'lanıp gönderilen dört dosya: PNG ve PDF başlığından anahtarı hesapla, hepsini aç |
| `tcp_ters_resim.pcap` | `STMCTF{tcp_ters_resim}` | TCP konuşmasında gönderilen dosya  →  Dosyayı baştan sona ters çevir  →  QR kodu oku |
| `tcp_xor.pcap` | `STMCTF{tcp_xor}` | TCP konuşmasında gönderilen veri  →  XOR (anahtar '7Z') |
| `tcpseq_harf.pcap` | `STMCTF{tcpseq_harf}` | Paketlerin TCP sıra numarası sırayla oku (en üst baytı) |
| `telnet_silme.pcap` | `STMCTF{telnet_silme}` | TCP konuşmasında gönderilen veri (silinen harfler çıkarılmış) |
| `temiz.pcap` | Yok (temiz dosya) |  |
| `temiz_buyuk.pcap` | Yok (temiz dosya) |  |
| `ters_kabuk.pcap` | `STMCTF{ters_kabuk}` | TCP konuşmasında gönderilen veri  →  Base32 |
| `tftp_dosya.pcap` | `STMCTF{tftp_dosya}` | TFTP ile aktarılan dosya: gizli.bin |
| `tls_anahtarli` | `STMCTF{tls_anahtarli}` | TLS şifresini anahtarla aç (6. konuşma) |
| `ttl_harf.pcap` | `STMCTF{ttl_harf}` | Paketlerin TTL değeri sırayla oku |
| `rsa_anahtari_yakalandi.pcap` | `STMCTF{rsa_anahtari_yakalandi}` | Siteye gönderilen veri Base64 + ROT13 ile saklanmış özel anahtar. 4444 portundaki mesaj onunla çözülür (RSA, OAEP) |
| `uc_protokol.pcap` | `STMCTF{uc_protokol}` | Parçaları çöz: Base64  →  Numaralı parçaları sıraya dizip birleştir |
| `udp_resim.pcap` | `STMCTF{udp_resim}` | UDP paketlerindeki veriyi birleştir  →  QR kodu oku |
| `udp_sirasiz.pcap` | `STMCTF{udp_sirasiz}` | UDP verisinin içindeki PNG dosyası  →  LSB: b1,rgb,msb,xy |
| `usb_fare.pcap` | `STMCTF{usb_fare}` | Şuna bak: USB farenin çizdiği yol, sol tuş basılıyken çizilenler (kalın)  →  Resimdeki yazıyı oku (OCR) |
| `usb_klavye.pcap` | `STMCTF{usb_klavye}` | USB klavyede basılan tuşlar |
| `web_acik.pcap` | `STMCTF{web_acik}` | Siteden inen dosya: gizli.txt (10.0.2.5:80) |
| `web_ajan_harf.pcap` | `STMCTF{web_ajan_harf}` | Web isteklerindeki user-agent değerlerini sırayla birleştir |
| `web_basic.pcap` | `STMCTF{web_basic}` | Web isteğinin Authorization başlığı  →  Base64 |
| `web_cerez_parca.pcap` | `STMCTF{web_cerez_parca}` | Web isteklerindeki cookie değerlerinin değişen bölümünü birleştir  →  Base64 |
| `web_gzip.pcap` | `STMCTF{web_gzip}` | Siteden inen dosya: index.html (10.0.2.5:80) |
| `web_parcali_gzip.pcap` | `STMCTF{web_parcali_gzip}` | Siteden inen dosya: a (10.0.2.5:80)  →  Base64 |
| `web_parolali_zip.pcap` | `STMCTF{web_parolali_zip}` | Siteden inen dosya: yedek.zip (10.0.2.5:80)  →  Parolayı dene (Fenerbahce1907)  →  ZIP içindeki flag.txt |
| `web_yukleme.pcap` | `STMCTF{web_yukleme}` | Siteye yüklenen dosya: tatil.png (http://x/yukle)  →  LSB: b1,rgb,msb,xy |
| `wifi_adlari.pcap` | `STMCTF{wifi_adlari}` | Wi-Fi ağ adlarını birleştir |
| `zaman_bit.pcap` | `STMCTF{zaman_bit}` | Bu paketler arasındaki kısa/uzun süreleri 0 ve 1 olarak oku |
| `zaman_saniye.pcap` | `STMCTF{zaman_saniye}` | Bu paketler arasındaki süreyi (onda bir saniye) karaktere çevir |
| `zip_icinde_pcap.zip` | `STMCTF{zip_icinde_pcap}` | ZIP içindeki k.pcap  →  Siteden inen dosya: z (10.0.2.5:80)  →  Baştan sona ters çevir |

## Ağ analizi soruları

Bu dosyalarda flag yok. `networklens_sonuc/ag_analizi.txt` raporunu okuyarak cevapla, sonra buraya bak.

**`analiz_web_saldirisi.pcap`**

| Soru | Cevap |
|---|---|
| Saldırganın IP adresi | `192.168.56.20` |
| Saldırganın MAC adresi | `00:0c:29:aa:11:01` |
| Kurbanın IP adresi | `192.168.56.105` |
| Kurbandaki açık portlar | `22 (SSH), 80 (HTTP), 3306 (MySQL)` |
| Klasör taramasında kullanılan araç ve sürümü | `gobuster/3.6` |
| SQL injection için kullanılan araç ve sürümü | `sqlmap/1.8` |
| Bulunan yönetici parolası | `parola123` |
| Siteye yüklenen web shell | `resim.php` |
| Ters bağlantının (reverse shell) geldiği port | `4444` |
| Sonradan indirilen zararlının linki | `http://192.168.56.20:8000/guncelleme.elf` |
| Saldırganın son komutu | `cat /etc/shadow` |

**`analiz_zararli_indirme.pcap`**

| Soru | Cevap |
|---|---|
| Kurbanın bilgisayar adı | `DESKTOP-AYSE-PC` |
| Kurbanın MAC adresi | `3c:52:82:01:02:03` |
| Zararlının linki | `http://fatura-odeme.kotu-site.ru/belge/2026/Fatura_Aralik.jpg?id=77` |
| Bu dosya gerçekte ne | `Windows programı (EXE/DLL)` |
| Zararlının MD5 değeri | `381a48c8dbfae69642b1d3a409f350a0` |
| Komuta sunucusunun (C2) IP adresi ve portu | `198.51.100.23 port 8080` |

**`analiz_ftp_parola.pcap`**

| Soru | Cevap |
|---|---|
| Başarısız parola denemesi sayısı | `8 başarısız deneme` |
| Doğru kullanıcı adı ve parola | `yedek : galatasaray` |
| Çalınan dosya | `maaslar.xls` |
| FTP sunucu yazılımı | `vsFTPd 3.0.3` |

**`analiz_ag_icinde.pcap`**

| Soru | Cevap |
|---|---|
| ARP zehirleme yapanın MAC adresi | `de:ad:be:ef:00:99` |
| Yerine geçmeye çalıştığı IP | `192.168.1.1` |
| SYN seli hangi adrese ve porta yapılmış | `192.168.1.50 port 443` |

**`analiz_web_log.log`**

| Soru | Cevap |
|---|---|
| Saldırganın IP adresi | `45.77.12.9` |
| Tarama aracı ve sürümü | `Nikto/2.1.6` |
| Yüklenen web shell | `/uploads/shell.php` |
| Web shell'in kullanıldığı saat | `27/Dec/2026:10:16:40 +0300` |

**`analiz_giris_log.log`**

| Soru | Cevap |
|---|---|
| Parola deneyen IP | `185.220.101.4` |
| Kaç başarısız deneme yapmış | `150 başarısız deneme` |
| Hangi kullanıcıyla girmeyi başarmış | `root kullanıcısı` |
| Sonradan eklenen kullanıcı | `destek` |
