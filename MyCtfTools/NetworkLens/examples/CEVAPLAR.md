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
| `paket_yorumu.pcapng` | `STMCTF{paket_yorumu}` | Paket yorumunu (comment) oku  →  Base64 |
| `port_harf.pcap` | `STMCTF{port_harf}` | Paketlerin hedef port sırayla oku |
| `SESLIMESAJ.pcap` | `STMCTF{SESLIMESAJ}` | Telefon görüşmesinin sesi (RTP, 10.0.2.4  →  10.0.2.5)  →  Mors sesini çöz |
| `syn_port.pcap` | `STMCTF{syn_port}` | Paketlerin hedef port sırayla oku |
| `tcp_karisik_zip.pcap` | `STMCTF{tcp_karisik_zip}` | TCP konuşmasında gönderilen dosya  →  Bozulmuş dosya başlığını onar  →  ZIP içindeki a/f.txt |
| `tcp_pencere.pcap` | `STMCTF{tcp_pencere}` | Paketlerin TCP pencere boyu sırayla oku |
| `tcp_ters_resim.pcap` | `STMCTF{tcp_ters_resim}` | TCP konuşmasında gönderilen dosya  →  Dosyayı baştan sona ters çevir  →  QR kodu oku |
| `tcp_xor.pcap` | `STMCTF{tcp_xor}` | TCP konuşmasında gönderilen veri  →  XOR (anahtar '7Z') |
| `tcpseq_harf.pcap` | `STMCTF{tcpseq_harf}` | Paketlerin TCP sıra numarası sırayla oku (en üst baytı) |
| `telnet_silme.pcap` | `STMCTF{telnet_silme}` | TCP konuşmasında gönderilen veri (silinen harfler çıkarılmış) |
| `temiz.pcap` | Yok (temiz dosya) |  |
| `temiz_buyuk.pcap` | Yok (temiz dosya) |  |
| `ters_kabuk.pcap` | `STMCTF{ters_kabuk}` | TCP konuşmasında gelen veri  →  Base32 |
| `tftp_dosya.pcap` | `STMCTF{tftp_dosya}` | TFTP ile aktarılan dosya: gizli.bin |
| `tls_anahtarli` | `STMCTF{tls_anahtarli}` | TLS şifresini anahtarla aç (6. konuşma) |
| `ttl_harf.pcap` | `STMCTF{ttl_harf}` | Paketlerin TTL değeri sırayla oku |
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
