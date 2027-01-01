# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `bit_duzlemi_yazi.png` | `STMCTF{bit_duzlemi_yazi}` | Şuna bak: kırmızı kanalın 1. biti (düzlem 0)  →  Resimdeki yazıyı oku (OCR) |
| `bmp_genislik.bmp` | `STMCTF{bmp_genislik}` | BMP'nin gerçek boyutunu geri getir  →  Resimdeki yazıyı oku (OCR) |
| `bmp_lsb.bmp` | `STMCTF{bmp_lsb}` | LSB: b1,rgb,msb,xy |
| `docx_gizli_yazi.docx` | `STMCTF{docx_gizli_yazi}` | Belgenin içindeki word/document.xml yazısı |
| `docx_resim.docx` | `STMCTF{docx_resim}` | DOCX içindeki word/media/image1.png  →  LSB: b1,rgb,msb,xy |
| `gif_kare_qr.gif` | `STMCTF{gif_kare_qr}` | 6. kareye bak  →  QR kodu oku |
| `gif_parcali.gif` | `STMCTF{gif_parcali}` | Şuna bak: kareler yan yana  →  Resimdeki yazıyı oku (OCR) |
| `gif_sureler.gif` | `STMCTF{gif_sureler}` | Karelerin gösterim sürelerini oku  →  Ondalık (ASCII kodu) |
| `gif_yorum.gif` | `STMCTF{gif_yorum}` | Base64 |
| `gorunmez_karakter.txt` | `STMCTF{gorunmez_karakter}` | Görünmez karakterler → İkilik (binary), 8 bit |
| `ic_ice.jpg` | `STMCTF{ic_ice}` | Dosyanın sonuna eklenmiş veri (bayt 57687)  →  ZIP içindeki resim.png  →  LSB: b1,rgb,msb,xy  →  Çıkan arşivin içindeki son.txt  →  Base64 |
| `iki_resim_fark` | `STMCTF{iki_resim_fark}` | Şuna bak: iki resmin farklı olduğu pikseller  →  Resimdeki yazıyı oku (OCR) |
| `iki_resim_xor` | `STMCTF{iki_resim_xor}` | Şuna bak: iki resmin XOR'u  →  Resimdeki yazıyı oku (OCR) |
| `jpg_bozuk_baslik.jpg` | `STMCTF{jpg_bozuk_baslik}` | Bozulmuş dosya başlığını onar  →  Resimdeki yazıyı oku (OCR) |
| `jpg_exif.jpg` | `STMCTF{jpg_exif}` | Baştan sona ters çevir |
| `jpg_kucuk_resim.jpg` | `STMCTF{jpg_kucuk_resim}` | İçindeki küçük resmi çıkar (ThumbnailImage)  →  Resimdeki yazıyı oku (OCR) |
| `jpg_sonunda_parolali_zip.jpg` | `STMCTF{jpg_sonunda_parolali_zip}` | Dosyanın sonuna eklenmiş veri (bayt 57709)  →  Parolayı dene (istanbul34)  →  ZIP içindeki f.txt |
| `jpg_sonunda_zip.jpg` | `STMCTF{jpg_sonunda_zip}` | Dosyanın sonuna eklenmiş veri (bayt 57687)  →  ZIP içindeki f.txt |
| `jpg_yorum.jpg` | `STMCTF{jpg_yorum}` | Base64 |
| `jpg_yukseklik.jpg` | `STMCTF{jpg_yukseklik}` | JPG'nin gerçek yüksekliğini geri getir (416 yazıyordu, doğrusu yaklaşık 560)  →  Şuna bak: mavi kanal, karşıtlığı artırılmış  →  Resimdeki yazıyı oku (OCR) |
| `lsb_alfa.png` | `STMCTF{lsb_alfa}` | LSB: b1,a,msb,xy |
| `lsb_base64.png` | `STMCTF{lsb_base64}` | LSB: b1,rgb,msb,xy  →  Base64 |
| `lsb_bgr.png` | `STMCTF{lsb_bgr}` | LSB: b1,bgr,msb,xy |
| `lsb_dort_bit_yesil.png` | `STMCTF{lsb_dort_bit_yesil}` | LSB: b1-4,g,msb,xy |
| `lsb_icinde_png.png` | `STMCTF{lsb_icinde_png}` | LSB: b1,rgb,msb,xy  →  QR kodu oku |
| `lsb_iki_bit.png` | `STMCTF{lsb_iki_bit}` | LSB: b1-2,rgb,msb,xy |
| `lsb_ikinci_bit.png` | `STMCTF{lsb_ikinci_bit}` | LSB: b2,rgb,msb,xy |
| `lsb_kirmizi.png` | `STMCTF{lsb_kirmizi}` | LSB: b1,r,msb,xy |
| `lsb_mavi_dikey.png` | `STMCTF{lsb_mavi_dikey}` | LSB: b1,b,msb,yx |
| `lsb_ortada.png` | `STMCTF{lsb_ortada}` | LSB: b1,rgb,msb,xy |
| `lsb_rgb.png` | `STMCTF{lsb_rgb}` | LSB: b1,rgb,msb,xy |
| `lsb_rgb_dikey.png` | `STMCTF{lsb_rgb_dikey}` | LSB: b1,rgb,msb,yx |
| `lsb_rgba.png` | `STMCTF{lsb_rgba}` | LSB: b1,rgba,msb,xy |
| `lsb_tersbit.png` | `STMCTF{lsb_tersbit}` | LSB: b1,rgb,lsb,xy |
| `lsb_ucuncu_bit_mavi.png` | `STMCTF{lsb_ucuncu_bit_mavi}` | LSB: b3,b,msb,xy |
| `lsb_ust_bit.png` | `STMCTF{lsb_ust_bit}` | LSB: b8,g,msb,xy |
| `lsb_uzunluklu.png` | `STMCTF{lsb_uzunluklu}` | LSB: b1,rgb,msb,xy |
| `lsb_zip.png` | `STMCTF{lsb_zip}` | LSB: b1,rgb,msb,xy  →  ZIP içindeki flag.txt |
| `mp3_etiket.mp3` | `STMCTF{mp3_etiket}` | Base64 |
| `mp3_kapak.mp3` | `STMCTF{mp3_kapak}` | İçindeki küçük resmi çıkar (Picture)  →  Resimdeki yazıyı oku (OCR) |
| `outguess.jpg` | `STMCTF{outguess}` | outguess ile çıkar (parolasız) |
| `palet_renkleri.png` | `STMCTF{palet_renkleri}` | açık yazılmış, işlem gerekmedi |
| `palet_yazi.png` | `STMCTF{palet_yazi}` | Şuna bak: palet numaraları (aynı görünen renkleri ayırır)  →  Resimdeki yazıyı oku (OCR) |
| `pdf_beyaz_yazi.pdf` | `STMCTF{pdf_beyaz_yazi}` | PDF yazısını çıkar (görünmeyen yazı dahil) |
| `pdf_bilgi.pdf` | `STMCTF{pdf_bilgi}` | Base64 |
| `pdf_ek_dosya.pdf` | `STMCTF{pdf_ek_dosya}` | PDF nesnesinin içi |
| `pdf_resim.pdf` | `STMCTF{pdf_resim}` | PDF'te saklı dosya  →  QR kodu oku |
| `piksel_degeri.png` | `STMCTF{piksel_degeri}` | Piksel değerlerini yazı olarak oku: r,xy |
| `png_boyut_silinmis.png` | `STMCTF{png_boyut_silinmis}` | Bozulmuş dosya başlığını onar  →  PNG'nin silinmiş boyutunu geri getir  →  QR kodu oku |
| `png_bozuk_baslik.png` | `STMCTF{png_bozuk_baslik}` | Bozulmuş dosya başlığını onar  →  Resimdeki yazıyı oku (OCR) |
| `png_bozuk_parca.png` | `STMCTF{png_bozuk_parca}` | PNG'nin bozuk parça adlarını düzelt  →  Şuna bak: karşıtlığı artırılmış resim  →  Resimdeki yazıyı oku (OCR) |
| `png_metin.png` | `STMCTF{png_metin}` | Base64 |
| `png_ozel_parca.png` | `STMCTF{png_ozel_parca}` | Baştan sona ters çevir |
| `png_sonunda_png.png` | `STMCTF{png_sonunda_png}` | Dosyanın sonuna eklenmiş veri (bayt 497579)  →  QR kodu oku |
| `png_sonunda_yazi.png` | `STMCTF{png_sonunda_yazi}` | Base64 |
| `png_sonunda_zip.png` | `STMCTF{png_sonunda_zip}` | Dosyanın sonuna eklenmiş veri (bayt 497579)  →  ZIP içindeki gizli.txt |
| `png_yukseklik.png` | `STMCTF{png_yukseklik}` | PNG'nin gerçek boyutunu geri getir (640x420 yazıyordu, doğrusu 640x540)  →  Şuna bak: kırmızı kanalın 1. biti (düzlem 0)  →  Resimdeki yazıyı oku (OCR) |
| `png_yukseklik_crc.png` | `STMCTF{png_yukseklik_crc}` | PNG'nin gerçek boyutunu geri getir (640x420 yazıyordu, doğrusu 640x540)  →  Şuna bak: kırmızı kanalın 1. biti (düzlem 0)  →  Resimdeki yazıyı oku (OCR) |
| `png_ztxt.png` | `STMCTF{png_ztxt}` | EXIF bilgisi: Note (exiftool) |
| `dikdortgen_qr.png` | `STMCTF{dikdortgen_qr}` | Dikdörtgen QR kodu (rMQR) oku |
| `mini_qr.png` | `STMCTF{mini_qr}` | Mikro QR kodu oku (tek köşesi olan küçük QR) |
| `qr_acik.png` | `STMCTF{qr_acik}` | QR kodu oku |
| `qr_boyali.png` | `STMCTF{qr_boyali}` | QR kodun kutularını tek tek oku, boyanmış kutuları hata düzeltme kodlarıyla tamamla |
| `qr_alfa.png` | `STMCTF{qr_alfa}` | Şuna bak: saydamlık (alfa) kanalı  →  QR kodu oku |
| `qr_mavi_bit.png` | `STMCTF{qr_mavi_bit}` | Şuna bak: mavi kanalın 1. biti (düzlem 0)  →  QR kodu oku |
| `qr_soluk.png` | `STMCTF{qr_soluk}` | Şuna bak: zemin rengine çok yakın renkle yazılanlar  →  QR kodu oku |
| `qr_ters_renk.png` | `STMCTF{qr_ters_renk}` | QR kodu oku |
| `renkli_kutucuklar.png` | `STMCTF{renkli_kutucuklar}` | Resimdeki 8x3 kutucuğun RGB değerlerini sırayla yaz (soldan sağa) |
| `resim_base64.txt` | `STMCTF{resim_base64}` | Alt alta satırları birleştir  →  Base64  →  QR kodu oku |
| `seffaf_yazi.png` | `STMCTF{seffaf_yazi}` | Resimdeki yazıyı oku (OCR) |
| `seyrek_piksel.png` | `STMCTF{seyrek_piksel}` | Her 4. sütun ve 5. satırdaki pikseller ayrı bir resim  →  Yazıyı gözünle oku |
| `ses_kanal_farki.wav` | `STMCTF{ses_kanal_farki}` | Şuna bak: spektrogram, iki kanalın farkı  →  Resimdeki yazıyı oku (OCR) |
| `ses_lsb.wav` | `STMCTF{ses_lsb}` | Ses LSB: 1. bit, bütün kanallar, msb |
| `ses_lsb_sag.wav` | `STMCTF{ses_lsb_sag}` | Ses LSB: 1. bit, 2. kanal, msb |
| `ses_modem.wav` | `STMCTF{ses_modem}` | Modem sesini çöz (minimodem --rx 1200) |
| `ses_sonunda_zip.wav` | `STMCTF{ses_sonunda_zip}` | Dosyanın sonuna eklenmiş veri (bayt 264644)  →  ZIP içindeki a.txt |
| `ses_spektrum.wav` | `STMCTF{ses_spektrum}` | Şuna bak: spektrogram  →  Resimdeki yazıyı oku (OCR) |
| `ses_steghide.wav` | `STMCTF{ses_steghide}` | steghide ile çıkar (parola boş) |
| `ses_telsiz_yazisi.wav` | `STMCTF{ses_telsiz_yazisi}` | Telsiz yazısını (PSK31) çöz |
| `ses_ters_mors.wav` | `STMCTF{SES_TERS_MORS}` | Sesi ters çevir  →  Mors sesini çöz |
| `ses_tus.wav` | `STMCTF{ses_tus}` | Telefon tuşlarını (DTMF) oku  →  '#' tuşunu ayırıcı say  →  Ondalık (ASCII kodu) |
| `SESMORS.wav` | `STMCTF{SESMORS}` | Mors sesini çöz |
| `SESMORSGURULTU.wav` | `STMCTF{SESMORSGURULTU}` | Mors sesini çöz |
| `soluk_yazi.png` | `STMCTF{soluk_yazi}` | Şuna bak: zemin rengine çok yakın renkle yazılanlar  →  Resimdeki yazıyı oku (OCR) |
| `steghide_base64_parola.jpg` | `STMCTF{steghide_base64_parola}` | steghide ile çıkar. Parola resmin `Artist` bilgisinde Base64 ile yazılı (`Mor_Kedi!77`) |
| `word_bosluklar.zip` | `STMCTF{word_bosluklar}` | Word belgesinin altı boş görünür, oradaki boşluk ve sekmeler "Whitespace" dilinde bir programdır. Yazdırdığı cümle (`Bos satira iyi bak!`) resmin steghide parolası |
| `steghide_bos.jpg` | `STMCTF{steghide_bos}` | steghide ile çıkar (parola boş) |
| `steghide_ipucu.jpg` | `STMCTF{steghide_ipucu}` | steghide ile çıkar (parola '?', dosyadaki kelimeler) |
| `steghide_rockyou.jpg` | `STMCTF{steghide_rockyou}` | steghide ile çıkar (parola '?', rockyou) |
| `stegsnow.txt` | `STMCTF{stegsnow}` | stegsnow ile satır sonundaki boşlukları çöz |
| `svg_gizli.svg` | `STMCTF{svg_gizli}` | Base64 |
| `temiz_foto.png` | Yok (temiz dosya) |  |
| `temiz_jpg.jpg` | Yok (temiz dosya) |  |
| `temiz_ses.wav` | Yok (temiz dosya) |  |
| `bolunmus_zip.zip` | `STMCTF{bolunmus_zip}` | İçindeki `.z01`, `.z02`... ve `.zip` parçalarını birleştir, çıkan zip'i aç |
| `gomulu_bz2.bin` | `STMCTF{gomulu_bz2}` | Dosyanın içine gömülü üç ayrı bzip2 verisini bul ve aç |
| `hex_ekran_goruntusu.png` | `STMCTF{hex_ekran_goruntusu}` | Ekran görüntüsündeki hex dökümünü oku, dosyaya çevir (ZIP çıkar), aç |
| `ters_dosya.bin` | `STMCTF{ters_dosya}` | Dosyayı baştan sona ters çevir  →  Resimdeki yazıyı oku (OCR) |
| `tiff_lsb.tiff` | `STMCTF{tiff_lsb}` | LSB: b1,rgb,msb,xy |
| `uzantisiz` | `STMCTF{uzantisiz}` | LSB: b1,rgb,msb,xy |
| `video_altyazi.mkv` | `STMCTF{video_altyazi}` | açık yazılmış, işlem gerekmedi |
| `video_tek_kare.mp4` | `STMCTF{video_tek_kare}` | 42. kareye bak  →  QR kodu oku |
| `video_noktalar.mp4` | `STMCTF{video_noktalar}` | Videodaki noktaları bit olarak oku (siyah 1, beyaz 0, bir bit 8x8 nokta)  →  QR kodu oku |
| `VIDEOMORS.mp4` | `STMCTF{VIDEOMORS}` | Videonun 1. sesini çıkar  →  Mors sesini çöz |
| `webp_lsb.webp` | `STMCTF{webp_lsb}` | LSB: b1,rgb,msb,xy |
| `xor_dosya.bin` | `STMCTF{xor_dosya}` | Dosyayı XOR ile çöz (anahtar 'Z')  →  Resimdeki yazıyı oku (OCR) |
| `yanip_sonen_noktalar.gif` | `STMCTF{yanip_sonen_noktalar}` | Her karedeki 4x2 noktayı 0 ve 1 olarak oku (koyu = 1, soldan sağa) |
| `kelimeli_matruska.zip` | `STMCTF{kelimeli_matruska}` | İç içe 15 zip. Parola dosya adındaki işlemin sonucu, işaretler kelimeyle yazılmış (`zot` = +) |
| `UGULTU.wav` | `STMCTF{UGULTU}` | Spektrogram, uğultusu silinmiş  →  Resimdeki yazıyı oku (OCR) |
| `sinyal_uart.sr` | `STMCTF{sinyal_uart}` | Sinyali çöz: TX: UART 115200 baud, 8N1 |
| `sinyal_i2c.vcd` | `STMCTF{sinyal_i2c}` | Sinyali çöz: I2C, aygıt 0x50, okunan |
| `sinyal_spi.csv` | `STMCTF{sinyal_spi}` | Sinyali çöz: SPI (saat CLK, veri MISO, seçim CS) |
| `sinyal_nec.sr` | `STMCTF{sinyal_nec}` | NEC kumanda komutlarını sırala |
| `teletekst_gizli_yazi.t42` | `STMCTF{teletekst_gizli_yazi}` | Teletekst sayfalarını oku (237. sayfadaki gizli yazı) |
| `jpg_atlanan_bolum.jpg` | `STMCTF{jpg_atlanan_bolum}` | APP12 bölümündeki ham resim ile sondaki resmi XOR'la  →  Resimdeki yazıyı oku (OCR) |
