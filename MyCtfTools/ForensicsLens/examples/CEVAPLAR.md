# Cevaplar

Önce kendin dene, sonra bak. Hepsinin formatı `stmctf`.

| Dosya | Flag | Nasıl bulundu? |
|---|---|---|
| `bash_parola.img` | `STMCTF{bash_parola}` | Diskteki dosya: home/ali/Belgeler/yedek.zip  →  Parolayı dene (Karabuk1995)  →  ZIP içindeki flag.txt |
| `bolum_tablosu_silinmis.img` | `STMCTF{bolum_tablosu_silinmis}` | Diskteki dosya: x/flag.png  →  QR kodu oku |
| `bolumler_arasi.img` | `STMCTF{bolumler_arasi}` | açık yazılmış, işlem gerekmedi |
| `bos_alan_base64.img` | `STMCTF{bos_alan_base64}` | Diskin ham verisinden al  →  Base64 |
| `bos_alan_png.img` | `STMCTF{bos_alan_png}` | Boş alandan kurtarılan PNG dosyası (1. bölümün boş alanı, bayt 1026560)  →  QR kodu oku |
| `bos_alan_rot13.img` | `STMCTF{bos_alan_rot13}` | Diskin ham verisinden al  →  ROT13 |
| `dosya_sonu_boslugu.img` | `STMCTF{dosya_sonu_boslugu}` | açık yazılmış, işlem gerekmedi |
| `e01_imaj.E01` | `STMCTF{e01_imaj}` | Diskteki dosya: Users/ayse/Pictures/p.png (silinmiş)  →  QR kodu oku |
| `eposta_eki_adli.eml` | `STMCTF{eposta_eki_adli}` | E-postanın eki: fatura.zip  →  ZIP içindeki fatura.txt |
| `ext4_silinen.img` | `STMCTF{ext4_silinen}` | Boş alandan kurtarılan PNG dosyası (1. bölümün boş alanı, bayt 98304)  →  QR kodu oku |
| `fat_silinen.img` | `STMCTF{fat_silinen}` | açık yazılmış, işlem gerekmedi |
| `fat_silinen_qr.img` | `STMCTF{fat_silinen_qr}` | Diskteki dosya: _oto.png (silinmiş)  →  QR kodu oku |
| `fat_silinen_zip.img` | `STMCTF{fat_silinen_zip}` | Diskteki dosya: _rsiv.zip (silinmiş)  →  ZIP içindeki a.txt |
| `gpt_bozuk.img` | `STMCTF{gpt_bozuk}` | Diskteki dosya: gorsel.png  →  QR kodu oku |
| `iso_imaj.iso` | `STMCTF{iso_imaj}` | Diskteki dosya: resim.png  →  QR kodu oku |
| `ntfs_ads.img` | `STMCTF{ntfs_ads}` | Diskteki dosya: Users/ayse/Desktop/liste.txt:gizli.zip  →  ZIP içindeki f.txt |
| `ntfs_silinen_kucuk.img` | `STMCTF{ntfs_silinen_kucuk}` | Diskin ham verisinden al  →  Base64 |
| `ntuser_run.DAT` | `STMCTF{ntuser_run}` | Kayıt defterini oku (NTUSER.DAT)  →  Base64  →  UTF-16 |
| `onyukleme_bozuk.img` | `STMCTF{onyukleme_bozuk}` | Diskteki dosya: resim.png  →  QR kodu oku |
| `parcali_imaj.001` | `STMCTF{parcali_imaj}` | Diskteki dosya: flag.png  →  QR kodu oku |
| `powershell_olay.evtx` | `STMCTF{powershell_olay}` | Windows olay kaydını oku  →  Base64 |
| `qcow2_imaj.qcow2` | `STMCTF{qcow2_imaj}` | Diskteki dosya: a.txt  →  Base32 |
| `silinen_kayit.db` | `STMCTF{silinen_kayit}` | Veritabanındaki silinmiş kayıtları oku  →  Base64 |
| `silinmis_bolum.img` | `STMCTF{silinmis_bolum}` | Diskteki dosya: belge.zip, 2. bölüm  →  ZIP içindeki n.txt |
| `uc_parca.img` | `STMCTF{uc_parca_birlesti}` | Numaralı parçaları sıraya dizip birleştir |
| `vdi_imaj.vdi` | `STMCTF{vdi_imaj}` | Diskteki dosya: a.bin  →  XOR (tek bayt, anahtar 0x5a = 'Z') |
| `veritabani_resim.db` | `STMCTF{veritabani_resim}` | Veritabanındaki dosya (kullanicilar_foto_2)  →  QR kodu oku |
| `vmdk_imaj.vmdk` | `STMCTF{vmdk_imaj}` | Diskteki dosya: root/x.gz  →  GZ içindeki g3 |
| `yanlis_uzanti.img` | `STMCTF{yanlis_uzanti}` | Diskteki dosya: tatil.jpg  →  ZIP içindeki q.png  →  QR kodu oku |
| `golge_kopya.img` | `STMCTF{golge_kopya}` | Gölge kopyadaki dosya: Users/ayse/Documents/notlar.zip  →  ZIP içindeki not.txt |
| `cihaz_squashfs.bin` | `STMCTF{cihaz_squashfs}` | SquashFS dosyalarını çıkar  →  www/index.html  →  Base64 |
| `nand_ubifs.bin` | `STMCTF{nand_ubifs}` | NAND dökümünün yedek alanlarını at  →  UBI bölümü  →  UBIFS dosyaları  →  www/index.html  →  Base64 |
| `nand_jffs2.bin` | `STMCTF{nand_jffs2}` | NAND dökümünün yedek alanlarını ve baştaki 503 baytı at  →  JFFS2 dosyaları  →  www/index.html  →  Base64 |
| `esp32_ayarlari.bin` | `STMCTF{esp32_ayarlari}` | ESP32 ayar deposunu (NVS) oku |
| `zip_icinde_imaj.zip` | `STMCTF{zip_icinde_imaj}` | Diskteki dosya: _.png (silinmiş)  →  QR kodu oku |

## Vaka soruları

Bu imajlarda flag yok. `forensicslens_sonuc/inceleme.txt` raporunu okuyarak cevapla, sonra buraya bak.

**`vaka_windows.img`**

| Soru | Cevap |
|---|---|
| Bilgisayarın adı | `MUHASEBE-PC` |
| İşletim sistemi sürümü | `Windows 10 Pro 22H2` |
| Bilgisayarın IP adresi | `192.168.1.37` |
| Takılan USB belleğin seri numarası | `E0D55EA573C8F450` |
| USB belleğin ilk takıldığı saat | `2026-12-21 08:45:00 UTC` |
| İndirilen zararlının linki | `http://fatura-odeme.kotu-site.ru/fatura_aralik.pdf.exe` |
| Zararlı kaç kez çalıştırılmış | `2 kez` |
| Her açılışta çalışan sahte Windows programı | `C:\Users\ayse\AppData\Roaming\svchost.exe` |
| Kullanıcının Google'da aradığı söz | `dosya nasıl kalıcı silinir` |
| Yedekleri silen komut | `vssadmin delete shadows /all /quiet` |
| Çöp kutusuna atılan belge | `istifa_mektubu.docx` |
| USB bellekten açılan dosya | `E:\maaslar_2026.xlsx` |
| Kalıcı olarak silinen dosya | `musteri_listesi.txt` |
| Uzak masaüstü parolasını deneyen IP | `198.51.100.77` |
| Başarısız giriş sayısı | `48` |
| Saldırganın açtığı kullanıcı | `MUHASEBE-PC\destek` |
| Kurulan şüpheli servisin adı | `WinGuncelle` |
| Güvenlik logunun silindiği saat | `2026-12-21 11:50:00 UTC` |

**`vaka_linux.img`**

| Soru | Cevap |
|---|---|
| Bilgisayarın adı | `websunucu` |
| İşletim sistemi | `Ubuntu 22.04.4 LTS` |
| root yetkili gizli kullanıcı | `yedek` |
| mehmet kullanıcısının parolası | `galatasaray` |
| Zamanlanmış zararlı dosya | `/tmp/.x/guncelle.sh` |
| SSH parolasını deneyen IP | `203.0.113.66` |
| Kaç başarısız deneme | `90` |
| Veritabanının parolası | `Sql2026!` |
| İndirilen saldırı aracının linki | `http://203.0.113.66:8000/linpeas.sh` |
| Yüklenen web shell | `kabuk.php` |
| Dışarı kopyalanan dosya | `/tmp/dump.sql` |
