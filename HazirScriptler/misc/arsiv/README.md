# Arşiv Scriptleri (RAR, 7z, ZIP ve diğerleri)

Elinde **tek bir arşiv** var ve açılmıyor. İçinden sürekli yeni arşiv çıkıyorsa → [icicezip](../icicezip/README.md)

## Önce bunu çalıştır

```bash
sudo apt install 7zip unrar
python3 01_tani_ve_ac.py challenge
```

Türünü söyler ve açar. Açamazsa hangi script'e geçeceğini yazar.

## Duruma göre

| Durum | Komut |
|---|---|
| Uzantı yok veya yanlış, tür belli değil | `python3 01_tani_ve_ac.py challenge` |
| Parola istiyor | `python3 02_parola_bul.py challenge.rar kelime1 kelime2` |
| "Bozuk", "arşiv değil" diyor | `python3 03_bozuk_arsiv_onar.py challenge.rar` |
| Yazı dosyasında uzun Hex veya Base64 var, arşiv olabilir | `python3 03_bozuk_arsiv_onar.py challenge.txt` |
| ZIP parola istiyor ama hiç ipucu yok | `python3 04_sahte_sifre.py challenge.zip` |
| `.part1.rar`, `.001`, `.z01`, `xaa`, `parca1` gibi parçalar | `python3 05_parcali_arsiv.py klasor` |
| Şifreli ZIP veya 7z'de 1-5 baytlık küçük dosyalar | `python3 06_crc_ile_oku.py challenge.zip` |

## Bilmen gerekenler

- **Parola ararken soruda geçen kelimeleri ver.** Script büyük/küçük harfi, Türkçe harfsiz halini ve sonuna sayı, yıl eklenmişini kendisi dener.
- RAR ve 7z'de parola denemek yavaştır, rockyou bitmeyebilir. ZIP hızlıdır.
- `06` için boyutlara bak: `7z l challenge.zip`. Boyut sütununda 1-5 yazıyorsa dene.
- `05` için bütün parçaları tek klasöre koy, içine başka dosya koyma.
