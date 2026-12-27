# Soruya Özel Parola Listesi

Soru "parola sitedeki bir kelime", "köpeğimin adı ve doğum yılım", "pendik ile başlıyor, 4 rakamla bitiyor" gibi bir ipucu veriyorsa hazır liste yetmez, kendin üretirsin.

```bash
sudo apt install cewl crunch john
```

| İpucu | Kullan |
|---|---|
| Parola bir **web sitesindeki** kelimelerden | [1. CeWL](#1-cewl-siteden-kelime-topla) |
| Kelimeler **soru metninde** veya bir dosyada | [2. Metinden](#2-metinden-kelime-topla) |
| Kelimeyi biliyorsun, sonuna sayı veya işaret eklenmiş | [3. Çoğalt](#3-kelimeleri-çoğalt) |
| Parolanın **kalıbını** biliyorsun (`pendik` + 4 rakam) | [4. Crunch](#4-crunch-kalıptan-üret) |
| Birkaç kelime var, sırası belli değil | [4. Crunch, `-p`](#4-crunch-kalıptan-üret) |

## 1. CeWL: siteden kelime topla

```bash
cewl http://10.0.2.5/ -d 2 -m 4 --with-numbers -w kelimeler.txt
```

| Seçenek | Anlamı |
|---|---|
| `-d 2` | Linklere 2 adım gir. Yalnızca bu sayfa için `-d 0` |
| `-m 4` | En az 4 harfli kelimeler |
| `--with-numbers` | `Yakamoz34` gibi sayılı kelimeleri de al. **Yazmazsan bunları atlar** |
| `-c` | Kelimenin kaç kez geçtiğini yaz |

- **`--lowercase` kullanma.** Türkçe `İ` harfini bozar, `İstanbul` kelimesi `stanbul` olur.
- Elinde site değil **HTML dosyası** varsa dosyanın klasöründe `python3 -m http.server 8000` yaz, ikinci terminalde `cewl http://127.0.0.1:8000/challenge.html -d 0 -m 4 --with-numbers -w kelimeler.txt` çalıştır.

**Türkçe harfleri sadeleştir.** Parolalar çoğunlukla `Karabaş` değil `Karabas` diye yazılır:

```bash
sed 'y/çğıöşüÇĞİÖŞÜ/cgiosuCGIOSU/' kelimeler.txt > sade.txt
cat kelimeler.txt sade.txt | sort -u > hepsi.txt
```

## 2. Metinden kelime topla

Metni `metin.txt` dosyasına kaydet:

```bash
grep -oE '\w{4,}' metin.txt | sort -u > kelimeler.txt
```

Sonra yukarıdaki iki satırla Türkçe harfleri sadeleştir.

Birkaç kelimeyi elle yazmak yeterliyse:

```bash
printf '%s\n' pendik karabas yakamoz > hepsi.txt
```

## 3. Kelimeleri çoğalt

`karabas` kelimesinden `Karabas`, `karabas123`, `Karabas2019`, `karabas!` gibi halleri üretir.

**Elinde dosya veya hash varsa** (ZIP, RAR, PDF...) listeyi ayrıca üretme, doğrudan kır:

```bash
zip2john challenge.zip > hash.txt
john --wordlist=hepsi.txt --rules=Jumbo hash.txt
john --show hash.txt
```

**Siteye veya SSH'a deneyeceksen** önce dosyaya yaz:

```bash
john --wordlist=hepsi.txt --rules=Jumbo --stdout > liste.txt
hydra -l kullanici -P liste.txt ssh://10.0.2.5
```

Liste çok uzarsa `hepsi.txt` içinde yalnızca özel isimleri ve ilginç kelimeleri bırak.

## 4. Crunch: kalıptan üret

`crunch EN_AZ EN_ÇOK -t KALIP -o DOSYA`. İki sayı da kalıbın uzunluğuyla **aynı olmalı**.

| İşaret | Yerine geçen |
|---|---|
| `%` | Rakam |
| `@` | Küçük harf |
| `,` | Büyük harf |
| `^` | İşaret (`!`, `@`, `#`...) |

| İpucu | Komut |
|---|---|
| `pendik` + 4 rakam | `crunch 10 10 -t pendik%%%% -o liste.txt` |
| `Ali` + 2 rakam + 1 işaret | `crunch 6 6 -t 'Ali%%^' -o liste.txt` |
| 1 büyük harf + 3 küçük harf + 1 rakam | `crunch 5 5 -t ',@@@%' -o liste.txt` |
| 4 haneli PIN | `crunch 4 4 0123456789 -o liste.txt` |
| Yalnızca `a`, `b`, `1`, `2` ile 6 karakter | `crunch 6 6 ab12 -o liste.txt` |
| `pendik`, `ctf`, `2026` ama sırası belli değil | `crunch 1 1 -p pendik ctf 2026 > liste.txt` |

Dosyaya yazmadan doğrudan kır:

```bash
crunch 10 10 -t pendik%%%% | john --stdin hash.txt
```

> **⚠️ Önce boyuta bak.** Crunch başlarken kaç MB üreteceğini yazar. `GB` veya `TB` görürsen hemen `Ctrl+C` yap, diskin dolar. Kalıbı daralt.

## Bulamadıysan

- [ ] Soru başlığındaki, açıklamasındaki ve dosya adındaki kelimeleri ekledim.
- [ ] Sayfanın kaynağına (`Ctrl+U`) ve resimlerin EXIF bilgisine baktım, oradaki isimleri ekledim.
- [ ] Türkçe harfsiz hallerini ekledim.
- [ ] Doğum yılı, plaka, kuruluş yılı gibi sayıları denedim.
- [ ] Hazır listeleri denedim → [Wordlistler](README.md#parola-listeleri)
