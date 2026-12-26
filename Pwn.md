# Pwn — CTF El Rehberi

Sana bir program ve genellikle bir `nc adres port` verilir. Program sunucuda çalışır; onu beklemediği bir girdiyle şaşırtıp flag'i yazdırman gerekir. Flag sunucudadır, önce kendi bilgisayarındaki kopyada denersin.

> Programı sanal makinede çalıştır. Örnek dosya adı `challenge`.

Pwn en zor kategorilerden biridir. Bu rehber **kolay soruları** ve doğru başlangıcı anlatır. 20 dakikada ilerleyemezsen başka soruya geç.

## Sırayla yap

1. [Bağlan ve oyna](#1-bağlan-ve-oyna)
2. [Programa bak](#2-programa-bak)
3. [Ghidra'da tehlikeli noktayı bul](#3-ghidrada-tehlikeli-noktayı-bul)
4. [Belirtiyi dene](#4-belirtiyi-dene)
5. [Sunucuya gönder](#5-sunucuya-gönder)

## 1. Bağlan ve oyna

```bash
nc adres port
```

Menü varsa her seçeneği dene. Ne sorduğunu not et: isim mi, sayı mı, parola mı?

**Kod bilmeden çözülenler:** Önce bunları yaz.

| Program ne istiyor? | Dene |
|---|---|
| Miktar, fiyat, sayı | `-1`, `0`, `-100` |
| Büyük sayı | `2147483647`, `2147483648`, `4294967295` |
| Menü seçimi | Listede olmayan numara: `0`, `99`, `-1` |
| İsim veya metin | Çok uzun metin (100 tane `A`) |
| Parola | `strings` ile bulduğun kelimeler |

Örnek: Mağazada `-10` ürün alınca paran artıyorsa çözüm budur.

## 2. Programa bak

```bash
sudo apt install checksec
file challenge
strings challenge | grep -iE 'yarismaformati{|flag{'
strings challenge | grep -iE 'flag|pass|/bin/sh|system'
checksec --file=challenge
chmod +x challenge
./challenge
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

Yerelde denemek için sahte flag koy: `echo 'flag{deneme}' > flag.txt`

**checksec ne diyor?**

| Satır | Kolay anlamı |
|---|---|
| `No canary found` | Taşma fark edilmez, taşma sorusu olabilir |
| `Canary found` | Taşma zor, başka bir açık ara |
| `No PIE` | Fonksiyon adresleri hep aynı, işin kolay |
| `PIE enabled` | Adresler her çalışmada değişir |
| `NX disabled` | Eski usul, daha kolay soru |

## 3. Ghidra'da tehlikeli noktayı bul

Programı Ghidra ile aç ([nasıl?](Reverse.md#6-ghidra-windows-ve-linux)) ve `main` fonksiyonunu oku.

| Kodda gördüğün | Anlamı | Ne yapmalı? |
|---|---|---|
| `gets(isim)` | Sınırsız okuyor | Taşma → [4.1](#41-taşma-buffer-overflow) |
| `scanf("%s", isim)` | Sınırsız okuyor | Taşma → [4.1](#41-taşma-buffer-overflow) |
| `char isim[32]` ama `read(0, isim, 200)` | Kutudan fazla okuyor | Taşma → [4.1](#41-taşma-buffer-overflow) |
| `printf(isim)` (tırnaksız) | Yazdığın şey komut sayılır | Format string → [4.2](#42-format-string) |
| `if (yetki != 0)` ve `yetki` hiç değişmiyor | Üzerine yazman isteniyor | Taşma → [4.1](#41-taşma-buffer-overflow) |
| Hiç çağrılmayan `win`, `flag`, `shell` fonksiyonu | Oraya atlaman isteniyor | "ret2win" sorusu → [6](#6-daha-ileri-sorular) |
| `strcmp(girdi, "...")` | Parola düz yazı | Parolayı gir |
| `rand()` ve `srand(time(0))` | Sayı tahmin edilebilir | Google: `srand time ctf` |
| `system(...)` içinde senin yazdığın | Komut ekle | `; cat flag.txt` |

## 4. Belirtiyi dene

### 4.1. Taşma (Buffer Overflow)

Program 32 harflik yer ayırmış, sen 100 harf yazarsan fazlası yandaki bilgilerin üzerine yazılır.

```bash
python3 -c "print('A'*100)" | ./challenge
```

| Ne oldu? | Anlamı |
|---|---|
| `Segmentation fault` | Taşma var |
| Flag geldi veya "yetkin var" dedi | Yandaki değeri değiştirdin, bitti |
| `stack smashing detected` | Koruma (canary) var |
| Hiçbir şey | Sayıyı artır: `200`, `500` |

**Yalnızca bir değişkeni değiştirmek yetiyorsa** uzunluğu birer birer dene:

```bash
for i in $(seq 1 200); do
  python3 -c "print('A'*$i)" | ./challenge 2>/dev/null | grep -qiE 'yarismaformati{|flag{' && echo "Uzunluk: $i" && break
done
```

### 4.2. Format String

İsim sorulan yere şunu yaz:

```text
%p.%p.%p.%p.%p.%p
```

Ekranda `0x7ffd...` gibi sayılar görürsen açık vardır. Flag bellekteyse yazı olarak okumayı dene:

```bash
for i in $(seq 1 40); do echo "%$i\$s" | ./challenge 2>/dev/null | grep -aiE 'yarismaformati{|flag{'; done
```

Bir sonuç gelmezse aynı şeyi `%$i\$p` ile yap, çıkan hex sayıları CyberChef'te `From Hex` ile çöz. Harfler ters sırada çıkar (`{galf`), 8'li parçaları kendi içinde ters çevir.

## 5. Sunucuya gönder

Yerelde işe yarayan girdiyi aynen gönder:

```bash
python3 -c "print('A'*44)" | nc adres port
```

Sunucu hemen kapanıyorsa bağlantıyı açık tut:

```bash
(python3 -c "print('A'*44)"; cat) | nc adres port
```

`44` yerine kendi bulduğun sayıyı yaz. Bağlantı açık kaldıysa `ls` ve `cat flag.txt` yaz.

## 6. Daha ileri sorular

Aşağıdaki türler hazır bir komutla çözülmez, `pwntools` ile kısa bir betik gerekir. Türün adını bilmek araştırmayı kolaylaştırır:

| Belirti | Tür | Google'a yaz |
|---|---|---|
| Çağrılmayan `win` fonksiyonu var, `No PIE` | ret2win | `ret2win pwntools example` |
| `win` yok, `NX disabled` | shellcode | `ret2shellcode ctf` |
| `win` yok, `NX enabled` | ret2libc, ROP | `ret2libc 64 bit ctf` |
| `malloc`, `free` ve menü var | heap | `heap ctf use after free` |

**Çalışmak için (yarışmadan önce):**

- [pwn.college](https://pwn.college/): sıfırdan, adım adım
- [ir0nstone notları](https://ir0nstone.gitbook.io/notes): kısa anlatım ve örnek betikler
- [picoCTF](https://picoctf.org/): kolay Pwn soruları

Kendi çözdüğün soruların betiklerini bir klasörde sakla. Yarışmada benzeri çıkarsa yalnızca sayıları değiştirirsin.

## Takıldım

- [ ] `-1` ve çok büyük sayı denedim.
- [ ] Çok uzun metin denedim.
- [ ] `%p.%p.%p` denedim.
- [ ] `strings` çıktısındaki her kelimeyi parola olarak denedim.
- [ ] Soru aslında [Reverse](Reverse.md) olabilir mi diye baktım.
- [ ] Soruda verilen `.c` dosyasını okudum; açık çoğu zaman orada görünür.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
