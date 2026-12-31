# CodingLens 1.0

Kaynak kodu verilen soruları çözer: Python, C, C++, C#, Java, Assembly.

- **Kod hatalıysa:** Hatayı bulup düzeltir, yürütür, çıktısını gösterir.
- **Kod flag'i şifrelemişse:** Şifreli sonuçtan geriye giderek flag'i bulur.
- **Kod parola soruyorsa:** Kabul ettiği parolayı bulur.
- **"Bu fonksiyon ne döndürür?" sorusuysa:** Fonksiyonu yürütüp sonucu yazar.

**Kodu bilgisayarında çalıştırmaz.** Kendi içindeki sanal makinede yürütür.

> Elindeki derlenmiş programsa (`.exe`, Linux programı, `.pyc`, `.jar`) [ReverseLens](../ReverseLens/README.md) kullan.

## Kurulum

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools/CodingLens
bash kur.sh
```

Kurulum sırasında internet gerekir, sonra internetsiz çalışır. **Yarışmadan önce kur.** Eksik var mı diye bakmak için: `codinglens check`

## Kullanım

| Elindeki | Yap |
|---|---|
| Yalnızca kod | `codinglens quick challenge.py stmctf` |
| Kod **ve** şifreli çıktısı | `codinglens quick challenge.py output.txt stmctf` |
| Klasör veya ZIP | `codinglens quick klasor stmctf` |
| Assembly fonksiyonu: "asm1(0x2e0) ne döndürür?" | `codinglens quick test.S 'asm1(0x2e0)'` |
| Kodun hangi dilde olduğunu bilmiyorsun | `codinglens identify challenge` |

Bulamazsa `quick` yerine `deep` yaz.

> **⚠️ Kodun yanında verilen her dosyayı komuta ekle.** Şifreli flag çoğu zaman `output.txt`, `flag.enc`, `cipher.txt` gibi ayrı bir dosyadadır. O dosya olmadan flag bulunamaz.

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`. Yabancı yarışmalarda da çalışır: `picoCTF`, `HTB`, `THM`. Yazmazsan sorar.

## Ekranda ne göreceksin?

| Yazan | Anlamı |
|---|---|
| `[+] FLAG: ...` | Flag bulundu |
| `DOĞRU PAROLA BULUNDU` | Programın kabul ettiği parola. Soruda "parolayı `flag{...}` içine yaz" deniyorsa cevap budur |
| `KOD RAPORU` | Düzeltilen hatalar, programın çıktısı, fonksiyonun sonucu |
| `OLABİLİR` | Emin olmadığı sonuçlar, gözle kontrol et |

Düzeltilmiş kod: `codinglens_sonuc/duzeltilen_kod.py` (veya `.c`, `.java`). Hangi satırın değiştiği raporda yazar.

## Soru flag değil bir bilgi istiyorsa

`codinglens_sonuc/kod_raporu.txt` dosyasını aç, şu tablodan bak:

| Soru | Rapordaki bölüm |
|---|---|
| Hangi satır hatalı, doğrusu ne? | DÜZELTİLEN HATALAR |
| Program ne yazdırıyor? | PROGRAMIN ÇIKTISI |
| Fonksiyon bu değerle ne döndürür? | FONKSİYONUN SONUCU |

> **Rapor flag önermez.** Sorunun istediği bilgiyi bul, yarışmanın istediği biçimde kendin yaz.

## Neleri çözer?

| Durum | Ne yapar? |
|---|---|
| Kod derlenmiyor: eksik `;`, parantez, `:`, girinti, `import`, yanlış yazılmış kelime | Derleyicinin iletisine bakıp düzeltir. Python 2 kodunu da çalıştırır |
| Kod çalışıyor ama flag çıkmıyor: `+` yerine `-`, yanlış sayı, unutulmuş `i += 1`, yanlış yere konmuş `return` | Tek tek değişiklik deneyip flag'i çıkaranı bulur |
| Flag'i yazdıran satır yorum yapılmış veya fonksiyon hiç çağrılmamış | Satırı açar, fonksiyonu çağırır |
| `flag = "REDACTED"`, `open("flag.txt")`, `input()`, `argv`, `from secret import FLAG` | Flag'in kodun neresine girdiğini kendisi bulur |
| XOR, toplama, karıştırma, tablo, matris, Base64, hex | Kodu defalarca yürütür, hangi harfin sonucun neresini değiştirdiğine bakar |
| Feistel, TEA, XTEA, döndür-XOR-topla, S-kutusu, `bytes_to_long` | Her işlemi kaydeder, sonuçtan başa doğru geri gider |
| Her harf ayrı bir heceye veya kelimeye dönüşüyor | Harf tablosunu çıkarır, şifreli metni hecelere böler |
| RSA kodu fazladan bir değer yazdırıyor (`p+q`, `p^q`, `C*n + 2*k`) | Koddaki denklemi çözüp `p`, `q` veya `e` değerini bulur |
| Flag ikiye bölünüp iki sayı çarpılmış (`bas * son`) | Sayıyı çarpanlarına ayırıp iki parçayı bulur |
| Anahtar verilmemiş veya rastgele üretilmiş (en fazla 16 bayt) | Flag'in bilinen başından (`stmctf{`) anahtarı da çözer |

## Flag çıkmazsa

Araç nerede kaldığını ve sıradaki adımını kutu içinde yazar. Önce `Şimdi sen` satırındaki **1 numaralı adımı** yap.

| Başlık | Anlamı |
|---|---|
| `SON ADIM SENDE` | Resim, dosya veya parola çıktı. Bakıp flag'i kendin yazacaksın |
| `YOL BULUNDU` | Sorunun ne olduğu belli. Araç bitiremedi, hangi araç veya rehber bölümüyle devam edeceğini yazar |
| `ÇÖZEMEDİM` | Kesin bir iz yok. Neleri denediğini ve elle nereden başlayacağını yazar |

## quick mi, deep mi?

| | quick | deep |
|---|---|---|
| En fazla süre | 5 dakika | 40 dakika |
| Farkı | Çoğu soruya yeter | Daha çok düzeltme dener, zor şifrelemeye daha uzun süre ayırır |

## Neleri yapamaz?

- **RSA, AES, SHA-256** gibi gerçek şifreleme: anahtarı bilinmiyorsa geri açılamaz. RSA sorusu için [FlagLens](../FlagLens/README.md) veya [Crypto.md](../../Crypto.md)
- **JavaScript, PHP, Go, Rust, Ruby** kodunu yürütemez. Yalnızca içindeki yazılara ve sayı dizilerine bakar
- Birden çok mantık hatası olan kod. Yazım hatası birden çok olabilir, mantık hatası tek olmalı
- Bir sunucuya bağlanan kod (`nc adres port`)
- `requests`, `pwntools` gibi internet isteyen kütüphaneler

## Denemen için

`examples/` klasöründe denenmiş 19 örnek var. Hepsinin formatı `stmctf`. Cevaplar: [CEVAPLAR.md](examples/CEVAPLAR.md)

```bash
codinglens quick examples/01_python_hatali stmctf
codinglens quick examples/07_python_sifreleme stmctf
```

## Geliştirmek için

```bash
python3 tests/testler.py quick
bash paketle.sh
```
