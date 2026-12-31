# MyCtfTools

Bu deponun kendi araçları. Sekizi de aynı şekilde kullanılır ve kurulduktan sonra **internetsiz çalışır**.

| Elindeki | Araç | Komut |
|---|---|---|
| Metin, şifre, kod, uzun çıktı, bir klasör dolusu dosya | [FlagLens](FlagLens/README.md) | `flaglens quick challenge.txt stmctf` |
| Resim, ses, video, PDF, Office, tuhaf bir dosya | [StegoLens](StegoLens/README.md) | `stegolens quick challenge.png stmctf` |
| Ağ kaydı (`.pcap`, `.pcapng`), sunucu logu | [NetworkLens](NetworkLens/README.md) | `networklens quick challenge.pcap stmctf` |
| Disk imajı, RAM imajı, kayıt defteri, evtx, tarayıcı geçmişi | [ForensicsLens](ForensicsLens/README.md) | `forensicslens quick challenge.img stmctf` |
| Program (`.exe`, Linux programı, `.pyc`, `.jar`), oyun, betik (`.js`, `.ps1`, `.bat`) | [ReverseLens](ReverseLens/README.md) | `reverselens quick challenge.exe stmctf` |
| Program ve `nc adres port` (pwn) | [ReverseLens](ReverseLens/README.md), pwn karnesi verir | `reverselens quick challenge stmctf` |
| Zararlı yazılım, fidye yazılımı ve şifrelediği dosya, makrolu belge | [ZararliLens](ZararliLens/README.md) | `zararlilens quick zararli.exe belge.docx.locked stmctf` |
| Kaynak kodu (`.py`, `.c`, `.cpp`, `.cs`, `.java`, `.asm`) ve şifreli çıktısı, bozuk kod | [CodingLens](CodingLens/README.md) | `codinglens quick challenge.py output.txt stmctf` |
| Android uygulaması (`.apk`, `.xapk`) | [MobilLens](MobilLens/README.md) | `mobillens quick challenge.apk stmctf` |

> **⚠️ `stmctf` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `bayraksende`, `mebrobot`.

## Kurulum

**Yarışmadan önce, internet varken kur.** Hepsini birden kurmak için:

```bash
git clone https://github.com/cihangungor/Ctf-El-Rehberi.git
cd Ctf-El-Rehberi/MyCtfTools
bash kur.sh
```

Yalnızca birini istiyorsan onun klasörüne girip `bash kur.sh` yaz.

## Nasıl kullanılır?

1. Önce `quick` dene, çoğunlukla 1-3 dakika sürer (disk ve RAM imajında 15 dakikaya kadar).
2. Flag çıkmazsa ekrandaki kutuyu oku. Araç ne yaptığını, neden kaldığını ve **senin sıradaki adımını** yazar:

```text
Flag'e yaklaştım. SON ADIM SENDE
  Ne yaptım   : 1.png.fun dosyasının şifresini çözdüm, içinden resim çıktı
  Neden kaldım: Resimdeki yazıyı kesin okuyamadım
  Şimdi sen   : 1) Resmi aç, flag'i gözünle oku ve kendin yaz:
                     zararlilens_sonuc/kurtarilan_dosyalar/1.png
```

3. Kutudaki adımlar yetmezse `quick` yerine `deep` yaz. Sonuç klasöründeki `rapor.txt` dosyasına bak. StegoLens için `gozle_bak/` klasöründeki resimleri de aç.
4. Ağ sorusu flag değil bilgi istiyorsa (saldırganın IP adresi, port, MAC, zararlının adı veya linki...) `networklens_sonuc/ag_analizi.txt` dosyasını oku. Disk ve RAM sorularında `forensicslens_sonuc/inceleme.txt`, program sorularında `reverselens_sonuc/inceleme.txt`, zararlı yazılım sorularında `zararlilens_sonuc/zararli_raporu.txt`, kod sorularında `codinglens_sonuc/kod_raporu.txt`, Android sorularında `mobillens_sonuc/uygulama_raporu.txt` dosyasını oku.
5. Yalnızca bir flag parçası çıktıysa sorunun bütün dosyalarını aynı klasöre koy, sonra: `flaglens quick . stmctf`

Alıştırma yapmak için her aracın `examples/` klasöründe hazır örnekler ve cevapları var.

> Araçlar her flag'i bulamaz. Kutuda yazan rehber bölümünden elle devam et.
