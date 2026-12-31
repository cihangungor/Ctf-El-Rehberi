# Örneklerin cevapları

**Önce kendin dene**, sonra bak. Hepsinin formatı `stmctf`.

| Komut | Cevap | Ne var? |
|---|---|---|
| `codinglens quick examples/01_python_hatali stmctf` | `STMCTF{h_py_yazim}` | Yazım hataları düzeltilir, yürütülür |
| `codinglens quick examples/02_python_mantik_hatasi stmctf` | `STMCTF{s_iki_hata}` | `/` yerine `%` olacak, bir değişkenin adı da yanlış |
| `codinglens quick examples/03_c_derlenmiyor stmctf` | `STMCTF{j_c_eksik_ust}` | `<stdoi.h>` yanlış yazılmış, `;` eksik |
| `codinglens quick examples/04_cpp_derlenmiyor stmctf` | `STMCTF{k_cpp_hata}` | `cout <` ve `retrun` yanlış |
| `codinglens quick examples/05_csharp_derlenmiyor stmctf` | `STMCTF{u_cs_tip}` | `;` ve `Console` hataları |
| `codinglens quick examples/06_python_sonsuz_dongu stmctf` | `STMCTF{i_infinite}` | `i += 1` unutulmuş |
| `codinglens quick examples/07_python_sifreleme stmctf` | `STMCTF{p_xtea}` | `output.txt` içindeki şifreli sonuçtan geriye gidilir (XTEA) |
| `codinglens quick examples/08_python_gizli_modul stmctf` | `STMCTF{py_secret_modul}` | `from secret import FLAG`: modül verilmemiş, flag yine de bulunur |
| `codinglens quick examples/09_python_rastgele_anahtar stmctf` | `STMCTF{py_urandom}` | Anahtar `os.urandom` ile üretilmiş ve bilinmiyor |
| `codinglens quick examples/10_c_sifreleme stmctf` | `STMCTF{c_tea}` | TEA ile şifrelenmiş |
| `codinglens quick examples/11_java_sifreleme stmctf` | `STMCTF{j_blok}` | S-kutusu, döndürme, çarpma |
| `codinglens quick examples/12_csharp_sifreleme stmctf` | `STMCTF{k_karisik}` | FNV benzeri zincirleme sayı |
| `codinglens quick examples/13_java_parola stmctf` | `STMCTF{q_java_vault}` | Şifreli çıktı yok, program parola soruyor |
| `codinglens quick examples/14_assembly stmctf` | `STMCTF{w_nasm}` | NASM kodu derlenip yürütülür |
| `codinglens quick examples/15_buyuk_sayi stmctf` | `STMCTF{py_int_frombytes}` | Flag tek bir büyük sayıya çevrilmiş |
| `codinglens quick examples/16_assembly_fonksiyon/test.S 'asm1(0x2e0)' stmctf` | `0x2ce` | Flag yok. Soru: `asm1(0x2e0)` ne döndürür? |
| `codinglens quick examples/17_hece_sifresi stmctf` | `stmctf{harfler_heceye_donustu_42}` | Her harf bir heceye dönüşüyor, `sifreli.txt` hecelere bölünür |
| `codinglens quick examples/18_carpilmis_flag stmctf` | `STMCTF{iki_parca_carpildi_1}` | Flag ikiye bölünüp iki sayı çarpılmış, `cikti.txt` çarpanlarına ayrılır |
| `codinglens quick examples/19_rsa_ek_bilgi stmctf` | `STMCTF{denklemden_asallar_bulundu}` | Kodun yazdırdığı ek değerlerden (`x*x + y*y`, `r*N + 3*k`) asal sayılar ve anahtar bulunur |
