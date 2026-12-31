# RSA: ilişkili iki mesaj

Aynı `N` ve `e` ile iki şifreli sayı verilmiş, ikinci mesaj birincinin biraz değiştirilmiş hali. `N` hiç çarpanlarına ayrılmadan çözülür (adı: Franklin-Reiter).

**Kodda şunu görürsün:**

```python
c1 = pow(m, e, N)
c2 = pow(m + d, e, N)
```

| İkinci mesaj | `a` | `b` |
|---|---|---|
| `m + d` | 1 | d |
| `m - d` | 1 | -d |
| `3*m + 7` | 3 | 7 |

## Kullanım

1. Kur (yarışmadan önce, bir kez):

```bash
pip install python-flint --break-system-packages
```

2. `coz.py` dosyasını metin düzenleyicide aç, `N`, `e`, `a`, `b`, `c1`, `c2` satırlarına sorudaki sayıları yaz.
3. Çalıştır:

```bash
python3 coz.py
```

Örnek sayılar hazırdır. Hiçbir şeyi değiştirmeden çalıştırırsan `flag{iki_mesaj_bir_kok}` yazar.

`e` küçükse hemen biter. `e` 5 basamaklıysa yarım dakika, `N` de büyükse (2048 bit) birkaç dakika sürebilir.

"Olmadı" yazarsa `c1` ile `c2`'nin yerini değiştir. Sayıların hangisinin ne olduğunu sorudaki `print(...)` satırının sırasından anlarsın.
