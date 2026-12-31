# Blockchain — CTF El Rehberi

Sana bir akıllı kontrat (blockchain üzerinde çalışan küçük program) verilir. Görevin onu istenen duruma getirmek ya da içinde saklanan bilgiyi okumaktır.

> **Kendi cüzdanını asla kullanma.** Yalnızca yarışmanın verdiği anahtarı ve adresi kullan. Gerçek para gönderme; yarışmalar sahte para verir.

**Tek cümlede bilmen gereken:** Blockchain'de **hiçbir şey gizli değildir**. Kodda `private` yazan bilgiyi de okuyabilirsin.

## Elinde ne var?

| Elindeki | Git |
|---|---|
| RPC adresi, özel anahtar ve kontrat adresi | [1](#1-hazırlık) → [2](#2-kontrata-bak) → [3](#3-koda-bak-ne-görüyorsun) |
| `nc adres port` | Bağlan, menüden `launch instance` (genelde `1`) seç; bilgileri verir. Sonra yukarıdaki sıra |
| Yalnızca `.sol` dosyası | [3](#3-koda-bak-ne-görüyorsun) |
| `0x...` ile başlayan adres veya işlem | [5](#5-adres-veya-işlem-verildiyse) |
| 12 veya 24 kelime | [5](#5-adres-veya-işlem-verildiyse) |

### Her soruda: ilk 2 dakika

- [ ] `.sol` dosyasında **`isSolved()`** fonksiyonunu bul: senden ne istediği orada yazar.
- [ ] Kodda `private` kelimesini ara: "gizli" bilgi aslında okunabilir → [2](#2-kontrata-bak)
- [ ] Yarışmanın verdiği RPC adresi, anahtar ve kontrat adresini bir yere not et → [1](#1-hazırlık)

### Ne görüyorsun?

| Gördüğün | Git |
|---|---|
| `password`, `secret`, `key` adlı değişken | [2](#2-kontrata-bak) |
| `owner` var, onun yerine geçmen isteniyor | [3](#3-koda-bak-ne-görüyorsun), `setOwner` satırı |
| Kontrattaki bütün parayı alman isteniyor | [3](#3-koda-bak-ne-görüyorsun), son beş satır |
| `revert` hatası | Bir koşul tutmadı, koddaki `require` satırını oku → [4](#4-fonksiyon-çağır-değiştiren-işlem) |
| "connection refused", cevap yok | Süresi dolmuş: yeni `instance` aç, adresleri yenile → [1](#1-hazırlık) |
| `isSolved` sonucu `true` | Flag'i al → [4](#4-fonksiyon-çağır-değiştiren-işlem) sonu |

## 1. Hazırlık

**Kurulum (yarışmadan önce):**

```bash
curl -L https://foundry.paradigm.xyz | bash
```

Terminali kapatıp aç, sonra:

```bash
foundryup
```

**Yarışmanın verdiği bilgileri not al:**

| Bilgi | Nasıl görünür? | Rehberdeki adı |
|---|---|---|
| RPC adresi | `http://adres:port/...` | |
| Özel anahtar (private key) | `0x` ve 64 karakter | `ANAHTAR` |
| Kontrat adresi (target) | `0x` ve 40 karakter | `KONTRAT` |
| Setup adresi | `0x` ve 40 karakter | `SETUP` |

RPC adresini bir kez yaz, sonraki komutlarda gerekmez:

```bash
export ETH_RPC_URL=http://adres:port
```

Bağlantıyı dene. Bir sayı geliyorsa tamamdır:

```bash
cast block-number
```

## 2. Kontrata bak

**Kontratın içindeki gizli bilgileri oku.** Bilgiler 0, 1, 2 diye numaralı gözlerde durur:

```bash
for i in 0 1 2 3 4 5 6 7 8 9; do echo "$i: $(cast storage KONTRAT $i)"; done
```

Çıkan `0x...` değerlerini yazıya çevir: CyberChef → `From Hex`. Terminalden:

```bash
cast to-ascii 0x656c6d6132303236
```

**Göz `0x000...006d` gibi küçük bir sayıysa** orada uzun bir yazı olabilir (flag'ler genelde uzundur). `0` yerine o gözün numarasını yaz:

```bash
bas=$(cast keccak $(cast to-uint256 0))
for i in 0 1 2 3; do cast storage KONTRAT $(python3 -c "print(hex($bas+$i))"); done | sed 's/0x//' | tr -d '\n' | xxd -r -p | strings
```

**Hazır fonksiyonları çağır** (kodda gördüğün adları yaz):

```bash
cast call KONTRAT "flag()(string)"
cast call KONTRAT "password()(string)"
cast call KONTRAT "owner()(address)"
cast balance KONTRAT --ether
```

`cast call` yalnızca okur, bir şeyi değiştirmez. Çekinmeden dene.

**Setup kontratı verildiyse** hedefin adresini ve çözülüp çözülmediğini sor:

```bash
cast call SETUP "TARGET()(address)"
cast call SETUP "isSolved()(bool)"
```

`isSolved()` sonucu `true` olunca soru çözülmüştür.

## 3. Koda bak: Ne görüyorsun?

`.sol` dosyasını bir metin düzenleyiciyle aç. Önce **`isSolved()`** fonksiyonunu bul: senden ne istediğini orada yazar.

| Kodda gördüğün | Yap |
|---|---|
| `string private password`, `bytes32 private key` | Gizli değildir → [2](#2-kontrata-bak) ile oku |
| `constructor("...")` içinde yazı | Parola orada olabilir |
| `function setOwner(...) public` | Başında kontrol yoksa herkes çağırabilir: kendi adresini yaz → [4](#4-fonksiyon-çağır-değiştiren-işlem) |
| `require(msg.value == 1 ether)` | Fonksiyonu para göndererek çağır → [4](#4-fonksiyon-çağır-değiştiren-işlem) |
| `require(sifre == 1234)` | Doğru değeri kod zaten yazıyor |
| `pragma solidity ^0.7` veya daha eski ve `-`, `+` işlemi | Sayı taşması: sahip olduğundan **fazlasını** gönder (`transfer` ile 21 tane) |
| `block.timestamp`, `blockhash` ile rastgele sayı | Tahmin edilebilir. Google: `ethernaut coin flip` |
| `tx.origin` | Google: `ethernaut telephone` |
| Önce para gönderip **sonra** bakiyeyi azaltıyor | Reentrancy. Google: `ethernaut reentrancy` |
| `delegatecall` | Google: `ethernaut delegation` |
| `selfdestruct` veya bakiyenin değişmesi isteniyor | Google: `ethernaut force` |

Son beş satır daha zordur ve çoğunda ikinci bir kontrat yazman gerekir. [Ethernaut](https://ethernaut.openzeppelin.com/) aynı soruların alıştırma sitesidir; yarışmadan önce ilk 5 bölümünü çöz.

## 4. Fonksiyon çağır (değiştiren işlem)

Bir şeyi değiştirmek için `cast send` kullanılır ve anahtar gerekir.

Önce kendi adresini öğren:

```bash
cast wallet address --private-key ANAHTAR
```

**Örnekler:**

```bash
# Değer istemeyen fonksiyon
cast send KONTRAT "solve()" --private-key ANAHTAR

# Yazı isteyen fonksiyon
cast send KONTRAT "unlock(string)" "elma2026" --private-key ANAHTAR

# Sayı isteyen fonksiyon
cast send KONTRAT "guess(uint256)" 1234 --private-key ANAHTAR

# Adres isteyen fonksiyon (kendi adresini yaz)
cast send KONTRAT "setOwner(address)" 0xADRESIN --private-key ANAHTAR

# Para göndererek çağırma
cast send KONTRAT "buy()" --value 1ether --private-key ANAHTAR
```

- Parantez içine **yalnızca tür** yazılır: `(string)`, `(uint256)`, `(address)`. Kodda `uint` yazıyorsa `uint256` yaz.
- Çıktıda `status 1 (success)` görürsen oldu. `revert` yazıyorsa bir koşul tutmadı, koddaki `require` satırlarına bak.

Sonra kontrol et: `cast call SETUP "isSolved()(bool)"`

**Flag nerede?** `true` olduysa `nc adres port` ile tekrar bağlan, `get flag` (genelde `3`) seç. Web sayfası varsa oradaki düğmeye bas.

**Terminal yerine tarayıcı istersen:** [Remix](https://remix.ethereum.org/) sitesinde kodu yapıştırıp fonksiyonları düğmelerle çağırabilirsin.

## 5. Adres veya işlem verildiyse

| Elindeki | Yap |
|---|---|
| Ethereum adresi veya işlemi (`0x...`) | [Etherscan](https://etherscan.io/)'de ara. Bulunamazsa test ağında: [Sepolia Etherscan](https://sepolia.etherscan.io/) |
| Bitcoin adresi (`1...`, `3...`, `bc1...`) | [Blockchain Explorer](https://www.blockchain.com/explorer) |
| Hangi ağ olduğu belli değil | [Blockchair](https://blockchair.com/) |

Etherscan'de bakılacak yerler:

1. **Input Data:** `Click to show more` → `View Input As` → `UTF-8`. Mesaj veya flag burada yazabilir.
2. **Contract** sekmesi: Kaynak kod açıksa oku.
3. **Read Contract:** Fonksiyonları tarayıcıdan çağır.
4. **Internal Transactions** ve **Token Transfers:** Paranın gittiği adresleri takip et.

**12 veya 24 İngilizce kelime** bir cüzdanın kurtarma sözüdür. Adresini bulmak için:

```bash
cast wallet address --mnemonic "kelime1 kelime2 kelime3 ..."
```

## 6. Kaynak kod yoksa

```bash
cast code KONTRAT > kod.txt
```

`kod.txt` içeriğini [Dedaub Decompiler](https://app.dedaub.com/decompile) sitesine yapıştır, okunabilir koda çevirir. İnternet yoksa kodun içindeki yazılara bak:

```bash
cast code KONTRAT | sed 's/^0x//' | xxd -r -p | strings
```

## Takıldım

- [ ] `isSolved()` fonksiyonunun **tam olarak** ne istediğini okudum.
- [ ] 0-9 arası bütün gözleri okuyup CyberChef ile çözdüm.
- [ ] Herkesin çağırabildiği (`public`, `external`) bütün fonksiyonlara baktım.
- [ ] `revert` hatasında hangi `require` satırına takıldığımı buldum.
- [ ] Fonksiyonun adını Google'da `ethernaut` veya `ctf writeup` ile arattım.
- [ ] Sunucu cevap vermiyorsa yeni bir `instance` açtım. **Adresler değişir**, yenilerini yazdım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
