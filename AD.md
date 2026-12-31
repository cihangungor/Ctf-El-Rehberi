# Active Directory (AD) — CTF El Rehberi

Active Directory, okul veya şirketteki bütün Windows bilgisayarları ve kullanıcıları tek yerden yöneten sistemdir. Soruda ya bu ağdan alınmış **dosyalar** (log, ağ kaydı, kullanıcı listesi) ya da bağlanacağın bir **sunucu** verilir. Bu rehber en çok dosyalı soruları anlatır.

> Yalnızca yarışmanın verdiği makinelere bağlan. Tek bir Windows makinesi verildiyse → [VM_Windows](VM_Windows.md)

## Elinde ne var?

| Elindeki | Ne bu? | Git |
|---|---|---|
| `.evtx` | Sunucunun olay kaydı | [2](#2-olay-kaydı-evtx) |
| `.pcap`, `.pcapng` | Ağ kaydı | [3](#3-ağ-kaydı) |
| `users.json`, `computers.json` veya bunların ZIP'i | BloodHound çıktısı: kim nereye yetkili | [4](#4-bloodhound-dosyası) |
| `.ldif` veya `dn: CN=...` satırları | Kullanıcı listesi | [5](#5-kullanıcı-listesi) |
| `.ps1`, `.bat`, `.xml` | Yönetici betiği, ayar dosyası | [5](#5-kullanıcı-listesi) |
| `.ad1`, `.E01`, `.raw` | Sunucunun disk veya bellek kopyası | [Forensics rehberi](Forensics.md) |
| IP adresi veya VPN dosyası | Canlı sunucu | [6](#6-canlı-sunucu-verildiyse) |

### Her soruda: ilk 2 dakika

- [ ] Bütün dosyaları bir klasöre koy, FlagLens'e ver: `flaglens quick . yarismaformati`
- [ ] `.evtx` varsa ForensicsLens'e, `.pcap` varsa NetworkLens'e ver.
- [ ] Soruyu tekrar oku: flag mi istiyor, yoksa bilgi mi? (kullanıcı adı, saat, bilgisayar adı)

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `stmctf`, `bayraksende`.

### Ne görüyorsun?

| Gördüğün | Yap |
|---|---|
| `88`, `389`, `445` kapıları birlikte açık | Bu makine etki alanı sunucusudur (DC) → [6](#6-canlı-sunucu-verildiyse) |
| Kullanıcının `description` veya `info` alanında tuhaf yazı | Parola veya flag olabilir. Base64 ise çöz → [5](#5-kullanıcı-listesi) |
| Aynı saniyelerde çok sayıda `4771` veya `4625` | Parola denemesi → [2](#2-olay-kaydı-evtx) |
| Uzun bir metin, sonunda `=` | Base64. FlagLens'e ver |
| Parola özeti (hash) | [Crypto rehberi, Hash](Crypto.md#5-hash-md5-sha-1-sha-256) |
| Anlamadığın kısaltma | [1](#1-kelimeler) |

## 1. Kelimeler

| Kelime | Basitçe |
|---|---|
| Domain (etki alanı) | Ağın adı: `okul.local` |
| DC (Domain Controller) | Bütün kullanıcıların ve parolaların kayıtlı olduğu ana sunucu |
| `OKUL\ali`, `ali@okul.local` | Aynı kullanıcının iki yazılışı |
| Domain Admins | Bütün bilgisayarları yönetebilen grup |
| OU | Kullanıcıların konduğu klasör |
| GPO | Bütün bilgisayarlara dağıtılan ayar |
| LDAP (389) | Kullanıcı listesinin sorulduğu servis |
| Kerberos (88) | Giriş servisi. Parola yerine **bilet** kullanır |
| TGT | Girişte alınan ana bilet |
| TGS | Bir servise girmek için alınan bilet |
| SMB (445) | Dosya paylaşımı |
| `SYSVOL` | Her kullanıcının okuyabildiği ortak klasör, betikler burada durur |
| SID | Kullanıcının numarası. Sonu `-500` ise `Administrator` |
| Adı `$` ile biten hesap | Kullanıcı değil, bilgisayar: `DC01$` |

## 2. Olay kaydı (EVTX)

```bash
forensicslens quick Security.evtx yarismaformati
less forensicslens_sonuc/inceleme.txt
```

Windows'ta dosyaya çift tıklarsan Olay Görüntüleyicisi açılır, sağdan `Filter Current Log` ile numaraya göre süz.

| Numara | Anlamı | Nereye bak? |
|---|---|---|
| 4624 | Giriş yapıldı | Kullanıcı, IP. Tür 3: ağdan, tür 10: uzak masaüstü |
| 4625 | Giriş başarısız | Kullanıcı, IP |
| 4768 | Ana bilet (TGT) istendi | Kullanıcı, IP |
| 4769 | Servis bileti istendi | İsteyen kullanıcı, `Service Name` |
| 4771 | Kerberos girişinde parola yanlış | Kullanıcı, IP |
| 4776 | Eski yöntemle (NTLM) giriş | Kullanıcı, bilgisayar adı |
| 4720 | Yeni kullanıcı açıldı | Açan ve açılan kullanıcı |
| 4724 | Parola sıfırlandı | Kim, kimin parolasını? |
| 4728, 4732, 4756 | Kullanıcı bir gruba eklendi | Grup adı: `Domain Admins` mi? |
| 4740 | Hesap kilitlendi | Hangi bilgisayardan? |
| 5136 | AD içinde bir bilgi değiştirildi | Eski ve yeni değer. Flag burada olabilir |
| 1102 | Kayıtlar silindi | Kim sildi? |

**Soru saldırıyı soruyorsa:**

| Kayıtta gördüğün | Adı |
|---|---|
| Tek IP, **çok kullanıcı**, her biri 1-2 yanlış giriş | Password spraying |
| Tek IP, **tek kullanıcı**, yüzlerce yanlış giriş | Brute force |
| Bir kullanıcı kısa sürede çok sayıda farklı servise bilet istemiş (4769), şifreleme `0x17` | Kerberoasting |
| 4768, `Pre-Authentication Type: 0` | AS-REP roasting |

Çok yanlış girişin hemen ardından gelen **4624**, saldırganın girdiği hesabı gösterir.

Devamı: [Forensics rehberi, EVTX](Forensics.md#5-windows-olay-kaydı-evtx)

## 3. Ağ kaydı

```bash
networklens quick challenge.pcap yarismaformati
less networklens_sonuc/ag_analizi.txt
```

Wireshark ile elle bakmak için filtreye yaz:

| Filtre | Ne gösterir? |
|---|---|
| `kerberos` | Girişler. `CNameString`: kullanıcı, `realm`: domain |
| `ldap` | Kullanıcı sorguları. `simple` yazan girişte parola açık okunur |
| `smb2` | Dosya paylaşımı. Dosyaları al: `File > Export Objects > SMB` |
| `ntlmssp` | Eski yöntemle giriş: kullanıcı, domain ve bilgisayar adı |
| `dns` | Bilgisayar adları |

Devamı: [Network rehberi](Network.md)

## 4. BloodHound dosyası

BloodHound, "kim, neyin üzerinde yetkili?" sorusunu harita olarak gösterir.

**Önce yazılara bak.** Flag veya parola bir açıklamada olabilir:

```bash
sudo apt install -y jq
unzip challenge.zip -d bh
jq -r '.data[].Properties | select(.description) | [.name, .description] | @tsv' bh/*users.json
```

**Haritayı görmek için** dosyayı BloodHound'a yükle ([kurulum](https://www.kali.org/tools/bloodhound/)). Sonra:

1. Sorudaki kullanıcıyı ara.
2. `Pathfinding` ile başlangıca kullanıcıyı, hedefe `Domain Admins` yaz.
3. Oklar sırayla yolu gösterir. Oka tıklayınca ne anlama geldiği yazar.

| Ok | Anlamı |
|---|---|
| `MemberOf` | Bu grubun üyesi |
| `AdminTo` | O bilgisayarda yönetici |
| `HasSession` | O bilgisayarda bu kullanıcının oturumu açık |
| `GenericAll` | Üzerinde tam yetkisi var |
| `ForceChangePassword` | Parolasını sıfırlayabilir |

Soru "hangi kullanıcı üzerinden Domain Admin olunur?" diyorsa cevap yoldaki isimlerdir.

## 5. Kullanıcı listesi

```bash
grep -iE '^(sAMAccountName|description|info|comment)' challenge.ldif
grep -rniE 'pass|parola|sifre|secret|flag' .
```

- `description::` gibi **iki tane** `:` varsa değer Base64'tür. Çöz: `echo 'BURAYA' | base64 -d`
- Betiklerde `net use`, `-Password`, `ConvertTo-SecureString` geçen satırlara bak.
- `userAccountControl` bir sayıdır. Anlamı: [Microsoft tablosu](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties)

## 6. Canlı sunucu verildiyse

1. **Kapılara bak:** `nmap -Pn -sC -sV 10.0.2.10`. Çıktıda domain adı da yazar.
2. **Adı kaydet.** Kerberos IP ile değil isimle çalışır (kendi gördüğün adları yaz):

```bash
echo "10.0.2.10 dc01.okul.local okul.local" | sudo tee -a /etc/hosts
```

3. **Önce kolay yerler:** web sitesi, FTP, herkese açık paylaşımlar → [VM_Windows](VM_Windows.md#2-açık-kapılara-bak)
4. **Soruda verilen hesapla** paylaşımları ve kullanıcı açıklamalarını oku.
5. **Bulduğun her ismi, parolayı ve nereden çıktığını** bir dosyaya yaz. Bu sorular zincirdir, bir adımda bulduğun sonraki adımda gerekir.

> **⚠️ Peş peşe yanlış parola deneme.** Hesap kilitlenir, soruyu çözemezsin.

`KRB_AP_ERR_SKEW` hatası saatlerin farklı olduğunu söyler. Düzelt: `sudo ntpdate 10.0.2.10`

Araçların komutları kendi sayfalarında güncel durur:

| Kaynak | Ne için? |
|---|---|
| [NetExec belgeleri](https://www.netexec.wiki/) | Paylaşım, kullanıcı, giriş denetimi |
| [Impacket](https://github.com/fortra/impacket) | Windows ağ protokolleri, `examples` klasörü |
| [BloodHound belgeleri](https://bloodhound.specterops.io/) | Yetki haritası, okların anlamı |

## 7. Yarışmadan önce çalış

| Kaynak | Ne için? |
|---|---|
| [TryHackMe: Active Directory Basics](https://tryhackme.com/room/winadbasics) | İlk adım, temel kavramlar |
| [GOAD](https://github.com/Orange-Cyberdefense/GOAD) | Kendi bilgisayarında kurulan alıştırma ağı. Güçlü bilgisayar ister |
| [Microsoft: 4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) | Olay alanlarının anlamı |

## Takıldım

- [ ] Kullanıcıların `description` ve `info` alanlarını okudum.
- [ ] Betik ve ayar dosyalarında parola aradım.
- [ ] Base64 görünen her şeyi çözdüm.
- [ ] Olay kaydında başarısız girişlerden sonraki ilk 4624'e baktım.
- [ ] Saat dilimine dikkat ettim. Kayıt UTC olabilir, Türkiye 3 saat ileridedir.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
