# Linux (Sistem) — CTF El Rehberi

Sana bir sunucuya giriş bilgisi verilir. Görevin sunucunun içinde flag'i bulmak, bazen de `root` kullanıcısının okuyabildiği dosyaya ulaşmaktır.

> Yalnızca yarışmanın verdiği sunucuda dene. Başka yarışmacıların dosyalarını silme veya değiştirme.

## Ne görüyorsun?

| Durum | Git |
|---|---|
| Sunucuya bağlanacağım | [1](#1-bağlan) |
| Flag nerede bilmiyorum | [2](#2-flagi-ara) |
| Dosyayı buldum ama okuyamıyorum | [3](#3-dosyayı-okuyamıyorum) |
| "Permission denied" diyor, root olmam gerek | [4](#4-yetki-yükseltme) |
| `sudo -l` bir program gösterdi | [4.1](#41-sudo--ilk-bak) |
| `ls`, `cat` gibi komutlar yok veya yasak | [3](#3-dosyayı-okuyamıyorum) |
| Bir parola buldum | Diğer kullanıcılarda dene: `su - kullanici`. İsimler: `ls /home` |
| Garip, okunmayan metin buldum | [Crypto rehberi](Crypto.md) |
| Yarışmanın kendi programı var | [Reverse rehberi](Reverse.md) |
| Sunucuda servis, Docker veya veritabanı var | [5](#5-başka-nereye-bakmalıyım) |

### Her soruda: ilk 2 dakika

Bağlandıktan sonra ([1](#1-bağlan)) sırayla yaz:

- [ ] `ls -la`: gizli dosyalar dahil ne var?
- [ ] `id`: ben kimim, hangi gruplardayım?
- [ ] `sudo -l`: root olarak ne çalıştırabilirim?
- [ ] `cat ~/.bash_history`: benden önce ne yazılmış?
- [ ] `ls -la /home /opt /tmp`: başka kim var, ne bırakmış?

## 1. Bağlan

```bash
ssh kullanici@adres -p 2222
```

Parola yazarken ekranda bir şey görünmez, normaldir. Port verilmediyse `-p 2222` kısmını sil.

Anahtar dosyası verildiyse:

```bash
chmod 600 id_rsa
ssh -i id_rsa kullanici@adres
```

`nc adres port` verildiyse aynen yaz.

## 2. Flag'i ara

**İlk 1 dakika:** Sırayla yapıştır.

```bash
id
ls -la
ls -la ~ /home/* 2>/dev/null
cat ~/.bash_history 2>/dev/null
env | grep -iE 'yarismaformati{|flag{|pass'
```

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Her yarışmada değişir. Örneğin `stmctf{`, `bayraksende{`, `mebrobot{`. Doğru format yarışmanın kurallar sayfasında yazar. Değiştirmezsen flag dosyada olsa bile göremezsin.

`ls -la` gizli dosyaları da gösterir. Adı nokta ile başlayanlar gizlidir.

**Her yerde ara:**

```bash
find / -iname '*flag*' -type f 2>/dev/null | grep -vE '^/(proc|sys)'
grep -rIliE 'yarismaformati{|flag{' /home /opt /var /tmp /etc /srv /root 2>/dev/null
```

**Son değişen dosyalar:**

```bash
find / -type f -mmin -600 2>/dev/null | grep -vE '^/(proc|sys|run)' | head -50
```

## 3. Dosyayı okuyamıyorum

| Sorun | Çözüm |
|---|---|
| Adı `-` olan dosya | `cat ./-` |
| Adı `--not--` gibi | `cat -- --not--` |
| Adında boşluk var | `cat "dosya adi.txt"` |
| Ekrana saçma karakterler geldi | `file dosya`, sonra `strings dosya` |
| Dosya çok uzun | `grep -iE 'yarismaformati{\|flag{' dosya` |
| Tek farklı satırı bul | `sort dosya \| uniq -u` |
| İki dosyanın farkı | `diff bir.txt iki.txt` |
| Base64, Hex | `base64 -d dosya`, `xxd -r -p dosya` |
| ROT13 | `cat dosya \| tr 'A-Za-z' 'N-ZA-Mn-za-m'` |
| `cat` komutu yok veya yasak | `less`, `more`, `head`, `tail`, `tac`, `nl`, `strings` |
| `ls` komutu yok | `echo *` veya `echo .*` |
| `Permission denied` | [4. Yetki yükseltme](#4-yetki-yükseltme) |

**Dosyayı kendi bilgisayarına al** (kendi terminalinde çalıştır):

```bash
scp -P 2222 kullanici@adres:/yol/dosya .
```

## 4. Yetki yükseltme

**Önce otomatik tara.** Yasak değilse [linPEAS](https://github.com/peass-ng/PEASS-ng/releases) açıkları senin yerine bulur ve renkli gösterir. Sarı zemin üstüne kırmızı yazılara bak. Nasıl çalıştırılır: [VM_Linux rehberi](VM_Linux.md#61-önce-otomatik-tara-linpeas)

linPEAS kullanamıyorsan veya bir şey bulamadıysa aşağıdakileri sırayla yap. Bir program adı bulursan [GTFOBins](https://gtfobins.org/) sitesinde ara. Örnekli anlatım: [GTFOBins nasıl kullanılır?](VM_Linux.md#62-gtfobins-nasıl-kullanılır)

### 4.1. sudo — ilk bak

```bash
sudo -l
```

`(root) NOPASSWD: /usr/bin/find` gibi bir satır, o programı root olarak çalıştırabileceğini söyler. GTFOBins'te `find` ara, `Sudo` sekmesindeki komutun **başına `sudo` ekleyip** yapıştır:

```bash
sudo find . -exec /bin/sh \; -quit
```

Dosya okuyabilen bir program izinliyse (`cat`, `less`, `tail`, `head`) yeterlidir: `sudo cat /root/flag.txt`

### 4.2. SUID dosyalar

```bash
find / -perm -4000 -type f 2>/dev/null
```

Bunlar her zaman vardır, normaldir: `su`, `sudo`, `passwd`, `mount`, `umount`, `chsh`, `chfn`, `newgrp`, `gpasswd`, `pkexec`, `fusermount3`, `ssh-keysign`, `dbus-daemon-launch-helper`, `polkit-agent-helper-1`.

**Listede farklı bir şey varsa** (`find`, `python`, `base64`, `cp` veya yarışmanın kendi programı) onu GTFOBins'te `SUID` başlığında ara. Yarışmanın kendi programıysa `strings` ile bak → [Reverse rehberi](Reverse.md).

### 4.3. Özel izinler

```bash
getcap -r / 2>/dev/null
```

`cap_setuid` yazan programı GTFOBins'te `Capabilities` başlığında ara.

### 4.4. Zamanlanmış işler

```bash
cat /etc/crontab
ls -la /etc/cron.* /var/spool/cron 2>/dev/null
```

root'un çalıştırdığı bir betik varsa yazma iznin var mı bak: `ls -la /yol/betik.sh`. İkinci kısımda `w` görüyorsan (`-rwxrwxrwx`) içeriğini sen belirleyebilirsin; örneğin flag'i okuyabileceğin bir yere kopyalatabilirsin.

### 4.5. Ortada kalmış parolalar

```bash
grep -rniE 'pass(word|wd)?\s*[=:]' /var/www /opt /home /etc 2>/dev/null | head -30
ls -la /home/*/.ssh 2>/dev/null
find / -name '*.bak' -o -name '*.old' -o -name '*.kdbx' 2>/dev/null | head
```

Bulduğun parolayı diğer kullanıcılarda dene: `su - kullanici`

### 4.6. Gruplar

```bash
id
```

`docker`, `lxd`, `disk`, `adm`, `shadow` gruplarından birindeysen bu bir ipucudur. `adm` grubu `/var/log` içindeki logları okuyabilir. Diğerleri için grup adını Google'da `linux privilege escalation` ile arat.

## 5. Başka nereye bakmalıyım?

| Yer | Komut |
|---|---|
| Çalışan programlar | `ps aux` |
| Yalnızca içeriden açık servisler | `ss -tlnp`, sonra `curl http://127.0.0.1:PORT` |
| Web sitesi dosyaları | `ls -la /var/www/html` |
| Loglar | `ls -la /var/log` |
| Kullanıcı listesi ve açıklamaları | `cat /etc/passwd` |
| E-postalar | `ls -la /var/mail /var/spool/mail` |
| Karşılama mesajı | `cat /etc/motd /etc/issue` |
| Geçici klasörler | `ls -la /tmp /var/tmp /dev/shm` |
| Git deposu | [Misc rehberi, Git deposu](Misc.md#6-git-deposu) |
| SQLite veritabanı | [Forensics rehberi, Veritabanı](Forensics.md#6-veritabanı-ve-tarayıcı-geçmişi) |

**Docker imajı verildiyse:**

```bash
docker history --no-trunc IMAJ
docker run -it --entrypoint sh IMAJ
```

## Takıldım

- [ ] `ls -la` ile **gizli** dosyalara baktım.
- [ ] `sudo -l` çıktısını okudum.
- [ ] SUID listesinde alışılmadık bir program var mı diye baktım.
- [ ] `.bash_history` ve `env` çıktısını okudum.
- [ ] Bulduğum her parolayı her kullanıcıda denedim.
- [ ] Bilmediğim komut için `man komut` veya `komut --help` yazdım.

> PİTO EduBounty — CTF El Rehberi.
