# Cloud (Bulut) — CTF El Rehberi

Sana bir bulut adresi, bulut anahtarı veya buluttan alınmış bir dosya verilir. Çoğu soruda hata aynıdır: **birisi bir şeyi yanlışlıkla herkese açık bırakmıştır** veya **anahtarı bir dosyada unutmuştur**.

> Yalnızca sorunun verdiği adreslere ve anahtarlara dokun. Kendi bulut hesabını kullanma.

## Elinde ne var?

| Elindeki | Ne bu? | Git |
|---|---|---|
| `s3.amazonaws.com`, `s3://...` | Amazon dosya deposu (S3) | [1](#1-amazon-s3) |
| `blob.core.windows.net` | Azure dosya deposu | [2](#2-azure-ve-google) |
| `storage.googleapis.com`, `gs://...` | Google dosya deposu | [2](#2-azure-ve-google) |
| `AKIA...` veya `ASIA...` | Amazon anahtarı | [3](#3-amazon-anahtarı-bulduysan) |
| `terraform.tfstate`, `.tf` | Bulut kurulum dosyası | [4](#4-terraform) |
| `kubeconfig`, `kind: Secret` | Kubernetes dosyası | [5](#5-kubernetes) |
| `.tar` (içinde `manifest.json`), `docker pull ...` | Docker imajı | [6](#6-docker-imajı) |
| `eventName` geçen `.json`, `.json.gz` | Amazon kayıtları (CloudTrail) | [7](#7-cloudtrail-kayıtları) |
| `.git` klasörü | Kodun geçmişi, anahtar silinmiş olabilir | [Misc, Git](Misc.md#6-git-deposu) |
| Web sitesi | Kaynak kodunda bulut adresi ara | [8](#8-web-sitesi-verildiyse) |

### Her soruda: ilk 2 dakika

- [ ] Dosyaları bir klasöre koy: `flaglens quick . yarismaformati`
- [ ] Anahtar ve adres ara:

```bash
grep -raoE '(AKIA|ASIA)[A-Z0-9]{16}|[a-z0-9.-]+\.(s3[a-z0-9.-]*\.amazonaws\.com|blob\.core\.windows\.net)|storage\.googleapis\.com/[^" ]+' .
```

- [ ] Bulduğun adresi yukarıdaki tabloda bul.

> **⚠️ `yarismaformati` yazan yere girdiğin yarışmanın flag formatını yaz.** Örneğin `stmctf`, `bayraksende`.

### Ne görüyorsun?

| Gördüğün | Anlamı, sıradaki adım |
|---|---|
| `<ListBucketResult>` | Depo herkese açık. `<Key>` satırları dosya adlarıdır → [1](#1-amazon-s3) |
| `AccessDenied` | Depo var ama listelemeye iznin yok. Dosya adını biliyorsan doğrudan dene, anahtar ara |
| `NoSuchBucket` | Ad yanlış, yazımı kontrol et |
| `PermanentRedirect` | Bölge yanlış. Cevapta yazan bölgeyi `--region` ile ver |
| Adresin sonunda `?sv=...&sig=...` | Azure SAS bağlantısı, parola yerine geçer → [2](#2-azure-ve-google) |
| `X-Amz-Signature=` | Süreli indirme bağlantısı. Olduğu gibi aç |
| `ExpiredToken` | Anahtarın süresi dolmuş, yenisini al |
| `169.254.169.254` | Sunucunun kendi bilgi adresi → [8](#8-web-sitesi-verildiyse) |

## 1. Amazon S3

S3, internetteki bir klasördür. Klasöre **bucket** denir.

**Bucket adını bul:** `https://okul-yedek.s3.amazonaws.com/a.png` adresinde ad `okul-yedek`tir. `https://s3.amazonaws.com/okul-yedek/a.png` biçiminde de olabilir.

**En kolayı tarayıcı:** `https://okul-yedek.s3.amazonaws.com/` aç. Dosya listesi geliyorsa `<Key>` içindeki adı adresin sonuna ekle.

**Terminalden** (`--no-sign-request`: hesabım yok, misafirim):

```bash
sudo apt install -y awscli
aws s3 ls s3://okul-yedek --recursive --no-sign-request
aws s3 sync s3://okul-yedek inen --no-sign-request
grep -raiE 'yarismaformati\{|flag\{' inen
```

**Silinmiş veya eski sürüm dosyalar:**

```bash
aws s3api list-object-versions --bucket okul-yedek --no-sign-request --query 'Versions[].[Key,VersionId]' --output text
aws s3api get-object --bucket okul-yedek --key flag.txt --version-id BURAYA_SURUM eski.txt --no-sign-request
```

## 2. Azure ve Google

### Azure

Adres şöyledir: `https://HESAP.blob.core.windows.net/KLASOR/dosya.txt`

Klasör herkese açıksa listeyi tarayıcıda aç:

```text
https://HESAP.blob.core.windows.net/KLASOR?restype=container&comp=list
```

Elinde `?sv=...&sig=...` ile biten bir SAS bağlantısı varsa aynı listeyi onunla iste. `?` işaretini `&` yapıp sona ekle:

```text
https://HESAP.blob.core.windows.net/KLASOR?restype=container&comp=list&sv=...&sig=...
```

SAS içindeki `sp=` izinleri gösterir: `r` oku, `l` listele, `w` yaz. `se=` son kullanma tarihidir.

### Google

Listeyi tarayıcıda aç:

```text
https://storage.googleapis.com/storage/v1/b/DEPO_ADI/o
```

`name` satırları dosya adlarıdır. İndir: `https://storage.googleapis.com/DEPO_ADI/dosya.txt`

Sonu `firebaseio.com` olan adresin sonuna `/.json` ekleyip aç.

## 3. Amazon anahtarı bulduysan

Anahtar iki parçadır: `AKIA...` (kimlik) ve 40 karakterlik gizli kısım. `ASIA` ile başlıyorsa üçüncü parça (`session token`) da gerekir.

```bash
aws configure --profile ctf
aws sts get-caller-identity --profile ctf
```

Bölge sorarsa soruda yazanı, yoksa `us-east-1` yaz. İkinci komut anahtarın kime ait olduğunu gösterir. `ASIA` ise ayrıca:

```bash
aws configure set aws_session_token 'BURAYA' --profile ctf
```

**Sonra sırayla bak.** `AccessDenied` normaldir, sıradakine geç:

| Komut (sonuna `--profile ctf` ekle) | Ne gösterir? |
|---|---|
| `aws s3 ls` | Depolar → [1](#1-amazon-s3), `--no-sign-request` yerine `--profile ctf` yaz |
| `aws secretsmanager list-secrets` | Gizli bilgilerin adları |
| `aws secretsmanager get-secret-value --secret-id AD` | Gizli bilginin kendisi |
| `aws ssm describe-parameters` | Ayarların adları |
| `aws ssm get-parameter --name AD --with-decryption` | Ayarın değeri |
| `aws lambda list-functions` | Küçük programlar. `Environment` kısmını oku |
| `aws iam list-attached-user-policies --user-name AD` | Kullanıcının izinleri |

Boş sonuç gelirse başka bölge dene: `--region eu-central-1`, `--region eu-west-1`.

## 4. Terraform

`terraform.tfstate` düz JSON'dur ve parolalar içinde **açık** yazar:

```bash
jq -r '.resources[] | .type + "." + .name' terraform.tfstate
jq . terraform.tfstate | grep -iE 'pass|secret|key|token|flag'
```

`tags`, `user_data` ve `outputs` kısımlarını da oku. `user_data` çoğu zaman Base64'tür. `terraform.tfstate.backup` varsa eski değerler oradadır.

## 5. Kubernetes

**`kind: Secret` dosyası:** `data:` altındaki değerler şifreli değil, yalnızca Base64'tür.

```bash
echo 'ZmxhZ3trOHN9' | base64 -d
```

**`kubeconfig` verildiyse** sunucuya bağlanılır (`sudo apt install -y kubernetes-client`):

```bash
kubectl --kubeconfig kubeconfig.yaml auth can-i --list
kubectl --kubeconfig kubeconfig.yaml get namespaces
kubectl --kubeconfig kubeconfig.yaml get pods,configmaps,secrets -A
kubectl --kubeconfig kubeconfig.yaml get secret AD -n NAMESPACE -o yaml
```

İlk komut ne yapabildiğini söyler. `Forbidden` diyorsa `-A` yerine `-n NAMESPACE` yaz.

## 6. Docker imajı

İmaj üst üste katmanlardan oluşur. Sonraki katmanda **silinen dosya önceki katmanda durur**.

Dosya verilmediyse kaydet: `docker save IMAJ_ADI -o challenge.tar`

Bütün katmanları aç ve ara:

```bash
mkdir imaj && tar -xf challenge.tar -C imaj && cd imaj
find . -type f | while read f; do file -b "$f" | grep -qE 'tar archive|gzip' && { mkdir -p "acik/$(basename "$(dirname "$f")")_$(basename "$f")"; tar -xf "$f" -C "acik/$(basename "$(dirname "$f")")_$(basename "$f")"; }; done
grep -raiE 'yarismaformati\{|flag\{' acik
```

İmaj kurulurken yazılan komutlar (parola burada kalmış olabilir):

```bash
grep -rhao '"created_by":"[^"]*"' .
```

## 7. CloudTrail kayıtları

"Saldırgan ne yaptı?" sorularıdır. Kim, ne zaman, nereden, ne yaptı:

```bash
sudo apt install -y jq
find . -name '*.json*' -exec zcat -f {} + | jq -r '.Records[] | [.eventTime,.eventName,.sourceIPAddress,.userIdentity.arn,.errorCode] | @tsv' | sort > olaylar.txt
less olaylar.txt
cut -f2 olaylar.txt | sort | uniq -c | sort -rn
```

| `eventName` | Anlamı |
|---|---|
| `GetCallerIdentity` | "Ben kimim?" Çalınan anahtarla çoğu zaman ilk yapılan iş |
| `ConsoleLogin` | Siteden giriş |
| `CreateUser`, `CreateAccessKey` | Yeni kullanıcı veya anahtar açılmış |
| `AttachUserPolicy`, `PutUserPolicy` | Yetki verilmiş |
| `GetObject` | Dosya indirilmiş |
| `GetSecretValue` | Gizli bilgi okunmuş |
| `StopLogging`, `DeleteTrail` | Kayıt kapatılmış |

Çok sayıda `AccessDenied` alan IP adresi şüphelidir. Saatler UTC'dir, Türkiye 3 saat ileridedir.

## 8. Web sitesi verildiyse

1. `Ctrl+U` ile kaynak kodu aç, `amazonaws`, `blob.core`, `googleapis`, `firebase` ara. `.js` dosyalarına da bak.
2. Resimlerin adresine bak. Bir depodan geliyorsa deponun kökünü aç → [1](#1-amazon-s3)
3. Site senin yazdığın adresi açıyorsa (`?url=`) → [Web rehberi, SSRF](Web.md#12-ssrf)

Buluttaki her sunucu `http://169.254.169.254/` adresinden kendi bilgilerini okur. Soru bu adresten söz ediyorsa konu SSRF'dir.

## 9. Yarışmadan önce çalış

| Kaynak | Ne için? |
|---|---|
| [flaws.cloud](http://flaws.cloud/) | İpuçlu seviyeler, hesap gerekmez. Buradan başla |
| [flaws2.cloud](http://flaws2.cloud/) | Devamı: saldıran ve savunan taraf |
| [The Big IAM Challenge](https://bigiamchallenge.com/) | Amazon izinleri. Terminal sitenin içinde |
| [awesome-cloudsec-labs](https://github.com/dkzippa/awesome-cloudsec-labs) | Amazon, Azure ve Google için alıştırma listesi |

## Takıldım

- [ ] Kaynak kodda ve `.js` dosyalarında bulut adresi aradım.
- [ ] S3'te `--no-sign-request` ile listeledim, eski sürümlere baktım.
- [ ] Bulduğum anahtarla `get-caller-identity` çalıştırdım.
- [ ] Başka bölgeleri denedim.
- [ ] Base64 değerleri çözdüm.
- [ ] `.git` geçmişine baktım.

> PİTO EduBounty — CTF El Rehberi. Terminal komutları Kali Linux için hazırlanmıştır.
