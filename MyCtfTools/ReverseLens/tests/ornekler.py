"""Örnekleri yeniden üretir: python3 tests/ornekler.py KLASOR
Gerekenler: gcc, gcc-multilib, mingw-w64, mono-mcs, default-jdk, upx-ucl, rustc
Bayrak her zaman STMCTF{dosya_adı}"""
import base64
import os
import random
import struct
import subprocess
import sys
import tempfile

K = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "examples")
os.makedirs(K, exist_ok=True)
T = tempfile.mkdtemp()
os.chdir(T)
C = "#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
CS = "using System;using System.Text;using System.Linq;\n"


def B(ad):
    return f"STMCTF{{{ad}}}"


def x(s, k):
    return ",".join(str(ord(c) ^ k) for c in s)


def calis(*k):
    r = subprocess.run(k, capture_output=True, text=True)
    if r.returncode:
        sys.exit(" ".join(k) + "\n" + r.stdout + r.stderr)


def c(ad, kod, son="", derleyici="gcc", *ek):
    with open(ad + ".c", "w") as f:
        f.write(C + kod)
    calis(derleyici, "-w", *(ek or ("-O1",)), ad + ".c", "-o", os.path.join(K, ad + son))


def yaz(ad, v):
    with open(os.path.join(K, ad), "wb") as f:
        f.write(v if isinstance(v, bytes) else v.encode())


W32, W64 = "i686-w64-mingw32-gcc", "x86_64-w64-mingw32-gcc"

# ---- makine kodu
a = "parola_strcmp"
c(a, 'int main(){char b[64];printf("Parola: ");scanf("%%63s",b);if(!strcmp(b,"gizlikapi")){char f[]={%s};for(int i=0;i<sizeof f;i++)putchar(f[i]^90);puts("");}else puts("Yanlis parola!");}' % x(B(a), 90))
a = "girdi_xor_kontrol"
c(a, 'unsigned char d[]={%s};int main(){char b[99],k[]="PENDIK";puts("Flag?");fgets(b,99,stdin);b[strcspn(b,"\\n")]=0;if(strlen(b)!=sizeof d){puts("Uzunluk yanlis");return 1;}for(int i=0;i<sizeof d;i++)if((b[i]^k[i%%6])!=d[i]){puts("Yanlis");return 1;}puts("Dogru!");}' % ",".join(str(ord(h) ^ ord("PENDIK"[i % 6])) for i, h in enumerate(B(a))))
a = "tek_tek_harf"
c(a, 'int main(){char b[64]={0};printf("> ");scanf("%63s",b);' + "".join(f"if(b[{i}]!={ord(h)}){{puts(\"yok\");return 0;}}" for i, h in enumerate(B(a))) + 'puts("Correct");}')
a = "cagrilmayan_fonksiyon"
c(a, '__attribute__((noinline,used)) void gizli(){char f[]={%s,0x33};for(int i=0;i<sizeof f;i++)f[i]^=0x33;puts(f);}int main(){puts("Burada bir sey yok.");}' % x(B(a), 0x33), "", "gcc", "-O1", "-s")
a = "pin_kodu"
c(a, 'int main(){int a;printf("PIN: ");scanf("%%d",&a);if(a*3+7==13870){char f[]={%s,0};for(int i=0;f[i];i++)f[i]^=0x11;puts(f);}else puts("Tekrar dene");}' % x(B(a), 0x11), "", "gcc", "-m32", "-O1")
a = "hata_ayiklayici"
c(a, '#include <sys/ptrace.h>\n#include <unistd.h>\nint main(){if(ptrace(0,0,0,0)<0){puts("debugger!");return 1;}sleep(1000);char f[]={%s,0};for(int i=0;f[i];i++)f[i]^=0x21;if(getenv("GIZLI_ORTAM"))puts(f);else puts("ortam yok");}' % x(B(a), 0x21))
a = "uc_asamali"
c(a, 'int main(){char a[32],b[32];int c;printf("1: ");scanf("%%31s",a);if(strcmp(a,"kirmizi"))return puts("yanlis"),1;printf("2: ");scanf("%%31s",b);if(strcmp(b,"mavi"))return puts("yanlis"),1;printf("3: ");scanf("%%d",&c);if(c!=20481)return puts("yanlis"),1;char f[]={%s,0};for(int i=0;f[i];i++)f[i]^=0x44;puts(f);}' % x(B(a), 0x44))
a = "toplama_sira"
c(a, 'unsigned char d[]={%s};int main(int c,char**v){if(c<2){puts("Kullanim: ./program <flag>");return 1;}int n=strlen(v[1]),t=0;if(n!=sizeof d)return puts("Hatali"),1;for(int i=0;i<n;i++)t|=(unsigned char)(v[1][i]+i*3)^d[i];puts(t?"Hatali":"Tebrikler");}' % ",".join(str((ord(h) + i * 3) & 255) for i, h in enumerate(B(a))))
a = "zaman_kapisi"
c(a, '#include <time.h>\nint main(){time_t t=time(0);if(localtime(&t)->tm_year+1900!=2099){puts("Henuz erken");return 0;}char f[]={%s,0};for(int i=0;f[i];i++)f[i]^=0x3c;puts(f);}' % x(B(a), 0x3C))
a = "ozel_base64"
A, O = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210+/"
c(a, 'char*a="%s";int main(int c,char**v){if(c!=2){puts("arguman?");return 1;}unsigned char*s=v[1];int n=strlen(s),i;char o[200]={0},*p=o;for(i=0;i<n;i+=3){int x=s[i]<<16|(i+1<n?s[i+1]<<8:0)|(i+2<n?s[i+2]:0);*p++=a[x>>18&63];*p++=a[x>>12&63];*p++=i+1<n?a[x>>6&63]:61;*p++=i+2<n?a[x&63]:61;}puts(strcmp(o,"%s")?"Olmadi":"Tebrikler");}' % (O, base64.b64encode(B(a).encode()).decode().translate(str.maketrans(A, O))))
a = "yigin_yazisi"
c(a, "int main(){volatile char f[64];" + "".join(f"f[{i}]={ord(h)};" for i, h in enumerate(B(a))) + 'puts("Bellege bak.");return f[3]==1;}')
a = "windows_parola"
c(a, 'int main(){char b[64];printf("Parola: ");scanf("%%63s",b);if(!strcmp(b,"kartal34")){char f[]={%s};for(int i=0;i<sizeof f;i++)putchar(f[i]^77);}else puts("Yanlis!");}' % x(B(a), 77), ".exe", W32, "-O2", "-s")
a = "windows_kayit_defteri"
c(a, '#include <windows.h>\nint main(){if(IsDebuggerPresent()){MessageBoxA(0,"debugger","x",0);return 1;}char f[]={%s,0};for(int i=0;f[i];i++)f[i]^=0x66;HKEY k;RegCreateKeyA(HKEY_CURRENT_USER,"Software\\\\CTF",&k);RegSetValueExA(k,"gizli",0,REG_SZ,(BYTE*)f,strlen(f));puts("bitti");}' % x(B(a), 0x66), ".exe", W64, "-O1", "-s", "-ladvapi32")
a = "upx_paketli"
c(a, 'int main(){char b[64];printf("Parola: ");scanf("%%63s",b);if(!strcmp(b,"sikistir")){char f[]={%s};for(int i=0;i<sizeof f;i++)putchar(f[i]^29);}else puts("Yanlis!");}' % x(B(a), 29), ".exe", W32, "-O2", "-s")
calis("upx", "-q", os.path.join(K, a + ".exe"))
a = "assembly_kaynak"
yaz(a + ".asm", """; Program ekrana hicbir sey yazmiyor. Flag nerede?
section .data
sifreli db %s
boy equ $-sifreli
section .bss
acik resb 64
section .text
global _start
_start:
    mov ecx, boy
    mov esi, sifreli
    mov edi, acik
.dongu:
    lodsb
    xor al, 0x42
    dec al
    stosb
    loop .dongu
    mov eax, 1
    xor ebx, ebx
    int 0x80
""" % ",".join(str((ord(h) + 1) ^ 0x42) for h in B(a)))

# ---- Python
a = "python_kontrol"
P = """def kontrol(s):
    h = %r
    return len(s) == len(h) and all(ord(c) ^ (i + 5) == h[i] for i, c in enumerate(s))


if __name__ == "__main__":
    print("Dogru!" if kontrol(input("Flag? ")) else "Yanlis!")
"""
with open("p.py", "w") as f:
    f.write(P % [ord(h) ^ (i + 5) for i, h in enumerate(B(a))])
calis(sys.executable, "-c", f"import py_compile; py_compile.compile('p.py', {os.path.join(K, a + '.pyc')!r}, 'kontrol.py', doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)")
a = "python_katmanli"
import zlib
b = ("print(''.join(chr(c - 1) for c in %r) if input('? ') == 'ejder' else 'yok')" % [ord(h) + 1 for h in B(a)]).encode()
for _ in range(6):
    b = b"import base64, zlib; exec(zlib.decompress(base64.b64decode(%r)))" % base64.b64encode(zlib.compress(b))
yaz(a + ".py", b)


# ---- .NET
def cs(ad, kod):
    with open(ad + ".cs", "w") as f:
        f.write(CS + kod)
    calis("mcs", "-optimize+", "-out:" + os.path.join(K, ad + ".exe"), ad + ".cs")


a = "csharp_parola"
cs(a, 'class P{static void Main(){Console.Write("Parola: ");if(Console.ReadLine()=="k4lem"){byte[] d={%s};string s="";foreach(byte b in d)s+=(char)(b^17);Console.WriteLine(s);}else Console.WriteLine("Yanlis");}}' % x(B(a), 17))
a = "csharp_gizli_yontem"
cs(a, 'static class G{static string v="%s";public static string Coz(){var b=Convert.FromBase64String(v);Array.Reverse(b);return Encoding.UTF8.GetString(b.Select(q=>(byte)(q-1)).ToArray());}}class P{static void Main(){Console.WriteLine("Burada bir sey yok");}}' % base64.b64encode(bytes(ord(h) + 1 for h in B(a))[::-1]).decode())

# ---- Java
a = "java_kontrol"
with open("Kontrol.java", "w") as f:
    f.write('import java.util.*;public class Kontrol{static final int[] H={%s};static boolean dene(String s){if(s.length()!=H.length)return false;for(int i=0;i<H.length;i++)if((s.charAt(i)^(i*2+1))!=H[i])return false;return true;}public static void main(String[] a){System.out.println("Flag:");System.out.println(dene(new Scanner(System.in).nextLine())?"Dogru":"Hatali");}}' % ",".join(str(ord(h) ^ (i * 2 + 1)) for i, h in enumerate(B(a))))
calis("javac", "Kontrol.java")
calis("jar", "cfe", os.path.join(K, a + ".jar"), "Kontrol", "Kontrol.class")

# ---- girdiyi blok blok şifreleyip karşılaştıran denetimler
a = "tea_blok_sifreli"
W, tk = 0xFFFFFFFF, (0xDEAD, 0xBEEF, 0xCAFE, 0xBABE)
v = b""
for i in range(0, 24, 8):
    p, r = struct.unpack("<II", B(a).encode()[i:i + 8])
    t = 0
    for _ in range(32):
        t = t + 0x9E3779B9 & W
        p = p + ((r << 4) + tk[0] ^ r + t ^ (r >> 5) + tk[1]) & W
        r = r + ((p << 4) + tk[2] ^ p + t ^ (p >> 5) + tk[3]) & W
    v += struct.pack("<II", p, r)
with open("tea.c", "w") as f:
    f.write("""#include <stdio.h>
#include <stdint.h>
#include <string.h>
static const uint32_t K[4]={0xdead,0xbeef,0xcafe,0xbabe};static const unsigned char T[]={%s};
static void enc(uint32_t*v){uint32_t a=v[0],b=v[1],s=0;for(int i=0;i<32;i++){s+=0x9E3779B9;a+=((b<<4)+K[0])^(b+s)^((b>>5)+K[1]);b+=((a<<4)+K[2])^(a+s)^((a>>5)+K[3]);}v[0]=a;v[1]=b;}
int main(){char b[64]={0};printf("Parola: ");scanf("%%63s",b);if(strlen(b)!=sizeof(T)){puts("Yanlis");return 1;}for(int i=0;i<sizeof(T);i+=8)enc((uint32_t*)(b+i));if(memcmp(b,T,sizeof(T))){puts("Yanlis");return 1;}puts("Dogru, tebrikler");}
""" % ",".join(map(str, v)))
calis("gcc", "-O2", "-s", "-w", "tea.c", "-o", os.path.join(K, a))
a = "java_xorshift"
s = B(a).ljust(24, "\0").encode()
v = []
for i in range(0, 24, 8):
    h = int.from_bytes(s[i:i + 8], "big")
    h ^= h << 13 & (1 << 64) - 1
    h ^= h >> 7
    h ^= h << 17 & (1 << 64) - 1
    v.append(h - (1 << 64) if h >> 63 else h)
with open("Kasa.java", "w") as f:
    f.write('public class Kasa{public static void main(String[] a){System.out.print("Anahtar: ");String k=new java.util.Scanner(System.in).nextLine();long[] t={%s};if(k.length()!=%d){System.out.println("Yanlis");return;}byte[] b=java.util.Arrays.copyOf(k.getBytes(),24);for(int i=0;i<3;i++){long h=0;for(int j=0;j<8;j++)h=h<<8|(b[i*8+j]&0xff);h^=h<<13;h^=h>>>7;h^=h<<17;if(h!=t[i]){System.out.println("Yanlis");return;}}System.out.println("Dogru anahtar");}}' % (",".join(f"{x}L" for x in v), len(B(a))))
calis("javac", "Kasa.java")
calis("jar", "cfe", os.path.join(K, a + ".jar"), "Kasa", "Kasa.class")
a = "cpp_parola"
with open("p.cpp", "w") as f:
    f.write('#include <iostream>\n#include <string>\nusing namespace std;int main(){string h("%s",%d),s,t;cout<<"Parola: ";getline(cin,s);for(size_t i=0;i<s.size();i++)t+=char((s[i]^0x5d)+(int)(i%%4));if(t==h)cout<<"Dogru parola"<<endl;else cout<<"Yanlis"<<endl;}' % ("".join("\\x%02x" % ((ord(c) ^ 0x5D) + i % 4) + '""' for i, c in enumerate(B(a))), len(B(a))))
calis("x86_64-w64-mingw32-g++", "-Os", "-s", "-static", "p.cpp", "-o", os.path.join(K, a + ".exe"))

# ---- Rust: çıktı ve karşılaştırma kütüphane kodunun derininde
a = "rust_parola"
with open("p.rs", "w") as f:
    f.write("""use std::io::{self, Write};
const T: [u8; %d] = [%s];
fn main() {
    print!("Parola: ");
    io::stdout().flush().unwrap();
    let mut s = String::new();
    io::stdin().read_line(&mut s).unwrap();
    let b: Vec<u8> = s.trim().bytes().enumerate().map(|(i, x)| (x ^ 0x37).wrapping_add(i as u8 * 3)).collect();
    if b == T { println!("Dogru, flag bu"); } else { println!("Yanlis parola"); }
}
""" % (len(B(a)), ",".join(str((ord(q) ^ 0x37) + i * 3 & 255) for i, q in enumerate(B(a)))))
calis("rustc", "-O", "-C", "strip=symbols", "-C", "panic=abort", "p.rs", "-o", os.path.join(K, a))

# ---- yalnızca belirli bir bilgisayarda açılan program (disk seri numarasına bakar)
a = "windows_disk_seri"
c(a, """#include <windows.h>
unsigned char d[]={%s};
int main(){DWORD s=0;GetVolumeInformationA("C:\\\\",0,0,&s,0,0,0,0);printf("Lisans kontrol ediliyor...\\n");
if(s!=0x1923CAFE){puts("Bu bilgisayar kayitli degil");return 1;}
for(int i=0;i<sizeof d;i++)putchar(d[i]^((s>>(i%%4*8))&255));puts("");return 0;}""" % ",".join(str(ord(q) ^ 0x1923CAFE >> i % 4 * 8 & 255) for i, q in enumerate(B(a))), ".exe", "x86_64-w64-mingw32-gcc", "-Os", "-s")

# ---- 32 haneli hex anahtar: tablo + toplama turları, sahte koşul, iş parçacığına özel bellek (thread local)
a = "hex_anahtar"
random.seed(33)
tab = list(range(256))
random.shuffle(tab)
kr = [[random.randrange(256) for _ in range(16)] for _ in range(6)]
st = list(b"hex_ile_yazilan!")
for t in kr:
    st = [tab[(p + q) & 255] for p, q in zip(st, t)]
hedef_hex = "STMCTF{" + b"hex_ile_yazilan!".hex() + "}"
c(a, """#include <string.h>
static const unsigned char S[256]={%s},K[6][16]={%s},H[16]={%s};
static __thread unsigned char d[9000];
int hx(int c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;}
int main(){char s[128];volatile int z;printf("Anahtar: ");if(!fgets(s,128,stdin))return 1;s[strcspn(s,"\\n")]=0;
if(strlen(s)!=40||memcmp(s,"STMCTF{",7)||s[39]!='}'){puts("Bicim hatali.");return 2;}
for(int i=0;i<16;i++){int p=hx(s[7+2*i]),q=hx(s[8+2*i]);if(p<0||q<0){puts("Bicim hatali.");return 2;}d[8000+i]=p<<4|q;}
z=d[8000];if((z*z+1)%%4==0){puts("ulasilamaz");return 9;}
for(int t=0;t<6;t++)for(int i=0;i<16;i++)d[8000+i]=S[(unsigned char)(d[8000+i]+K[t][i])];
unsigned char f=0;for(int i=0;i<16;i++)f|=d[8000+i]^H[i];
puts(f?"Incorrect.":"Access granted.");return f!=0;}""" % (",".join(map(str, tab)), ",".join("{" + ",".join(map(str, t)) + "}" for t in kr), ",".join(map(str, st))), "", "gcc", "-O1", "-s")

# ---- oyunlar: skor yetmeyince flag çıkmaz
a = "oyun_skor"
c(a, """#include <stdlib.h>
#include <time.h>
int skor=0;unsigned char d[]={%s};
int main(){srand(time(0));int t;for(int tur=0;tur<10;tur++){int s=rand()%%100000;printf("Tahmin: ");if(scanf("%%d",&t)!=1)break;if(t==s){skor++;puts("Bildin");}else puts("Bilemedin");}
printf("Skor %%d\\n",skor);if(skor>=31337){for(int i=0;i<sizeof d;i++)putchar(d[i]^((skor>>(i%%7))&0xff));puts("");}else puts("Kaybettin");}""" % ",".join(str(ord(x) ^ 31337 >> i % 7 & 255) for i, x in enumerate(B(a))), "", "gcc", "-O1")
a = "oyun_motor"
with open("oyun.cs", "w") as f:
    f.write("""using System;
public class Oyuncu{public int para;public int anahtar;int[] d={%s};
public void Update(){if(para>=1000000){if(anahtar==3)Goster();else Console.WriteLine("anahtar eksik");}}
void Goster(){string s="";for(int i=0;i<d.Length;i++)s+=(char)(d[i]^(para/1000+anahtar*i&127));Console.WriteLine(s);}}
public class P{public static void Main(){Console.WriteLine("Oyun motoru bulunamadi");}}""" % ",".join(str(ord(x) ^ 1000 + 3 * i & 127) for i, x in enumerate(B(a))))
calis("mcs", "oyun.cs", "-out:" + os.path.join(K, a + ".exe"))

# ---- betikler
a = "javascript_karisik"
yaz(a + ".js", 'var _0x1=["%s","log","join","split"];(function(){var a=_0x1[0][_0x1[3]]("");console[_0x1[1]]("merhaba");if(prompt("?")===a.reverse()[_0x1[2]](""))alert("Dogru")})();\n' % B(a)[::-1])
a = "powershell_gizli"
yaz(a + ".ps1", "powershell -nop -w hidden -enc " + base64.b64encode(("$f = '%s' + [char]%d + '%s'; Write-Host $f" % (B(a)[:9], ord(B(a)[9]), B(a)[10:])).encode("utf-16-le")).decode() + "\n")
a = "batch_parcali"
s = B(a)
yaz(a + ".bat", f"@echo off\r\nset a={s[:10]}\r\nset b=xx{s[10:]}yy\r\nset c=%a%%b:~2,{len(s) - 10}%\r\necho Burada bir sey yok\r\n")

# ---- flag'i olmayan, inceleme raporunu okumayı öğreten soru
c("soru_kayit_mutex", '#include <windows.h>\nint main(){HANDLE m=CreateMutexA(0,1,"Global\\\\KEDI_2024");HKEY k;if(IsDebuggerPresent())return 1;RegCreateKeyA(HKEY_CURRENT_USER,"Software\\\\KEDI\\\\Ayarlar",&k);RegSetValueExA(k,"Mama",0,REG_SZ,"C:\\\\Kedi\\\\mama_kabi.txt",25);char b[64];printf("Lisans anahtari: ");scanf("%63s",b);puts(strcmp(b,"MEBI-1923-CTF")?"Gecersiz anahtar":"Lisans dogru");}', ".exe", W64, "-O1", "-s", "-ladvapi32")
print("tamam:", len(os.listdir(K)))
