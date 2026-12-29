#!/usr/bin/env python3
"""api_sorusu.apk'nın bağlandığı alıştırma sunucusu. Çalıştır: python3 api_sunucu.py   (durdurmak için Ctrl+C)
Yalnızca kendi bilgisayarından erişilir. Cevabı görmemek için kodu okumadan çöz."""
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ANAHTAR, TOKEN = "kedi-mobil-2026", "misafir-7f3a91"
NOTLAR = {n: base64.b64decode(b).decode() for n, b in ((1, b"WcO2bmV0aWNpIG5vdHU6IFNUTUNURnthcGlfc29ydXN1fQ=="), (3, b"TWFtYSBhbMSxbmFjYWs="), (7, b"SG/FnyBnZWxkaW4gbWlzYWZpcg=="))}


class Sunucu(BaseHTTPRequestHandler):
    def yaz(self, kod, **d):
        b = json.dumps(d, ensure_ascii=False).encode()
        self.send_response(kod)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        g = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 10_000))
        if self.path != "/api/giris":
            return self.yaz(404, hata="böyle bir adres yok")
        if self.headers.get("X-Uygulama-Anahtari") != ANAHTAR:
            return self.yaz(403, hata="uygulama anahtarı yanlış")
        try:
            j = json.loads(g)
            k, p = j["kullanici"], j["parola"]
        except (ValueError, KeyError, TypeError):
            return self.yaz(400, hata="gövde JSON olmalı: kullanici, parola")
        if (k, p) != ("misafir", "misafir123"):
            return self.yaz(401, hata="kullanıcı adı veya parola yanlış")
        return self.yaz(200, token=TOKEN, not_no=7)

    def do_GET(self):
        n = self.path.rsplit("/", 1)[-1]
        if not self.path.startswith("/api/notlar/") or not n.isdigit():
            return self.yaz(404, hata="böyle bir adres yok")
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.yaz(401, hata="önce giriş yap, token gönder")
        if int(n) not in NOTLAR:
            return self.yaz(404, hata="not yok")
        return self.yaz(200, no=int(n), metin=NOTLAR[int(n)])

    do_PUT = do_DELETE = do_PATCH = lambda self: self.yaz(405, hata="yöntem yanlış")


if __name__ == "__main__":
    print("Sunucu hazır: http://127.0.0.1:5000  (durdurmak için Ctrl+C)")
    try:
        ThreadingHTTPServer(("127.0.0.1", 5000), Sunucu).serve_forever()
    except KeyboardInterrupt:
        pass
