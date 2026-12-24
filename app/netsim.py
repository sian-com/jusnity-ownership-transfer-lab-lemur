"""模擬の接続先（教材用）。

8000（ラボの中だけ）：
  ホスト名が ca-directory / ca-directory-staging なら、発行元のディレクトリの JSON を返す。
  それ以外の名前なら、台帳から接続する予定のない社内サービスの役として、架空の社内メモを返す。
9000（gate を通して 127.0.0.1 へ公開）：8000 に届いた要求の記録（ホスト名とパスだけ）を見せる。
"""
import json
import secrets
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DIRECTORY_HOSTS = ("ca-directory", "ca-directory-staging")
NOTE = "lab-internal-note-" + secrets.token_hex(6)  # 起動のたびに変わる架空の値
received = deque(maxlen=2000)


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Upstream(Handler):
    def do_GET(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].lower()
        received.append({"host": host, "path": self.path})
        if host in DIRECTORY_HOSTS:
            self.reply(200, {"kind": "certificate-directory", "newOrder": "/new-order", "newNonce": "/new-nonce"})
        else:
            self.reply(200, {"kind": "internal-status", "note": NOTE})


class Viewer(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/ready":
            self.reply(200, {"service": "jusnity-cert-ledger-lab", "component": "netsim"})
        elif url.path == "/received":
            wanted = parse_qs(url.query).get("contains", [""])[0]
            self.reply(200, {"received": [r for r in list(received) if wanted in r["path"]]})
        else:
            self.reply(404, {"detail": "not_found"})


if __name__ == "__main__":
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8000), Upstream).serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 9000), Viewer).serve_forever()
