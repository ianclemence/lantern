import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TLS_DIR = os.path.join(ROOT, "state", "tls")
CERT_PATH = os.path.join(TLS_DIR, "range-cert.pem")
KEY_PATH = os.path.join(TLS_DIR, "range-key.pem")
PORT = 8806


def ensure_cert():
    os.makedirs(TLS_DIR, exist_ok=True)
    if os.path.exists(CERT_PATH) and os.path.exists(KEY_PATH):
        return
    subprocess.run(
        ["openssl", "genrsa", "-out", KEY_PATH, "1024"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-x509", "-key", KEY_PATH,
            "-out", CERT_PATH, "-days", "30",
            "-subj", "/C=MW/O=Range/CN=range.local",
        ],
        check=True,
        capture_output=True,
    )


class TlsServer(ThreadingHTTPServer):
    def __init__(self, handler, context):
        self._context = context
        super().__init__(("127.0.0.1", PORT), handler)

    def finish_request(self, request, client_address):
        request = self._context.wrap_socket(request, server_side=True)
        super().finish_request(request, client_address)


class TlsHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14"
    sys_version = ""

    def do_GET(self):
        body = (
            "<!DOCTYPE html><html><head><title>Legacy TLS Service</title></head>"
            "<body><h1>Legacy TLS Service</h1>"
            "<p>This endpoint still speaks TLS 1.0 with an RSA-1024 certificate.</p>"
            "</body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Classical", "RSA-1024,TLS1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"tlsd 127.0.0.1 - {fmt % args}", flush=True)


def main():
    ensure_cert()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.maximum_version = ssl.TLSVersion.TLSv1_1
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.load_cert_chain(CERT_PATH, KEY_PATH)
    server = TlsServer(TlsHandler, context)
    print(f"tlsd listening on 127.0.0.1:{PORT} (RSA-1024, TLS 1.0-1.1)", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
