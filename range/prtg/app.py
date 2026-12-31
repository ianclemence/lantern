from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 8803
CSRF_TOKEN = "prtg-csrf-7f3a2b1c9d"
USERS = {"prtgadmin": "prtgadmin"}


class PrtgHandler(BaseHTTPRequestHandler):
    server_version = "PRTG/23.3.84.2050"
    sys_version = ""

    def send_page(self, status, body, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/public/login.htm" or path == "/":
            body = (
                "<!DOCTYPE html><html><head><title>PRTG Network Monitor</title></head><body>"
                "<h1>PRTG Network Monitor</h1>"
                f"<form method=\"post\" action=\"/public/checklogin.htm\">"
                f"<input type=\"hidden\" name=\"csrf_token\" value=\"{CSRF_TOKEN}\">"
                "<input name=\"username\" placeholder=\"Login name\">"
                "<input name=\"password\" type=\"password\" placeholder=\"Password\">"
                "<button type=\"submit\">Login</button>"
                "</form></body></html>"
            )
            self.send_page(200, body)
        elif path == "/overview.htm":
            body = "<!DOCTYPE html><html><head><title>PRTG Overview</title></head><body><h1>Device Overview</h1><p>42 sensors, 3 down</p></body></html>"
            self.send_page(200, body)
        else:
            self.send_page(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/public/checklogin.htm":
            self.send_page(404, "<html><body>Not found</body></html>")
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        user = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        if USERS.get(user) == password and password:
            self.send_page(302, "<html><body>Redirecting</body></html>", [("Location", "/overview.htm")])
        else:
            self.send_page(401, "<html><body><p>Login failed. Invalid username or password.</p></body></html>")

    def log_message(self, fmt, *args):
        print(f"prtg 127.0.0.1 - {fmt % args}", flush=True)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), PrtgHandler)
    print(f"prtg listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
