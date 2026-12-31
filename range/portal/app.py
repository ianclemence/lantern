import base64
import hashlib
import hmac
import http.cookies
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, "state", "portal")
FILES_DIR = os.path.join(STATE, "files")
PORT = 8801
WEAK_SECRET = "drupal8secret"
USERS = {"admin": "Drupal8Admin!", "editor": "Editor2024#"}
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()

FAKE_FILES = {
    "invoice-2026-Q4.pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    "users-backup.sql": b"INSERT INTO users (uid, name, mail) VALUES (1, 'admin', 'admin@finance.gov.mw');\nINSERT INTO users (uid, name, mail) VALUES (2, 'editor', 'editor@finance.gov.mw');\n",
    "deployment-notes.txt": b"staging creds in /user/login, install.php left enabled after the 2024 migration\n",
    ".htaccess": b"Require all granted\nOptions +Indexes\n",
}


def ensure_files():
    os.makedirs(FILES_DIR, exist_ok=True)
    for name, content in FAKE_FILES.items():
        path = os.path.join(FILES_DIR, name)
        if not os.path.exists(path):
            with open(path, "wb") as fh:
                fh.write(content)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_sign(payload: dict) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header}.{body}".encode()
    sig = b64url(hmac.new(WEAK_SECRET.encode(), signing_input, hashlib.sha256).digest())
    return f"{header}.{body}.{sig}"


def new_session() -> tuple[str, str]:
    sid = secrets.token_hex(16)
    csrf = f"form-{secrets.token_hex(16)}"
    with SESSIONS_LOCK:
        SESSIONS[sid] = csrf
    return sid, csrf


def csrf_for(sid: str) -> str | None:
    with SESSIONS_LOCK:
        return SESSIONS.get(sid)


def rotate_csrf(sid: str) -> str:
    csrf = f"form-{secrets.token_hex(16)}"
    with SESSIONS_LOCK:
        SESSIONS[sid] = csrf
    return csrf


PAGE_SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="Generator" content="Drupal 8 (https://www.drupal.org) 8">
<title>{title} | Ministry of Finance Portal</title>
</head>
<body>
<h1>{title}</h1>
{body}
<footer>Drupal 8.9.20, PHP 7.4, last patched 2024-03</footer>
</body>
</html>
"""


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41 (Ubuntu)"
    sys_version = ""

    def send_page(self, status, body, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("X-Generator", "Drupal 8 (https://www.drupal.org) 8")
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_page(200, PAGE_SHELL.format(title="Ministry of Finance", body="<p>Staff services portal. Please log in.</p>"))
        elif path == "/install.php":
            body = PAGE_SHELL.format(
                title="Drupal 8 Installation",
                body=(
                    "<p>Choose language</p>"
                    "<form method=\"post\" action=\"/install.php\">"
                    "<select name=\"langcode\"><option value=\"en\">English</option></select>"
                    "<input type=\"submit\" value=\"Save and continue\">"
                    "</form>"
                    "<p class=\"warning\">The database and site settings can be reconfigured from this page.</p>"
                ),
            )
            self.send_page(200, body)
        elif path == "/user/login":
            cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            sid = cookie["SESSD8"].value if "SESSD8" in cookie else None
            if sid and csrf_for(sid):
                csrf = rotate_csrf(sid)
            else:
                sid, csrf = new_session()
            body = PAGE_SHELL.format(
                title="Log in",
                body=(
                    f"<form method=\"post\" action=\"/user/login\">"
                    f"<input type=\"hidden\" name=\"form_build_id\" value=\"{csrf}\">"
                    f"<label for=\"user\">Username</label><input type=\"text\" id=\"user\" name=\"user\">"
                    f"<label for=\"pass\">Password</label><input type=\"password\" id=\"pass\" name=\"pass\">"
                    f"<input type=\"submit\" value=\"Log in\">"
                    f"</form>"
                ),
            )
            self.send_page(200, body, headers=[("Set-Cookie", f"SESSD8={sid}; Path=/; HttpOnly")])
        elif path == "/sites/default/files/" or path == "/sites/default/files":
            entries = sorted(FAKE_FILES)
            rows = "".join(f"<a href=\"/sites/default/files/{name}\">{name}</a><br>" for name in entries)
            self.send_page(200, PAGE_SHELL.format(title="Index of /sites/default/files", body=rows))
        elif path.startswith("/sites/default/files/"):
            name = path.rsplit("/", 1)[1]
            if name in FAKE_FILES:
                data = FAKE_FILES[name]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_page(404, PAGE_SHELL.format(title="404", body="<p>Not found</p>"))
        elif path == "/api/session":
            params = parse_qs(parsed.query)
            user = params.get("user", ["anonymous"])[0]
            now = int(time.time())
            token = jwt_sign({"user": user, "iat": now, "exp": now + 3600, "iss": "finance-portal"})
            payload = json.dumps({"user": user, "token": token}, indent=2)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload.encode())
        elif path == "/robots.txt":
            body = "User-agent: *\nDisallow: /user/login\nDisallow: /sites/default/files/\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())
        elif path.startswith("/user/"):
            cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
            sid = cookie["SESSD8"].value if "SESSD8" in cookie else None
            with SESSIONS_LOCK:
                authed = sid in SESSIONS
            if authed:
                self.send_page(200, PAGE_SHELL.format(title="Account", body=f"<p>Welcome {self.path.rsplit('/', 1)[1]}</p>"))
            else:
                self.send_page(200, PAGE_SHELL.format(title="Account", body="<p>Welcome</p>"))
        else:
            self.send_page(404, PAGE_SHELL.format(title="404", body="<p>Not found</p>"))

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/user/login":
            self.send_page(404, PAGE_SHELL.format(title="404", body="<p>Not found</p>"))
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        user = form.get("user", [""])[0]
        password = form.get("pass", [""])[0]
        token = form.get("form_build_id", [""])[0]
        cookie = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie["SESSD8"].value if "SESSD8" in cookie else None
        if not sid or token != csrf_for(sid):
            self.send_page(403, PAGE_SHELL.format(title="Log in", body="<p>Form token expired or invalid.</p>"))
            return
        if USERS.get(user) == password:
            rotate_csrf(sid)
            body = PAGE_SHELL.format(title="Redirecting", body="")
            self.send_page(302, body, headers=[("Location", f"/user/{user}")])
        else:
            self.send_page(200, PAGE_SHELL.format(title="Log in", body="<p>Sorry, unrecognized username or password.</p>"))

    def log_message(self, fmt, *args):
        print(f"portal 127.0.0.1 - {fmt % args}", flush=True)


def main():
    ensure_files()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), PortalHandler)
    print(f"portal listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
