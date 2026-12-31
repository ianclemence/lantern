import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPOOL_DIR = os.path.join(ROOT, "state", "mail")
SMTP_PORT = 8804
HTTP_PORT = 8805
KNOWN_USERS = {"admin@range.local", "editor@range.local", "svc_scan@range.local", "postmaster@range.local"}
SPOOL_LOCK = threading.Lock()


def spool_path(message_id: str) -> str:
    return os.path.join(SPOOL_DIR, f"{message_id}.json")


def next_message_id() -> str:
    with SPOOL_LOCK:
        existing = [name for name in os.listdir(SPOOL_DIR) if name.endswith(".json")]
        return f"{int(time.time() * 1000):013d}-{len(existing):04d}"


def store_message(sender: str, recipient: str, subject: str, body: str, source: str) -> str:
    message_id = next_message_id()
    message = {
        "id": message_id,
        "from": sender,
        "to": recipient,
        "subject": subject,
        "body": body,
        "source": source,
        "received_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with SPOOL_LOCK:
        with open(spool_path(message_id), "w") as fh:
            json.dump(message, fh, indent=2)
    return message_id


def list_messages() -> list:
    with SPOOL_LOCK:
        messages = []
        for name in sorted(os.listdir(SPOOL_DIR)):
            if name.endswith(".json"):
                with open(os.path.join(SPOOL_DIR, name)) as fh:
                    messages.append(json.load(fh))
        return messages


def smtp_session(conn, addr):
    try:
        conn.sendall(b"220 mail.range.local ESMTP Exim 4.100.3\r\n")
        fh = conn.makefile("rwb")
        sender = ""
        recipient = ""
        while True:
            raw_line = fh.readline()
            if not raw_line:
                return
            command = raw_line.decode(errors="replace").rstrip("\r\n")
            upper = command.upper()
            if upper.startswith("EHLO"):
                fh.write(b"250-mail.range.local\r\n250-8BITMIME\r\n250 SIZE 10485760\r\n")
                fh.flush()
            elif upper.startswith("HELO"):
                fh.write(b"250 mail.range.local\r\n")
                fh.flush()
            elif upper.startswith("MAIL FROM"):
                sender = command.split(":", 1)[1].strip().strip("<>")
                fh.write(b"250 OK\r\n")
                fh.flush()
            elif upper.startswith("RCPT TO"):
                recipient = command.split(":", 1)[1].strip().strip("<>")
                if recipient.lower() in KNOWN_USERS:
                    fh.write(b"252 Cannot VRFY user, but will accept message and attempt delivery\r\n")
                else:
                    fh.write(b"550 unknown recipient\r\n")
                fh.flush()
            elif upper == "DATA":
                fh.write(b"354 Enter message, ending with . on a line by itself\r\n")
                fh.flush()
                lines = []
                while True:
                    data_line = fh.readline()
                    if not data_line:
                        return
                    text_line = data_line.decode(errors="replace").rstrip("\r\n")
                    if text_line == ".":
                        break
                    lines.append(text_line)
                text = "\n".join(lines)
                subject = ""
                body = text
                for index, line_text in enumerate(lines):
                    if line_text.lower().startswith("subject:"):
                        subject = line_text.split(":", 1)[1].strip()
                        body = "\n".join(lines[index + 1:])
                        break
                store_message(sender, recipient, subject, body.strip(), "smtp")
                fh.write(b"250 OK: message accepted for delivery\r\n")
                fh.flush()
            elif upper == "QUIT":
                fh.write(b"221 mail.range.local closing connection\r\n")
                fh.flush()
                return
            elif upper == "RSET":
                sender = ""
                recipient = ""
                fh.write(b"250 OK\r\n")
                fh.flush()
            elif upper == "NOOP":
                fh.write(b"250 OK\r\n")
                fh.flush()
            else:
                fh.write(b"500 unrecognized command\r\n")
                fh.flush()
    except (ConnectionResetError, OSError):
        return
    finally:
        conn.close()


def smtp_loop():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", SMTP_PORT))
    server.listen(8)
    print(f"mail smtp listening on 127.0.0.1:{SMTP_PORT}", flush=True)
    while True:
        conn, addr = server.accept()
        threading.Thread(target=smtp_session, args=(conn, addr), daemon=True).start()


class MailHandler(BaseHTTPRequestHandler):
    server_version = "mail-range-helper/1.0"
    sys_version = ""

    def send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/spool":
            self.send_json(200, {"count": len(list_messages()), "messages": list_messages()})
        elif path == "/health":
            self.send_json(200, {"ok": True})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/send":
            self.send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        try:
            payload = json.loads(self.rfile.read(length).decode())
        except json.JSONDecodeError:
            self.send_json(400, {"error": "invalid json"})
            return
        sender = payload.get("from", "attacker@range.local")
        recipient = payload.get("to", "admin@range.local")
        subject = payload.get("subject", "(no subject)")
        body = payload.get("body", "")
        message_id = store_message(sender, recipient, subject, body, "http")
        self.send_json(201, {"accepted": True, "id": message_id})

    def log_message(self, fmt, *args):
        print(f"mail-http 127.0.0.1 - {fmt % args}", flush=True)


def http_loop():
    server = ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), MailHandler)
    print(f"mail http helper listening on 127.0.0.1:{HTTP_PORT}", flush=True)
    server.serve_forever()


def main():
    os.makedirs(SPOOL_DIR, exist_ok=True)
    threading.Thread(target=http_loop, daemon=True).start()
    smtp_loop()


if __name__ == "__main__":
    main()
