import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.join(ROOT, "state")
CHALLENGE_PATH = os.path.join(STATE, "owa_challenge.bin")
ATTEMPTS_LOG = os.path.join(STATE, "owa_attempts.log")
CREDS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "creds.json")
PORT = 8802
NTLMSSP_SIG = b"NTLMSSP\x00"
FLAGS = 0x00088201
LOG_LOCK = threading.Lock()


def md4(msg: bytes) -> bytes:
    def rol(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    data = bytearray(msg)
    length = len(data) * 8
    data.append(0x80)
    while len(data) % 64 != 56:
        data.append(0)
    data += length.to_bytes(8, "little")
    for start in range(0, len(data), 64):
        x = [int.from_bytes(data[start + i:start + i + 4], "little") for i in range(0, 64, 4)]
        a, b, c, d = h
        for i, s in zip(range(16), (3, 7, 11, 19) * 4):
            a = rol((a + ((b & c) | (~b & d)) + x[i]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        for i, k, s in [(0, 0, 3), (1, 4, 5), (2, 8, 9), (3, 12, 13), (4, 1, 3), (5, 5, 5), (6, 9, 9), (7, 13, 13), (8, 2, 3), (9, 6, 5), (10, 10, 9), (11, 14, 13), (12, 3, 3), (13, 7, 5), (14, 11, 9), (15, 15, 13)]:
            a = rol((a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        for i, k, s in [(0, 0, 3), (1, 8, 9), (2, 4, 11), (3, 12, 15), (4, 2, 3), (5, 10, 9), (6, 6, 11), (7, 14, 15), (8, 1, 3), (9, 9, 9), (10, 5, 11), (11, 13, 15), (12, 3, 3), (13, 11, 9), (14, 7, 11), (15, 15, 15)]:
            a = rol((a + (b ^ c ^ d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        h = [(v + w) & 0xFFFFFFFF for v, w in zip(h, (a, b, c, d))]
    return b"".join(v.to_bytes(4, "little") for v in h)


def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def write_creds():
    os.makedirs(STATE, exist_ok=True)
    creds = {
        "note": "plaintext is intentional: this is a training range, hashes derived at startup",
        "users": [
            {"user": "administrator", "password": "Exchange2019!", "nt_hash": nt_hash("Exchange2019!").hex()},
            {"user": "svc_scan", "password": "ScanOnly2025$", "nt_hash": nt_hash("ScanOnly2025$").hex()},
        ],
    }
    with open(CREDS_PATH, "w") as fh:
        json.dump(creds, fh, indent=2)


def load_creds():
    with open(CREDS_PATH) as fh:
        entries = json.load(fh)["users"]
    return {entry["user"]: entry["password"] for entry in entries}


def load_challenge() -> bytes:
    os.makedirs(STATE, exist_ok=True)
    if os.path.exists(CHALLENGE_PATH):
        with open(CHALLENGE_PATH, "rb") as fh:
            challenge = fh.read()
        if len(challenge) == 8:
            return challenge
    challenge = secrets.token_bytes(8)
    with open(CHALLENGE_PATH, "wb") as fh:
        fh.write(challenge)
    return challenge


CHALLENGE = b""
USERS = {}


def build_type2() -> bytes:
    target = "RANGE".encode("utf-16-le")
    target_info = struct.pack("<HH", 1, len(target)) + target
    target_info += struct.pack("<HH", 2, len(target)) + target
    target_info += b"\x00\x00"
    payload_off = 48
    msg = NTLMSSP_SIG
    msg += struct.pack("<I", 2)
    msg += struct.pack("<HHI", len(target), len(target), payload_off)
    msg += struct.pack("<I", FLAGS)
    msg += CHALLENGE
    msg += b"\x00" * 8
    msg += struct.pack("<HHI", len(target_info), len(target_info), payload_off + len(target))
    return msg + target + target_info


def parse_type3(msg: bytes):
    if len(msg) < 64 or msg[:8] != NTLMSSP_SIG or struct.unpack("<I", msg[8:12])[0] != 3:
        return None
    lm_len, _, lm_off = struct.unpack("<HHI", msg[12:20])
    ntlm_len, _, ntlm_off = struct.unpack("<HHI", msg[20:28])
    dom_len, _, dom_off = struct.unpack("<HHI", msg[28:36])
    user_len, _, user_off = struct.unpack("<HHI", msg[36:44])

    def field(length, offset):
        return msg[offset:offset + length]

    return {
        "lm": field(lm_len, lm_off),
        "ntlm": field(ntlm_len, ntlm_off),
        "domain": field(dom_len, dom_off).decode("utf-16-le", "replace"),
        "user": field(user_len, user_off).decode("utf-16-le", "replace"),
    }


def verify_ntlmv2(user: str, password: str, ntlm_response: bytes) -> bool:
    if len(ntlm_response) < 16:
        return False
    proof, blob = ntlm_response[:16], ntlm_response[16:]
    ntlmv2_hash = hmac.new(nt_hash(password), user.upper().encode("utf-16-le"), hashlib.md5).digest()
    temp = CHALLENGE + blob
    expected = hmac.new(ntlmv2_hash, temp, hashlib.md5).digest()
    return hmac.compare_digest(expected, proof)


def log_attempt(user: str, method: str, result: str):
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} user={user} method={method} result={result}"
    with LOG_LOCK:
        with open(ATTEMPTS_LOG, "a") as fh:
            fh.write(line + "\n")


class OwaHandler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/10.0"
    sys_version = ""

    def reply(self, status, body, headers=None, auth=False):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if auth:
            self.send_header("WWW-Authenticate", "NTLM")
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def auth_ok(self, user: str, password: str, method: str):
        if USERS.get(user) == password:
            session = secrets.token_hex(16)
            log_attempt(user, method, "ok")
            self.reply(200, "<html><body><p>OWA session established</p></body></html>", [("X-OWA-Session", session)])
        else:
            log_attempt(user or "-", method, "fail")
            self.reply(401, "<html><body><p>401 Unauthorized</p></body></html>", auth=True)

    def do_GET(self):
        self.handle_auth()

    def do_POST(self):
        self.handle_auth()

    def handle_auth(self):
        header = self.headers.get("Authorization", "")
        if header.startswith("NTLM "):
            try:
                msg = base64.b64decode(header[5:].strip())
            except Exception:
                self.reply(401, "<html><body><p>401 Unauthorized</p></body></html>", auth=True)
                return
            if msg[:8] == NTLMSSP_SIG and struct.unpack("<I", msg[8:12])[0] == 1:
                type2 = base64.b64encode(build_type2()).decode()
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.send_header("WWW-Authenticate", f"NTLM {type2}")
                self.end_headers()
                return
            fields = parse_type3(msg)
            if fields is None:
                self.reply(401, "<html><body><p>401 Unauthorized</p></body></html>", auth=True)
                return
            user = fields["user"]
            password = USERS.get(user)
            if password and verify_ntlmv2(user, password, fields["ntlm"]):
                session = secrets.token_hex(16)
                log_attempt(user, "ntlm", "ok")
                self.reply(200, "<html><body><p>OWA session established</p></body></html>", [("X-OWA-Session", session)])
            else:
                log_attempt(user or "-", "ntlm", "fail")
                self.reply(401, "<html><body><p>401 Unauthorized</p></body></html>", auth=True)
            return
        if header.startswith("Basic "):
            try:
                decoded = base64.b64decode(header[6:].strip()).decode()
            except Exception:
                decoded = ""
            user, _, password = decoded.partition(":")
            self.auth_ok(user, password, "basic")
            return
        self.reply(401, "<html><body><p>401 Unauthorized</p></body></html>", auth=True)

    def log_message(self, fmt, *args):
        print(f"owa 127.0.0.1 - {fmt % args}", flush=True)


def main():
    global CHALLENGE, USERS
    write_creds()
    USERS = load_creds()
    CHALLENGE = load_challenge()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), OwaHandler)
    print(f"owa listening on 127.0.0.1:{PORT} (challenge={CHALLENGE.hex()})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
