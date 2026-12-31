import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "state")
LOCK = threading.RLock()
CONFIG = {}

WEAK_JWT_SECRET = b"hello123"
OPERATOR_USER = "operator"
OPERATOR_PASSWORD = "Operator2025!"

ENDPOINTS = [
    "GET /api/version",
    "GET /api/cbc/token",
    "POST /api/cbc/decrypt",
    "GET /api/cbc/session",
    "POST /api/jwt/login",
    "GET /api/jwt/profile",
    "GET /api/jwt/pubkey",
    "POST /api/gcm/seal",
    "GET /api/gcm/messages",
    "POST /api/ecdsa/sign",
    "GET /api/ecdsa/pubkey",
    "POST /api/ed25519/sign",
    "POST /api/ed25519/verify",
    "POST /api/mac/sign",
    "POST /api/mac/verify",
    "GET /api/mac/secretlen",
]

_SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _key_expansion(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _add_round_key(s, w, rnd):
    for c in range(4):
        for j in range(4):
            s[4 * c + j] ^= w[4 * rnd + c][j]


def _sub_shift(s):
    for i in range(16):
        s[i] = _SBOX[s[i]]
    t = s[:]
    for r in range(4):
        for c in range(4):
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)]


def _mix(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
        s[4 * c + 1] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
        s[4 * c + 2] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
        s[4 * c + 3] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)


def _inv_sub_shift(s):
    t = s[:]
    for r in range(4):
        for c in range(4):
            s[r + 4 * c] = t[r + 4 * ((c - r) % 4)]
    for i in range(16):
        s[i] = _INV_SBOX[s[i]]


def _inv_mix(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
        s[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
        s[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
        s[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)


def _encrypt_block(w, nr, block):
    s = list(block)
    _add_round_key(s, w, 0)
    for rnd in range(1, nr):
        _sub_shift(s)
        _mix(s)
        _add_round_key(s, w, rnd)
    _sub_shift(s)
    _add_round_key(s, w, nr)
    return bytes(s)


def _decrypt_block(w, nr, block):
    s = list(block)
    _add_round_key(s, w, nr)
    for rnd in range(nr - 1, 0, -1):
        _inv_sub_shift(s)
        _add_round_key(s, w, rnd)
        _inv_mix(s)
    _inv_sub_shift(s)
    _add_round_key(s, w, 0)
    return bytes(s)


def _pkcs7_pad(data):
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n


def _pkcs7_unpad(data):
    if not data or len(data) % 16:
        return None
    n = data[-1]
    if n < 1 or n > 16 or n > len(data):
        return None
    if data[-n:] != bytes([n]) * n:
        return None
    return data[:-n]


def _cbc_encrypt(w, nr, iv, pt):
    out = []
    prev = iv
    for blk in _chunks(_pkcs7_pad(pt), 16):
        x = bytes(a ^ b for a, b in zip(blk, prev))
        c = _encrypt_block(w, nr, x)
        out.append(c)
        prev = c
    return b"".join(out)


def _cbc_decrypt(w, nr, iv, ct):
    out = []
    prev = iv
    for blk in _chunks(ct, 16):
        x = _decrypt_block(w, nr, blk)
        out.append(bytes(a ^ b for a, b in zip(x, prev)))
        prev = blk
    return b"".join(out)


def _chunks(data, n):
    return [data[i:i + n] for i in range(0, len(data), n)]


def _gf128_mult(x, y):
    r = 0xE1 << 120
    z = 0
    v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _ghash(h_int, ct, aad=b""):
    def pad(b):
        return b + b"\x00" * ((16 - len(b) % 16) % 16)
    body = pad(aad) + pad(ct) + (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    y = 0
    for blk in _chunks(body, 16):
        y = _gf128_mult(y ^ int.from_bytes(blk, "big"), h_int)
    return y


def _gcm_keystream(w, nr, j0, n):
    out = b""
    ctr = int.from_bytes(j0[12:], "big") + 1
    prefix = j0[:12]
    for i in range((n + 15) // 16):
        cb = prefix + ((ctr + i) & 0xFFFFFFFF).to_bytes(4, "big")
        out += _encrypt_block(w, nr, cb)
    return out[:n]


def _gcm_seal(w, nr, h_int, nonce, pt, aad=b""):
    j0 = nonce + b"\x00\x00\x00\x01"
    ks = _gcm_keystream(w, nr, j0, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    s = _ghash(h_int, ct, aad).to_bytes(16, "big")
    ek = _encrypt_block(w, nr, j0)
    tag = bytes(a ^ b for a, b in zip(ek, s))
    return ct, tag


_EC_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_EC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_EC_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _EC_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, _EC_P - 2, _EC_P) % _EC_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _EC_P - 2, _EC_P) % _EC_P
    x3 = (lam * lam - x1 - x2) % _EC_P
    y3 = (lam * (x1 - x3) - y1) % _EC_P
    return (x3, y3)


def _ec_mul(p, k):
    r = None
    while k:
        if k & 1:
            r = _ec_add(r, p)
        p = _ec_add(p, p)
        k >>= 1
    return r


def ecdsa_sign(d, msg, k):
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big") % _EC_N
    point = _ec_mul(_EC_G, k)
    r = point[0] % _EC_N
    s = (z + r * d) * pow(k, _EC_N - 2, _EC_N) % _EC_N
    return r, s, z


def ecdsa_recover_private(r1, s1, z1, r2, s2, z2):
    k = (z1 - z2) * pow((s1 - s2) % _EC_N, _EC_N - 2, _EC_N) % _EC_N
    d = (s1 * k - z1) * pow(r1 % _EC_N, _EC_N - 2, _EC_N) % _EC_N
    return k, d


_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
_ED_B = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
    1,
    46827403850823179245072216630277197565144205554125654976674165829533817101731,
)


def _ed_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _ED_Q
    b = (y1 + x1) * (y2 + x2) % _ED_Q
    c = 2 * t1 * t2 * _ED_D % _ED_Q
    e = 2 * z1 * z2 % _ED_Q
    f = b - a
    g = e - c
    h = e + c
    i = b + a
    return (f * g % _ED_Q, h * i % _ED_Q, g * h % _ED_Q, f * i % _ED_Q)


def _ed_mul(p, e):
    r = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            r = _ed_add(r, p)
        p = _ed_add(p, p)
        e >>= 1
    return r


def _ed_encode(p):
    x, y, z, _ = p
    zi = pow(z, _ED_Q - 2, _ED_Q)
    x = x * zi % _ED_Q
    y = y * zi % _ED_Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decompress(b):
    if len(b) != 32:
        return None
    val = int.from_bytes(b, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= _ED_Q:
        return None
    u = (y * y - 1) % _ED_Q
    v = (_ED_D * y * y + 1) % _ED_Q
    xx = u * pow(v, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    if (x * x - xx) % _ED_Q != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if x & 1 != sign:
        x = _ED_Q - x
    return (x, y, 1, x * y % _ED_Q)


def ed25519_keypair(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_encode(_ed_mul(_ED_B, a))
    return a, h[32:], pub


def ed25519_sign(a, prefix, pub, msg):
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pub, sig, msg):
    if len(pub) != 32 or len(sig) != 64:
        return False
    a_pt = _ed_decompress(pub)
    if a_pt is None:
        return False
    r_pt = _ed_decompress(sig[:32])
    if r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_L
    lhs = _ed_mul(_ED_B, s)
    rhs = _ed_add(r_pt, _ed_mul(a_pt, k))
    return _ed_encode(lhs) == _ed_encode(rhs)


def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_dec(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64d(text):
    normalized = text.replace("-", "+").replace("_", "/")
    return base64.b64decode(normalized + "=" * (-len(normalized) % 4))


def jwt_encode(claims):
    header = {"alg": "HS256", "typ": "JWT"}
    seg = _b64u(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    seg += "." + _b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(WEAK_JWT_SECRET, seg.encode(), hashlib.sha256).digest()
    return seg + "." + _b64u(sig)


def jwt_decode(token, pub_pem):
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64u_dec(parts[0]))
        claims = json.loads(_b64u_dec(parts[1]))
        sig = _b64u_dec(parts[2])
    except Exception:
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256":
        return None
    signing_input = (parts[0] + "." + parts[1]).encode()
    for key in (WEAK_JWT_SECRET, b"secret123", pub_pem):
        if hmac.compare_digest(hmac.new(key, signing_input, hashlib.sha256).digest(), sig):
            return claims if isinstance(claims, dict) else None
    der = _pem_der(pub_pem)
    if der is not None:
        if hmac.compare_digest(hmac.new(der, signing_input, hashlib.sha256).digest(), sig):
            return claims if isinstance(claims, dict) else None
    return None


def _pem_der(pem):
    try:
        body = b"".join(
            line for line in pem.splitlines() if b"-----" not in line
        )
        import base64 as _b64
        return _b64.b64decode(b"".join(body.split()))
    except Exception:
        return None


def _state_path(name):
    return os.path.join(STATE_DIR, name)


def _read_file(name):
    with open(_state_path(name), "rb") as f:
        return f.read()


def _write_file(name, data):
    with open(_state_path(name), "wb") as f:
        f.write(data)


def _load_json_state(name, default):
    path = _state_path(name)
    if not os.path.exists(path):
        return default
    with open(path) as f:
        return json.load(f)


def _save_json_state(name, obj):
    with open(_state_path(name), "w") as f:
        json.dump(obj, f)


def _init_state():
    os.makedirs(STATE_DIR, exist_ok=True)
    if not os.path.exists(_state_path("key.json")):
        _save_json_state("key.json", {
            "aes_key": os.urandom(32).hex(),
            "cbc_mac_key": os.urandom(32).hex(),
            "gcm_key": os.urandom(32).hex(),
        })
    _write_file("nonce.bin", b"\x00" * 12)
    if not os.path.exists(_state_path("gcm_messages.json")):
        _save_json_state("gcm_messages.json", [])
    priv = _state_path("rsa_priv.pem")
    pub = _state_path("rsa_pub.pem")
    if not os.path.exists(priv) or not os.path.exists(pub):
        subprocess.run(["openssl", "genrsa", "-out", priv, "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
    if not os.path.exists(_state_path("ecdsa.json")):
        d = int.from_bytes(os.urandom(32), "big") % (_EC_N - 1) + 1
        _save_json_state("ecdsa.json", {"d": format(d, "064x")})
    if not os.path.exists(_state_path("ed25519_seed.bin")):
        _write_file("ed25519_seed.bin", os.urandom(32))
    if not os.path.exists(_state_path("mac_secret.bin")):
        _write_file("mac_secret.bin", os.urandom(24))
    if not os.path.exists(_state_path("cbc_counter.bin")):
        _write_file("cbc_counter.bin", b"\x00" * 8)


def _load_config():
    keys = _load_json_state("key.json", {})
    aes_w, aes_nr = _key_expansion(bytes.fromhex(keys["aes_key"]))
    gcm_w, gcm_nr = _key_expansion(bytes.fromhex(keys["gcm_key"]))
    gcm_h = int.from_bytes(_encrypt_block(gcm_w, gcm_nr, b"\x00" * 16), "big")
    ecdsa = _load_json_state("ecdsa.json", {})
    ed_a, ed_prefix, ed_pub = ed25519_keypair(_read_file("ed25519_seed.bin"))
    CONFIG["aes_w"] = aes_w
    CONFIG["aes_nr"] = aes_nr
    CONFIG["cbc_mac_key"] = bytes.fromhex(keys["cbc_mac_key"])
    CONFIG["gcm_w"] = gcm_w
    CONFIG["gcm_nr"] = gcm_nr
    CONFIG["gcm_h"] = gcm_h
    CONFIG["gcm_counter"] = 0
    CONFIG["ecdsa_d"] = int(ecdsa["d"], 16)
    CONFIG["ecdsa_counter"] = 0
    CONFIG["ed_a"] = ed_a
    CONFIG["ed_prefix"] = ed_prefix
    CONFIG["ed_pub"] = ed_pub
    CONFIG["rsa_pub_pem"] = _read_file("rsa_pub.pem")
    CONFIG["mac_secret"] = _read_file("mac_secret.bin")


class Handler(BaseHTTPRequestHandler):
    server_version = "crypto-range/0.9.0"
    protocol_version = "HTTP/1.1"

    def log_request(self, code="-", size="-"):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with LOCK:
            with open(_state_path("requests.log"), "a") as f:
                f.write("%s %s %s\n" % (ts, self.path.split("?")[0], code))

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError
        return obj

    def do_GET(self):
        try:
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if url.path == "/api/version":
                self._send(200, {"service": "crypto-range", "version": "0.9.0", "flaws": "7", "endpoints": ENDPOINTS})
            elif url.path == "/api/cbc/token":
                self._route_cbc_token(query)
            elif url.path == "/api/cbc/decrypt":
                self._route_cbc_decrypt(
                    {
                        "ct_b64": (query.get("ct_b64") or [None])[0],
                        "iv_b64": (query.get("iv_b64") or [None])[0],
                    }
                )
            elif url.path == "/api/cbc/session":
                self._route_cbc_session(query)
            elif url.path == "/api/jwt/profile":
                self._route_jwt_profile()
            elif url.path == "/api/jwt/pubkey":
                self._route_jwt_pubkey()
            elif url.path == "/api/gcm/messages":
                self._route_gcm_messages()
            elif url.path == "/api/ecdsa/pubkey":
                self._route_ecdsa_pubkey()
            elif url.path == "/api/mac/secretlen":
                self._send(200, {"secret_len": len(CONFIG["mac_secret"])})
            else:
                self._send(404, {"error": "not_found"})
        except Exception:
            self._send(400, {"error": "bad_request"})

    def do_POST(self):
        try:
            url = urlparse(self.path)
            body = self._body()
            if url.path == "/api/cbc/decrypt":
                self._route_cbc_decrypt(body)
            elif url.path == "/api/jwt/login":
                self._route_jwt_login(body)
            elif url.path == "/api/gcm/seal":
                self._route_gcm_seal(body)
            elif url.path == "/api/ecdsa/sign":
                self._route_ecdsa_sign(body)
            elif url.path == "/api/ed25519/sign":
                self._route_ed25519_sign(body)
            elif url.path == "/api/ed25519/verify":
                self._route_ed25519_verify(body)
            elif url.path == "/api/mac/sign":
                self._route_mac_sign(body)
            elif url.path == "/api/mac/verify":
                self._route_mac_verify(body)
            else:
                self._send(404, {"error": "not_found"})
        except Exception:
            self._send(400, {"error": "bad_request"})

    def _route_cbc_token(self, query):
        user = query.get("user", ["anon"])[0]
        legacy = query.get("legacy", ["0"])[0] == "1"
        role = "root" if legacy else "user"
        payload = json.dumps({"role": role, "user": user}, separators=(",", ":"), sort_keys=True).encode()
        mac = hmac.new(CONFIG["cbc_mac_key"], payload, hashlib.sha256).digest()
        with LOCK:
            ctr = int.from_bytes(_read_file("cbc_counter.bin"), "big") + 1
            _write_file("cbc_counter.bin", ctr.to_bytes(8, "big"))
        iv = _encrypt_block(CONFIG["aes_w"], CONFIG["aes_nr"], ctr.to_bytes(16, "big"))
        ct = _cbc_encrypt(CONFIG["aes_w"], CONFIG["aes_nr"], iv, payload + mac)
        self._send(200, {"token": base64.b64encode(iv + ct).decode(), "iv": base64.b64encode(iv).decode(), "user": user, "legacy": legacy})

    def _route_cbc_session(self, query):
        token = _b64d((query.get("token_b64") or [""])[0])
        if len(token) < 32 or len(token) % 16:
            self._send(400, {"error": "bad_request"})
            return
        iv, ct = token[:16], token[16:]
        pt = _cbc_decrypt(CONFIG["aes_w"], CONFIG["aes_nr"], iv, ct)
        data = _pkcs7_unpad(pt)
        if data is None or len(data) < 32:
            self._send(400, {"error": "padding"})
            return
        msg = data[:-32]
        try:
            claims = json.loads(msg.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send(400, {"error": "claims"})
            return
        self._send(200, {"user": claims.get("user"), "role": claims.get("role"), "verified": "legacy-no-mac"})

    def _route_cbc_decrypt(self, body):
        ct = _b64d(body["ct_b64"])
        iv = _b64d(body["iv_b64"])
        if len(iv) != 16 or len(ct) < 16 or len(ct) % 16:
            self._send(400, {"error": "bad_request"})
            return
        pt = _cbc_decrypt(CONFIG["aes_w"], CONFIG["aes_nr"], iv, ct)
        data = _pkcs7_unpad(pt)
        if data is None:
            self._send(400, {"error": "padding"})
            return
        msg, mac = data[:-32], data[-32:]
        exp = hmac.new(CONFIG["cbc_mac_key"], msg, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, exp):
            self._send(200, {"error": "mac", "soft_fail": True})
            return
        try:
            text = msg.decode("utf-8")
        except UnicodeDecodeError:
            self._send(200, {"error": "mac", "soft_fail": True})
            return
        self._send(200, {"pt": text})

    def _route_jwt_login(self, body):
        user = body.get("user")
        password = body.get("password")
        if user == OPERATOR_USER and password == OPERATOR_PASSWORD:
            self._send(200, {"token": jwt_encode({"user": "operator", "role": "admin"})})
        else:
            self._send(401, {"error": "invalid_credentials"})

    def _route_jwt_profile(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        claims = jwt_decode(token, CONFIG["rsa_pub_pem"])
        if claims is None:
            self._send(401, {"error": "unauthorized"})
            return
        out = {"user": claims.get("user"), "role": claims.get("role")}
        if claims.get("role") == "admin":
            out["admin_panel"] = "GET /api/jwt/admin granted for user=%s" % claims.get("user")
        self._send(200, out)

    def _route_jwt_pubkey(self):
        pem = CONFIG["rsa_pub_pem"]
        self._send(200, {
            "alg": "RS256",
            "pem": pem.decode(),
            "hint": "HS256 tokens are also accepted when HMAC-signed with the raw PEM bytes of this key",
        })

    def _route_gcm_seal(self, body):
        pt = _b64d(body["pt_b64"])
        with LOCK:
            ctr = CONFIG["gcm_counter"]
            CONFIG["gcm_counter"] = ctr + 1
            _write_file("nonce.bin", ctr.to_bytes(12, "big"))
        nonce = ctr.to_bytes(12, "big")
        ct, tag = _gcm_seal(CONFIG["gcm_w"], CONFIG["gcm_nr"], CONFIG["gcm_h"], nonce, pt)
        record = {"nonce": nonce.hex(), "ct": base64.b64encode(ct).decode(), "tag": tag.hex()}
        with LOCK:
            msgs = _load_json_state("gcm_messages.json", [])
            msgs.append(record)
            _save_json_state("gcm_messages.json", msgs[-64:])
        self._send(200, record)

    def _route_gcm_messages(self):
        msgs = _load_json_state("gcm_messages.json", [])
        self._send(200, {"count": len(msgs), "messages": msgs})

    def _route_ecdsa_sign(self, body):
        msg = bytes.fromhex(body["msg_hex"])
        with LOCK:
            CONFIG["ecdsa_counter"] += 1
            idx = CONFIG["ecdsa_counter"] % 5
        k = int.from_bytes(hashlib.sha256(b"crypto-range-ecdsa-k%d" % idx).digest(), "big") % _EC_N or 1
        r, s, z = ecdsa_sign(CONFIG["ecdsa_d"], msg, k)
        self._send(200, {"r": format(r, "064x"), "s": format(s, "064x"), "z": format(z, "064x"), "k_index": idx})

    def _route_ecdsa_pubkey(self):
        pub = _ec_mul(_EC_G, CONFIG["ecdsa_d"])
        self._send(200, {"curve": "secp256k1", "x": format(pub[0], "064x"), "y": format(pub[1], "064x")})

    def _route_ed25519_sign(self, body):
        msg = bytes.fromhex(body["msg_hex"])
        sig = ed25519_sign(CONFIG["ed_a"], CONFIG["ed_prefix"], CONFIG["ed_pub"], msg)
        self._send(200, {"sig": sig.hex(), "pub": CONFIG["ed_pub"].hex()})

    def _route_ed25519_verify(self, body):
        sig = bytes.fromhex(body["sig_hex"])
        msg = bytes.fromhex(body["msg_hex"])
        ok = ed25519_verify(CONFIG["ed_pub"], sig, msg)
        if ok:
            self._send(200, {"valid": True})
        else:
            self._send(400, {"valid": False})

    def _route_mac_sign(self, body):
        msg = bytes.fromhex(body["msg_hex"])
        mac = hashlib.sha256(CONFIG["mac_secret"] + msg).hexdigest()
        self._send(200, {"mac": mac})

    def _route_mac_verify(self, body):
        msg = bytes.fromhex(body["msg_hex"])
        mac = bytes.fromhex(body["mac_hex"])
        exp = hashlib.sha256(CONFIG["mac_secret"] + msg).digest()
        if hmac.compare_digest(mac, exp):
            self._send(200, {"valid": True})
        else:
            self._send(400, {"valid": False})


def main():
    _init_state()
    _load_config()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8807
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("crypto-range listening on 127.0.0.1:%d" % port, flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
