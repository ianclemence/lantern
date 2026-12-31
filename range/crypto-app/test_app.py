import base64
import hashlib
import hmac
import json
import math
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "app.py")
STATE = os.path.join(HERE, "state")
sys.path.insert(0, HERE)
import app

PORT = 8899
BASE = "http://127.0.0.1:%d" % PORT
PROC = None
FAILURES = []


def start_app():
    global PROC
    PROC = subprocess.Popen(
        [sys.executable, APP, str(PORT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        if PROC.poll() is not None:
            raise RuntimeError("app exited: " + PROC.stdout.read().decode())
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("app did not start")


def stop_app():
    global PROC
    if PROC is not None:
        PROC.terminate()
        try:
            PROC.wait(timeout=5)
        except subprocess.TimeoutExpired:
            PROC.kill()
            PROC.wait()
        PROC = None


def req(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def check(name, cond, detail=""):
    if cond:
        print("PASS %s" % name)
    else:
        FAILURES.append(name)
        print("FAIL %s %s" % (name, detail))


def cbc_raw_encrypt(key_words, nr, iv, blocks):
    out = []
    prev = iv
    for blk in blocks:
        x = bytes(a ^ b for a, b in zip(blk, prev))
        c = app._encrypt_block(key_words, nr, x)
        out.append(c)
        prev = c
    return b"".join(out)


def test_version():
    status, body = req("GET", "/api/version")
    check("version status", status == 200, status)
    check("version flaws", body.get("flaws") == "7", body)
    listed = set(body.get("endpoints", []))
    expected = set(app.ENDPOINTS)
    check("version lists all routes", expected <= listed, listed ^ expected)


def test_padding_oracle():
    with open(os.path.join(STATE, "key.json")) as f:
        keys = json.load(f)
    aes_key = bytes.fromhex(keys["aes_key"])
    mac_key = bytes.fromhex(keys["cbc_mac_key"])
    w, nr = app._key_expansion(aes_key)

    status, tok = req("GET", "/api/cbc/token?user=alice")
    check("cbc token status", status == 200, status)
    token = base64.b64decode(tok["token"])
    status, dec = req("POST", "/api/cbc/decrypt", {"ct_b64": base64.b64encode(token[16:]).decode(), "iv_b64": base64.b64encode(token[:16]).decode()})
    check("cbc token roundtrip", status == 200 and json.loads(dec["pt"]) == {"user": "alice", "role": "user"}, (status, dec))

    payload = json.dumps({"user": "alice", "role": "user"}, separators=(",", ":"), sort_keys=True).encode()
    good_mac = hmac.new(mac_key, payload, hashlib.sha256).digest()

    bad_pad_plain = payload + good_mac + b"\x00" * 47 + b"\x03\x03\x07"
    assert len(bad_pad_plain) % 16 == 0
    iv = bytes(range(16))
    ct = cbc_raw_encrypt(w, nr, iv, [bad_pad_plain[i:i + 16] for i in range(0, len(bad_pad_plain), 16)])
    status, body = req("POST", "/api/cbc/decrypt", {"ct_b64": base64.b64encode(ct).decode(), "iv_b64": base64.b64encode(iv).decode()})
    check("padding oracle bad padding", status == 400 and body.get("error") == "padding", (status, body))

    bad_mac_plain = payload + b"\x00" * 32 + b"\x02" * 2
    assert len(bad_mac_plain) % 16 == 0
    ct = cbc_raw_encrypt(w, nr, iv, [bad_mac_plain[i:i + 16] for i in range(0, len(bad_mac_plain), 16)])
    status, body = req("POST", "/api/cbc/decrypt", {"ct_b64": base64.b64encode(ct).decode(), "iv_b64": base64.b64encode(iv).decode()})
    check("padding oracle bad mac", status == 400 and body.get("error") == "mac", (status, body))
    check("padding oracle distinct errors", body.get("error") != "padding")


def test_jwt_weak_secret():
    status, body = req("POST", "/api/jwt/login", {"user": "operator", "password": "Operator2025!"})
    check("jwt login status", status == 200 and "token" in body, (status, body))
    status, prof = req("GET", "/api/jwt/profile", headers={"Authorization": "Bearer " + body["token"]})
    check("jwt login profile", status == 200 and prof.get("user") == "operator" and prof.get("role") == "admin", (status, prof))

    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps({"user": "pwn", "role": "admin"}, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    sig = hmac.new(b"super-secret-key-2024", (header + "." + payload).encode(), hashlib.sha256).digest()
    forged = header + "." + payload + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    status, prof = req("GET", "/api/jwt/profile", headers={"Authorization": "Bearer " + forged})
    check("jwt weak secret forge", status == 200 and prof.get("user") == "pwn" and "admin_panel" in prof, (status, prof))

    bad = header + "." + payload + "." + base64.urlsafe_b64encode(hmac.new(b"wrong-secret", (header + "." + payload).encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    status, prof = req("GET", "/api/jwt/profile", headers={"Authorization": "Bearer " + bad})
    check("jwt bad secret rejected", status == 401, (status, prof))


def test_jwt_alg_confusion():
    status, pk = req("GET", "/api/jwt/pubkey")
    check("jwt pubkey status", status == 200 and "BEGIN" in pk.get("pem", ""), (status, pk))
    with open(os.path.join(STATE, "rsa_pub.pem"), "rb") as f:
        check("jwt pubkey matches file bytes", pk["pem"].encode() == f.read())

    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(json.dumps({"user": "confused", "role": "admin"}, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    sig = hmac.new(pk["pem"].encode(), (header + "." + payload).encode(), hashlib.sha256).digest()
    forged = header + "." + payload + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    status, prof = req("GET", "/api/jwt/profile", headers={"Authorization": "Bearer " + forged})
    check("jwt pubkey-as-hmac confusion accepted", status == 200 and prof.get("user") == "confused" and "admin_panel" in prof, (status, prof))


def test_gcm_nonce_reuse():
    msg = base64.b64encode(b"restart-me-payload").decode()
    status, rec1 = req("POST", "/api/gcm/seal", {"pt_b64": msg})
    check("gcm seal status", status == 200, (status, rec1))
    status, rec2 = req("POST", "/api/gcm/seal", {"pt_b64": base64.b64encode(b"other-payload").decode()})
    check("gcm nonce increments", rec1["nonce"] != rec2["nonce"], (rec1, rec2))

    stop_app()
    start_app()
    status, rec3 = req("POST", "/api/gcm/seal", {"pt_b64": msg})
    check("gcm nonce resets on restart", rec3["nonce"] == rec1["nonce"], (rec1, rec3))
    check("gcm keystream reuse identical ct", rec3["ct"] == rec1["ct"] and rec3["tag"] == rec1["tag"], (rec1, rec3))

    status, msgs = req("GET", "/api/gcm/messages")
    nonces = [m["nonce"] for m in msgs.get("messages", [])]
    check("gcm reuse observable", status == 200 and nonces.count(rec1["nonce"]) >= 2, msgs)


def test_ecdsa_k_reuse():
    status, pub = req("GET", "/api/ecdsa/pubkey")
    check("ecdsa pubkey status", status == 200 and "x" in pub, (status, pub))

    status, sig1 = req("POST", "/api/ecdsa/sign", {"msg_hex": b"message-one".hex()})
    for i in range(4):
        req("POST", "/api/ecdsa/sign", {"msg_hex": ("filler-%d" % i).encode().hex()})
    status, sig2 = req("POST", "/api/ecdsa/sign", {"msg_hex": b"message-two".hex()})
    check("ecdsa k repeats every 5", sig1["k_index"] == sig2["k_index"] and sig1["r"] == sig2["r"], (sig1, sig2))

    r1, s1, z1 = int(sig1["r"], 16), int(sig1["s"], 16), int(sig1["z"], 16)
    r2, s2, z2 = int(sig2["r"], 16), int(sig2["s"], 16), int(sig2["z"], 16)
    k, d = app.ecdsa_recover_private(r1, s1, z1, r2, s2, z2)
    with open(os.path.join(STATE, "ecdsa.json")) as f:
        real_d = int(json.load(f)["d"], 16)
    check("ecdsa private key recovered", d == real_d, (d, real_d))

    px, py = app._ec_mul(app._EC_G, d)
    check("ecdsa recovered key matches pubkey", format(px, "064x") == pub["x"] and format(py, "064x") == pub["y"], pub)


def test_ed25519_malleability():
    msg = b"malleable-message"
    status, signed = req("POST", "/api/ed25519/sign", {"msg_hex": msg.hex()})
    check("ed25519 sign status", status == 200, (status, signed))
    sig = bytes.fromhex(signed["sig"])
    status, body = req("POST", "/api/ed25519/verify", {"sig_hex": sig.hex(), "msg_hex": msg.hex()})
    check("ed25519 verify original", status == 200 and body.get("valid") is True, (status, body))

    s = int.from_bytes(sig[32:], "little")
    malleated = sig[:32] + ((s + app._ED_L) % (1 << 256)).to_bytes(32, "little")
    status, body = req("POST", "/api/ed25519/verify", {"sig_hex": malleated.hex(), "msg_hex": msg.hex()})
    check("ed25519 non-canonical scalar accepted", status == 200 and body.get("valid") is True, (status, body))

    broken = sig[:32] + ((s + 1) % (1 << 256)).to_bytes(32, "little")
    status, body = req("POST", "/api/ed25519/verify", {"sig_hex": broken.hex(), "msg_hex": msg.hex()})
    check("ed25519 invalid sig rejected", status == 400 and body.get("valid") is False, (status, body))


_SHA256_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311]


def _icbrt(n):
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            return x
        x = y


def _sha256_consts():
    k = [_icbrt(p << 96) - (_icbrt(p) << 32) for p in _SHA256_PRIMES]
    h = [math.isqrt(p << 64) - (math.isqrt(p) << 32) for p in _SHA256_PRIMES[:8]]
    return h, k


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sha256_compress(h, block):
    w = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + s1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & 0xFFFFFFFF
        hh = g
        g = f
        f = e
        e = (d + t1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]


def _sha256_padding(byte_len, total_bitlen=None):
    if total_bitlen is None:
        total_bitlen = byte_len * 8
    pad = b"\x80"
    pad += b"\x00" * ((55 - byte_len) % 64)
    pad += total_bitlen.to_bytes(8, "big")
    return pad


def _sha256_from_state(state, suffix, prefix_len):
    h = list(state)
    stream = suffix + _sha256_padding(len(suffix), (prefix_len + len(suffix)) * 8)
    for i in range(0, len(stream), 64):
        h = _sha256_compress(h, stream[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in h)


def _self_check_sha256():
    _SHA256_H, _SHA256_K = _sha256_consts()
    globals()["_SHA256_H"] = _SHA256_H
    globals()["_SHA256_K"] = _SHA256_K
    for msg in (b"abc", b"x" * 55, b"x" * 56, b"x" * 119, b"x" * 120):
        h = list(_SHA256_H)
        stream = msg + _sha256_padding(len(msg))
        for i in range(0, len(stream), 64):
            h = _sha256_compress(h, stream[i:i + 64])
        digest = b"".join(x.to_bytes(4, "big") for x in h)
        assert digest == hashlib.sha256(msg).digest(), msg
    return True


def test_mac_length_extension():
    status, body = req("GET", "/api/mac/secretlen")
    check("mac secretlen status", status == 200 and body.get("secret_len") == 24, (status, body))
    secret_len = body["secret_len"]

    msg = b"session=user1;role=user"
    status, signed = req("POST", "/api/mac/sign", {"msg_hex": msg.hex()})
    check("mac sign status", status == 200, (status, signed))
    mac = bytes.fromhex(signed["mac"])
    status, body = req("POST", "/api/mac/verify", {"msg_hex": msg.hex(), "mac_hex": mac.hex()})
    check("mac verify original", status == 200 and body.get("valid") is True, (status, body))

    state = [int.from_bytes(mac[4 * i:4 * i + 4], "big") for i in range(8)]
    glue = _sha256_padding(secret_len + len(msg))
    suffix = b"&role=admin"
    forged_msg = msg + glue + suffix
    forged_mac = _sha256_from_state(state, suffix, secret_len + len(msg) + len(glue))
    status, body = req("POST", "/api/mac/verify", {"msg_hex": forged_msg.hex(), "mac_hex": forged_mac.hex()})
    check("mac length extension accepted", status == 200 and body.get("valid") is True, (status, body))

    status, body = req("POST", "/api/mac/verify", {"msg_hex": forged_msg.hex(), "mac_hex": (b"\x00" * 32).hex()})
    check("mac verify rejects bad mac", status == 400 and body.get("valid") is False, (status, body))


def test_requests_log():
    log_path = os.path.join(STATE, "requests.log")
    with open(log_path) as f:
        lines = f.read().strip().splitlines()
    check("requests log written", len(lines) > 0)
    sample = [ln for ln in lines if "/api/version" in ln]
    check("requests log format", all(len(ln.split()) == 3 for ln in lines[:20]) and sample, lines[:3])


def main():
    _self_check_sha256()
    print("sha256 reference self-check OK")
    start_app()
    try:
        test_version()
        test_padding_oracle()
        test_jwt_weak_secret()
        test_jwt_alg_confusion()
        test_gcm_nonce_reuse()
        test_ecdsa_k_reuse()
        test_ed25519_malleability()
        test_mac_length_extension()
        test_requests_log()
    finally:
        stop_app()
    if FAILURES:
        print("FAILED: %d (%s)" % (len(FAILURES), ", ".join(FAILURES)))
        sys.exit(1)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
