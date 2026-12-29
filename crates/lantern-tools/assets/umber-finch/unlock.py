#!/usr/bin/env python3
"""Umber-Finch container unlock: pure-stdlib AES-256-GCM.

Usage: unlock.py <bin.b64> <key-hex> <out-dir>
Reads the base64 container, tries each chunk in order
(u32_be(L) || nonce[12] || ct || tag[16]); the first chunk whose GCM tag
verifies wins. Writes descriptor.json, core.wasm and collector-linux.py
into <out-dir>.

Reference: the audited Claude Desktop umber-finch container format
(LiteLoaderCC disclosure); re-implemented clean-room from the published
format spec. No AAD, 12-byte nonces, 16-byte tags.
"""

import base64
import json
import struct
import sys

# ---- minimal AES-256 (encrypt-only, used by GCM) ---------------------------
SBOX = None


def _build_sbox():
    global SBOX
    sbox = [0] * 256
    p = q = 1
    while True:
        # multiply p by 3 in GF(2^8)
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        # divide q by 3 in GF(2^8)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        rotl = lambda x, s: ((x << s) | (x >> (8 - s))) & 0xFF
        x = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    SBOX = sbox


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _key_expansion(key):
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        words.append([words[i - nk][j] ^ t[j] for j in range(4)])
    return words, nr


def _aes_encrypt_block(words, nr, block):
    state = [list(block[i::4]) for i in range(4)]  # column-major

    def add_rk(rnd):
        for c in range(4):
            w = words[rnd * 4 + c]
            for r in range(4):
                state[r][c] ^= w[r]

    add_rk(0)
    for rnd in range(1, nr + 1):
        for r in range(4):
            for c in range(4):
                state[r][c] = SBOX[state[r][c]]
        # shift rows
        for r in range(1, 4):
            state[r] = state[r][r:] + state[r][:r]
        if rnd != nr:
            # mix columns
            for c in range(4):
                a = [state[r][c] for r in range(4)]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                for r in range(4):
                    state[r][c] = a[r] ^ t ^ _xtime(a[r] ^ a[(r + 1) % 4])
        add_rk(rnd)
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _ghash(h, aad, ct):
    """GHASH over aad||ct||lengths, single implementation."""
    def mul(x, yv):
        # Standard GF(2^128) multiply per SP 800-38D: consume x MSB-first,
        # shift V right, reduce with R = 0xe1 << 120.
        xi = int.from_bytes(x, "big")
        v = int.from_bytes(yv, "big")
        r = 0xE1 << 120
        z = 0
        for i in range(128):
            if (xi >> (127 - i)) & 1:
                z ^= v
            if v & 1:
                v = (v >> 1) ^ r
            else:
                v >>= 1
        return z.to_bytes(16, "big")

    y = b"\0" * 16

    def process(data):
        nonlocal y
        for i in range(0, len(data), 16):
            blk = data[i:i + 16].ljust(16, b"\0")
            y = mul(bytes(a ^ b for a, b in zip(y, blk)), h)

    if aad:
        process(aad)
    process(ct)
    process(struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    return bytes(y)


def decrypt_gcm(key, nonce, ct, tag):
    _build_sbox()
    words, nr = _key_expansion(key)
    # H = AES(K, 0^128)
    h = _aes_encrypt_block(words, nr, bytes(16))
    # counter 1 -> J0; large nonces not needed (ours are 12 bytes)
    j0 = nonce + b"\x00\x00\x00\x01"
    # E(K, J0) for tag check
    ek_j0 = _aes_encrypt_block(words, nr, j0)
    # J1.. for ciphertext
    plain = bytearray()
    counter = int.from_bytes(j0[12:], "big")
    for i in range(0, len(ct), 16):
        counter += 1
        cb = _aes_encrypt_block(words, nr, nonce + counter.to_bytes(4, "big"))
        blk = ct[i:i + 16]
        plain.extend(a ^ b for a, b in zip(blk, cb))
    s = _ghash(h, b"", bytes(ct))
    expected = bytes(a ^ b for a, b in zip(s, ek_j0))
    if expected != tag:
        raise ValueError("GCM tag mismatch")
    return bytes(plain)


def main():
    if len(sys.argv) < 4:
        print("usage: unlock.py <bin.b64> <key-hex> <out-dir>", file=sys.stderr)
        return 2
    bin_b64, key_hex, out_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    key = bytes.fromhex(key_hex)
    if len(key) != 32:
        print("key must be 32 bytes (64 hex chars)", file=sys.stderr)
        return 2
    with open(bin_b64, "rb") as f:
        raw = f.read()
    try:
        bin_data = base64.b64decode("".join(raw.decode("ascii").split()))
    except (UnicodeDecodeError, ValueError):
        bin_data = raw  # already the raw container binary
    pt = None
    off = 0
    while off + 4 <= len(bin_data):
        (l,) = struct.unpack(">I", bin_data[off:off + 4])
        body = bin_data[off + 4:off + 4 + l]
        if len(body) >= 12 + 16:
            nonce, rest = body[:12], body[12:]
            ct, tag = rest[:-16], rest[-16:]
            try:
                pt = decrypt_gcm(key, nonce, ct, tag)
                break
            except ValueError:
                pass
        off += 4 + l
    if pt is None:
        print("unlock failed: no chunk authenticated (wrong key?)", file=sys.stderr)
        return 1
    (hlen,) = struct.unpack(">I", pt[:4])
    descriptor = pt[4:4 + hlen].decode()
    wasm = pt[4 + hlen:]
    with open(f"{out_dir}/descriptor.json", "w") as f:
        f.write(descriptor)
    with open(f"{out_dir}/core.wasm", "wb") as f:
        f.write(wasm)
    n_fields = sum(len(c["fields"]) for c in json.loads(descriptor)["categories"])
    print(f"unlocked: descriptor ({n_fields} fields) + wasm core ({len(wasm)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
