#!/usr/bin/env python3
"""Independent RLPx *recipient* for loopback interop tests of zest's p2p stack.

    python3 -I tools/rlpx-testpeer.py [port]        # listens on 127.0.0.1 only, serves ONE connection

Written from the devp2p specs (rlpx.md, EIP-8, caps/eth.md) without looking at zest's code paths:
secp256k1 ECDH/AES/HMAC/SHA-256 from `cryptography`, Keccak-256, RLP, ECDSA public-key recovery and
a Snappy block decoder/encoder in plain Python (Snappy via libsnappy if present). It prints its
enode, accepts one connection, does auth/ack, Hello, eth/69 Status, then waits for a Disconnect
and checks every MAC on the way. Exit code 0 only if the whole exchange verified.
"""
import ctypes, hashlib, hmac, os, socket, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization

# --- keccak-256 -------------------------------------------------------------------------
RC = [0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081,
      0x8000000000008009, 0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B,
      0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800A,
      0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M64 = (1 << 64) - 1

def rol(v, n):
    return ((v << n) | (v >> (64 - n))) & M64 if n else v

def keccak_f(A):
    for rc in RC:
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rol(C[(x + 1) % 5], 1) for x in range(5)]
        A = [[A[x][y] ^ D[x] for y in range(5)] for x in range(5)]
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rol(A[x][y], ROT[x][y])
        A = [[B[x][y] ^ ((~B[(x + 1) % 5][y]) & B[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        A[0][0] ^= rc
    return A

class Keccak:
    RATE = 136
    def __init__(self, data=b""):
        self.A = [[0] * 5 for _ in range(5)]
        self.buf = b""
        self.update(data)
    def copy(self):
        k = Keccak(); k.A = [r[:] for r in self.A]; k.buf = self.buf; return k
    def _absorb(self, block):
        for i in range(self.RATE // 8):
            x, y = i % 5, i // 5
            self.A[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        self.A = keccak_f(self.A)
    def update(self, data):
        self.buf += data
        while len(self.buf) >= self.RATE:
            self._absorb(self.buf[:self.RATE]); self.buf = self.buf[self.RATE:]
        return self
    def digest(self):
        k = self.copy()
        pad = bytearray(k.RATE - len(k.buf)); pad[0] ^= 0x01; pad[-1] ^= 0x80
        k._absorb(k.buf + bytes(pad))
        out = b"".join(k.A[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
        return out

def keccak(*parts):
    return Keccak(b"".join(parts)).digest()

assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

# --- RLP ------------------------------------------------------------------------------------
def rlp_dec(b, i=0):
    """Return (item, next_index); item is bytes or list."""
    p = b[i]
    if p < 0x80: return bytes([p]), i + 1
    if p < 0xb8: n = p - 0x80; return b[i + 1:i + 1 + n], i + 1 + n
    if p < 0xc0:
        ll = p - 0xb7; n = int.from_bytes(b[i + 1:i + 1 + ll], "big"); s = i + 1 + ll; return b[s:s + n], s + n
    if p < 0xf8: n = p - 0xc0; s = i + 1
    else: ll = p - 0xf7; n = int.from_bytes(b[i + 1:i + 1 + ll], "big"); s = i + 1 + ll
    out, j = [], s
    while j < s + n:
        it, j = rlp_dec(b, j); out.append(it)
    if j != s + n: raise ValueError("bad rlp list")
    return out, s + n

def rlp_enc(x):
    if isinstance(x, int): x = x.to_bytes((x.bit_length() + 7) // 8, "big")
    if isinstance(x, bytes):
        if len(x) == 1 and x[0] < 0x80: return x
        return hdr(0x80, len(x)) + x
    body = b"".join(rlp_enc(e) for e in x)
    return hdr(0xc0, len(body)) + body

def hdr(base, n):
    if n < 56: return bytes([base + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(nb)]) + nb

def u(b): return int.from_bytes(b, "big")

# --- secp256k1 (recovery only; ECDH via `cryptography`) -----------------------------------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def padd(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else: l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def pmul(k, pt):
    r = None
    while k:
        if k & 1: r = padd(r, pt)
        pt = padd(pt, pt); k >>= 1
    return r

def recover(msg32, sig65):
    r, s, v = u(sig65[:32]), u(sig65[32:64]), sig65[64]
    x = r
    y = pow((x * x * x + 7) % P, (P + 1) // 4, P)
    if y % 2 != v: y = P - y
    R = (x, y)
    z = u(msg32)
    rinv = pow(r, -1, N)
    Q = padd(pmul(s * rinv % N, R), pmul((-z * rinv) % N, G))
    return Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")

def pub64(priv):
    return priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]

def ecdh(priv, pub64_):
    pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), b"\x04" + pub64_)
    return priv.exchange(ec.ECDH(), pk)

# --- ECIES --------------------------------------------------------------------------------
def kdf(z): return hashlib.sha256(b"\x00\x00\x00\x01" + z).digest()

def ecies_decrypt(priv, msg, ad):
    z = ecdh(priv, msg[1:65]); k = kdf(z); ke, km = k[:16], hashlib.sha256(k[16:]).digest()
    iv, c, d = msg[65:81], msg[81:-32], msg[-32:]
    if not hmac.compare_digest(hmac.new(km, iv + c + ad, hashlib.sha256).digest(), d): raise ValueError("ecies mac")
    return Cipher(algorithms.AES(ke), modes.CTR(iv)).decryptor().update(c)

def ecies_encrypt(pub, m, ad):
    e = ec.generate_private_key(ec.SECP256K1()); z = ecdh(e, pub); k = kdf(z)
    ke, km = k[:16], hashlib.sha256(k[16:]).digest(); iv = os.urandom(16)
    c = Cipher(algorithms.AES(ke), modes.CTR(iv)).encryptor().update(m)
    return b"\x04" + pub64(e) + iv + c + hmac.new(km, iv + c + ad, hashlib.sha256).digest()

# --- snappy (decoder in Python; encoder emits literals only, which is valid Snappy) -------
def snappy_dec(b):
    n, sh, i = 0, 0, 0
    while True:
        c = b[i]; i += 1; n |= (c & 0x7f) << sh; sh += 7
        if c < 0x80: break
    out = bytearray()
    while i < len(b):
        t = b[i]; i += 1; k = t & 3
        if k == 0:
            l = t >> 2
            if l >= 60: nb = l - 59; l = int.from_bytes(b[i:i + nb], "little"); i += nb
            l += 1; out += b[i:i + l]; i += l; continue
        if k == 1: l = ((t >> 2) & 7) + 4; off = ((t >> 5) << 8) | b[i]; i += 1
        elif k == 2: l = (t >> 2) + 1; off = int.from_bytes(b[i:i + 2], "little"); i += 2
        else: l = (t >> 2) + 1; off = int.from_bytes(b[i:i + 4], "little"); i += 4
        if off == 0 or off > len(out): raise ValueError("snappy offset")
        for _ in range(l): out.append(out[-off])
    if len(out) != n: raise ValueError("snappy length")
    return bytes(out)

def snappy_enc(b):
    v, out = len(b), bytearray()
    while v >= 0x80: out.append((v & 0x7f) | 0x80); v >>= 7
    out.append(v)
    for j in range(0, len(b), 60):
        chunk = b[j:j + 60]; out.append((len(chunk) - 1) << 2); out += chunk
    return bytes(out)

# --- frames -------------------------------------------------------------------------------
class Session:
    def __init__(self, aes, mac, egress, ingress):
        z = bytes(16)
        self.enc = Cipher(algorithms.AES(aes), modes.CTR(z)).encryptor()
        self.dec = Cipher(algorithms.AES(aes), modes.CTR(z)).decryptor()
        self.macc = Cipher(algorithms.AES(mac), modes.ECB()).encryptor()
        self.eg, self.ing = egress, ingress
    def _hmac(self, st, ct):
        seed = bytes(a ^ b for a, b in zip(self.macc.update(st.digest()[:16]), ct)); st.update(seed); return st.digest()[:16]
    def _fmac(self, st, ct):
        st.update(ct); d = st.digest()[:16]
        st.update(bytes(a ^ b for a, b in zip(self.macc.update(d), d))); return st.digest()[:16]
    def write(self, sock, data):
        h = len(data).to_bytes(3, "big") + b"\xc2\x80\x80"; h += bytes(16 - len(h))
        hc = self.enc.update(h); out = hc + self._hmac(self.eg, hc)
        body = data + bytes((-len(data)) % 16); bc = self.enc.update(body)
        sock.sendall(out + bc + self._fmac(self.eg, bc))
    def read(self, sock):
        h = recvn(sock, 32)
        if not hmac.compare_digest(self._hmac(self.ing, h[:16]), h[16:]): raise ValueError("header mac")
        size = u(self.dec.update(h[:16])[:3])
        b = recvn(sock, size + (-size) % 16 + 16)
        if not hmac.compare_digest(self._fmac(self.ing, b[:-16]), b[-16:]): raise ValueError("frame mac")
        return self.dec.update(b[:-16])[:size]

def recvn(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c: raise EOFError("closed after %d of %d bytes" % (len(out), n))
        out += c
    return out

def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 30399
    key = ec.generate_private_key(ec.SECP256K1())
    me = pub64(key)
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(1)
    print("enode://%s@127.0.0.1:%d" % (me.hex(), port), flush=True)
    c, _ = srv.accept(); c.settimeout(10)
    pre = recvn(c, 2); auth = pre + recvn(c, u(pre))
    body, _ = rlp_dec(ecies_decrypt(key, auth[2:], pre))
    sig, a_pub, a_nonce = body[0], body[1], body[2]
    a_eph = recover(bytes(x ^ y for x, y in zip(ecdh(key, a_pub), a_nonce)), sig)
    print("peer: auth ok, version", u(body[3]), "initiator", a_pub.hex()[:16] + "...", flush=True)
    eph = ec.generate_private_key(ec.SECP256K1()); nonce = os.urandom(32)
    ack_body = rlp_enc([pub64(eph), nonce, 4]) + os.urandom(150)
    size = (len(ack_body) + 113).to_bytes(2, "big")
    ack = size + ecies_encrypt(a_pub, ack_body, size)
    c.sendall(ack)
    ek = ecdh(eph, a_eph)
    shared = keccak(ek, keccak(nonce, a_nonce)); aes = keccak(ek, shared); mac = keccak(ek, aes)
    xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
    s = Session(aes, mac, Keccak(xor(mac, a_nonce) + ack), Keccak(xor(mac, nonce) + auth))
    caps = [[b"eth", 68], [b"eth", 69], [b"snap", 1]]
    s.write(c, rlp_enc(0) + rlp_enc([5, b"py-testpeer/0", caps, 0, me]))
    f = s.read(c); code, i = rlp_dec(f)
    hello, _ = rlp_dec(f, i)
    assert u(code) == 0, "expected Hello"
    assert hello[4] == a_pub, "Hello id != handshake key"
    print("peer: hello from", hello[1].decode(), "caps", [(n.decode(), u(v)) for n, v in hello[2]], flush=True)
    genesis = bytes.fromhex("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3")
    status = rlp_enc([69, 1, genesis, [bytes.fromhex("07c9462e"), 0], 0, 23000000, b"\xab" * 32])
    s.write(c, rlp_enc(0x10) + snappy_enc(status))
    got_status = False
    while True:
        f = s.read(c); code, i = rlp_dec(f); code = u(code); payload, _ = rlp_dec(snappy_dec(f[i:]))
        if code == 0x10:
            got_status = True
            print("peer: status", [x.hex() if isinstance(x, bytes) else [y.hex() for y in x] for x in payload], flush=True)
        elif code == 0x01:
            print("peer: disconnect", payload, flush=True)
            break
        else:
            print("peer: message", hex(code), flush=True)
    c.close()
    sys.exit(0 if got_status else 1)

if __name__ == "__main__":
    main()
