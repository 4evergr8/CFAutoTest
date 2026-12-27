# -*- coding: utf-8 -*-
"""ECH(TLS Encrypted ClientHello, RFC 9849) + TLS1.3 最小客户端
按 mihomo 的方式(outer SNI=public_name, 内层真实 SNI 用 HPKE 加密)向 CF 边缘 IP 发请求。
X25519 / AES-GCM / ChaCha20-Poly1305 直接 ctypes 调系统 libcrypto(OpenSSL), 不依赖 cryptography。
"""
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import os
import socket
import struct
import time

# ---------------- libcrypto (ctypes) 封装 ----------------
_CRYPTO = None
_CRYPTO_LIB = None            # 可外部指定 libcrypto 路径; None 时自动查找
_NID_X25519 = 1034
_CTRL_SET_IVLEN = 0x9
_CTRL_GET_TAG = 0x10
_CTRL_SET_TAG = 0x11


def _bptr(data):
    return ctypes.cast(ctypes.c_char_p(data), ctypes.c_void_p)


def _bind(lib):
    ci, cv, cs = ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t
    pcs, pci = ctypes.POINTER(cs), ctypes.POINTER(ci)
    specs = [
        ("EVP_CIPHER_CTX_new", [], cv),
        ("EVP_CIPHER_CTX_free", [cv], None),
        ("EVP_aes_128_gcm", [], cv),
        ("EVP_aes_256_gcm", [], cv),
        ("EVP_chacha20_poly1305", [], cv),
        ("EVP_EncryptInit_ex", [cv, cv, cv, cv, cv], ci),
        ("EVP_EncryptUpdate", [cv, cv, pci, cv, ci], ci),
        ("EVP_EncryptFinal_ex", [cv, cv, pci], ci),
        ("EVP_DecryptInit_ex", [cv, cv, cv, cv, cv], ci),
        ("EVP_DecryptUpdate", [cv, cv, pci, cv, ci], ci),
        ("EVP_DecryptFinal_ex", [cv, cv, pci], ci),
        ("EVP_CIPHER_CTX_ctrl", [cv, ci, ci, cv], ci),
        ("EVP_PKEY_new_raw_private_key", [ci, cv, cv, cs], cv),
        ("EVP_PKEY_new_raw_public_key", [ci, cv, cv, cs], cv),
        ("EVP_PKEY_get_raw_public_key", [cv, cv, pcs], ci),
        ("EVP_PKEY_CTX_new", [cv, cv], cv),
        ("EVP_PKEY_CTX_free", [cv], None),
        ("EVP_PKEY_derive_init", [cv], ci),
        ("EVP_PKEY_derive_set_peer", [cv, cv], ci),
        ("EVP_PKEY_derive", [cv, cv, pcs], ci),
    ]
    for name, argt, rt in specs:
        fn = getattr(lib, name)
        fn.argtypes = argt
        fn.restype = rt


def _lib():
    global _CRYPTO
    if _CRYPTO is None:
        path = _CRYPTO_LIB or ctypes.util.find_library("crypto") or "libcrypto.so.3"
        lib = ctypes.CDLL(path)
        _bind(lib)
        _CRYPTO = lib
    return _CRYPTO


def _ck(rv, what="openssl"):
    if rv != 1:
        raise RuntimeError(f"{what} failed")


class _AEAD:
    _FN = {"aes128": "EVP_aes_128_gcm", "aes256": "EVP_aes_256_gcm",
           "chacha": "EVP_chacha20_poly1305"}
    _KEYLEN = {"aes128": 16, "aes256": 32, "chacha": 32}

    def __init__(self, kind, key):
        if len(key) != self._KEYLEN[kind]:
            raise ValueError("bad key length")
        self.cipher = getattr(_lib(), self._FN[kind])()
        self.key = key

    def encrypt(self, nonce, data, aad=b""):
        lib = _lib()
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            _ck(lib.EVP_EncryptInit_ex(ctx, self.cipher, None, None, None))
            _ck(lib.EVP_CIPHER_CTX_ctrl(ctx, _CTRL_SET_IVLEN, len(nonce), None))
            _ck(lib.EVP_EncryptInit_ex(ctx, None, None, _bptr(self.key), _bptr(nonce)))
            outl = ctypes.c_int(0)
            if aad:
                _ck(lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), _bptr(aad), len(aad)))
            buf = ctypes.create_string_buffer(len(data) + 16)
            n = 0
            if data:
                _ck(lib.EVP_EncryptUpdate(
                    ctx, ctypes.c_void_p(ctypes.addressof(buf)), ctypes.byref(outl),
                    _bptr(data), len(data)))
                n = outl.value
            fin = ctypes.c_int(0)
            _ck(lib.EVP_EncryptFinal_ex(
                ctx, ctypes.c_void_p(ctypes.addressof(buf) + n), ctypes.byref(fin)))
            n += fin.value
            tag = ctypes.create_string_buffer(16)
            _ck(lib.EVP_CIPHER_CTX_ctrl(
                ctx, _CTRL_GET_TAG, 16, ctypes.c_void_p(ctypes.addressof(tag))))
            return buf.raw[:n] + tag.raw[:16]
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    def decrypt(self, nonce, data, aad=b""):
        lib = _lib()
        if len(data) < 16:
            raise ValueError("aead data too short")
        ct, tag = data[:-16], data[-16:]
        ctx = lib.EVP_CIPHER_CTX_new()
        try:
            _ck(lib.EVP_DecryptInit_ex(ctx, self.cipher, None, None, None))
            _ck(lib.EVP_CIPHER_CTX_ctrl(ctx, _CTRL_SET_IVLEN, len(nonce), None))
            _ck(lib.EVP_DecryptInit_ex(ctx, None, None, _bptr(self.key), _bptr(nonce)))
            outl = ctypes.c_int(0)
            if aad:
                _ck(lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outl), _bptr(aad), len(aad)))
            buf = ctypes.create_string_buffer(len(ct) + 16)
            n = 0
            if ct:
                _ck(lib.EVP_DecryptUpdate(
                    ctx, ctypes.c_void_p(ctypes.addressof(buf)), ctypes.byref(outl),
                    _bptr(ct), len(ct)))
                n = outl.value
            _ck(lib.EVP_CIPHER_CTX_ctrl(ctx, _CTRL_SET_TAG, 16, _bptr(tag)))
            fin = ctypes.c_int(0)
            if lib.EVP_DecryptFinal_ex(
                    ctx, ctypes.c_void_p(ctypes.addressof(buf) + n), ctypes.byref(fin)) != 1:
                raise ValueError("aead tag mismatch")
            return buf.raw[:n + fin.value]
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)


class AESGCM:
    def __init__(self, key):
        self._a = _AEAD("aes128" if len(key) == 16 else "aes256", key)

    def encrypt(self, nonce, data, associated_data=None):
        return self._a.encrypt(nonce, data, associated_data or b"")

    def decrypt(self, nonce, data, associated_data=None):
        return self._a.decrypt(nonce, data, associated_data or b"")


class ChaCha20Poly1305:
    def __init__(self, key):
        self._a = _AEAD("chacha", key)

    def encrypt(self, nonce, data, associated_data=None):
        return self._a.encrypt(nonce, data, associated_data or b"")

    def decrypt(self, nonce, data, associated_data=None):
        return self._a.decrypt(nonce, data, associated_data or b"")


class X25519PublicKey:
    def __init__(self, raw):
        self._raw = raw
        self._pkey = None

    @classmethod
    def from_public_bytes(cls, raw):
        return cls(raw)

    def public_bytes_raw(self):
        return self._raw

    def _key(self):
        if self._pkey is None:
            lib = _lib()
            p = lib.EVP_PKEY_new_raw_public_key(
                _NID_X25519, None, _bptr(self._raw), len(self._raw))
            if not p:
                raise RuntimeError("EVP_PKEY_new_raw_public_key failed")
            self._pkey = p
        return self._pkey


class X25519PrivateKey:
    def __init__(self, raw):
        self._raw = raw
        self._pkey = None

    @classmethod
    def generate(cls):
        return cls(os.urandom(32))

    def _key(self):
        if self._pkey is None:
            lib = _lib()
            p = lib.EVP_PKEY_new_raw_private_key(_NID_X25519, None, _bptr(self._raw), 32)
            if not p:
                raise RuntimeError("EVP_PKEY_new_raw_private_key failed")
            self._pkey = p
        return self._pkey

    def public_key(self):
        lib = _lib()
        buf = ctypes.create_string_buffer(32)
        n = ctypes.c_size_t(32)
        _ck(lib.EVP_PKEY_get_raw_public_key(
            self._key(), ctypes.c_void_p(ctypes.addressof(buf)), ctypes.byref(n)))
        return X25519PublicKey(buf.raw[:n.value])

    def exchange(self, peer):
        lib = _lib()
        ctx = lib.EVP_PKEY_CTX_new(self._key(), None)
        if not ctx:
            raise RuntimeError("EVP_PKEY_CTX_new failed")
        try:
            _ck(lib.EVP_PKEY_derive_init(ctx))
            _ck(lib.EVP_PKEY_derive_set_peer(ctx, peer._key()))
            buf = ctypes.create_string_buffer(32)
            n = ctypes.c_size_t(32)
            _ck(lib.EVP_PKEY_derive(
                ctx, ctypes.c_void_p(ctypes.addressof(buf)), ctypes.byref(n)))
            return buf.raw[:n.value]
        finally:
            lib.EVP_PKEY_CTX_free(ctx)

ECH_VERSION = 0xFE0D
KEM_X25519_SHA256 = 0x0020
KDF_HKDF_SHA256 = 0x0001
AEAD_AES_128_GCM = 0x0001


# ---------------- HKDF / HPKE ----------------
def hkdf_extract(salt, ikm, hashfn=hashlib.sha256):
    if not salt:
        salt = b"\x00" * hashfn().digest_size
    return hmac.new(salt, ikm, hashfn).digest()


def hkdf_expand(prk, info, length, hashfn=hashlib.sha256):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashfn).digest()
        out += t
        i += 1
    return out[:length]


def _hpke_extract(salt, suite_id, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _hpke_expand(prk, suite_id, label, info, length):
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite_id + label + info, length)


def hpke_setup_base(pkR_bytes, info):
    """返回 (pkE_bytes, key, base_nonce)  DHKEM(X25519)+HKDF-SHA256+AES-128-GCM base mode"""
    kem = b"KEM" + struct.pack(">H", KEM_X25519_SHA256)
    suite = b"HPKE" + struct.pack(">HHH", KEM_X25519_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM)
    skE = X25519PrivateKey.generate()
    pkE = skE.public_key().public_bytes_raw()
    dh = skE.exchange(X25519PublicKey.from_public_bytes(pkR_bytes))
    eae_prk = _hpke_extract(b"", kem, b"eae_prk", dh)
    shared = _hpke_expand(eae_prk, kem, b"shared_secret", pkE + pkR_bytes, 32)
    psk_id_hash = _hpke_extract(b"", suite, b"psk_id_hash", b"")
    info_hash = _hpke_extract(b"", suite, b"info_hash", info)
    ks_ctx = b"\x00" + psk_id_hash + info_hash
    secret = _hpke_extract(shared, suite, b"secret", b"")
    key = _hpke_expand(secret, suite, b"key", ks_ctx, 16)
    nonce = _hpke_expand(secret, suite, b"base_nonce", ks_ctx, 12)
    return pkE, key, nonce


# ---------------- ECHConfig ----------------
def parse_ech_config_list(data):
    n = struct.unpack(">H", data[:2])[0]
    p, end = 2, 2 + n
    while p < end:
        ver, ln = struct.unpack(">HH", data[p:p + 4])
        cfg = data[p:p + 4 + ln]
        p += 4 + ln
        if ver != ECH_VERSION:
            continue
        c = cfg[4:]
        q = 0
        config_id = c[q]; q += 1
        kem_id = struct.unpack(">H", c[q:q + 2])[0]; q += 2
        pk_len = struct.unpack(">H", c[q:q + 2])[0]; q += 2
        pubkey = c[q:q + pk_len]; q += pk_len
        cs_len = struct.unpack(">H", c[q:q + 2])[0]; q += 2
        suites = [struct.unpack(">HH", c[q + i:q + i + 4]) for i in range(0, cs_len, 4)]
        q += cs_len
        max_name = c[q]; q += 1
        pn_len = c[q]; q += 1
        public_name = c[q:q + pn_len].decode(); q += pn_len
        return cfg, {"config_id": config_id, "kem_id": kem_id, "public_key": pubkey,
                     "suites": suites, "max_name_len": max_name, "public_name": public_name,
                     "version": ver}
    raise ValueError("no usable ECHConfig")


def fetch_ech_config(name="cloudflare-ech.com", dns="223.5.5.5", sni="dns.alidns.com", timeout=5):
    """DoT 查 HTTPS(65) 记录，取 ech 参数(ECHConfigList)"""
    import ssl
    pkt = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.rstrip(".").split("."):
        pkt += bytes([len(part)]) + part.encode()
    pkt += b"\x00" + struct.pack(">HH", 65, 1)
    ctx = ssl.create_default_context()
    s = ctx.wrap_socket(socket.create_connection((dns, 853), timeout), server_hostname=sni)
    s.sendall(struct.pack(">H", len(pkt)) + pkt)
    n = struct.unpack(">H", s.recv(2))[0]
    buf = b""
    while len(buf) < n:
        buf += s.recv(n - len(buf))
    s.close()

    def skip(b, i):
        while True:
            x = b[i]
            if x == 0:
                return i + 1
            if x & 0xC0 == 0xC0:
                return i + 2
            i += 1 + x

    qd, an = struct.unpack(">HH", buf[4:8])
    i = 12
    for _ in range(qd):
        i = skip(buf, i) + 4
    for _ in range(an):
        i = skip(buf, i)
        typ, cls, ttl, rdlen = struct.unpack(">HHIH", buf[i:i + 10]); i += 10
        rd = buf[i:i + rdlen]; i += rdlen
        if typ != 65:
            continue
        q = 2
        q = skip(rd, q)
        while q < len(rd):
            key, plen = struct.unpack(">HH", rd[q:q + 4]); q += 4
            val = rd[q:q + plen]; q += plen
            if key == 5:
                return val
    raise ValueError("no ech param")


# ---------------- TLS helpers ----------------
def ext(t, data):
    return struct.pack(">HH", t, len(data)) + data


def hkdf_expand_label(secret, label, context, length, hashfn=hashlib.sha256):
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(secret, info, length, hashfn)


def derive_secret(secret, label, transcript_hash, hashfn):
    return hkdf_expand_label(secret, label, transcript_hash, hashfn().digest_size, hashfn)


def hs_msg(mtype, body):
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def make_record(ctype, payload, ver=b"\x03\x03"):
    return bytes([ctype]) + ver + struct.pack(">H", len(payload)) + payload


class Cipher:
    def __init__(self, kind, key, iv):
        self.iv = iv
        self.seq = 0
        self.aead = AESGCM(key) if kind in ("aes128", "aes256") else ChaCha20Poly1305(key)

    def _nonce(self):
        s = self.seq.to_bytes(12, "big")
        return bytes(a ^ b for a, b in zip(self.iv, s))

    def encrypt_record(self, data, inner_type=0x17):
        pt = data + bytes([inner_type])
        hdr = bytes([0x17]) + b"\x03\x03" + struct.pack(">H", len(pt) + 16)
        ct = self.aead.encrypt(self._nonce(), pt, hdr)
        self.seq += 1
        return hdr + ct

    def decrypt_record(self, ct, hdr):
        pt = self.aead.decrypt(self._nonce(), ct, hdr)
        self.seq += 1
        i = len(pt) - 1
        while i >= 0 and pt[i] == 0:
            i -= 1
        return pt[:i], pt[i]


def traffic_keys(kind, secret, hashfn):
    klen = 16 if kind == "aes128" else 32
    key = hkdf_expand_label(secret, b"key", b"", klen, hashfn)
    iv = hkdf_expand_label(secret, b"iv", b"", 12, hashfn)
    return Cipher(kind, key, iv)


SUITES = {0x1301: ("aes128", hashlib.sha256),
          0x1302: ("aes256", hashlib.sha384),
          0x1303: ("chacha", hashlib.sha256)}


class TLSConn:
    def __init__(self, ip, port=443, timeout=5.0):
        self.s = socket.create_connection((ip, port), timeout)
        self.s.settimeout(timeout)
        self.buf = b""

    def send_raw(self, data):
        self.s.sendall(data)

    def _read_exact(self, n):
        while len(self.buf) < n:
            d = self.s.recv(max(4096, n - len(self.buf)))
            if not d:
                raise EOFError("eof")
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_record(self):
        hdr = self._read_exact(5)
        ln = struct.unpack(">H", hdr[3:5])[0]
        body = self._read_exact(ln)
        return hdr[0], hdr, body

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def build_client_hello(host, cfg, cfg_bytes):
    rand_inner = os.urandom(32)
    rand_outer = os.urandom(32)
    sid = os.urandom(32)
    ks_priv = X25519PrivateKey.generate()
    ks_pub = ks_priv.public_key().public_bytes_raw()

    def sni_ext(name):
        hb = name.encode()
        return ext(0, struct.pack(">HBH", len(hb) + 3, 0, len(hb)) + hb)

    sig_algs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0806]
    common = [
        ext(0x000A, struct.pack(">H", 2) + struct.pack(">H", 0x001D)),
        ext(0x000B, b"\x01\x00"),
        ext(0x000D, struct.pack(">H", len(sig_algs) * 2) + b"".join(struct.pack(">H", x) for x in sig_algs)),
        ext(0x0010, b"\x00\x09\x08http/1.1"),
        ext(0x002B, b"\x02\x03\x04"),
        ext(0x002D, b"\x01\x01"),
        ext(0x0033, struct.pack(">H", 36) + struct.pack(">HH", 0x001D, 32) + ks_pub),
    ]
    cipher_suites = struct.pack(">H", 6) + b"\x13\x01\x13\x02\x13\x03"

    def ch_body(random, name, exts_bytes, session_id):
        return (b"\x03\x03" + random + bytes([len(session_id)]) + session_id + cipher_suites
                + b"\x01\x00" + struct.pack(">H", len(exts_bytes)) + exts_bytes)

    inner_exts = sni_ext(host) + b"".join(common) + ext(0xFE0D, b"\x01")
    inner_body = ch_body(rand_inner, host, inner_exts, sid)
    inner_msg = hs_msg(1, inner_body)

    enc_body = ch_body(rand_inner, host, inner_exts, b"")
    pad = max(0, cfg["max_name_len"] - len(host)) if cfg["max_name_len"] else 0
    enc = bytearray(enc_body + b"\x00" * pad)
    L = len(enc)
    N = 31 - ((L - 1) % 32)
    enc += b"\x00" * N

    info = b"tls ech\x00" + cfg_bytes
    pkE, hpke_key, hpke_nonce = hpke_setup_base(cfg["public_key"], info)
    ct_len = len(enc) + 16
    cs_bytes = struct.pack(">HH", KDF_HKDF_SHA256, AEAD_AES_128_GCM)

    def ech_outer_ext(payload):
        return ext(0xFE0D, b"\x00" + cs_bytes + bytes([cfg["config_id"]])
                   + struct.pack(">H", len(pkE)) + pkE + struct.pack(">H", len(payload)) + payload)

    def outer_body(payload):
        exts = sni_ext(cfg["public_name"]) + b"".join(common) + ech_outer_ext(payload)
        return ch_body(rand_outer, cfg["public_name"], exts, sid)

    aad = outer_body(b"\x00" * ct_len)
    ciphertext = AESGCM(hpke_key).encrypt(hpke_nonce, bytes(enc), aad)
    outer_msg = hs_msg(1, outer_body(ciphertext))
    return {"record": make_record(0x16, outer_msg, b"\x03\x01"),
            "inner_msg": inner_msg, "rand_inner": rand_inner, "ks_priv": ks_priv,
            "outer_msg": outer_msg}


def ech_tls_connect(ip, host, port=443, timeout=5.0, ech_list=None):
    """TCP -> ECH ClientHello -> ServerHello(校验 ECH) -> 完整 TLS1.3 握手。
    返回 (TLSConn, cli_ap Cipher, srv_ap Cipher, info_dict)；失败抛异常。
    """
    t0 = time.perf_counter()
    info = {"ech": "", "tcp_ms": 0, "tls_ms": 0}
    if ech_list is None:
        ech_list = fetch_ech_config()
    cfg_bytes, cfg = parse_ech_config_list(ech_list)
    conn = TLSConn(ip, port, timeout)
    info["tcp_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    try:
        cl = build_client_hello(host, cfg, cfg_bytes)
        conn.send_raw(cl["record"])
        ctype, hdr, body = conn.read_record()
        if ctype != 0x16:
            raise RuntimeError(f"unexpected record {ctype}")
        if body[0] != 2:
            raise RuntimeError(f"unexpected handshake {body[0]}")
        mlen = int.from_bytes(body[1:4], "big")
        sh_msg = body[:4 + mlen]
        sh = sh_msg[4:]
        srand = sh[2:34]
        q = 34
        sid_len = sh[q]; q += 1 + sid_len
        suite = struct.unpack(">H", sh[q:q + 2])[0]; q += 2
        q += 1  # compression
        ext_len = struct.unpack(">H", sh[q:q + 2])[0]; q += 2
        exts = sh[q:q + ext_len]
        srv_share = None
        srv_ver = None
        e2 = 0
        while e2 + 4 <= len(exts):
            et, el = struct.unpack(">HH", exts[e2:e2 + 4]); e2 += 4
            ed = exts[e2:e2 + el]; e2 += el
            if et == 0x0033:
                grp, klen = struct.unpack(">HH", ed[:4])
                srv_share = ed[4:4 + klen]
            elif et == 0x002B:
                srv_ver = struct.unpack(">H", ed[:2])[0]
        if srv_ver != 0x0304 or suite not in SUITES:
            raise RuntimeError(f"bad suite={hex(suite)} ver={srv_ver}")
        if not srv_share:
            raise RuntimeError("no key_share")

        cfg_hash = SUITES[suite][1]
        # ECH accept confirmation
        sh_zero = bytearray(sh_msg)
        sh_zero[6 + 24:6 + 32] = b"\x00" * 8
        transcript_conf = cfg_hash(cl["inner_msg"] + bytes(sh_zero)).digest()
        conf_key = hkdf_extract(b"\x00" * 32, cl["rand_inner"])
        expect_conf = hkdf_expand_label(conf_key, b"ech accept confirmation", transcript_conf, 8)
        if expect_conf != bytes(srand[24:32]):
            info["ech"] = "rejected"
            conn.close()
            raise RuntimeError("ech rejected")
        info["ech"] = "accepted"

        kind, hashfn = SUITES[suite]
        hlen = hashfn().digest_size
        transcript = cl["inner_msg"] + sh_msg

        shared = cl["ks_priv"].exchange(X25519PublicKey.from_public_bytes(srv_share))
        empty_hash = hashfn(b"").digest()
        early = hkdf_extract(b"\x00" * hlen, b"\x00" * hlen, hashfn)
        derived = derive_secret(early, b"derived", empty_hash, hashfn)
        hs_secret = hkdf_extract(derived, shared, hashfn)
        th = hashfn(transcript).digest()
        c_hs_c = traffic_keys(kind, derive_secret(hs_secret, b"c hs traffic", th, hashfn), hashfn)
        s_hs_c = traffic_keys(kind, derive_secret(hs_secret, b"s hs traffic", th, hashfn), hashfn)
        s_fin_key = hkdf_expand_label(derive_secret(hs_secret, b"s hs traffic", th, hashfn),
                                      b"finished", b"", hlen, hashfn)
        c_fin_key = hkdf_expand_label(derive_secret(hs_secret, b"c hs traffic", th, hashfn),
                                      b"finished", b"", hlen, hashfn)

        hs_buf = b""
        got_finished = False
        while not got_finished:
            ct, rh, rb = conn.read_record()
            if ct == 0x14:      # middlebox compatibility CCS，忽略
                continue
            if ct == 0x15:
                raise RuntimeError("tls alert record")
            if ct != 0x17:
                raise RuntimeError(f"unexpected enc record {ct}")
            pt, itype = s_hs_c.decrypt_record(rb, rh)
            if itype == 0x15:
                raise RuntimeError(f"tls alert {pt[:2].hex()}")
            if itype != 0x16:
                continue
            hs_buf += pt
            while len(hs_buf) >= 4:
                mt = hs_buf[0]
                ml = int.from_bytes(hs_buf[1:4], "big")
                if len(hs_buf) < 4 + ml:
                    break
                msg = hs_buf[:4 + ml]; hs_buf = hs_buf[4 + ml:]
                if mt == 0x14:
                    expect = hmac.new(s_fin_key, hashfn(transcript).digest(), hashfn).digest()
                    if msg[4:] != expect:
                        raise RuntimeError("server Finished mismatch")
                    transcript += msg
                    got_finished = True
                    break
                transcript += msg

        # client Finished
        c_fin = hmac.new(c_fin_key, hashfn(transcript).digest(), hashfn).digest()
        cfin_msg = hs_msg(0x14, c_fin)
        conn.send_raw(c_hs_c.encrypt_record(cfin_msg, inner_type=0x16))
        transcript += cfin_msg

        # application traffic secrets (transcript through server Finished)
        th_sf = hashfn(transcript[:-len(cfin_msg)]).digest()
        master = hkdf_extract(derive_secret(hs_secret, b"derived", empty_hash, hashfn),
                              b"\x00" * hlen, hashfn)
        c_ap = traffic_keys(kind, derive_secret(master, b"c ap traffic", th_sf, hashfn), hashfn)
        s_ap = traffic_keys(kind, derive_secret(master, b"s ap traffic", th_sf, hashfn), hashfn)
        info["tls_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return conn, c_ap, s_ap, info
    except Exception:
        conn.close()
        raise


def ech_http_get(ip, host, path="/", port=443, timeout=5.0, ech_list=None, host_header=None,
                 expect_status=200):
    """ECH TLS 建连后发一个 HTTP GET，返回 dict(ok, err, elapsed, head, ech)"""
    st = {"ok": False, "stage": "init", "err": "", "elapsed": 0.0, "head": b"", "ech": ""}
    t0 = time.perf_counter()
    conn = None
    try:
        conn, c_ap, s_ap, info = ech_tls_connect(ip, host, port, timeout, ech_list)
        st["ech"] = info["ech"]
        st["stage"] = "http"
        hh = host_header or host
        req = (f"GET {path} HTTP/1.1\r\nHost: {hh}\r\nUser-Agent: Mozilla/5.0\r\n"
               f"Connection: close\r\n\r\n").encode()
        conn.send_raw(c_ap.encrypt_record(req, inner_type=0x17))
        data = b""
        deadline = time.time() + timeout
        while b"\r\n\r\n" not in data and time.time() < deadline:
            ct, rh, rb = conn.read_record()
            if ct == 0x15:
                raise RuntimeError("alert after request")
            if ct != 0x17:
                continue
            pt, it = s_ap.decrypt_record(rb, rh)
            if it == 0x15:
                raise RuntimeError(f"alert {pt[:2].hex()}")
            if it == 0x17:
                data += pt
                if len(data) > 32768:
                    break
        head = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
        st["head"] = head
        parts = head.split(" ")
        st["ok"] = len(parts) > 1 and parts[1] == str(expect_status)
        st["err"] = "" if st["ok"] else head
    except Exception as e:
        st["err"] = f"{type(e).__name__}: {e}"
    finally:
        st["elapsed"] = round((time.perf_counter() - t0) * 1000, 1)
        if conn:
            conn.close()
    return st


def _trojan_payload(password, target_host, target_port):
    h = hashlib.sha224(password.encode()).hexdigest().encode()
    req = (f"GET /generate_204 HTTP/1.1\r\nHost: {target_host}\r\n"
           f"Connection: close\r\n\r\n").encode()
    addr = (bytes([1, 3, len(target_host)]) + target_host.encode()
            + struct.pack(">H", target_port) + b"\r\n")
    return h + b"\r\n" + addr + req


def _ws_feed(buf, out):
    """从 buf 解析完整服务器 WS 帧(未掩码), 返回剩余 buf, 数据追加到 out"""
    while len(buf) >= 2:
        op = buf[0] & 0x0F
        masked, ln, off = buf[1] & 0x80, buf[1] & 0x7F, 2
        if ln == 126:
            if len(buf) < 4:
                break
            ln, off = struct.unpack(">H", buf[2:4])[0], 4
        elif ln == 127:
            if len(buf) < 10:
                break
            ln, off = struct.unpack(">Q", buf[2:10])[0], 10
        mlen = 4 if masked else 0
        if len(buf) < off + mlen + ln:
            break
        m = buf[off:off + 4] if masked else None
        p = buf[off + mlen: off + mlen + ln]
        buf = buf[off + mlen + ln:]
        if m:
            p = bytes(b ^ m[i % 4] for i, b in enumerate(p))
        if op == 8:
            return buf, out, True
        if op in (1, 2):
            out += p
    return buf, out, False


def ech_trojan_probe(ip, host, password, ws_path="/?ed=2560", port=443, timeout=5.0,
                     ech_list=None, target_host="www.gstatic.com", target_port=80):
    """完整链路: TCP -> ECH TLS1.3 -> WS升级(early data) -> trojan -> 目标 204"""
    st = {"ok": False, "stage": "init", "err": "", "elapsed": 0.0, "ech": ""}
    t0 = time.perf_counter()
    conn = None
    try:
        conn, c_ap, s_ap, info = ech_tls_connect(ip, host, port, timeout, ech_list)
        st["ech"] = info["ech"]
        st["stage"] = "ws"
        payload = _trojan_payload(password, target_host, target_port)
        early = __import__("base64").urlsafe_b64encode(payload).decode().rstrip("=")
        key = __import__("base64").b64encode(os.urandom(16)).decode()
        req = (f"GET {ws_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
               f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {early}\r\n\r\n").encode()
        conn.send_raw(c_ap.encrypt_record(req, inner_type=0x17))

        data = b""
        deadline = time.time() + timeout
        head_done = False
        ws_out = b""
        ws_buf = b""
        while time.time() < deadline:
            if head_done and b" 204" in ws_out[:80]:
                st["ok"] = True
                break
            conn.s.settimeout(max(0.1, deadline - time.time()))
            ct, rh, rb = conn.read_record()
            if ct != 0x17:
                if ct == 0x15:
                    raise RuntimeError("tls alert")
                continue
            pt, it = s_ap.decrypt_record(rb, rh)
            if it == 0x15:
                raise RuntimeError(f"alert {pt[:2].hex()}")
            if it != 0x17:
                continue
            if not head_done:
                data += pt
                if b"\r\n\r\n" in data:
                    head, rest = data.split(b"\r\n\r\n", 1)
                    line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
                    st["head"] = line
                    if " 101 " not in line + " ":
                        sbody = rest
                        try:
                            conn.s.settimeout(0.5)
                            ct2, rh2, rb2 = conn.read_record()
                            pt2, it2 = s_ap.decrypt_record(rb2, rh2)
                            sbody += pt2
                        except Exception:
                            pass
                        st["err"] = f"{line} {sbody[:80].decode('utf-8', 'replace').strip()}"
                        break
                    head_done = True
                    ws_buf = rest
                    ws_buf, ws_out, closed = _ws_feed(ws_buf, ws_out)
                    if b" 204" in ws_out[:80]:
                        st["ok"] = True
                        break
                    if closed:
                        st["err"] = "ws closed"
                        break
            else:
                ws_buf += pt
                ws_buf, ws_out, closed = _ws_feed(ws_buf, ws_out)
                if b" 204" in ws_out[:80]:
                    st["ok"] = True
                    break
                if closed:
                    st["err"] = "ws closed"
                    break
        if not st["ok"] and not st["err"]:
            st["err"] = "timeout/no 204"
    except Exception as e:
        st["err"] = f"{type(e).__name__}: {e}"
    finally:
        st["elapsed"] = round((time.perf_counter() - t0) * 1000, 1)
        if conn:
            conn.close()
    return st


def ech_handshake_probe(ip, host, port=443, timeout=5.0, ech_list=None):
    """只做 ECH TLS1.3 握手(不发 HTTP), 返回 (ok, elapsed_ms, err)"""
    t0 = time.perf_counter()
    conn = None
    try:
        conn, _, _, _ = ech_tls_connect(ip, host, port, timeout, ech_list)
        return True, round((time.perf_counter() - t0) * 1000, 1), ""
    except Exception as e:
        return False, round((time.perf_counter() - t0) * 1000, 1), f"{type(e).__name__}: {e}"
    finally:
        if conn:
            conn.close()
