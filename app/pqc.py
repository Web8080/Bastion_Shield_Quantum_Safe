# Author: Victor Ibhafidon in collaboration with Muse
"""Real ML-KEM (FIPS 203) and ML-DSA (FIPS 204), pure Python, no dependencies.

Implemented from the FIPS specifications and verified for interoperability
against independent reference implementations in the test suite notes.
Pure Python is slower than native code and is not constant-time, so this
is for demonstration, evaluation and crypto-agility testing, not for
protecting production secrets against side-channel attackers.
"""
from __future__ import annotations

import hashlib
import secrets

# ================================================================ ML-KEM
# FIPS 203. q = 3329, n = 256.

_KQ = 3329

def _shake128(data: bytes, length: int) -> bytes:
    return hashlib.shake_128(data).digest(length)

def _shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)

def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()

def _sha3_512(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()

def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)

_K_ZETAS = [pow(17, _bitrev7(i), _KQ) for i in range(128)]

def _k_ntt(f: list[int]) -> list[int]:
    f = [x % _KQ for x in f]
    length, k = 128, 1
    while length >= 2:
        start = 0
        while start < 256:
            zeta = _K_ZETAS[k]; k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % _KQ
                f[j + length] = (f[j] - t) % _KQ
                f[j] = (f[j] + t) % _KQ
            start += 2 * length
        length //= 2
    return f

def _k_intt(f: list[int]) -> list[int]:
    f = [x % _KQ for x in f]
    length, k = 2, 127
    while length <= 128:
        start = 0
        while start < 256:
            zeta = _K_ZETAS[k]; k -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _KQ
                f[j + length] = zeta * (f[j + length] - t) % _KQ
            start += 2 * length
        length *= 2
    inv128 = pow(128, -1, _KQ)
    return [x * inv128 % _KQ for x in f]

def _k_base_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * 256
    for i in range(64):
        zeta = _K_ZETAS[64 + i]
        for off, z in ((4 * i, zeta), (4 * i + 2, -zeta)):
            a0, a1 = a[off], a[off + 1]
            b0, b1 = b[off], b[off + 1]
            out[off] = (a0 * b0 + a1 * b1 % _KQ * z) % _KQ
            out[off + 1] = (a0 * b1 + a1 * b0) % _KQ
    return out

def _k_add(a, b):
    return [(x + y) % _KQ for x, y in zip(a, b)]

def _k_sub(a, b):
    return [(x - y) % _KQ for x, y in zip(a, b)]

def _k_sample_ntt(seed: bytes) -> list[int]:
    # XOF = SHAKE128, rejection sample 12-bit values < q (FIPS 203 Alg 7)
    buf = hashlib.shake_128(seed).digest(4096)
    out, i = [], 0
    while len(out) < 256:
        d1 = buf[i] | ((buf[i + 1] & 0x0F) << 8)
        d2 = (buf[i + 1] >> 4) | (buf[i + 2] << 4)
        i += 3
        if d1 < _KQ:
            out.append(d1)
        if d2 < _KQ and len(out) < 256:
            out.append(d2)
    return out

def _k_cbd(data: bytes, eta: int) -> list[int]:
    bits = int.from_bytes(data, "little")
    out = []
    for i in range(256):
        a = bin((bits >> (2 * i * eta)) & ((1 << eta) - 1)).count("1")
        b = bin((bits >> ((2 * i + 1) * eta)) & ((1 << eta) - 1)).count("1")
        out.append((a - b) % _KQ)
    return out

def _k_prf(seed: bytes, nonce: int, eta: int) -> bytes:
    return _shake256(seed + bytes([nonce]), 64 * eta)

def _k_compress(x: int, d: int) -> int:
    # Round to nearest, ties up, in integers (FIPS 203 Compress_d).
    return (((x % _KQ) << (d + 1)) + _KQ) // (2 * _KQ) % (1 << d)

def _k_decompress(y: int, d: int) -> int:
    return (2 * _KQ * y + (1 << d)) >> (d + 1)

def _k_byte_encode(poly: list[int], d: int) -> bytes:
    bits, acc, nbits = bytearray(), 0, 0
    for x in poly:
        acc |= (x % (1 << d)) << nbits
        nbits += d
        while nbits >= 8:
            bits.append(acc & 0xFF); acc >>= 8; nbits -= 8
    if nbits:
        bits.append(acc & 0xFF)
    return bytes(bits)

def _k_byte_decode(data: bytes, d: int) -> list[int]:
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    return [(acc >> (i * d)) & mask for i in range(256)]

class MLKEM:
    """ML-KEM per FIPS 203. Parameter sets 512, 768 (default), 1024."""

    PARAMS = {512: (2, 3, 2, 10, 4), 768: (3, 2, 2, 10, 4), 1024: (4, 2, 2, 11, 5)}

    def __init__(self, level: int = 768):
        self.level = level
        self.k, self.eta1, self.eta2, self.du, self.dv = self.PARAMS[level]
        self.ek_size = 384 * self.k + 32
        self.dk_size = 768 * self.k + 96
        self.ct_size = 32 * (self.du * self.k + self.dv)

    def _matrix(self, rho: bytes, transpose: bool = False):
        return [[_k_sample_ntt(rho + bytes([j, i]) if not transpose else rho + bytes([i, j]))
                 for j in range(self.k)] for i in range(self.k)]

    def _kpke_keygen(self, d: bytes):
        rho_sigma = _sha3_512(d + bytes([self.k]))
        rho, sigma = rho_sigma[:32], rho_sigma[32:]
        a_hat = self._matrix(rho)
        nonce = 0
        s, e = [], []
        for _ in range(self.k):
            s.append(_k_cbd(_k_prf(sigma, nonce, self.eta1), self.eta1)); nonce += 1
        for _ in range(self.k):
            e.append(_k_cbd(_k_prf(sigma, nonce, self.eta1), self.eta1)); nonce += 1
        s_hat = [_k_ntt(p) for p in s]
        e_hat = [_k_ntt(p) for p in e]
        t_hat = []
        for i in range(self.k):
            acc = e_hat[i]
            for j in range(self.k):
                acc = _k_add(acc, _k_base_mul(a_hat[i][j], s_hat[j]))
            t_hat.append(acc)
        ek = b"".join(_k_byte_encode(p, 12) for p in t_hat) + rho
        dk = b"".join(_k_byte_encode(p, 12) for p in s_hat)
        return ek, dk

    def _kpke_encrypt(self, ek: bytes, m: bytes, r: bytes) -> bytes:
        t_hat = [_k_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(self.k)]
        rho = ek[384 * self.k:]
        a_hat = self._matrix(rho, transpose=True)
        nonce = 0
        y, e1 = [], []
        for _ in range(self.k):
            y.append(_k_cbd(_k_prf(r, nonce, self.eta1), self.eta1)); nonce += 1
        for _ in range(self.k):
            e1.append(_k_cbd(_k_prf(r, nonce, self.eta2), self.eta2)); nonce += 1
        e2 = _k_cbd(_k_prf(r, nonce, self.eta2), self.eta2)
        y_hat = [_k_ntt(p) for p in y]
        u = []
        for i in range(self.k):
            acc = [0] * 256
            for j in range(self.k):
                acc = _k_add(acc, _k_base_mul(a_hat[i][j], y_hat[j]))
            u.append(_k_add(_k_intt(acc), e1[i]))
        mu = [_k_decompress(b, 1) for b in _k_byte_decode(m, 1)]
        v_acc = [0] * 256
        for i in range(self.k):
            v_acc = _k_add(v_acc, _k_base_mul(t_hat[i], y_hat[i]))
        v = _k_add(_k_add(_k_intt(v_acc), e2), mu)
        c1 = b"".join(_k_byte_encode([_k_compress(x, self.du) for x in p], self.du) for p in u)
        c2 = _k_byte_encode([_k_compress(x, self.dv) for x in v], self.dv)
        return c1 + c2

    def _kpke_decrypt(self, dk: bytes, c: bytes) -> bytes:
        c1_len = 32 * self.du * self.k
        u = [[_k_decompress(x, self.du)
              for x in _k_byte_decode(c[32 * self.du * i:32 * self.du * (i + 1)], self.du)]
             for i in range(self.k)]
        v = [_k_decompress(x, self.dv) for x in _k_byte_decode(c[c1_len:], self.dv)]
        s_hat = [_k_byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(self.k)]
        acc = [0] * 256
        for i in range(self.k):
            acc = _k_add(acc, _k_base_mul(s_hat[i], _k_ntt(u[i])))
        w = _k_sub(v, _k_intt(acc))
        return _k_byte_encode([_k_compress(x, 1) for x in w], 1)

    def keygen(self, seed: bytes | None = None):
        """Returns (encapsulation_key, decapsulation_key). Seed is 64 bytes (d || z)."""
        seed = seed or secrets.token_bytes(64)
        d, z = seed[:32], seed[32:]
        ek, dk_pke = self._kpke_keygen(d)
        dk = dk_pke + ek + _sha3_256(ek) + z
        return ek, dk

    def encaps(self, ek: bytes, m: bytes | None = None):
        """Returns (shared_secret, ciphertext)."""
        if len(ek) != self.ek_size:
            raise ValueError("Bad encapsulation key length")
        m = m or secrets.token_bytes(32)
        g = _sha3_512(m + _sha3_256(ek))
        shared, r = g[:32], g[32:]
        return shared, self._kpke_encrypt(ek, m, r)

    def decaps(self, dk: bytes, c: bytes) -> bytes:
        if len(dk) != self.dk_size or len(c) != self.ct_size:
            raise ValueError("Bad decapsulation key or ciphertext length")
        dk_pke = dk[:384 * self.k]
        ek = dk[384 * self.k:384 * self.k + self.ek_size]
        h = dk[384 * self.k + self.ek_size:384 * self.k + self.ek_size + 32]
        z = dk[-32:]
        m = self._kpke_decrypt(dk_pke, c)
        g = _sha3_512(m + h)
        shared, r = g[:32], g[32:]
        c_check = self._kpke_encrypt(ek, m, r)
        if c_check == c:
            return shared
        return _shake256(z + c, 32)  # implicit rejection, FIPS 203

# ================================================================ ML-DSA
# FIPS 204. q = 8380417, n = 256.

_DQ = 8380417
_D = 13

def _bitrev8(i: int) -> int:
    return int(f"{i:08b}"[::-1], 2)

_D_ZETAS = [pow(1753, _bitrev8(i), _DQ) for i in range(256)]

def _d_ntt(f: list[int]) -> list[int]:
    f = [x % _DQ for x in f]
    length, k = 128, 0
    while length >= 1:
        start = 0
        while start < 256:
            k += 1
            zeta = _D_ZETAS[k]
            for j in range(start, start + length):
                t = zeta * f[j + length] % _DQ
                f[j + length] = (f[j] - t) % _DQ
                f[j] = (f[j] + t) % _DQ
            start += 2 * length
        length //= 2
    return f

def _d_intt(f: list[int]) -> list[int]:
    f = [x % _DQ for x in f]
    length, k = 1, 256
    while length <= 128:
        start = 0
        while start < 256:
            k -= 1
            zeta = _D_ZETAS[k]
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _DQ
                f[j + length] = zeta * (f[j + length] - t) % _DQ
            start += 2 * length
        length *= 2
    inv256 = pow(256, -1, _DQ)
    return [x * inv256 % _DQ for x in f]

def _d_mul_ntt(a, b):
    return [x * y % _DQ for x, y in zip(a, b)]

def _d_add(a, b):
    return [(x + y) % _DQ for x, y in zip(a, b)]

def _d_sub(a, b):
    return [(x - y) % _DQ for x, y in zip(a, b)]

def _d_centered(x: int) -> int:
    x %= _DQ
    return x - _DQ if x > _DQ // 2 else x

def _d_inf_norm(poly) -> int:
    return max(abs(_d_centered(x)) for x in poly)

def _d_pack(values: list[int], bits: int) -> bytes:
    acc, nbits, out = 0, 0, bytearray()
    for v in values:
        acc |= (v % (1 << bits)) << nbits
        nbits += bits
        while nbits >= 8:
            out.append(acc & 0xFF); acc >>= 8; nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)

def _d_unpack(data: bytes, bits: int, count: int = 256) -> list[int]:
    acc = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(acc >> (i * bits)) & mask for i in range(count)]

def _d_rej_ntt_poly(seed: bytes) -> list[int]:
    buf, out, i = hashlib.shake_128(seed).digest(4096), [], 0
    while len(out) < 256:
        v = int.from_bytes(buf[i:i + 3], "little") & 0x7FFFFF
        i += 3
        if v < _DQ:
            out.append(v)
    return out

def _d_rej_bounded_poly(seed: bytes, eta: int) -> list[int]:
    buf, out, i = hashlib.shake_256(seed).digest(4096), [], 0
    while len(out) < 256:
        byte = buf[i]; i += 1
        for nibble in (byte & 0x0F, byte >> 4):
            if eta == 2 and nibble < 15:
                out.append((2 - (nibble % 5)) % _DQ)
            elif eta == 4 and nibble < 9:
                out.append((4 - nibble) % _DQ)
            if len(out) == 256:
                break
    return out

def _d_sample_in_ball(seed: bytes, tau: int) -> list[int]:
    buf = hashlib.shake_256(seed).digest(8 + 4096)
    signs = int.from_bytes(buf[:8], "little")
    c = [0] * 256
    pos = 8
    for i in range(256 - tau, 256):
        while True:
            j = buf[pos]; pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (-1) ** (signs & 1) % _DQ
        signs >>= 1
    return c

def _d_power2round(r: int):
    r %= _DQ
    r0 = r % (1 << _D)
    if r0 > (1 << (_D - 1)):
        r0 -= (1 << _D)
    return (r - r0) >> _D, r0

def _d_decompose(r: int, gamma2: int):
    r %= _DQ
    r0 = r % (2 * gamma2)
    if r0 > gamma2:
        r0 -= 2 * gamma2
    if r - r0 == _DQ - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * gamma2), r0

class MLDSA:
    """ML-DSA per FIPS 204. Parameter sets 44, 65 (default), 87."""

    PARAMS = {
        # k, l, eta, tau, beta, gamma1, gamma2, omega, ctilde_bytes
        44: (4, 4, 2, 39, 78, 1 << 17, (_DQ - 1) // 88, 80, 32),
        65: (6, 5, 4, 49, 196, 1 << 19, (_DQ - 1) // 32, 55, 48),
        87: (8, 7, 2, 60, 120, 1 << 19, (_DQ - 1) // 32, 75, 64),
    }

    def __init__(self, level: int = 65):
        self.level = level
        (self.k, self.l, self.eta, self.tau, self.beta,
         self.gamma1, self.gamma2, self.omega, self.ctilde) = self.PARAMS[level]
        self.pk_size = 32 + 320 * self.k
        eta_bits = 3 if self.eta == 2 else 4
        self.sk_size = 128 + 32 * eta_bits * (self.l + self.k) + 416 * self.k
        z_bits = 18 if self.gamma1 == (1 << 17) else 20
        self.sig_size = self.ctilde + 32 * z_bits * self.l + self.omega + self.k

    def _expand_a(self, rho: bytes):
        return [[_d_rej_ntt_poly(rho + bytes([j, i])) for j in range(self.l)]
                for i in range(self.k)]

    def _expand_s(self, rho_p: bytes):
        s1 = [_d_rej_bounded_poly(rho_p + (i).to_bytes(2, "little"), self.eta)
              for i in range(self.l)]
        s2 = [_d_rej_bounded_poly(rho_p + (self.l + i).to_bytes(2, "little"), self.eta)
              for i in range(self.k)]
        return s1, s2

    def _expand_mask(self, rho_pp: bytes, kappa: int):
        bits = 18 if self.gamma1 == (1 << 17) else 20
        out = []
        for i in range(self.l):
            data = _shake256(rho_pp + (kappa + i).to_bytes(2, "little"), 32 * bits)
            out.append([(self.gamma1 - v) % _DQ for v in _d_unpack(data, bits)])
        return out

    def keygen(self, seed: bytes | None = None):
        """Returns (public_key, secret_key). Seed is 32 bytes."""
        seed = seed or secrets.token_bytes(32)
        h = _shake256(seed + bytes([self.k, self.l]), 128)
        rho, rho_p, key = h[:32], h[32:96], h[96:]
        a_hat = self._expand_a(rho)
        s1, s2 = self._expand_s(rho_p)
        s1_hat = [_d_ntt(p) for p in s1]
        t = []
        for i in range(self.k):
            acc = [0] * 256
            for j in range(self.l):
                acc = _d_add(acc, _d_mul_ntt(a_hat[i][j], s1_hat[j]))
            t.append(_d_add(_d_intt(acc), s2[i]))
        t1, t0 = [], []
        for p in t:
            pairs = [_d_power2round(x) for x in p]
            t1.append([a for a, _ in pairs])
            t0.append([b for _, b in pairs])
        pk = rho + b"".join(_d_pack(p, 10) for p in t1)
        tr = _shake256(pk, 64)
        eta_bits = 3 if self.eta == 2 else 4
        sk = (rho + key + tr
              + b"".join(_d_pack([self.eta - _d_centered(x) for x in p], eta_bits) for p in s1)
              + b"".join(_d_pack([self.eta - _d_centered(x) for x in p], eta_bits) for p in s2)
              + b"".join(_d_pack([(1 << (_D - 1)) - x for x in p], _D) for p in t0))
        return pk, sk

    def _unpack_sk(self, sk: bytes):
        rho, key, tr = sk[:32], sk[32:64], sk[64:128]
        eta_bits = 3 if self.eta == 2 else 4
        poly_bytes = 32 * eta_bits
        off = 128
        s1 = [[(self.eta - v) % _DQ for v in _d_unpack(sk[off + poly_bytes * i:off + poly_bytes * (i + 1)], eta_bits)]
              for i in range(self.l)]
        off += poly_bytes * self.l
        s2 = [[(self.eta - v) % _DQ for v in _d_unpack(sk[off + poly_bytes * i:off + poly_bytes * (i + 1)], eta_bits)]
              for i in range(self.k)]
        off += poly_bytes * self.k
        t0 = [[(1 << (_D - 1)) - v for v in _d_unpack(sk[off + 416 * i:off + 416 * (i + 1)], _D)]
              for i in range(self.k)]
        t0 = [[x % _DQ for x in p] for p in t0]
        return rho, key, tr, s1, s2, t0

    def _w1_encode(self, w1) -> bytes:
        bits = 6 if self.gamma2 == (_DQ - 1) // 88 else 4
        return b"".join(_d_pack(p, bits) for p in w1)

    def sign(self, sk: bytes, msg: bytes, ctx: bytes = b"",
             deterministic: bool = True) -> bytes:
        if len(sk) != self.sk_size:
            raise ValueError("Bad secret key length")
        rho, key, tr, s1, s2, t0 = self._unpack_sk(sk)
        a_hat = self._expand_a(rho)
        s1_hat = [_d_ntt(p) for p in s1]
        s2_hat = [_d_ntt(p) for p in s2]
        t0_hat = [_d_ntt(p) for p in t0]
        m_prime = b"\x00" + bytes([len(ctx)]) + ctx + msg
        mu = _shake256(tr + m_prime, 64)
        rnd = bytes(32) if deterministic else secrets.token_bytes(32)
        rho_pp = _shake256(key + rnd + mu, 64)
        kappa = 0
        while True:
            y = self._expand_mask(rho_pp, kappa)
            kappa += self.l
            y_hat = [_d_ntt(p) for p in y]
            w = []
            for i in range(self.k):
                acc = [0] * 256
                for j in range(self.l):
                    acc = _d_add(acc, _d_mul_ntt(a_hat[i][j], y_hat[j]))
                w.append(_d_intt(acc))
            w1 = [[_d_decompose(x, self.gamma2)[0] for x in p] for p in w]
            c_tilde = _shake256(mu + self._w1_encode(w1), self.ctilde)
            c = _d_sample_in_ball(c_tilde, self.tau)
            c_hat = _d_ntt(c)
            z = [_d_add(y[j], _d_intt(_d_mul_ntt(c_hat, s1_hat[j]))) for j in range(self.l)]
            if any(_d_inf_norm(p) >= self.gamma1 - self.beta for p in z):
                continue
            cs2 = [_d_intt(_d_mul_ntt(c_hat, s2_hat[i])) for i in range(self.k)]
            r = [_d_sub(w[i], cs2[i]) for i in range(self.k)]
            r0 = [[_d_decompose(x, self.gamma2)[1] for x in p] for p in r]
            if any(max(abs(_d_centered(x)) for x in p) >= self.gamma2 - self.beta for p in r0):
                continue
            ct0 = [_d_intt(_d_mul_ntt(c_hat, t0_hat[i])) for i in range(self.k)]
            if any(_d_inf_norm(p) >= self.gamma2 for p in ct0):
                continue
            hints, hint_count = [], 0
            for i in range(self.k):
                h_poly = []
                for idx in range(256):
                    # FIPS 204: h = MakeHint(-c*t0, w - c*s2 + c*t0), and
                    # MakeHint(z, r) is 1 iff HighBits(r) != HighBits(r + z).
                    base = (r[i][idx] + _d_centered(ct0[i][idx])) % _DQ
                    h = 1 if _d_decompose(base, self.gamma2)[0] != \
                        _d_decompose(r[i][idx], self.gamma2)[0] else 0
                    h_poly.append(h)
                    hint_count += h
                hints.append(h_poly)
            if hint_count > self.omega:
                continue
            z_bits = 18 if self.gamma1 == (1 << 17) else 20
            sig = c_tilde + b"".join(
                _d_pack([self.gamma1 - _d_centered(x) for x in p], z_bits) for p in z)
            hint_bytes = bytearray()
            running = 0
            for i in range(self.k):
                for idx in range(256):
                    if hints[i][idx]:
                        hint_bytes.append(idx)
                        running += 1
            hint_bytes += bytes(self.omega - running)
            for i in range(self.k):
                hint_bytes.append(sum(sum(hints[t]) for t in range(i + 1)))
            return sig + bytes(hint_bytes)

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        if len(pk) != self.pk_size or len(sig) != self.sig_size:
            return False
        rho = pk[:32]
        t1 = [_d_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(self.k)]
        c_tilde = sig[:self.ctilde]
        z_bits = 18 if self.gamma1 == (1 << 17) else 20
        off = self.ctilde
        z = [[(self.gamma1 - v) % _DQ
              for v in _d_unpack(sig[off + 32 * z_bits * j:off + 32 * z_bits * (j + 1)], z_bits)]
             for j in range(self.l)]
        off += 32 * z_bits * self.l
        hint_part = sig[off:]
        if any(_d_inf_norm(p) >= self.gamma1 - self.beta for p in z):
            return False
        hints, prev = [], 0
        for i in range(self.k):
            upto = hint_part[self.omega + i]
            if upto < prev or upto > self.omega:
                return False
            positions = hint_part[prev:upto]
            if list(positions) != sorted(set(positions)):
                return False
            h_poly = [0] * 256
            for p in positions:
                h_poly[p] = 1
            hints.append(h_poly)
            prev = upto
        if any(hint_part[prev:self.omega]):
            return False
        a_hat = self._expand_a(rho)
        tr = _shake256(pk, 64)
        m_prime = b"\x00" + bytes([len(ctx)]) + ctx + msg
        mu = _shake256(tr + m_prime, 64)
        c = _d_sample_in_ball(c_tilde, self.tau)
        c_hat = _d_ntt(c)
        z_hat = [_d_ntt(p) for p in z]
        w1 = []
        for i in range(self.k):
            acc = [0] * 256
            for j in range(self.l):
                acc = _d_add(acc, _d_mul_ntt(a_hat[i][j], z_hat[j]))
            ct1 = _d_mul_ntt(c_hat, _d_ntt([(x << _D) % _DQ for x in t1[i]]))
            w_approx = _d_sub(_d_intt(acc), _d_intt(ct1))
            poly = []
            for idx in range(256):
                r1, r0 = _d_decompose(w_approx[idx], self.gamma2)
                if hints[i][idx]:
                    m = (_DQ - 1) // (2 * self.gamma2)
                    r1 = (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
                poly.append(r1)
            w1.append(poly)
        return _shake256(mu + self._w1_encode(w1), self.ctilde) == c_tilde
