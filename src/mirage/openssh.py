"""Throwaway OpenSSH private keys for the ssh lure (openssh-key-v1, unencrypted).

Each key comes from an HMAC stream keyed by the ledger secret and labelled with
the session and the path, so a session always sees the same key and no two
sessions share one. Nothing is installed anywhere: the private halves open no
door. Stdlib only, so the arithmetic is spelled out here. RSA-2048 usually finishes in well under a second; the curves take a few milliseconds.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac

PEM_BEGIN = b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
PEM_END = b"-----END OPENSSH PRIVATE KEY-----\n"
_PEM_WIDTH = 70

_RSA_BITS = 2048
_RSA_E = 65537
# Deterministic Miller-Rabin bases. Plenty for a 1024-bit prime, and they do
# not consume the HMAC stream (random bases made unlucky sessions very slow).
_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23)
_SIEVE_LIMIT = 20_000


class _Stream:
    """HMAC-SHA256 in counter mode. Deterministic for (key, label)."""

    def __init__(self, key: bytes, label: str) -> None:
        self._key = key
        self._label = label.encode("utf-8") + b"|"
        self._counter = 0

    def read(self, length: int) -> bytes:
        blocks = b""
        while len(blocks) < length:
            blocks += hmac.new(
                self._key, self._label + self._counter.to_bytes(4, "big"), hashlib.sha256
            ).digest()
            self._counter += 1
        return blocks[:length]

    def below(self, limit: int) -> int:
        """Integer in [0, limit). Rejects the uneven tail of a wide enough draw."""

        limit = max(limit, 1)
        nbytes = max(1, (limit.bit_length() + 7) // 8)
        modulus = 1 << (8 * nbytes)
        span = (modulus // limit) * limit
        while True:
            value = int.from_bytes(self.read(nbytes), "big")
            if value < span:
                return value % limit


def _small_primes(limit: int) -> tuple[int, ...]:
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for value in range(2, int(limit**0.5) + 1):
        if sieve[value]:
            stride = sieve[value * value :: value]
            sieve[value * value :: value] = b"\x00" * len(stride)
    return tuple(index for index, flag in enumerate(sieve) if flag)


_SMALL_PRIMES = _small_primes(_SIEVE_LIMIT)


def _is_prime(candidate: int) -> bool:
    if candidate < 2:
        return False
    for prime in _SMALL_PRIMES:
        if candidate % prime == 0:
            return candidate == prime
    odd = candidate - 1
    twos = 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1
    for base in _MR_BASES:
        if base >= candidate:
            continue
        value = pow(base, odd, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(twos - 1):
            value = value * value % candidate
            if value == candidate - 1:
                break
        else:
            return False
    return True


def _rsa_prime(stream: _Stream, bits: int) -> int:
    # The top two bits are set so p * q always has the full key length.
    top = (1 << (bits - 1)) | (1 << (bits - 2))
    candidate = int.from_bytes(stream.read(bits // 8), "big") | top | 1
    while True:
        if _is_prime(candidate):
            return candidate
        candidate += 2
        if candidate.bit_length() > bits:
            candidate = top | 1


def _rsa(stream: _Stream) -> dict[str, int]:
    while True:
        p = _rsa_prime(stream, _RSA_BITS // 2)
        q = _rsa_prime(stream, _RSA_BITS // 2)
        if p == q:
            continue
        p, q = max(p, q), min(p, q)
        try:
            d = pow(_RSA_E, -1, (p - 1) * (q - 1))
        except ValueError:
            continue
        return {"n": p * q, "e": _RSA_E, "d": d, "iqmp": pow(q, -1, p), "p": p, "q": q}


# Ed25519: the base point is the one from RFC 8032.
_ED_P = 2**255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_G = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)


def _ed_add(left: tuple[int, int, int, int], right: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Extended homogeneous coordinates (X, Y, Z, T). Complete on this curve."""

    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % _ED_P
    b = (y1 + x1) * (y2 + x2) % _ED_P
    c = 2 * t1 * t2 * _ED_D % _ED_P
    d = 2 * z1 * z2 % _ED_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P)


def _ed_public(seed: bytes) -> bytes:
    scalar = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    scalar = (scalar & ((1 << 254) - 8)) | (1 << 254)
    result = (0, 1, 1, 0)
    addend = (_ED_G[0], _ED_G[1], 1, _ED_G[0] * _ED_G[1] % _ED_P)
    while scalar:
        if scalar & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        scalar >>= 1
    x, y, z, _ = result
    z_inverse = pow(z, _ED_P - 2, _ED_P)
    x = x * z_inverse % _ED_P
    y = y * z_inverse % _ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


# NIST P-256 (secp256r1). Jacobian coordinates (X, Y, Z); a = -3.
_EC_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_EC_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_EC_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    1,
)


def _ec_double(point: tuple[int, int, int]) -> tuple[int, int, int] | None:
    x, y, z = point
    if y == 0:
        return None
    yy = y * y % _EC_P
    s = 4 * x * yy % _EC_P
    zz = z * z % _EC_P
    m = 3 * (x - zz) * (x + zz) % _EC_P
    x3 = (m * m - 2 * s) % _EC_P
    return (x3, (m * (s - x3) - 8 * yy * yy) % _EC_P, 2 * y * z % _EC_P)


def _ec_add(left: tuple[int, int, int] | None, right: tuple[int, int, int]) -> tuple[int, int, int] | None:
    if left is None:
        return right
    x1, y1, z1 = left
    x2, y2, z2 = right
    z1z1 = z1 * z1 % _EC_P
    z2z2 = z2 * z2 % _EC_P
    u1 = x1 * z2z2 % _EC_P
    u2 = x2 * z1z1 % _EC_P
    s1 = y1 * z2 * z2z2 % _EC_P
    s2 = y2 * z1 * z1z1 % _EC_P
    if u1 == u2:
        return None if s1 != s2 else _ec_double(left)
    h = (u2 - u1) % _EC_P
    r = (s2 - s1) % _EC_P
    hh = h * h % _EC_P
    hhh = h * hh % _EC_P
    v = u1 * hh % _EC_P
    x3 = (r * r - hhh - 2 * v) % _EC_P
    y3 = (r * (v - x3) - s1 * hhh) % _EC_P
    return (x3, y3, z1 * z2 * h % _EC_P)


def _ec_public(scalar: int) -> tuple[int, int]:
    result: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = _EC_G
    while scalar:
        if scalar & 1:
            result = _ec_add(result, addend)  # type: ignore[arg-type]
        addend = _ec_double(addend)  # type: ignore[arg-type]
        scalar >>= 1
    if result is None:
        raise ValueError("the scalar is zero")
    z_inverse = pow(result[2], _EC_P - 2, _EC_P)
    return result[0] * z_inverse**2 % _EC_P, result[1] * z_inverse**3 % _EC_P


def _u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def _string(data: bytes) -> bytes:
    return _u32(len(data)) + data


def _mp1(value: int) -> bytes:
    data = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return _string(b"\x00" + data if data[0] & 0x80 else data)


def _container(stream: _Stream, public_blob: bytes, fields: list[bytes], comment: str) -> bytes:
    check = stream.read(4)
    section = check + check + b"".join(fields) + _string(comment.encode("utf-8"))
    section += bytes(range(1, (-len(section)) % 8 + 1))
    header = b"openssh-key-v1\x00" + _string(b"none") + _string(b"none") + _string(b"") + _u32(1)
    return header + _string(public_blob) + _string(section)


def key_type(path: str) -> str:
    """Match the file name so `id_rsa` holds RSA and `id_ed25519` holds Ed25519."""

    name = path.rsplit("/", 1)[-1]
    if name.startswith("id_ecdsa"):
        return "ecdsa"
    if name.startswith("id_rsa"):
        return "rsa"
    return "ed25519"


def _build(key: str, stream: _Stream, comment: str) -> bytes:
    if key == "rsa":
        numbers = _rsa(stream)
        public_blob = _string(b"ssh-rsa") + _mp1(numbers["e"]) + _mp1(numbers["n"])
        fields = [
            _string(b"ssh-rsa"),
            *(_mp1(numbers[name]) for name in ("n", "e", "d", "iqmp", "p", "q")),
        ]
    elif key == "ecdsa":
        scalar = 1 + stream.below(_EC_N - 1)
        x, y = _ec_public(scalar)
        point = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        names = _string(b"ecdsa-sha2-nistp256") + _string(b"nistp256")
        public_blob = names + _string(point)
        fields = [names, _string(point), _mp1(scalar)]
    else:
        seed = stream.read(32)
        public = _ed_public(seed)
        public_blob = _string(b"ssh-ed25519") + _string(public)
        fields = [_string(b"ssh-ed25519"), _string(public), _string(seed + public)]
    return _container(stream, public_blob, fields, comment)


@functools.lru_cache(maxsize=1024)
def private_key(secret: str, session_id: str, path: str, *, comment: str = "mlops@gateway") -> bytes:
    """PEM bytes of an unencrypted OpenSSH private key. Pure function of the inputs."""

    key = key_type(path)
    label = f"{key}|{session_id}|{path}|{comment}"
    stream = _Stream(hmac.new(secret.encode("utf-8"), b"openssh-key", hashlib.sha256).digest(), label)
    encoded = base64.b64encode(_build(key, stream, comment)).decode("ascii")
    lines = [encoded[index : index + _PEM_WIDTH] for index in range(0, len(encoded), _PEM_WIDTH)]
    return PEM_BEGIN + ("\n".join(lines) + "\n").encode("ascii") + PEM_END
