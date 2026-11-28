"""Pure-Python Ed25519 digital signatures (RFC 8032), zero dependencies.

Reference-style implementation after D. J. Bernstein et al. (public domain
ed25519.py). Included in-tree — rather than as an external dependency — so
the kit runs anywhere Python runs, with no install step and no supply-chain
surface beyond this one audited file.

Security notes:
- Keys are 32 random bytes. Never reuse a key across identities.
- Verification is constant in structure but this implementation is NOT
  constant-time; it is suitable for signing audit logs, not for
  high-assurance cryptographic services. For production HSM-grade use,
  swap in `cryptography` or libsodium behind the same interface.
- Test vectors below (RFC 8032 section 7.1) are checked in tests/.
"""

import hashlib

b = 256
q = 2 ** 255 - 19
l = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _expmod(base: int, exp: int, mod: int) -> int:
    # Built-in three-argument pow is the same modular exponentiation,
    # implemented in C. The old hand-rolled recursive version was correct
    # but made the test suite take 5+ minutes; this one takes seconds.
    return pow(base % mod, exp, mod)


def _inv(x: int) -> int:
    return pow(x % q, -1, q)


d = -121665 * _inv(121666) % q
i = _expmod(2, (q - 1) // 4, q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(d * y * y + 1)
    x = _expmod(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * i) % q
    if x % 2 != 0:
        x = q - x
    return x


_By = 4 * _inv(5) % q
_Bx = _xrecover(_By)
B = [_Bx % q, _By % q]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + d * x1 * x2 * y1 * y2) % q
    # NB: the curve has a = -1, so y3 = (y1*y2 - a*x1*x2) / (...) with
    # -a = +1: the numerator is y1*y2 + x1*x2. A minus here silently
    # breaks every signature (2B falls off the curve; RFC 8032 vectors
    # fail). Fixed 2026-11-29 after the test suite caught it.
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - d * x1 * x2 * y1 * y2) % q
    return [x3, y3]


def _scalarmult(P, e: int):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y: int) -> bytes:
    bits = [(y >> i) & 1 for i in range(b)]
    return bytes([sum(bits[i * 8 + j] << j for j in range(8))
                  for i in range(b // 8)])


def _encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(b - 1)] + [x & 1]
    return bytes([sum(bits[i * 8 + j] << j for j in range(8))
                  for i in range(b // 8)])


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def publickey(sk: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte secret key."""
    h = _H(sk)
    a = 2 ** 254 + sum(2 ** i * _bit(h, i) for i in range(3, 254))
    A = _scalarmult(B, a)
    return _encodepoint(A)


def _Hint(m: bytes) -> int:
    h = _H(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * b))


def signature(m: bytes, sk: bytes, pk: bytes) -> bytes:
    """Sign message ``m`` with secret key ``sk`` (public key ``pk``)."""
    h = _H(sk)
    a = 2 ** 254 + sum(2 ** i * _bit(h, i) for i in range(3, 254))
    r = _Hint(h[b // 8:b // 4] + m)
    R = _scalarmult(B, r)
    S = (r + _Hint(_encodepoint(R) + pk + m) * a) % l
    return _encodepoint(R) + _encodeint(S)


def _is_on_curve(P) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - d * x * x * y * y) % q == 0


def _decodeint(s: bytes) -> int:
    return sum(2 ** i * _bit(s, i) for i in range(0, b))


def _decodepoint(s: bytes):
    y = sum(2 ** i * _bit(s, i) for i in range(0, b - 1))
    x = _xrecover(y)
    if x & 1 != _bit(s, b - 1):
        x = q - x
    P = [x, y]
    if not _is_on_curve(P):
        raise ValueError("point is not on curve")
    return P


def checkvalid(sig: bytes, m: bytes, pk: bytes) -> bool:
    """Return True iff ``sig`` is a valid signature of ``m`` under ``pk``."""
    if len(sig) != b // 4:
        raise ValueError("signature length is wrong")
    if len(pk) != b // 8:
        raise ValueError("public-key length is wrong")
    R = _decodepoint(sig[0:b // 8])
    A = _decodepoint(pk)
    S = _decodeint(sig[b // 8:b // 4])
    h = _Hint(_encodepoint(R) + pk + m)
    return _scalarmult(B, S) == _edwards(R, _scalarmult(A, h))
