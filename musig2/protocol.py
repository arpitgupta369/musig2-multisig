"""
protocol.py - MuSig2 two-round Schnorr multi-signatures (educational reference).

MuSig2 (Nick, Ruffing, Seurin 2020; standardized as BIP-327) lets n signers who
each hold a Schnorr key produce ONE aggregate public key and ONE 64-ish-byte
Schnorr signature that verifies exactly like an ordinary single-signer signature.

Two ideas make it secure:

  1. Key-aggregation coefficients a_i = H(L, P_i), where L commits to the whole
     ordered set of public keys. Because every coefficient depends on all keys, a
     rogue signer cannot pick a key that cancels the honest keys (rogue-key attack).

  2. TWO nonces per signer (R1_i, R2_i) combined with a hash-derived coefficient
     b = H(agg_pk, R1, R2, m) into R = R1 + b*R2. This defeats Wagner's / Drijvers'
     generalized-birthday forgery against naive one-nonce multisignatures run in
     concurrent sessions, WITHOUT an extra commitment round.

All randomness comes from `secrets` (a CSPRNG). The `random` module is never used
for key or nonce material.

SIMPLIFICATIONS (documented on purpose):
  * We use full affine points as public keys / nonces instead of BIP-340 x-only
    keys, so we skip the even-Y normalization bookkeeping. The security argument
    is unchanged; only the encoding differs.
  * We omit BIP-327's "second-key coefficient == 1" speed optimization; every key
    gets a real coefficient a_i = H(L, P_i). Simpler, equally sound.
  * Hash tags are prefixed "MuSig2edu/" to make clear this is NOT byte-compatible
    with the BIP-327 test vectors.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Dict, List, Sequence, Tuple

from .curve import G, INFINITY, N, Point, point_add, point_bytes, scalar_mul

SecNonce = Tuple[int, int]
PubNonce = Tuple[Point, Point]
AggNonce = Tuple[Point, Point]
Signature = Tuple[Point, int]  # (R, s)


def tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP-340 style tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def _int(data: bytes) -> int:
    return int.from_bytes(data, "big")


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------
def keygen() -> Tuple[int, Point]:
    """Return (secret_key, public_key). Secret is drawn from a CSPRNG in [1, N-1]."""
    x = 1 + secrets.randbelow(N - 1)  # secrets == cryptographically secure RNG
    return x, scalar_mul(x, G)


# ---------------------------------------------------------------------------
# Round 0: key aggregation (done once per signer set)
# ---------------------------------------------------------------------------
def key_agg(pubkeys: Sequence[Point]) -> Dict:
    """Aggregate public keys into a single key with per-signer coefficients.

    L        = H("keyagg_list", P_1 || ... || P_n)   commits to the ordered set.
    a_i      = H("keyagg_coeff", L || P_i)           per-key coefficient.
    agg_pk   = sum_i a_i * P_i.
    """
    L = tagged_hash("MuSig2edu/keyagg_list", b"".join(point_bytes(p) for p in pubkeys))
    coeffs = [
        _int(tagged_hash("MuSig2edu/keyagg_coeff", L + point_bytes(p))) % N
        for p in pubkeys
    ]
    agg = INFINITY
    for a, p in zip(coeffs, pubkeys):
        agg = point_add(agg, scalar_mul(a, p))
    return {"pubkeys": list(pubkeys), "coeffs": coeffs, "agg_pk": agg, "L": L}


def coeff_for(ctx: Dict, pubkey: Point) -> int:
    return ctx["coeffs"][ctx["pubkeys"].index(pubkey)]


# ---------------------------------------------------------------------------
# Round 1: nonce generation and aggregation
# ---------------------------------------------------------------------------
def nonce_gen() -> Tuple[SecNonce, PubNonce]:
    """Each signer samples TWO independent nonces and publishes their commitments."""
    r1 = 1 + secrets.randbelow(N - 1)
    r2 = 1 + secrets.randbelow(N - 1)
    return (r1, r2), (scalar_mul(r1, G), scalar_mul(r2, G))


def nonce_agg(pub_nonces: Sequence[PubNonce]) -> AggNonce:
    """Sum the first and second nonce points across all signers separately."""
    r1_agg, r2_agg = INFINITY, INFINITY
    for R1, R2 in pub_nonces:
        r1_agg = point_add(r1_agg, R1)
        r2_agg = point_add(r2_agg, R2)
    return (r1_agg, r2_agg)


# ---------------------------------------------------------------------------
# Shared session values derived from the aggregate nonce
# ---------------------------------------------------------------------------
def session_values(ctx: Dict, agg_nonce: AggNonce, msg: bytes) -> Tuple[int, Point, int]:
    """Compute b (nonce coefficient), R (effective nonce), e (challenge)."""
    R1, R2 = agg_nonce
    agg_pk = ctx["agg_pk"]
    b = _int(
        tagged_hash(
            "MuSig2edu/noncecoef",
            point_bytes(agg_pk) + point_bytes(R1) + point_bytes(R2) + msg,
        )
    ) % N
    R = point_add(R1, scalar_mul(b, R2))
    if R.is_infinity():
        R = G  # BIP-327 fallback; unreachable with honest independent nonces
    e = challenge(R, agg_pk, msg)
    return b, R, e


def challenge(R: Point, agg_pk: Point, msg: bytes) -> int:
    return _int(
        tagged_hash("MuSig2edu/challenge", point_bytes(R) + point_bytes(agg_pk) + msg)
    ) % N


# ---------------------------------------------------------------------------
# Round 2: partial signing, verification, and aggregation
# ---------------------------------------------------------------------------
def partial_sign(
    sec_nonce: SecNonce,
    sec_key: int,
    pubkey: Point,
    ctx: Dict,
    agg_nonce: AggNonce,
    msg: bytes,
) -> int:
    """Produce one signer's partial signature s_i = r1 + b*r2 + e*a_i*x_i (mod N)."""
    r1, r2 = sec_nonce
    b, _R, e = session_values(ctx, agg_nonce, msg)
    a = coeff_for(ctx, pubkey)
    return (r1 + b * r2 + e * a * sec_key) % N


def partial_verify(
    psig: int,
    pub_nonce: PubNonce,
    pubkey: Point,
    ctx: Dict,
    agg_nonce: AggNonce,
    msg: bytes,
) -> bool:
    """Check a single partial signature: s_i*G == R1_i + b*R2_i + e*a_i*P_i."""
    R1_i, R2_i = pub_nonce
    b, _R, e = session_values(ctx, agg_nonce, msg)
    a = coeff_for(ctx, pubkey)
    left = scalar_mul(psig, G)
    right = point_add(point_add(R1_i, scalar_mul(b, R2_i)), scalar_mul((e * a) % N, pubkey))
    return left == right


def partial_sig_agg(
    psigs: Sequence[int], ctx: Dict, agg_nonce: AggNonce, msg: bytes
) -> Signature:
    """Combine partial signatures: s = sum_i s_i (mod N). Returns (R, s)."""
    _b, R, _e = session_values(ctx, agg_nonce, msg)
    s = sum(psigs) % N
    return (R, s)


def verify(signature: Signature, agg_pk: Point, msg: bytes) -> bool:
    """Ordinary Schnorr verification: s*G == R + e*agg_pk."""
    R, s = signature
    e = challenge(R, agg_pk, msg)
    left = scalar_mul(s, G)
    right = point_add(R, scalar_mul(e, agg_pk))
    return (not left.is_infinity()) and left == right
