"""MuSig2 educational package: secp256k1 group + two-round Schnorr multisig."""

from .curve import G, INFINITY, N, P, Point, is_on_curve, point_add, scalar_mul
from .protocol import (
    challenge,
    coeff_for,
    key_agg,
    keygen,
    nonce_agg,
    nonce_gen,
    partial_sig_agg,
    partial_sign,
    partial_verify,
    session_values,
    tagged_hash,
    verify,
)

__all__ = [
    "G",
    "INFINITY",
    "N",
    "P",
    "Point",
    "is_on_curve",
    "point_add",
    "scalar_mul",
    "challenge",
    "coeff_for",
    "key_agg",
    "keygen",
    "nonce_agg",
    "nonce_gen",
    "partial_sig_agg",
    "partial_sign",
    "partial_verify",
    "session_values",
    "tagged_hash",
    "verify",
]
