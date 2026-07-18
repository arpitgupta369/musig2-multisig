"""
curve.py - Minimal elliptic-curve arithmetic over the secp256k1 prime-order group.

secp256k1 (y^2 = x^3 + 7 over F_p) is the curve used by Bitcoin and Schnorr
signatures (BIP-340). It is a *documented* cyclic group of prime order N, which is
exactly the algebraic setting MuSig2 needs. We implement affine point arithmetic
with Python big integers only (standard library).

EDUCATIONAL NOTE: This is a reference implementation for learning. It is NOT
constant-time, performs minimal validation, and must not be used for real keys.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# ---------------------------------------------------------------------------
# secp256k1 domain parameters (SEC 2 v2). p is the field prime, N the group order.
# ---------------------------------------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


@dataclass(frozen=True)
class Point:
    """An affine point on secp256k1. The point at infinity is Point(None, None)."""

    x: Optional[int]
    y: Optional[int]

    def is_infinity(self) -> bool:
        return self.x is None


INFINITY = Point(None, None)


def is_on_curve(pt: Point) -> bool:
    if pt.is_infinity():
        return True
    return (pt.y * pt.y - (pt.x * pt.x * pt.x + A * pt.x + B)) % P == 0


def point_neg(pt: Point) -> Point:
    if pt.is_infinity():
        return pt
    return Point(pt.x, (-pt.y) % P)


def point_add(p1: Point, p2: Point) -> Point:
    """Elliptic-curve group addition (the group operation MuSig2 sums over)."""
    if p1.is_infinity():
        return p2
    if p2.is_infinity():
        return p1
    if p1.x == p2.x and (p1.y + p2.y) % P == 0:
        # p2 == -p1  ->  identity
        return INFINITY
    if p1.x == p2.x and p1.y == p2.y:
        # point doubling
        lam = (3 * p1.x * p1.x + A) * pow(2 * p1.y, -1, P) % P
    else:
        lam = (p2.y - p1.y) * pow(p2.x - p1.x, -1, P) % P
    x3 = (lam * lam - p1.x - p2.x) % P
    y3 = (lam * (p1.x - x3) - p1.y) % P
    return Point(x3, y3)


def scalar_mul(k: int, pt: Point) -> Point:
    """Scalar multiplication k*pt via double-and-add. k is reduced mod N."""
    k %= N
    result = INFINITY
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def point_bytes(pt: Point) -> bytes:
    """33-byte compressed encoding (0x02/0x03 || x) used only as hash input here."""
    if pt.is_infinity():
        return b"\x00" * 33  # sentinel; a well-formed key/nonce is never infinity
    prefix = 2 + (pt.y & 1)
    return bytes([prefix]) + pt.x.to_bytes(32, "big")


# The fixed generator of the prime-order group.
G = Point(GX, GY)
