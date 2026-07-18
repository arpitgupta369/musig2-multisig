"""
test_musig2.py - Correctness tests for the MuSig2 reference implementation.

Runs with plain asserts, no third-party test runner required:

    python test_musig2.py

Also compatible with pytest (`pytest test_musig2.py`) since each check is a
top-level test_* function.
"""

import secrets

from musig2 import (
    G,
    N,
    key_agg,
    keygen,
    nonce_agg,
    nonce_gen,
    partial_sig_agg,
    partial_sign,
    partial_verify,
    scalar_mul,
    verify,
)
from musig2.curve import INFINITY, is_on_curve, point_add, point_neg
from musig2.protocol import challenge


def _run_session(n, msg):
    xs, pubs = zip(*[keygen() for _ in range(n)])
    ctx = key_agg(list(pubs))
    sns, pns = zip(*[nonce_gen() for _ in range(n)])
    agg_nonce = nonce_agg(pns)
    psigs = [
        partial_sign(sns[i], xs[i], pubs[i], ctx, agg_nonce, msg) for i in range(n)
    ]
    for i in range(n):
        assert partial_verify(psigs[i], pns[i], pubs[i], ctx, agg_nonce, msg)
    sig = partial_sig_agg(psigs, ctx, agg_nonce, msg)
    return xs, pubs, ctx, sns, pns, agg_nonce, psigs, sig


def test_curve_generator_on_curve():
    assert is_on_curve(G)
    # G has order N: N*G is the identity.
    assert scalar_mul(N, G).is_infinity()
    # (N-1)*G == -G
    assert scalar_mul(N - 1, G) == point_neg(G)


def test_scalar_mul_distributes():
    a = secrets.randbelow(N)
    b = secrets.randbelow(N)
    assert point_add(scalar_mul(a, G), scalar_mul(b, G)) == scalar_mul((a + b) % N, G)


def test_roundtrip_verifies_for_n_signers():
    for n in (1, 2, 3, 5):
        _, _, ctx, _, _, _, _, sig = _run_session(n, b"hello musig2")
        assert verify(sig, ctx["agg_pk"], b"hello musig2")


def test_missing_signer_fails():
    n = 3
    _, _, ctx, _, _, agg_nonce, psigs, _ = _run_session(n, b"pay 3 BTC")
    incomplete = partial_sig_agg(psigs[:-1], ctx, agg_nonce, b"pay 3 BTC")
    assert not verify(incomplete, ctx["agg_pk"], b"pay 3 BTC")


def test_wrong_key_partial_fails_and_aggregate_fails():
    n = 3
    xs, pubs, ctx, sns, pns, agg_nonce, psigs, _ = _run_session(n, b"pay 3 BTC")
    bad = partial_sign(sns[0], xs[0] + 1, pubs[0], ctx, agg_nonce, b"pay 3 BTC")
    assert not partial_verify(bad, pns[0], pubs[0], ctx, agg_nonce, b"pay 3 BTC")
    sig_bad = partial_sig_agg([bad] + list(psigs[1:]), ctx, agg_nonce, b"pay 3 BTC")
    assert not verify(sig_bad, ctx["agg_pk"], b"pay 3 BTC")


def test_tampered_message_fails():
    _, _, ctx, _, _, _, _, sig = _run_session(3, b"send to alice")
    assert verify(sig, ctx["agg_pk"], b"send to alice")
    assert not verify(sig, ctx["agg_pk"], b"send to mallory")


def test_forged_s_fails():
    _, _, ctx, _, _, _, _, sig = _run_session(3, b"m")
    R, s = sig
    assert not verify((R, (s + 1) % N), ctx["agg_pk"], b"m")


def test_key_agg_is_order_sensitive():
    _, a = keygen()
    _, b = keygen()
    assert key_agg([a, b])["agg_pk"] != key_agg([b, a])["agg_pk"]


def test_single_signer_matches_plain_schnorr():
    # With n=1 and coefficient a_1, the aggregate key is a_1*P and MuSig2 reduces
    # to an ordinary Schnorr signature under that key.
    _, _, ctx, _, _, _, _, sig = _run_session(1, b"solo")
    assert verify(sig, ctx["agg_pk"], b"solo")


def test_rogue_key_attack_defeated_by_coefficients():
    msg = b"drain the vault"
    x_alice, P_alice = keygen()          # honest victim
    x_adv, P_adv = keygen()              # attacker-controlled key
    P_rogue = point_add(P_adv, point_neg(P_alice))  # P_rogue = P_adv - P_alice

    # NAIVE aggregation (plain sum) collapses to the attacker's key -> forgeable.
    naive_agg = point_add(P_alice, P_rogue)
    assert naive_agg == P_adv
    k = 1 + secrets.randbelow(N - 1)
    R = scalar_mul(k, G)
    e = challenge(R, naive_agg, msg)
    forged = (R, (k + e * x_adv) % N)
    assert verify(forged, naive_agg, msg)          # attack works on naive scheme

    # MuSig2 aggregation with coefficients defeats the same forgery.
    ctx = key_agg([P_alice, P_rogue])
    assert ctx["agg_pk"] != naive_agg
    assert not verify(forged, ctx["agg_pk"], msg)


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    for t in tests:
        t()
        print("[OK] %s" % t.__name__)
        passed += 1
    print("-" * 50)
    print("ALL %d TESTS PASSED" % passed)


if __name__ == "__main__":
    main()
