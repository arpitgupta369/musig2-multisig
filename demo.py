"""
demo.py - End-to-end MuSig2 demonstration.

Run:  python demo.py        (or)  python demo.py --demo

Shows 3 signers jointly producing ONE aggregate key + ONE Schnorr signature,
that a dropped/incorrect signer makes verification FAIL, and that the
key-aggregation coefficients defeat the classic rogue-key attack.

All console output is ASCII so it renders on a Windows cp1252 terminal.
"""

import sys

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
from musig2.curve import point_bytes
from musig2.protocol import challenge


def hexid(pt):
    return point_bytes(pt).hex()[:16] + "..."


def line():
    print("-" * 66)


def full_musig2_round(n_signers, msg):
    """Run the whole protocol honestly. Returns everything the demo needs."""
    secrets_ = []
    pubs = []
    for _ in range(n_signers):
        x, Pk = keygen()
        secrets_.append(x)
        pubs.append(Pk)

    ctx = key_agg(pubs)

    sec_nonces, pub_nonces = [], []
    for _ in range(n_signers):
        sn, pn = nonce_gen()
        sec_nonces.append(sn)
        pub_nonces.append(pn)
    agg_nonce = nonce_agg(pub_nonces)

    psigs = []
    for i in range(n_signers):
        s_i = partial_sign(sec_nonces[i], secrets_[i], pubs[i], ctx, agg_nonce, msg)
        ok = partial_verify(s_i, pub_nonces[i], pubs[i], ctx, agg_nonce, msg)
        psigs.append((s_i, ok))

    return secrets_, pubs, ctx, sec_nonces, pub_nonces, agg_nonce, psigs


def main():
    msg = b"Release 12.5 BTC from the 2-of-3 treasury vault"

    print("=" * 66)
    print(" MuSig2 Schnorr multi-signature over secp256k1 (educational)")
    print("=" * 66)
    print("Message: %r" % msg.decode())
    line()

    n = 3
    secrets_, pubs, ctx, sec_nonces, pub_nonces, agg_nonce, psigs = full_musig2_round(n, msg)

    print("Round 0 - Key aggregation (%d signers)" % n)
    for i, (p, a) in enumerate(zip(pubs, ctx["coeffs"])):
        print("  signer %d  pubkey %s  coeff a_%d=%d..." % (i + 1, hexid(p), i + 1, a % 100000))
    print("  aggregate public key : %s" % hexid(ctx["agg_pk"]))
    line()

    print("Round 1 - Two-nonce commitments per signer")
    for i, (R1, R2) in enumerate(pub_nonces):
        print("  signer %d  R1=%s  R2=%s" % (i + 1, hexid(R1), hexid(R2)))
    print("  aggregate nonce R1 : %s" % hexid(agg_nonce[0]))
    print("  aggregate nonce R2 : %s" % hexid(agg_nonce[1]))
    line()

    print("Round 2 - Partial signatures")
    for i, (s_i, ok) in enumerate(psigs):
        print("  signer %d  s_%d=%d...  partial-verify: %s"
              % (i + 1, i + 1, s_i % 100000, "PASS" if ok else "FAIL"))
    line()

    all_psigs = [s for (s, _ok) in psigs]
    sig = partial_sig_agg(all_psigs, ctx, agg_nonce, msg)
    ok = verify(sig, ctx["agg_pk"], msg)
    print("Aggregate signature (R, s):")
    print("  R = %s" % hexid(sig[0]))
    print("  s = %d..." % (sig[1] % 100000000))
    print("  VERIFY under aggregate key : %s" % ("PASS  (all 3 signed)" if ok else "FAIL"))
    assert ok, "honest aggregate must verify"
    line()

    # ------------------------------------------------------------------
    # Negative test 1: a signer is MISSING (only 2 of 3 partials aggregated)
    # ------------------------------------------------------------------
    partial_only = [all_psigs[0], all_psigs[1]]  # signer 3 never signed
    sig_missing = partial_sig_agg(partial_only, ctx, agg_nonce, msg)
    ok_missing = verify(sig_missing, ctx["agg_pk"], msg)
    print("Negative test 1 - signer 3 missing (2 of 3 partials)")
    print("  VERIFY : %s" % ("PASS  <-- BUG!" if ok_missing else "FAIL  (correctly rejected)"))
    assert not ok_missing

    # ------------------------------------------------------------------
    # Negative test 2: an INCORRECT signer (wrong secret key)
    # ------------------------------------------------------------------
    forged = partial_sign(sec_nonces[2], secrets_[2] ^ 0xDEAD, pubs[2], ctx, agg_nonce, msg)
    sig_bad = partial_sig_agg([all_psigs[0], all_psigs[1], forged], ctx, agg_nonce, msg)
    ok_bad = verify(sig_bad, ctx["agg_pk"], msg)
    print("Negative test 2 - signer 3 uses the WRONG key")
    print("  VERIFY : %s" % ("PASS  <-- BUG!" if ok_bad else "FAIL  (correctly rejected)"))
    assert not ok_bad

    # ------------------------------------------------------------------
    # Negative test 3: tampered message
    # ------------------------------------------------------------------
    ok_tamper = verify(sig, ctx["agg_pk"], b"Release 99 BTC to the attacker")
    print("Negative test 3 - same signature, tampered message")
    print("  VERIFY : %s" % ("PASS  <-- BUG!" if ok_tamper else "FAIL  (correctly rejected)"))
    assert not ok_tamper
    line()

    # ------------------------------------------------------------------
    # Rogue-key attack: naive sum-of-keys is broken; MuSig2 coefficients fix it.
    # ------------------------------------------------------------------
    print("Rogue-key attack (why coefficients exist)")
    x_alice, P_alice = keygen()          # honest victim; attacker never learns x_alice
    x_adv, P_adv = keygen()              # a key the attacker fully controls
    # Attacker registers P_rogue = P_adv - P_alice so that P_alice + P_rogue = P_adv.
    P_rogue = _sub(P_adv, P_alice)
    naive_agg = _add(P_alice, P_rogue)  # == P_adv, a key the attacker controls
    print("  naive agg (P_alice + P_rogue) == attacker key : %s"
          % ("YES" if naive_agg == P_adv else "no"))
    # Attacker forges a lone Schnorr sig valid under the naive aggregate key.
    forged_sig = _lone_schnorr(x_adv, naive_agg, msg)
    print("  forged single-party sig verifies under NAIVE agg : %s"
          % ("PASS  <-- forgery succeeds!" if verify(forged_sig, naive_agg, msg) else "FAIL"))
    # Same trick against a MuSig2-aggregated key: coefficients scramble the sum.
    musig_ctx = key_agg([P_alice, P_rogue])
    ok_rogue = verify(forged_sig, musig_ctx["agg_pk"], msg)
    print("  same forgery under MuSig2 agg (a_i coefficients)  : %s"
          % ("PASS  <-- BUG!" if ok_rogue else "FAIL  (attack defeated)"))
    assert not ok_rogue
    line()

    print("ALL CHECKS PASSED - MuSig2 demo complete.")


# small helpers for the rogue-key illustration -----------------------------
def _add(a, b):
    from musig2.curve import point_add
    return point_add(a, b)


def _sub(a, b):
    from musig2.curve import point_add, point_neg
    return point_add(a, point_neg(b))


def _lone_schnorr(x, pubkey, msg):
    """A standalone Schnorr signature: attacker signs alone for `pubkey`=x*G."""
    import secrets as _s
    k = 1 + _s.randbelow(N - 1)
    R = scalar_mul(k, G)
    e = challenge(R, pubkey, msg)
    s = (k + e * x) % N
    return (R, s)


if __name__ == "__main__":
    _ = "--demo" in sys.argv  # flag accepted; the script always runs the demo
    main()
