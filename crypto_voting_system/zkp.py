"""
Zero-Knowledge Proofs for the voting system.

Implements:
1. Schnorr Protocol: Proof of knowledge of discrete logarithm
2. Proof of Valid Vote: Proves a vote is 0 or 1 without revealing which
3. Disjunctive Proof (OR proof): Framework for proving one of several statements

The proof of valid vote is critical for election integrity: it ensures every
encrypted ballot contains a valid vote (0 or 1) without revealing the actual vote.
This uses a disjunctive Chaum-Pedersen proof (Sigma protocol with OR composition).

All proofs are made non-interactive using the Fiat-Shamir heuristic:
the challenge is derived by hashing the commitment and public parameters.
"""

import hashlib
import random
import logging
from dataclasses import dataclass

from .modular import mod_exp, mod_inverse
from .elgamal import ElGamalPublicKey, ElGamalCiphertext

logger = logging.getLogger(__name__)


@dataclass
class SchnorrProof:
    """Non-interactive Schnorr proof of knowledge of discrete log."""
    commitment: int  # t = g^k mod p
    challenge: int   # c = H(g, h, t)
    response: int    # s = k - c*x mod q


@dataclass
class ValidVoteProof:
    """
    Proof that an encrypted vote is valid (encrypts 0 or 1).

    Uses a disjunctive Chaum-Pedersen proof. The prover demonstrates knowledge
    of the encryption randomness for one of two possible plaintext values
    without revealing which one.

    Components for the v=0 branch:
        (a0, b0, c0, r0)
    Components for the v=1 branch:
        (a1, b1, c1, r1)

    The overall challenge c = H(...) satisfies c = c0 + c1 mod q.
    The real branch has a genuine proof; the simulated branch is indistinguishable.
    """
    a0: int  # First commitment for v=0 branch
    b0: int  # Second commitment for v=0 branch
    c0: int  # Challenge for v=0 branch
    r0: int  # Response for v=0 branch
    a1: int  # First commitment for v=1 branch
    b1: int  # Second commitment for v=1 branch
    c1: int  # Challenge for v=1 branch
    r1: int  # Response for v=1 branch


def _hash_to_challenge(*args, q: int) -> int:
    """
    Fiat-Shamir hash: convert proof elements to a challenge.

    Uses SHA-256 to hash all arguments and reduce modulo q.

    Args:
        *args: Integer values to hash.
        q: The subgroup order for reduction.

    Returns:
        A challenge value in [0, q-1].
    """
    hasher = hashlib.sha256()
    for a in args:
        hasher.update(str(a).encode())
    digest = int.from_bytes(hasher.digest(), byteorder='big')
    return digest % q


class SchnorrProtocol:
    """
    Schnorr Protocol for proof of knowledge of discrete logarithm.

    Proves knowledge of x such that h = g^x mod p without revealing x.
    Made non-interactive via the Fiat-Shamir heuristic.
    """

    @staticmethod
    def prove(g: int, h: int, x: int, p: int, q: int) -> SchnorrProof:
        """
        Generate a Schnorr proof of knowledge of x where h = g^x mod p.

        Protocol:
        1. Choose random k, compute t = g^k mod p
        2. Compute challenge c = H(g, h, t)
        3. Compute response s = k - c*x mod q

        Args:
            g: Generator.
            h: Public value (h = g^x mod p).
            x: Secret (discrete log of h base g).
            p: Prime modulus.
            q: Subgroup order.

        Returns:
            A SchnorrProof.
        """
        # Commitment
        k = random.randrange(1, q)
        t = mod_exp(g, k, p)

        # Challenge (Fiat-Shamir)
        c = _hash_to_challenge(g, h, t, q=q)

        # Response
        s = (k - c * x) % q

        return SchnorrProof(commitment=t, challenge=c, response=s)

    @staticmethod
    def verify(g: int, h: int, proof: SchnorrProof, p: int, q: int) -> bool:
        """
        Verify a Schnorr proof.

        Checks:
        1. c == H(g, h, t)
        2. g^s * h^c == t (mod p)

        Args:
            g: Generator.
            h: Public value.
            proof: The Schnorr proof to verify.
            p: Prime modulus.
            q: Subgroup order.

        Returns:
            True if the proof is valid.
        """
        # Recompute challenge
        c = _hash_to_challenge(g, h, proof.commitment, q=q)
        if c != proof.challenge:
            return False

        # Verify: g^s * h^c == t (mod p)
        lhs = (mod_exp(g, proof.response, p) * mod_exp(h, c, p)) % p
        return lhs == proof.commitment


class ValidVoteProver:
    """
    Proof that an encrypted vote is 0 or 1.

    Uses a disjunctive Chaum-Pedersen protocol. For an ElGamal ciphertext
    (c1, c2) = (g^r, g^v * h^r), the prover shows knowledge of r such that
    either:
        - c2 = h^r (vote = 0, encoded as g^0 = 1), or
        - c2/g = h^r (vote = 1, encoded as g^1 = g)

    The proof is a Sigma-protocol OR composition: one branch is real
    (uses the actual witness r), the other is simulated.
    """

    @staticmethod
    def prove(public_key: ElGamalPublicKey,
              ciphertext: ElGamalCiphertext,
              vote: int,
              randomness: int) -> ValidVoteProof:
        """
        Prove that ciphertext encrypts vote in {0, 1}.

        Args:
            public_key: ElGamal public key.
            ciphertext: The encrypted vote.
            vote: The actual vote (0 or 1).
            randomness: The encryption randomness used.

        Returns:
            A ValidVoteProof.
        """
        p, q, g, h = public_key.p, public_key.q, public_key.g, public_key.h
        c1, c2 = ciphertext.c1, ciphertext.c2

        if vote == 0:
            return ValidVoteProver._prove_vote_zero(p, q, g, h, c1, c2, randomness)
        elif vote == 1:
            return ValidVoteProver._prove_vote_one(p, q, g, h, c1, c2, randomness)
        else:
            raise ValueError(f"Invalid vote value: {vote}. Must be 0 or 1.")

    @staticmethod
    def _prove_vote_zero(p, q, g, h, c1, c2, r):
        """Generate proof when vote = 0 (real proof for 0, simulated for 1)."""
        # --- Real proof for vote = 0 ---
        # For vote=0: c2 = 1 * h^r = h^r, so c2/g^0 = c2
        # We prove knowledge of r: c1 = g^r and c2 = h^r
        w0 = random.randrange(1, q)
        a0 = mod_exp(g, w0, p)
        b0 = mod_exp(h, w0, p)

        # --- Simulate proof for vote = 1 ---
        c1_sim = random.randrange(1, q)
        r1_sim = random.randrange(1, q)

        # For vote=1: we need c2/g = h^r
        # Simulated: a1 = g^r1 * c1^(-c1_sim), b1 = h^r1 * (c2/g)^(-c1_sim)
        c1_inv_pow = mod_exp(mod_inverse(c1, p), c1_sim, p)
        a1 = (mod_exp(g, r1_sim, p) * c1_inv_pow) % p

        c2_div_g = (c2 * mod_inverse(g, p)) % p
        c2_div_g_inv_pow = mod_exp(mod_inverse(c2_div_g, p), c1_sim, p)
        b1 = (mod_exp(h, r1_sim, p) * c2_div_g_inv_pow) % p

        # --- Compute overall challenge ---
        c_total = _hash_to_challenge(c1, c2, a0, b0, a1, b1, q=q)

        # c0 = c_total - c1_sim mod q
        c0 = (c_total - c1_sim) % q

        # r0 = w0 - c0 * r mod q
        r0 = (w0 - c0 * r) % q

        return ValidVoteProof(
            a0=a0, b0=b0, c0=c0, r0=r0,
            a1=a1, b1=b1, c1=c1_sim, r1=r1_sim
        )

    @staticmethod
    def _prove_vote_one(p, q, g, h, c1, c2, r):
        """Generate proof when vote = 1 (simulated for 0, real for 1)."""
        # --- Simulate proof for vote = 0 ---
        c0_sim = random.randrange(1, q)
        r0_sim = random.randrange(1, q)

        # For vote=0: c2/g^0 = c2 = h^r
        # Simulated: a0 = g^r0 * c1^(-c0_sim), b0 = h^r0 * c2^(-c0_sim)
        c1_inv_pow = mod_exp(mod_inverse(c1, p), c0_sim, p)
        a0 = (mod_exp(g, r0_sim, p) * c1_inv_pow) % p

        c2_inv_pow = mod_exp(mod_inverse(c2, p), c0_sim, p)
        b0 = (mod_exp(h, r0_sim, p) * c2_inv_pow) % p

        # --- Real proof for vote = 1 ---
        w1 = random.randrange(1, q)
        a1 = mod_exp(g, w1, p)
        b1 = mod_exp(h, w1, p)

        # --- Compute overall challenge ---
        c_total = _hash_to_challenge(c1, c2, a0, b0, a1, b1, q=q)

        # c1_challenge = c_total - c0_sim mod q
        c1_challenge = (c_total - c0_sim) % q

        # r1 = w1 - c1_challenge * r mod q
        r1 = (w1 - c1_challenge * r) % q

        return ValidVoteProof(
            a0=a0, b0=b0, c0=c0_sim, r0=r0_sim,
            a1=a1, b1=b1, c1=c1_challenge, r1=r1
        )

    @staticmethod
    def verify(public_key: ElGamalPublicKey,
               ciphertext: ElGamalCiphertext,
               proof: ValidVoteProof) -> bool:
        """
        Verify a proof that a ciphertext encrypts 0 or 1.

        Verification checks:
        1. Recompute overall challenge c = H(c1, c2, a0, b0, a1, b1)
        2. Check c == c0 + c1 mod q
        3. For vote=0 branch: g^r0 * c1^c0 == a0 and h^r0 * c2^c0 == b0
        4. For vote=1 branch: g^r1 * c1^c1 == a1 and h^r1 * (c2/g)^c1 == b1

        Args:
            public_key: ElGamal public key.
            ciphertext: The encrypted vote.
            proof: The validity proof.

        Returns:
            True if the proof is valid.
        """
        p, q, g, h = public_key.p, public_key.q, public_key.g, public_key.h
        ct_c1, ct_c2 = ciphertext.c1, ciphertext.c2

        # 1. Recompute overall challenge
        c_total = _hash_to_challenge(
            ct_c1, ct_c2,
            proof.a0, proof.b0, proof.a1, proof.b1,
            q=q
        )

        # 2. Check challenge sum
        if (proof.c0 + proof.c1) % q != c_total:
            logger.warning("Challenge sum mismatch in valid vote proof")
            return False

        # 3. Verify vote=0 branch
        # Check: g^r0 * c1^c0 == a0 (mod p)
        lhs_a0 = (mod_exp(g, proof.r0, p) * mod_exp(ct_c1, proof.c0, p)) % p
        if lhs_a0 != proof.a0:
            logger.warning("Vote=0 branch: a0 verification failed")
            return False

        # Check: h^r0 * c2^c0 == b0 (mod p)
        lhs_b0 = (mod_exp(h, proof.r0, p) * mod_exp(ct_c2, proof.c0, p)) % p
        if lhs_b0 != proof.b0:
            logger.warning("Vote=0 branch: b0 verification failed")
            return False

        # 4. Verify vote=1 branch
        # Check: g^r1 * c1^c1 == a1 (mod p)
        lhs_a1 = (mod_exp(g, proof.r1, p) * mod_exp(ct_c1, proof.c1, p)) % p
        if lhs_a1 != proof.a1:
            logger.warning("Vote=1 branch: a1 verification failed")
            return False

        # Check: h^r1 * (c2/g)^c1 == b1 (mod p)
        c2_div_g = (ct_c2 * mod_inverse(g, p)) % p
        lhs_b1 = (mod_exp(h, proof.r1, p) * mod_exp(c2_div_g, proof.c1, p)) % p
        if lhs_b1 != proof.b1:
            logger.warning("Vote=1 branch: b1 verification failed")
            return False

        return True


class DecryptionProof:
    """
    Proof of correct decryption (Chaum-Pedersen protocol).

    Proves that the decryption was performed correctly by showing
    knowledge of the secret key x used in decryption.

    Given ciphertext (c1, c2) and claimed plaintext m = c2 * c1^(-x),
    proves knowledge of x such that:
        h = g^x  AND  c1^x = c2/m

    This is a proof of equality of discrete logs:
        log_g(h) = log_{c1}(c2/m)
    """

    @staticmethod
    def prove(public_key: ElGamalPublicKey, x: int,
              ciphertext: ElGamalCiphertext, decrypted: int) -> dict:
        """
        Prove correct decryption.

        Args:
            public_key: ElGamal public key.
            x: Secret key.
            ciphertext: The ciphertext that was decrypted.
            decrypted: The decrypted plaintext.

        Returns:
            Dictionary containing the proof components.
        """
        p, q, g, h = public_key.p, public_key.q, public_key.g, public_key.h

        # Decryption factor: d = c1^x mod p
        d = mod_exp(ciphertext.c1, x, p)

        # Random commitment
        k = random.randrange(1, q)
        u = mod_exp(g, k, p)       # u = g^k
        v = mod_exp(ciphertext.c1, k, p)  # v = c1^k

        # Challenge
        c = _hash_to_challenge(g, h, ciphertext.c1, d, u, v, q=q)

        # Response
        s = (k - c * x) % q

        return {
            'decryption_factor': d,
            'u': u,
            'v': v,
            'challenge': c,
            'response': s
        }

    @staticmethod
    def verify(public_key: ElGamalPublicKey,
               ciphertext: ElGamalCiphertext,
               decrypted: int,
               proof: dict) -> bool:
        """
        Verify a proof of correct decryption.

        Args:
            public_key: ElGamal public key.
            ciphertext: The ciphertext.
            decrypted: The claimed plaintext.
            proof: The decryption proof.

        Returns:
            True if decryption was performed correctly.
        """
        p, q, g, h = public_key.p, public_key.q, public_key.g, public_key.h
        d = proof['decryption_factor']

        # Check: decrypted == c2 * d^(-1) mod p
        expected = (ciphertext.c2 * mod_inverse(d, p)) % p
        if expected != decrypted:
            return False

        # Verify Chaum-Pedersen proof
        c = proof['challenge']
        s = proof['response']

        # Check u == g^s * h^c mod p
        u_check = (mod_exp(g, s, p) * mod_exp(h, c, p)) % p
        if u_check != proof['u']:
            return False

        # Check v == c1^s * d^c mod p
        v_check = (mod_exp(ciphertext.c1, s, p) * mod_exp(d, c, p)) % p
        if v_check != proof['v']:
            return False

        # Recompute challenge
        c_check = _hash_to_challenge(g, h, ciphertext.c1, d, proof['u'], proof['v'], q=q)
        if c_check != c:
            return False

        return True
