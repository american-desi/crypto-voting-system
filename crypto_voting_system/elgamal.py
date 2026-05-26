"""
ElGamal encryption scheme with homomorphic addition property.

The ElGamal cryptosystem is based on the Diffie-Hellman key exchange and
provides semantic security under the Decisional Diffie-Hellman (DDH) assumption.

Key property for voting: ElGamal is multiplicatively homomorphic.
If we encode vote v as g^v, then the product of ciphertexts gives us an
encryption of g^(sum of votes), enabling tallying without decryption.

    Enc(g^v1) * Enc(g^v2) = Enc(g^(v1+v2))

This is called "exponential ElGamal" and allows homomorphic addition of votes.
"""


from __future__ import annotations
import random
import logging
from dataclasses import dataclass
from typing import Optional, Tuple

from .primes import generate_safe_prime, find_generator
from .modular import mod_exp, mod_inverse

logger = logging.getLogger(__name__)


@dataclass
class ElGamalPublicKey:
    """ElGamal public key (p, q, g, h) where h = g^x mod p."""
    p: int  # Safe prime modulus
    q: int  # Order of subgroup (p = 2q + 1)
    g: int  # Generator of order-q subgroup
    h: int  # Public key element h = g^x mod p


@dataclass
class ElGamalPrivateKey:
    """ElGamal private key x where h = g^x mod p."""
    x: int  # Secret exponent
    public_key: ElGamalPublicKey


@dataclass
class ElGamalCiphertext:
    """
    ElGamal ciphertext (c1, c2).

    For message m encrypted with randomness r:
        c1 = g^r mod p
        c2 = m * h^r mod p
    """
    c1: int
    c2: int

    def __mul__(self, other: "ElGamalCiphertext") -> "ElGamalCiphertext":
        """
        Homomorphic multiplication of ciphertexts.

        If self encrypts m1 and other encrypts m2, the result encrypts m1*m2.
        For exponential ElGamal (encoding v as g^v), this gives addition of votes.
        """
        # We need the modulus, but for operator convenience we assume
        # the caller uses multiply_ciphertexts() with explicit modulus
        raise NotImplementedError("Use multiply_ciphertexts() for modular multiplication")


class ElGamalScheme:
    """
    ElGamal encryption scheme supporting homomorphic vote tallying.

    Uses exponential ElGamal where a vote v is encoded as g^v before encryption.
    This allows homomorphic addition: multiplying ciphertexts adds the underlying
    vote values.
    """

    def __init__(self, key_bits: int = 1024):
        """
        Initialize the ElGamal scheme.

        Args:
            key_bits: Bit length for the safe prime. Default 1024.
        """
        self.key_bits = key_bits

    def generate_keypair(self) -> ElGamalPrivateKey:
        """
        Generate an ElGamal key pair.

        Returns:
            An ElGamalPrivateKey containing both private and public components.
        """
        logger.info(f"Generating {self.key_bits}-bit ElGamal keypair...")

        # Generate safe prime p = 2q + 1
        p, q = generate_safe_prime(self.key_bits)
        logger.info(f"  Safe prime p has {p.bit_length()} bits")

        # Find generator of the order-q subgroup
        g = find_generator(p, q)
        logger.info(f"  Found generator g of order-q subgroup")

        # Choose private key x randomly from [1, q-1]
        x = random.randrange(1, q)

        # Compute public key h = g^x mod p
        h = mod_exp(g, x, p)

        public_key = ElGamalPublicKey(p=p, q=q, g=g, h=h)
        private_key = ElGamalPrivateKey(x=x, public_key=public_key)

        logger.info("  Keypair generated successfully")
        return private_key

    @staticmethod
    def encrypt(public_key: ElGamalPublicKey, message: int,
                randomness: Optional[int] = None) -> Tuple[ElGamalCiphertext, int]:
        """
        Encrypt a message using ElGamal.

        The message is assumed to already be an element of the group (e.g., g^v
        for exponential ElGamal).

        Args:
            public_key: The ElGamal public key.
            message: The message to encrypt (group element).
            randomness: Optional encryption randomness. If None, generated randomly.

        Returns:
            Tuple of (ciphertext, randomness used).
        """
        p, g, h = public_key.p, public_key.g, public_key.h
        q = public_key.q

        if randomness is None:
            randomness = random.randrange(1, q)

        # c1 = g^r mod p
        c1 = mod_exp(g, randomness, p)
        # c2 = m * h^r mod p
        c2 = (message * mod_exp(h, randomness, p)) % p

        return ElGamalCiphertext(c1=c1, c2=c2), randomness

    @staticmethod
    def encrypt_vote(public_key: ElGamalPublicKey, vote: int,
                     randomness: Optional[int] = None) -> Tuple[ElGamalCiphertext, int]:
        """
        Encrypt a vote using exponential ElGamal.

        The vote v is first encoded as g^v, then encrypted. This enables
        homomorphic addition through ciphertext multiplication.

        Args:
            public_key: The ElGamal public key.
            vote: The vote value (0 or 1 for yes/no).
            randomness: Optional encryption randomness.

        Returns:
            Tuple of (ciphertext, randomness used).
        """
        p, g = public_key.p, public_key.g

        # Encode vote as g^vote mod p
        encoded = mod_exp(g, vote, p)

        return ElGamalScheme.encrypt(public_key, encoded, randomness)

    @staticmethod
    def decrypt(private_key: ElGamalPrivateKey,
                ciphertext: ElGamalCiphertext) -> int:
        """
        Decrypt an ElGamal ciphertext.

        Computes m = c2 * (c1^x)^(-1) mod p.

        Args:
            private_key: The ElGamal private key.
            ciphertext: The ciphertext to decrypt.

        Returns:
            The decrypted message (a group element).
        """
        p = private_key.public_key.p
        x = private_key.x

        # s = c1^x mod p (shared secret)
        s = mod_exp(ciphertext.c1, x, p)

        # m = c2 * s^(-1) mod p
        s_inv = mod_inverse(s, p)
        message = (ciphertext.c2 * s_inv) % p

        return message

    @staticmethod
    def decrypt_tally(private_key: ElGamalPrivateKey,
                      ciphertext: ElGamalCiphertext,
                      max_votes: int) -> int:
        """
        Decrypt a homomorphically tallied result.

        After multiplying ciphertexts of exponential ElGamal encryptions,
        decryption yields g^(total), where total is the sum of all votes.
        We need to solve the discrete log to recover the actual count.

        For vote tallying, the total is bounded by the number of voters,
        so we can use brute-force baby-step giant-step.

        Args:
            private_key: The ElGamal private key.
            ciphertext: The tallied (product) ciphertext.
            max_votes: Maximum possible tally value.

        Returns:
            The decrypted vote tally.
        """
        p = private_key.public_key.p
        g = private_key.public_key.g

        # Decrypt to get g^total
        g_total = ElGamalScheme.decrypt(private_key, ciphertext)

        # Solve discrete log by brute force (feasible because total <= max_votes)
        # Use baby-step giant-step for efficiency
        return _baby_step_giant_step(g, g_total, p, max_votes)

    @staticmethod
    def multiply_ciphertexts(c1: ElGamalCiphertext,
                             c2: ElGamalCiphertext,
                             p: int) -> ElGamalCiphertext:
        """
        Multiply two ElGamal ciphertexts (homomorphic operation).

        For exponential ElGamal, this corresponds to adding the underlying
        vote values.

        Args:
            c1: First ciphertext.
            c2: Second ciphertext.
            p: The modulus.

        Returns:
            Product ciphertext encrypting the sum of the original votes.
        """
        return ElGamalCiphertext(
            c1=(c1.c1 * c2.c1) % p,
            c2=(c1.c2 * c2.c2) % p
        )

    @staticmethod
    def homomorphic_tally(ciphertexts: list[ElGamalCiphertext],
                          p: int) -> ElGamalCiphertext:
        """
        Homomorphically tally a list of encrypted votes.

        Multiplies all ciphertexts together. The result, when decrypted,
        gives g^(sum of all votes).

        Args:
            ciphertexts: List of encrypted votes.
            p: The modulus.

        Returns:
            A single ciphertext whose decryption yields the vote tally.
        """
        if not ciphertexts:
            raise ValueError("No ciphertexts to tally")

        result = ciphertexts[0]
        for ct in ciphertexts[1:]:
            result = ElGamalScheme.multiply_ciphertexts(result, ct, p)

        return result


def _baby_step_giant_step(g: int, target: int, p: int, max_val: int) -> int:
    """
    Baby-step giant-step algorithm for discrete logarithm.

    Solves g^x = target (mod p) for x in [0, max_val].

    This is feasible for vote tallying since x is bounded by the number of voters.

    Args:
        g: Base (generator).
        target: Target value (g^x mod p).
        p: Prime modulus.
        max_val: Maximum possible value of x.

    Returns:
        x such that g^x = target (mod p).

    Raises:
        ValueError: If no solution found in range.
    """
    import math
    m = int(math.ceil(math.sqrt(max_val + 1)))

    # Baby step: compute lookup table of g^j for j = 0..m-1
    table = {}
    power = 1
    for j in range(m):
        table[power] = j
        power = (power * g) % p

    # Giant step: compute g^(-m)
    g_inv_m = mod_inverse(pow(g, m, p), p)

    # Search: for i = 0..m-1, check if target * (g^(-m))^i is in table
    gamma = target
    for i in range(m):
        if gamma in table:
            result = i * m + table[gamma]
            if result <= max_val:
                return result
        gamma = (gamma * g_inv_m) % p

    raise ValueError(f"Discrete log not found in range [0, {max_val}]")
