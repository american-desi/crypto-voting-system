"""
Pedersen Commitment Scheme.

A Pedersen commitment allows a voter to commit to a vote without revealing it.
The commitment is:
    C = g^v * h^r mod p

where:
    - v is the vote (the value being committed to)
    - r is a random blinding factor
    - g, h are generators of a prime-order subgroup

Properties:
    - Hiding: The commitment reveals nothing about v (information-theoretic)
    - Binding: The committer cannot open the commitment to a different value
      (computational, under discrete log assumption)
    - Homomorphic: C(v1, r1) * C(v2, r2) = C(v1+v2, r1+r2)
"""

import random
import logging
from dataclasses import dataclass
from typing import Optional, Tuple

from .modular import mod_exp, mod_inverse
from .primes import find_generator

logger = logging.getLogger(__name__)


@dataclass
class PedersenParams:
    """Public parameters for the Pedersen commitment scheme."""
    p: int  # Safe prime modulus
    q: int  # Order of subgroup
    g: int  # First generator
    h: int  # Second generator (nobody knows log_g(h))


@dataclass
class Commitment:
    """A Pedersen commitment with its opening information."""
    value: int       # The committed value v
    randomness: int  # The blinding factor r
    commitment: int  # C = g^v * h^r mod p


class PedersenScheme:
    """
    Pedersen commitment scheme for vote commitments.

    Allows voters to commit to their votes before revealing them,
    ensuring no voter can change their vote after seeing others' commitments.
    """

    def __init__(self, p: int, q: int, g: int):
        """
        Initialize the Pedersen scheme with given group parameters.

        Args:
            p: Safe prime modulus.
            q: Order of the subgroup.
            g: Generator of the subgroup (used as first generator).
        """
        # Generate a second generator h such that nobody knows log_g(h)
        # We do this by hashing or picking another random generator
        h = find_generator(p, q)
        # Ensure h != g
        while h == g:
            h = find_generator(p, q)

        self.params = PedersenParams(p=p, q=q, g=g, h=h)
        logger.info("Pedersen commitment scheme initialized")

    def commit(self, value: int, randomness: Optional[int] = None) -> Commitment:
        """
        Create a Pedersen commitment to a value.

        Computes C = g^v * h^r mod p.

        Args:
            value: The value to commit to.
            randomness: Optional blinding factor. If None, generated randomly.

        Returns:
            A Commitment object with the commitment and opening information.
        """
        p, q, g, h = self.params.p, self.params.q, self.params.g, self.params.h

        if randomness is None:
            randomness = random.randrange(1, q)

        # C = g^v * h^r mod p
        commitment = (mod_exp(g, value, p) * mod_exp(h, randomness, p)) % p

        return Commitment(
            value=value,
            randomness=randomness,
            commitment=commitment
        )

    def verify(self, commitment_value: int, value: int, randomness: int) -> bool:
        """
        Verify a Pedersen commitment opening.

        Checks that C == g^v * h^r mod p.

        Args:
            commitment_value: The commitment C.
            value: The claimed committed value v.
            randomness: The claimed blinding factor r.

        Returns:
            True if the commitment is valid.
        """
        p, g, h = self.params.p, self.params.g, self.params.h

        expected = (mod_exp(g, value, p) * mod_exp(h, randomness, p)) % p
        return commitment_value == expected

    def homomorphic_add(self, c1: int, c2: int) -> int:
        """
        Homomorphically add two commitments.

        C(v1, r1) * C(v2, r2) = C(v1 + v2, r1 + r2) mod p.

        Args:
            c1: First commitment value.
            c2: Second commitment value.

        Returns:
            The combined commitment.
        """
        return (c1 * c2) % self.params.p

    def verify_homomorphic(self, combined_commitment: int,
                           total_value: int, total_randomness: int) -> bool:
        """
        Verify a homomorphically combined commitment.

        Args:
            combined_commitment: The product of individual commitments.
            total_value: Sum of individual committed values.
            total_randomness: Sum of individual blinding factors.

        Returns:
            True if the combined commitment is valid.
        """
        p, q = self.params.p, self.params.q
        # Reduce total_randomness mod q (since group has order q)
        total_randomness_mod = total_randomness % q
        return self.verify(combined_commitment, total_value, total_randomness_mod)
