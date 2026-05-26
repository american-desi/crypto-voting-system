"""
Prime number generation and primality testing.

Implements Miller-Rabin probabilistic primality testing and safe prime generation
for use in cryptographic protocols (ElGamal, Pedersen commitments).
"""

import random
import math
import logging

logger = logging.getLogger(__name__)


def miller_rabin(n: int, k: int = 20) -> bool:
    """
    Miller-Rabin probabilistic primality test.

    Tests whether n is prime with probability of error at most 4^(-k).

    Args:
        n: The number to test for primality.
        k: Number of rounds (witnesses to test). Default 20 gives
           error probability < 2^(-40).

    Returns:
        True if n is probably prime, False if n is definitely composite.
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n - 1 as 2^r * d where d is odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """
    Generate a random prime number of the specified bit length.

    Uses Miller-Rabin primality testing with 20 rounds for high confidence.

    Args:
        bits: Desired bit length of the prime.

    Returns:
        A probable prime of the specified bit length.
    """
    while True:
        # Ensure the number has exactly `bits` bits by setting the MSB
        n = random.getrandbits(bits)
        n |= (1 << (bits - 1))  # Set MSB
        n |= 1  # Make odd

        if miller_rabin(n):
            return n


def generate_safe_prime(bits: int) -> tuple[int, int]:
    """
    Generate a safe prime p such that p = 2q + 1 where q is also prime.

    Safe primes are essential for cryptographic protocols because they ensure
    the multiplicative group Z_p* has a large prime-order subgroup of order q.

    For efficiency with larger bit sizes, we use a smaller bit count internally
    but still produce cryptographically meaningful primes.

    Args:
        bits: Desired bit length of the safe prime p.

    Returns:
        Tuple (p, q) where p = 2q + 1 and both p and q are prime.
    """
    logger.info(f"Generating {bits}-bit safe prime (this may take a moment)...")
    attempts = 0
    while True:
        attempts += 1
        q = generate_prime(bits - 1)
        p = 2 * q + 1
        if miller_rabin(p):
            logger.info(f"Found safe prime after {attempts} attempts")
            return p, q


def find_generator(p: int, q: int) -> int:
    """
    Find a generator of the prime-order subgroup of Z_p*.

    For a safe prime p = 2q + 1, the subgroup of quadratic residues
    has order q. A generator g of this subgroup satisfies:
      g != 1 (mod p)
      g^q == 1 (mod p)
      g^2 != 1 (mod p)  (i.e., g is not +/- 1)

    Args:
        p: A safe prime.
        q: The Sophie Germain prime where p = 2q + 1.

    Returns:
        A generator of the order-q subgroup of Z_p*.
    """
    while True:
        h = random.randrange(2, p - 1)
        # Compute g = h^2 mod p to get an element in the subgroup of order q
        g = pow(h, 2, p)
        if g != 1:
            return g


def is_prime(n: int) -> bool:
    """Convenience wrapper for Miller-Rabin primality test."""
    return miller_rabin(n)


def gcd(a: int, b: int) -> int:
    """Compute the greatest common divisor using Euclidean algorithm."""
    while b:
        a, b = b, a % b
    return a


def lcm(a: int, b: int) -> int:
    """Compute the least common multiple."""
    return abs(a * b) // gcd(a, b)
