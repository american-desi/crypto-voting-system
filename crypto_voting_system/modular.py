"""
Modular arithmetic utilities.

Provides modular exponentiation, modular inverse via extended Euclidean algorithm,
and the Chinese Remainder Theorem. These are foundational building blocks for
all cryptographic operations in the voting system.
"""


from __future__ import annotations
import logging

logger = logging.getLogger(__name__)


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """
    Compute base^exponent mod modulus using Python's built-in pow.

    This uses binary exponentiation (square-and-multiply) internally,
    running in O(log exponent) multiplications.

    Args:
        base: The base.
        exponent: The exponent (must be non-negative).
        modulus: The modulus.

    Returns:
        base^exponent mod modulus.
    """
    return pow(base, exponent, modulus)


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Extended Euclidean Algorithm (iterative).

    Computes gcd(a, b) and coefficients x, y such that a*x + b*y = gcd(a, b).

    Args:
        a: First integer.
        b: Second integer.

    Returns:
        Tuple (gcd, x, y) where a*x + b*y = gcd(a, b).
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """
    Compute the modular multiplicative inverse of a modulo m.

    Finds x such that a * x = 1 (mod m), using the extended Euclidean algorithm.

    Args:
        a: The number to invert.
        m: The modulus.

    Returns:
        The modular inverse of a modulo m.

    Raises:
        ValueError: If the inverse does not exist (gcd(a, m) != 1).
    """
    gcd_val, x, _ = extended_gcd(a % m, m)
    if gcd_val != 1:
        raise ValueError(f"Modular inverse does not exist: gcd({a}, {m}) = {gcd_val}")
    return x % m


def chinese_remainder_theorem(remainders: list[int], moduli: list[int]) -> int:
    """
    Chinese Remainder Theorem (CRT).

    Solves the system of congruences:
        x = r_1 (mod m_1)
        x = r_2 (mod m_2)
        ...
        x = r_k (mod m_k)

    where all moduli are pairwise coprime.

    Args:
        remainders: List of remainders [r_1, r_2, ..., r_k].
        moduli: List of moduli [m_1, m_2, ..., m_k].

    Returns:
        The unique solution x modulo M = m_1 * m_2 * ... * m_k.

    Raises:
        ValueError: If inputs are invalid or moduli are not pairwise coprime.
    """
    if len(remainders) != len(moduli):
        raise ValueError("Remainders and moduli must have the same length")

    # Compute M = product of all moduli
    M = 1
    for m in moduli:
        M *= m

    x = 0
    for r_i, m_i in zip(remainders, moduli):
        M_i = M // m_i
        y_i = mod_inverse(M_i, m_i)
        x += r_i * M_i * y_i

    return x % M


def jacobi_symbol(a: int, n: int) -> int:
    """
    Compute the Jacobi symbol (a/n).

    The Jacobi symbol is a generalization of the Legendre symbol used in
    number theory and primality testing.

    Args:
        a: The numerator.
        n: The denominator (must be odd and positive).

    Returns:
        -1, 0, or 1.
    """
    if n <= 0 or n % 2 == 0:
        raise ValueError("n must be a positive odd integer")

    a = a % n
    result = 1

    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result

        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n

    if n == 1:
        return result
    return 0


def is_quadratic_residue(a: int, p: int) -> bool:
    """
    Check if a is a quadratic residue modulo p (a prime).

    Uses Euler's criterion: a is a QR mod p iff a^((p-1)/2) = 1 (mod p).

    Args:
        a: The number to test.
        p: A prime modulus.

    Returns:
        True if a is a quadratic residue modulo p.
    """
    if a % p == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1
