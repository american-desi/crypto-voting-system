"""
Cryptographic Voting System

A verifiable anonymous voting system using homomorphic encryption,
commitment schemes, and zero-knowledge proofs.
"""

__version__ = "1.0.0"

from .primes import generate_prime, generate_safe_prime, miller_rabin, find_generator
from .modular import mod_exp, mod_inverse, extended_gcd, chinese_remainder_theorem
from .elgamal import ElGamalScheme, ElGamalPublicKey, ElGamalPrivateKey, ElGamalCiphertext
from .pedersen import PedersenScheme, PedersenParams, Commitment
from .zkp import SchnorrProtocol, ValidVoteProver, DecryptionProof, ValidVoteProof
from .voter import Voter, Ballot, BallotEntry, VoterCredential
from .election import ElectionAuthority, ElectionResult
from .bulletin_board import BulletinBoard
from .audit import ElectionAuditor, AuditReport, generate_audit_summary
