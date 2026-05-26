"""
Public Bulletin Board for election transparency.

The bulletin board is a publicly readable, append-only log of all election data.
It serves as the foundation for election verifiability:

1. All encrypted ballots are posted
2. All zero-knowledge proofs are posted
3. All commitments are posted
4. The tallied ciphertexts and decryption proofs are posted

Anyone can verify the election by checking the proofs on the bulletin board
without needing any secret information.
"""


from __future__ import annotations
import hashlib
import time
import logging
from dataclasses import dataclass, field

from .elgamal import ElGamalPublicKey, ElGamalCiphertext
from .voter import Ballot, BallotEntry
from .zkp import ValidVoteProver, DecryptionProof
from .election import ElectionResult

logger = logging.getLogger(__name__)


@dataclass
class BulletinBoardEntry:
    """A single entry on the bulletin board."""
    timestamp: float
    entry_type: str  # 'setup', 'ballot', 'tally', 'result'
    data: dict
    entry_hash: str


class BulletinBoard:
    """
    Public, append-only bulletin board for election data.

    All election-related data is posted here for public verification.
    The board maintains a hash chain for tamper evidence.
    """

    def __init__(self):
        """Initialize an empty bulletin board."""
        self._entries: list[BulletinBoardEntry] = []
        self._chain_hash = hashlib.sha256(b"genesis").hexdigest()
        self._public_key: ElGamalPublicKey | None = None
        self._ballots: list[Ballot] = []

    def post_setup(self, public_key: ElGamalPublicKey,
                   candidates: list[str], election_name: str):
        """
        Post election setup parameters to the bulletin board.

        Args:
            public_key: The election's ElGamal public key.
            candidates: List of candidates.
            election_name: Name of the election.
        """
        self._public_key = public_key

        data = {
            'election_name': election_name,
            'candidates': candidates,
            'public_key': {
                'p_bits': public_key.p.bit_length(),
                'q_bits': public_key.q.bit_length(),
                'p_hash': hashlib.sha256(str(public_key.p).encode()).hexdigest()[:16],
                'g_hash': hashlib.sha256(str(public_key.g).encode()).hexdigest()[:16],
                'h_hash': hashlib.sha256(str(public_key.h).encode()).hexdigest()[:16],
            }
        }

        self._append_entry('setup', data)
        logger.info("  Election setup posted to bulletin board")

    def post_ballot(self, ballot: Ballot):
        """
        Post an encrypted ballot to the bulletin board.

        Args:
            ballot: The encrypted ballot to post.
        """
        self._ballots.append(ballot)

        data = {
            'credential_hash': ballot.voter_credential_hash[:16] + '...',
            'ballot_hash': ballot.ballot_hash,
            'num_entries': len(ballot.entries),
            'candidates': [e.candidate_id for e in ballot.entries]
        }

        self._append_entry('ballot', data)

    def post_result(self, result: ElectionResult):
        """
        Post election results with proofs to the bulletin board.

        Args:
            result: The election results with decryption proofs.
        """
        data = {
            'tallies': result.tallies,
            'total_ballots': result.total_ballots,
            'valid_ballots': result.valid_ballots,
            'has_decryption_proofs': bool(result.decryption_proofs),
        }

        self._append_entry('result', data)
        logger.info("  Election results posted to bulletin board")

    def verify_all_ballots(self) -> tuple[int, int]:
        """
        Verify all zero-knowledge proofs on all posted ballots.

        This is a key component of universal verification: anyone can
        check that every ballot contains valid votes (0 or 1) without
        learning the actual votes.

        Returns:
            Tuple of (valid_count, total_count).
        """
        if self._public_key is None:
            raise RuntimeError("No election setup found on bulletin board")

        valid = 0
        total = 0

        for ballot in self._ballots:
            ballot_valid = True
            for entry in ballot.entries:
                total += 1
                if ValidVoteProver.verify(
                    self._public_key, entry.ciphertext, entry.validity_proof
                ):
                    valid += 1
                else:
                    ballot_valid = False
                    logger.warning(
                        f"Invalid proof found for ballot {ballot.ballot_hash[:16]}..."
                    )

        return valid, total

    def verify_result(self, result: ElectionResult) -> bool:
        """
        Verify the election result using decryption proofs.

        Checks that each tallied ciphertext was correctly decrypted.

        Args:
            result: The election result to verify.

        Returns:
            True if all decryption proofs are valid.
        """
        if self._public_key is None:
            raise RuntimeError("No election setup found on bulletin board")

        all_valid = True
        for candidate in result.candidates:
            if candidate not in result.encrypted_tallies:
                continue

            tallied_ct = result.encrypted_tallies[candidate]
            proof = result.decryption_proofs[candidate]

            # Verify the decryption proof
            # We need to recompute the decrypted value from the proof
            from .modular import mod_inverse, mod_exp
            d = proof['decryption_factor']
            decrypted = (tallied_ct.c2 * mod_inverse(d, self._public_key.p)) % self._public_key.p

            is_valid = DecryptionProof.verify(
                self._public_key, tallied_ct, decrypted, proof
            )

            if not is_valid:
                logger.warning(f"Decryption proof INVALID for {candidate}")
                all_valid = False
            else:
                logger.debug(f"Decryption proof valid for {candidate}")

        return all_valid

    def verify_chain_integrity(self) -> bool:
        """
        Verify the hash chain integrity of the bulletin board.

        Each entry's hash depends on the previous entry, creating
        tamper-evident chain.

        Returns:
            True if the chain is intact.
        """
        current_hash = hashlib.sha256(b"genesis").hexdigest()

        for entry in self._entries:
            expected_hash = self._compute_entry_hash(entry.entry_type, entry.data, current_hash)
            if entry.entry_hash != expected_hash:
                logger.warning(f"Chain integrity violation at entry {entry.entry_type}")
                return False
            current_hash = entry.entry_hash

        return True

    def get_entry_count(self) -> int:
        """Get the number of entries on the bulletin board."""
        return len(self._entries)

    def get_ballot_count(self) -> int:
        """Get the number of posted ballots."""
        return len(self._ballots)

    def get_summary(self) -> dict:
        """Get a summary of the bulletin board contents."""
        entry_types = {}
        for entry in self._entries:
            entry_types[entry.entry_type] = entry_types.get(entry.entry_type, 0) + 1

        return {
            'total_entries': len(self._entries),
            'entry_types': entry_types,
            'chain_intact': self.verify_chain_integrity(),
        }

    def _append_entry(self, entry_type: str, data: dict):
        """Append a new entry to the bulletin board."""
        entry_hash = self._compute_entry_hash(entry_type, data, self._chain_hash)

        entry = BulletinBoardEntry(
            timestamp=time.time(),
            entry_type=entry_type,
            data=data,
            entry_hash=entry_hash
        )

        self._entries.append(entry)
        self._chain_hash = entry_hash

    @staticmethod
    def _compute_entry_hash(entry_type: str, data: dict, prev_hash: str) -> str:
        """Compute a hash for a bulletin board entry."""
        hasher = hashlib.sha256()
        hasher.update(entry_type.encode())
        hasher.update(str(data).encode())
        hasher.update(prev_hash.encode())
        return hasher.hexdigest()
