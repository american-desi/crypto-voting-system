"""
Election authority: manages voter rolls, collects ballots, and performs
homomorphic tallying.

The election authority holds the ElGamal private key and is responsible for:
1. Setting up election parameters (key generation, candidate registration)
2. Managing voter registration
3. Collecting and validating encrypted ballots
4. Performing homomorphic tallying (without decrypting individual votes)
5. Decrypting only the final tally
6. Publishing proofs of correct decryption
"""


from __future__ import annotations
import logging
from dataclasses import dataclass, field

from .elgamal import (
    ElGamalScheme, ElGamalPublicKey, ElGamalPrivateKey,
    ElGamalCiphertext
)
from .pedersen import PedersenScheme
from .zkp import ValidVoteProver, DecryptionProof
from .voter import Voter, Ballot, BallotEntry

logger = logging.getLogger(__name__)


@dataclass
class ElectionResult:
    """Result of an election with cryptographic proofs."""
    candidates: list[str]
    tallies: dict[str, int]            # candidate -> vote count
    encrypted_tallies: dict[str, ElGamalCiphertext]  # candidate -> tallied ciphertext
    decryption_proofs: dict[str, dict]  # candidate -> proof of correct decryption
    total_ballots: int
    valid_ballots: int


class ElectionAuthority:
    """
    Manages a cryptographic election.

    The authority generates keys, registers voters, collects ballots,
    and tallies votes using homomorphic encryption.
    """

    def __init__(self, election_name: str, candidates: list[str],
                 key_bits: int = 1024):
        """
        Initialize an election.

        Args:
            election_name: Name of the election.
            candidates: List of candidate IDs/names.
            key_bits: Bit length for cryptographic keys.
        """
        self.election_name = election_name
        self.candidates = candidates
        self.key_bits = key_bits

        # Cryptographic setup
        self._elgamal = ElGamalScheme(key_bits)
        self._private_key: ElGamalPrivateKey | None = None
        self.public_key: ElGamalPublicKey | None = None
        self.pedersen: PedersenScheme | None = None

        # Voter management
        self._registered_voters: dict[str, str] = {}  # credential_hash -> voter_id
        self._voter_has_voted: set[str] = set()  # credential hashes that have voted

        # Ballot storage
        self._ballots: list[Ballot] = []

        # State
        self._setup_complete = False
        self._voting_open = False
        self._tallied = False

        logger.info(f"Election '{election_name}' created with {len(candidates)} candidates")

    def setup(self) -> ElGamalPublicKey:
        """
        Perform election setup: generate keys and initialize commitment scheme.

        Returns:
            The election's public key (published for voters to encrypt ballots).
        """
        logger.info("=" * 60)
        logger.info("ELECTION SETUP")
        logger.info("=" * 60)

        # Generate ElGamal keypair
        self._private_key = self._elgamal.generate_keypair()
        self.public_key = self._private_key.public_key

        logger.info(f"  ElGamal public key generated:")
        logger.info(f"    p = {str(self.public_key.p)[:40]}... ({self.public_key.p.bit_length()} bits)")
        logger.info(f"    q = {str(self.public_key.q)[:40]}... ({self.public_key.q.bit_length()} bits)")
        logger.info(f"    g = {str(self.public_key.g)[:40]}...")
        logger.info(f"    h = {str(self.public_key.h)[:40]}...")

        # Initialize Pedersen commitment scheme using same group parameters
        self.pedersen = PedersenScheme(
            self.public_key.p,
            self.public_key.q,
            self.public_key.g
        )
        logger.info(f"  Pedersen commitment scheme initialized")

        self._setup_complete = True
        logger.info("  Setup complete")
        return self.public_key

    def register_voter(self, voter: Voter) -> bool:
        """
        Register a voter for the election.

        Args:
            voter: The voter to register.

        Returns:
            True if registration succeeded.
        """
        if not self._setup_complete:
            raise RuntimeError("Election setup not complete")

        credential = voter.register()
        self._registered_voters[credential.credential_hash] = voter.voter_id

        logger.debug(f"  Registered voter: {voter.name} (ID: {voter.voter_id})")
        return True

    def open_voting(self):
        """Open the election for voting."""
        if not self._setup_complete:
            raise RuntimeError("Election setup not complete")
        self._voting_open = True
        logger.info(f"\nVoting is now OPEN for '{self.election_name}'")
        logger.info(f"  Registered voters: {len(self._registered_voters)}")
        logger.info(f"  Candidates: {', '.join(self.candidates)}")

    def submit_ballot(self, ballot: Ballot) -> bool:
        """
        Accept and validate a ballot.

        Validation checks:
        1. Voting is open
        2. Voter is registered
        3. Voter hasn't already voted
        4. Ballot has entries for all candidates
        5. Each vote has a valid zero-knowledge proof (0 or 1)

        Args:
            ballot: The encrypted ballot to submit.

        Returns:
            True if the ballot was accepted.
        """
        if not self._voting_open:
            logger.warning("Ballot rejected: voting is not open")
            return False

        # Check voter registration
        if ballot.voter_credential_hash not in self._registered_voters:
            logger.warning("Ballot rejected: voter not registered")
            return False

        # Check double voting
        if ballot.voter_credential_hash in self._voter_has_voted:
            logger.warning("Ballot rejected: voter has already voted")
            return False

        # Check ballot completeness
        ballot_candidates = {e.candidate_id for e in ballot.entries}
        if ballot_candidates != set(self.candidates):
            logger.warning("Ballot rejected: incomplete ballot")
            return False

        # Verify zero-knowledge proofs for each vote
        for entry in ballot.entries:
            if not ValidVoteProver.verify(
                self.public_key, entry.ciphertext, entry.validity_proof
            ):
                logger.warning(
                    f"Ballot rejected: invalid proof for candidate {entry.candidate_id}"
                )
                return False

        # Accept the ballot
        self._ballots.append(ballot)
        self._voter_has_voted.add(ballot.voter_credential_hash)

        return True

    def close_voting(self):
        """Close the election for voting."""
        self._voting_open = False
        logger.info(f"\nVoting is now CLOSED for '{self.election_name}'")
        logger.info(f"  Total ballots received: {len(self._ballots)}")

    def tally(self) -> ElectionResult:
        """
        Perform homomorphic tallying and decrypt the results.

        Process:
        1. For each candidate, multiply all encrypted votes together
           (homomorphic addition via ciphertext multiplication)
        2. Decrypt only the final tally for each candidate
        3. Generate proofs of correct decryption

        Returns:
            ElectionResult with tallies and cryptographic proofs.
        """
        if self._voting_open:
            raise RuntimeError("Cannot tally while voting is open")

        logger.info("\n" + "=" * 60)
        logger.info("HOMOMORPHIC TALLYING")
        logger.info("=" * 60)

        p = self.public_key.p
        tallies = {}
        encrypted_tallies = {}
        decryption_proofs = {}

        for candidate in self.candidates:
            logger.info(f"\n  Tallying votes for: {candidate}")

            # Collect all encrypted votes for this candidate
            candidate_ciphertexts = []
            for ballot in self._ballots:
                for entry in ballot.entries:
                    if entry.candidate_id == candidate:
                        candidate_ciphertexts.append(entry.ciphertext)
                        break

            if not candidate_ciphertexts:
                tallies[candidate] = 0
                continue

            # Homomorphic tally: multiply all ciphertexts
            logger.info(f"    Multiplying {len(candidate_ciphertexts)} ciphertexts...")
            tallied_ct = ElGamalScheme.homomorphic_tally(candidate_ciphertexts, p)
            encrypted_tallies[candidate] = tallied_ct

            logger.info(f"    Tallied ciphertext:")
            logger.info(f"      c1 = {str(tallied_ct.c1)[:40]}...")
            logger.info(f"      c2 = {str(tallied_ct.c2)[:40]}...")

            # Decrypt the tally (solve discrete log for small values)
            logger.info(f"    Decrypting tally (solving discrete log)...")
            count = ElGamalScheme.decrypt_tally(
                self._private_key, tallied_ct, len(self._ballots)
            )
            tallies[candidate] = count
            logger.info(f"    Result: {candidate} received {count} votes")

            # Generate proof of correct decryption
            decrypted_value = ElGamalScheme.decrypt(self._private_key, tallied_ct)
            proof = DecryptionProof.prove(
                self.public_key, self._private_key.x,
                tallied_ct, decrypted_value
            )
            decryption_proofs[candidate] = proof
            logger.info(f"    Decryption proof generated")

        self._tallied = True

        result = ElectionResult(
            candidates=self.candidates,
            tallies=tallies,
            encrypted_tallies=encrypted_tallies,
            decryption_proofs=decryption_proofs,
            total_ballots=len(self._ballots),
            valid_ballots=len(self._ballots)
        )

        # Print results
        logger.info("\n" + "=" * 60)
        logger.info("ELECTION RESULTS")
        logger.info("=" * 60)
        for candidate in self.candidates:
            count = tallies[candidate]
            pct = (count / len(self._ballots) * 100) if self._ballots else 0
            bar = "#" * int(pct / 2)
            logger.info(f"  {candidate:20s}: {count:4d} votes ({pct:5.1f}%) {bar}")
        logger.info(f"  {'Total':20s}: {len(self._ballots):4d} ballots")

        return result

    def get_ballots(self) -> list[Ballot]:
        """Get all submitted ballots (for audit/bulletin board)."""
        return list(self._ballots)

    def get_voter_count(self) -> int:
        """Get the number of registered voters."""
        return len(self._registered_voters)
