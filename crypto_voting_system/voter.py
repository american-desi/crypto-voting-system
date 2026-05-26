"""
Voter registration, credential generation, and ballot creation.

Each voter receives a unique credential upon registration. When casting a vote,
the voter creates encrypted ballots for each candidate (using 0/1 votes in a
"select one" election), along with zero-knowledge proofs that each ballot
component is valid.
"""


from __future__ import annotations
import random
import hashlib
import logging
from dataclasses import dataclass, field

from .elgamal import ElGamalPublicKey, ElGamalCiphertext, ElGamalScheme
from .pedersen import PedersenScheme, Commitment
from .zkp import ValidVoteProver, ValidVoteProof

logger = logging.getLogger(__name__)


@dataclass
class VoterCredential:
    """Credential issued to a registered voter."""
    voter_id: str
    credential_hash: str  # Hash of the secret credential
    secret: int           # Secret known only to the voter


@dataclass
class BallotEntry:
    """A single encrypted vote for one candidate."""
    candidate_id: str
    ciphertext: ElGamalCiphertext
    validity_proof: ValidVoteProof
    commitment: int  # Pedersen commitment to the vote


@dataclass
class Ballot:
    """A complete ballot containing encrypted votes for all candidates."""
    voter_credential_hash: str
    entries: list[BallotEntry]
    ballot_hash: str  # Hash of all ballot components for integrity


class Voter:
    """
    Represents a voter in the cryptographic voting system.

    A voter can:
    - Register and receive credentials
    - Create encrypted ballots with zero-knowledge proofs
    - Verify their own ballot was included in the tally
    """

    def __init__(self, voter_id: str, name: str):
        """
        Initialize a voter.

        Args:
            voter_id: Unique voter identifier.
            name: Voter's display name.
        """
        self.voter_id = voter_id
        self.name = name
        self.credential: VoterCredential | None = None
        self._vote_randomness: dict[str, int] = {}  # candidate -> randomness
        self._vote_commitments: dict[str, Commitment] = {}  # candidate -> commitment

    def register(self) -> VoterCredential:
        """
        Generate voter credentials.

        Creates a secret credential and its hash. The hash is published
        on the voter roll; the secret is kept private.

        Returns:
            The voter's credential.
        """
        # Generate a random secret
        secret = random.getrandbits(256)

        # Hash the secret to create a public credential
        credential_hash = hashlib.sha256(
            f"{self.voter_id}:{secret}".encode()
        ).hexdigest()

        self.credential = VoterCredential(
            voter_id=self.voter_id,
            credential_hash=credential_hash,
            secret=secret
        )

        logger.debug(f"Voter {self.name} registered with credential hash {credential_hash[:16]}...")
        return self.credential

    def cast_vote(self, candidates: list[str], chosen_candidate: str,
                  public_key: ElGamalPublicKey,
                  pedersen: PedersenScheme) -> Ballot:
        """
        Create an encrypted ballot.

        For a "select one" election with N candidates, the voter creates N
        encrypted values: 1 for the chosen candidate, 0 for all others.
        Each encrypted value includes a zero-knowledge proof that it is
        either 0 or 1.

        Args:
            candidates: List of candidate IDs.
            chosen_candidate: The ID of the chosen candidate.
            public_key: Election's ElGamal public key.
            pedersen: Pedersen commitment scheme.

        Returns:
            A complete encrypted ballot.

        Raises:
            ValueError: If the voter is not registered or candidate is invalid.
        """
        if self.credential is None:
            raise ValueError(f"Voter {self.name} is not registered")

        if chosen_candidate not in candidates:
            raise ValueError(f"Invalid candidate: {chosen_candidate}")

        entries = []
        for candidate in candidates:
            vote = 1 if candidate == chosen_candidate else 0

            # Encrypt the vote using exponential ElGamal
            ciphertext, randomness = ElGamalScheme.encrypt_vote(
                public_key, vote
            )
            self._vote_randomness[candidate] = randomness

            # Create zero-knowledge proof that vote is 0 or 1
            proof = ValidVoteProver.prove(
                public_key, ciphertext, vote, randomness
            )

            # Create Pedersen commitment to the vote
            commitment = pedersen.commit(vote)
            self._vote_commitments[candidate] = commitment

            entries.append(BallotEntry(
                candidate_id=candidate,
                ciphertext=ciphertext,
                validity_proof=proof,
                commitment=commitment.commitment
            ))

        # Compute ballot hash for integrity
        ballot_hash = self._compute_ballot_hash(entries)

        ballot = Ballot(
            voter_credential_hash=self.credential.credential_hash,
            entries=entries,
            ballot_hash=ballot_hash
        )

        logger.debug(
            f"Voter {self.name} cast ballot for {chosen_candidate} "
            f"(hash: {ballot_hash[:16]}...)"
        )
        return ballot

    def get_verification_data(self) -> dict:
        """
        Get data needed for individual vote verification.

        Returns the randomness values and commitments so the voter can
        verify their ballot was correctly included.

        Returns:
            Dictionary with verification data per candidate.
        """
        return {
            candidate: {
                'randomness': self._vote_randomness[candidate],
                'commitment': self._vote_commitments[candidate]
            }
            for candidate in self._vote_randomness
        }

    @staticmethod
    def _compute_ballot_hash(entries: list[BallotEntry]) -> str:
        """Compute a SHA-256 hash of ballot entries for integrity."""
        hasher = hashlib.sha256()
        for entry in entries:
            hasher.update(entry.candidate_id.encode())
            hasher.update(str(entry.ciphertext.c1).encode())
            hasher.update(str(entry.ciphertext.c2).encode())
            hasher.update(str(entry.commitment).encode())
        return hasher.hexdigest()
