"""
Election audit trail and verification.

Provides two types of verifiability:

1. Individual Verification: A voter can check that their own ballot was
   correctly included in the tally without revealing their vote to anyone.

2. Universal Verification: Anyone (including external auditors) can verify
   that the election was conducted correctly by checking:
   - All ballot proofs are valid (each vote is 0 or 1)
   - The homomorphic tally was performed correctly
   - The decryption of the final tally was correct
   - The bulletin board hash chain is intact

These properties together provide end-to-end verifiability (E2E-V).
"""


from __future__ import annotations
import hashlib
import logging
from dataclasses import dataclass

from .elgamal import ElGamalPublicKey, ElGamalCiphertext, ElGamalScheme
from .pedersen import PedersenScheme
from .zkp import ValidVoteProver, DecryptionProof
from .voter import Ballot
from .election import ElectionResult
from .bulletin_board import BulletinBoard

logger = logging.getLogger(__name__)


@dataclass
class AuditReport:
    """Complete audit report for an election."""
    election_name: str
    total_ballots: int

    # Verification results
    all_proofs_valid: bool
    valid_proof_count: int
    total_proof_count: int

    decryption_proofs_valid: bool
    chain_integrity_valid: bool
    tally_consistency_valid: bool

    # Summary
    overall_valid: bool
    issues: list[str]


class ElectionAuditor:
    """
    Performs comprehensive election auditing.

    An auditor uses only publicly available information (from the bulletin
    board) to verify the entire election. No secret keys are needed.
    """

    def __init__(self, bulletin_board: BulletinBoard,
                 public_key: ElGamalPublicKey):
        """
        Initialize the auditor.

        Args:
            bulletin_board: The public bulletin board.
            public_key: The election's public key.
        """
        self.bulletin_board = bulletin_board
        self.public_key = public_key

    def full_audit(self, result: ElectionResult,
                   election_name: str) -> AuditReport:
        """
        Perform a complete election audit.

        Args:
            result: The election result to audit.
            election_name: Name of the election.

        Returns:
            A comprehensive AuditReport.
        """
        logger.info("\n" + "=" * 60)
        logger.info("ELECTION AUDIT")
        logger.info("=" * 60)

        issues = []

        # 1. Verify all ballot proofs (universal verification)
        logger.info("\n  [1/4] Verifying all ballot zero-knowledge proofs...")
        valid_proofs, total_proofs = self.bulletin_board.verify_all_ballots()
        all_proofs_valid = (valid_proofs == total_proofs)
        if all_proofs_valid:
            logger.info(f"    PASS: All {total_proofs} vote proofs are valid")
        else:
            msg = f"FAIL: {total_proofs - valid_proofs}/{total_proofs} proofs invalid"
            logger.warning(f"    {msg}")
            issues.append(msg)

        # 2. Verify decryption proofs
        logger.info("\n  [2/4] Verifying decryption proofs...")
        decryption_valid = self.bulletin_board.verify_result(result)
        if decryption_valid:
            logger.info("    PASS: All decryption proofs are valid")
        else:
            msg = "FAIL: One or more decryption proofs are invalid"
            logger.warning(f"    {msg}")
            issues.append(msg)

        # 3. Verify bulletin board integrity
        logger.info("\n  [3/4] Verifying bulletin board hash chain...")
        chain_valid = self.bulletin_board.verify_chain_integrity()
        if chain_valid:
            logger.info("    PASS: Bulletin board hash chain is intact")
        else:
            msg = "FAIL: Bulletin board hash chain has been tampered with"
            logger.warning(f"    {msg}")
            issues.append(msg)

        # 4. Verify tally consistency
        logger.info("\n  [4/4] Verifying tally consistency...")
        tally_valid = self._verify_tally_consistency(result)
        if tally_valid:
            logger.info("    PASS: Tally is consistent")
        else:
            msg = "FAIL: Tally is inconsistent"
            logger.warning(f"    {msg}")
            issues.append(msg)

        overall_valid = all_proofs_valid and decryption_valid and chain_valid and tally_valid

        report = AuditReport(
            election_name=election_name,
            total_ballots=result.total_ballots,
            all_proofs_valid=all_proofs_valid,
            valid_proof_count=valid_proofs,
            total_proof_count=total_proofs,
            decryption_proofs_valid=decryption_valid,
            chain_integrity_valid=chain_valid,
            tally_consistency_valid=tally_valid,
            overall_valid=overall_valid,
            issues=issues
        )

        logger.info("\n" + "-" * 60)
        if overall_valid:
            logger.info("  AUDIT RESULT: PASSED - Election is verifiably correct")
        else:
            logger.info(f"  AUDIT RESULT: FAILED - {len(issues)} issue(s) found")
            for issue in issues:
                logger.info(f"    - {issue}")
        logger.info("-" * 60)

        return report

    def verify_individual_ballot(self, ballot: Ballot,
                                 verification_data: dict,
                                 pedersen: PedersenScheme) -> dict:
        """
        Verify an individual voter's ballot was correctly formed and included.

        This is individual verification: the voter checks their own ballot
        using their private verification data (commitment openings).

        Args:
            ballot: The ballot to verify.
            verification_data: Voter's private verification data
                               (randomness and commitments per candidate).
            pedersen: The Pedersen commitment scheme.

        Returns:
            Dictionary with verification results per candidate.
        """
        results = {}

        for entry in ballot.entries:
            candidate = entry.candidate_id
            if candidate not in verification_data:
                results[candidate] = {'valid': False, 'reason': 'No verification data'}
                continue

            vdata = verification_data[candidate]
            commitment_obj = vdata['commitment']

            # Verify the Pedersen commitment
            commitment_valid = pedersen.verify(
                entry.commitment,
                commitment_obj.value,
                commitment_obj.randomness
            )

            # Verify the ZK proof
            proof_valid = ValidVoteProver.verify(
                self.public_key, entry.ciphertext, entry.validity_proof
            )

            results[candidate] = {
                'valid': commitment_valid and proof_valid,
                'commitment_valid': commitment_valid,
                'proof_valid': proof_valid,
            }

        return results

    def _verify_tally_consistency(self, result: ElectionResult) -> bool:
        """
        Verify that the tally numbers are consistent.

        Checks:
        - Total votes per candidate sum correctly
        - Each candidate's tally is non-negative
        - Total votes match expected number of ballots

        Args:
            result: The election result.

        Returns:
            True if the tally is consistent.
        """
        total_votes = sum(result.tallies.values())

        # In a select-one election, total votes should equal total ballots
        if total_votes != result.total_ballots:
            logger.warning(
                f"Tally inconsistency: {total_votes} votes vs "
                f"{result.total_ballots} ballots"
            )
            return False

        # All tallies should be non-negative
        for candidate, count in result.tallies.items():
            if count < 0:
                logger.warning(f"Negative vote count for {candidate}: {count}")
                return False

        return True


def generate_audit_summary(report: AuditReport) -> str:
    """
    Generate a human-readable audit summary.

    Args:
        report: The audit report.

    Returns:
        Formatted summary string.
    """
    lines = [
        "",
        "=" * 60,
        f"  AUDIT SUMMARY: {report.election_name}",
        "=" * 60,
        f"  Total ballots:           {report.total_ballots}",
        f"  Vote proofs verified:    {report.valid_proof_count}/{report.total_proof_count}",
        f"  All proofs valid:        {'YES' if report.all_proofs_valid else 'NO'}",
        f"  Decryption proofs valid: {'YES' if report.decryption_proofs_valid else 'NO'}",
        f"  Hash chain intact:       {'YES' if report.chain_integrity_valid else 'NO'}",
        f"  Tally consistent:        {'YES' if report.tally_consistency_valid else 'NO'}",
        "-" * 60,
        f"  OVERALL: {'ELECTION VERIFIED CORRECT' if report.overall_valid else 'VERIFICATION FAILED'}",
    ]

    if report.issues:
        lines.append(f"  Issues ({len(report.issues)}):")
        for issue in report.issues:
            lines.append(f"    - {issue}")

    lines.append("=" * 60)
    return "\n".join(lines)
