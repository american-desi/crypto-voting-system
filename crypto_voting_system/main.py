#!/usr/bin/env python3
from __future__ import annotations
"""
Complete Mock Election Demo

Runs a full cryptographic election with 100+ voters and 4 candidates,
demonstrating every step of the protocol:

1. Election Setup - Key generation, parameter initialization
2. Voter Registration - Credential generation for each voter
3. Vote Casting - Encrypted ballots with zero-knowledge proofs
4. Ballot Verification - Checking all ZK proofs on the bulletin board
5. Homomorphic Tallying - Adding encrypted votes without decryption
6. Result Decryption - Decrypting only the final tally
7. Full Audit - End-to-end verification of the entire election
"""

import sys
import os
import random
import time
import logging

# Ensure the package is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_voting_system.election import ElectionAuthority
from crypto_voting_system.voter import Voter
from crypto_voting_system.bulletin_board import BulletinBoard
from crypto_voting_system.audit import ElectionAuditor, generate_audit_summary

# --- Configuration ---
NUM_VOTERS = 120
CANDIDATES = ["Alice Johnson", "Bob Martinez", "Carol Chen", "David Okafor"]
ELECTION_NAME = "2026 Community Board Election"
KEY_BITS = 1024  # 1024-bit keys for realistic cryptographic strength

# Vote distribution (approximate percentages)
VOTE_WEIGHTS = {
    "Alice Johnson": 35,
    "Bob Martinez": 28,
    "Carol Chen": 22,
    "David Okafor": 15,
}

# First names and last names for generating voter names
FIRST_NAMES = [
    "James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael",
    "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan",
    "Joseph", "Jessica", "Thomas", "Sarah", "Christopher", "Karen",
    "Charles", "Lisa", "Daniel", "Nancy", "Matthew", "Betty", "Anthony",
    "Margaret", "Mark", "Sandra", "Donald", "Ashley", "Steven", "Dorothy",
    "Andrew", "Kimberly", "Paul", "Emily", "Joshua", "Donna", "Kenneth",
    "Michelle", "Kevin", "Carol", "Brian", "Amanda", "George", "Melissa",
    "Timothy", "Deborah", "Ronald", "Stephanie", "Edward", "Rebecca",
    "Jason", "Sharon", "Jeffrey", "Laura", "Ryan", "Cynthia",
]

LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller",
    "Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez",
    "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
    "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark",
    "Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King",
    "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
    "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
    "Carter", "Roberts", "Kim", "Park", "Patel", "Shah", "Singh",
    "Chen", "Yang", "Wu", "Li", "Zhang",
]


def weighted_choice(candidates: list[str], weights: dict[str, int]) -> str:
    """Choose a candidate based on weighted probabilities."""
    population = []
    for c in candidates:
        population.extend([c] * weights.get(c, 1))
    return random.choice(population)


def setup_logging():
    """Configure logging for the demo."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[logging.StreamHandler(sys.stdout)]
    )


def print_banner(text: str, char: str = "=", width: int = 70):
    """Print a formatted banner."""
    print(f"\n{char * width}")
    print(f"  {text}")
    print(f"{char * width}")


def print_section(text: str):
    """Print a section header."""
    print(f"\n--- {text} ---")


def run_election():
    """Run a complete mock election demonstrating all cryptographic steps."""

    setup_logging()
    logger = logging.getLogger(__name__)

    print_banner("CRYPTOGRAPHIC VOTING SYSTEM DEMO")
    print(f"  Election:   {ELECTION_NAME}")
    print(f"  Voters:     {NUM_VOTERS}")
    print(f"  Candidates: {', '.join(CANDIDATES)}")
    print(f"  Key size:   {KEY_BITS} bits")
    print(f"  Features:   Homomorphic tallying, ZK proofs, Pedersen commitments")

    total_start = time.time()

    # ================================================================
    # PHASE 1: ELECTION SETUP
    # ================================================================
    print_banner("PHASE 1: ELECTION SETUP", "=")
    print("\nGenerating cryptographic parameters...")
    print("  - Generating safe prime p = 2q + 1 (this is the slow step)...")
    print("  - Finding generator of prime-order subgroup...")
    print("  - Computing ElGamal keypair...")
    print("  - Initializing Pedersen commitment scheme...")

    setup_start = time.time()
    authority = ElectionAuthority(ELECTION_NAME, CANDIDATES, KEY_BITS)
    public_key = authority.setup()
    setup_time = time.time() - setup_start

    print(f"\n  Key generation completed in {setup_time:.2f}s")
    print(f"  Prime p: {str(public_key.p)[:60]}...")
    print(f"  Prime q: {str(public_key.q)[:60]}...")
    print(f"  Generator g: {str(public_key.g)[:60]}...")
    print(f"  Public key h = g^x: {str(public_key.h)[:60]}...")
    print(f"  p bit length: {public_key.p.bit_length()}")
    print(f"  q bit length: {public_key.q.bit_length()}")

    # Initialize bulletin board
    bulletin_board = BulletinBoard()
    bulletin_board.post_setup(public_key, CANDIDATES, ELECTION_NAME)
    print("\n  Election parameters posted to public bulletin board")

    # ================================================================
    # PHASE 2: VOTER REGISTRATION
    # ================================================================
    print_banner("PHASE 2: VOTER REGISTRATION", "=")
    print(f"\nRegistering {NUM_VOTERS} voters...")

    voters = []
    for i in range(NUM_VOTERS):
        first = random.choice(FIRST_NAMES)
        last = random.choice(LAST_NAMES)
        name = f"{first} {last}"
        voter = Voter(voter_id=f"V{i+1:04d}", name=name)
        authority.register_voter(voter)
        voters.append(voter)

    print(f"  {NUM_VOTERS} voters registered successfully")
    print(f"  Each voter received a unique credential (256-bit secret)")
    print(f"  Credential hashes published on voter roll")

    # Show a few sample registrations
    print("\n  Sample registrations:")
    for v in voters[:5]:
        print(f"    {v.voter_id}: {v.name:25s} credential: {v.credential.credential_hash[:24]}...")
    print(f"    ... and {NUM_VOTERS - 5} more")

    # ================================================================
    # PHASE 3: VOTING
    # ================================================================
    print_banner("PHASE 3: VOTE CASTING", "=")
    authority.open_voting()

    print(f"\nEach voter creates an encrypted ballot with:")
    print(f"  - {len(CANDIDATES)} ElGamal ciphertexts (one per candidate)")
    print(f"  - {len(CANDIDATES)} zero-knowledge proofs (vote is 0 or 1)")
    print(f"  - {len(CANDIDATES)} Pedersen commitments")
    print(f"\nCasting votes...")

    vote_start = time.time()
    actual_votes = {c: 0 for c in CANDIDATES}
    accepted = 0
    rejected = 0

    for i, voter in enumerate(voters):
        # Choose candidate based on weighted distribution
        chosen = weighted_choice(CANDIDATES, VOTE_WEIGHTS)
        actual_votes[chosen] += 1

        # Create encrypted ballot with ZK proofs
        ballot = voter.cast_vote(CANDIDATES, chosen, public_key, authority.pedersen)

        # Submit ballot
        if authority.submit_ballot(ballot):
            bulletin_board.post_ballot(ballot)
            accepted += 1
        else:
            rejected += 1

        # Progress indicator
        if (i + 1) % 20 == 0 or i == 0:
            elapsed = time.time() - vote_start
            rate = (i + 1) / elapsed if elapsed > 0 else 0
            print(f"  Processed {i+1:4d}/{NUM_VOTERS} ballots "
                  f"({rate:.1f} ballots/sec)")

    vote_time = time.time() - vote_start

    print(f"\n  Voting complete in {vote_time:.2f}s")
    print(f"  Ballots accepted: {accepted}")
    print(f"  Ballots rejected: {rejected}")

    authority.close_voting()

    # Show expected distribution
    print_section("Expected Vote Distribution (ground truth)")
    for candidate in CANDIDATES:
        count = actual_votes[candidate]
        pct = count / NUM_VOTERS * 100
        bar = "#" * int(pct / 2)
        print(f"    {candidate:20s}: {count:4d} ({pct:5.1f}%) {bar}")

    # ================================================================
    # PHASE 4: BALLOT VERIFICATION (pre-tally)
    # ================================================================
    print_banner("PHASE 4: BALLOT PROOF VERIFICATION", "=")
    print("\nVerifying all zero-knowledge proofs on the bulletin board...")
    print("(Any observer can perform this check using only public data)")

    verify_start = time.time()
    valid_proofs, total_proofs = bulletin_board.verify_all_ballots()
    verify_time = time.time() - verify_start

    print(f"\n  Verified {total_proofs} zero-knowledge proofs in {verify_time:.2f}s")
    print(f"  Valid proofs: {valid_proofs}/{total_proofs}")
    if valid_proofs == total_proofs:
        print("  RESULT: All votes are provably valid (0 or 1) -- no invalid ballots")
    else:
        print(f"  WARNING: {total_proofs - valid_proofs} invalid proofs detected!")

    # ================================================================
    # PHASE 5: HOMOMORPHIC TALLYING
    # ================================================================
    print_banner("PHASE 5: HOMOMORPHIC TALLYING & DECRYPTION", "=")
    print("\nPerforming homomorphic tally:")
    print("  For each candidate, multiply all encrypted votes together.")
    print("  This computes E(v1) * E(v2) * ... * E(vn) = E(v1 + v2 + ... + vn)")
    print("  without ever decrypting individual votes!")
    print("\n  Then decrypt ONLY the final sum for each candidate.")
    print("  Solve discrete log g^count = decrypted_value to get the count.")

    tally_start = time.time()
    result = authority.tally()
    tally_time = time.time() - tally_start

    print(f"\n  Tallying completed in {tally_time:.2f}s")

    # Compare with ground truth
    print_section("Tally Results vs Ground Truth")
    print(f"  {'Candidate':20s} {'Tally':>6s} {'Expected':>8s} {'Match':>6s}")
    print(f"  {'-'*20} {'-'*6} {'-'*8} {'-'*6}")
    all_match = True
    for candidate in CANDIDATES:
        tally_count = result.tallies[candidate]
        expected = actual_votes[candidate]
        match = "YES" if tally_count == expected else "NO"
        if tally_count != expected:
            all_match = False
        print(f"  {candidate:20s} {tally_count:6d} {expected:8d} {match:>6s}")

    if all_match:
        print("\n  ALL TALLIES MATCH -- Homomorphic encryption works correctly!")
    else:
        print("\n  MISMATCH DETECTED -- Something went wrong!")

    # ================================================================
    # PHASE 6: INDIVIDUAL VERIFICATION
    # ================================================================
    print_banner("PHASE 6: INDIVIDUAL VOTE VERIFICATION", "=")
    print("\nDemonstrating individual verification for 5 sample voters...")
    print("(Each voter can verify their ballot using private verification data)")

    auditor = ElectionAuditor(bulletin_board, public_key)
    ballots = authority.get_ballots()

    for i in range(min(5, len(voters))):
        voter = voters[i]
        ballot = ballots[i]
        vdata = voter.get_verification_data()

        results = auditor.verify_individual_ballot(
            ballot, vdata, authority.pedersen
        )

        all_valid = all(r['valid'] for r in results.values())
        status = "VERIFIED" if all_valid else "FAILED"
        print(f"  Voter {voter.voter_id} ({voter.name:20s}): {status}")

    print(f"  ... (all {NUM_VOTERS} voters can independently verify)")

    # ================================================================
    # PHASE 7: FULL AUDIT
    # ================================================================
    print_banner("PHASE 7: FULL ELECTION AUDIT", "=")
    print("\nPerforming comprehensive audit (universal verification)...")
    print("An external auditor checks all proofs using only public data:")
    print("  1. Verify every ballot's ZK proofs (each vote is 0 or 1)")
    print("  2. Verify decryption proofs (tally was decrypted correctly)")
    print("  3. Verify bulletin board integrity (no tampering)")
    print("  4. Verify tally consistency (votes sum to ballot count)")

    audit_start = time.time()
    report = auditor.full_audit(result, ELECTION_NAME)
    audit_time = time.time() - audit_start

    summary = generate_audit_summary(report)
    print(summary)
    print(f"\n  Audit completed in {audit_time:.2f}s")

    # ================================================================
    # PHASE 8: BULLETIN BOARD SUMMARY
    # ================================================================
    print_banner("PHASE 8: BULLETIN BOARD SUMMARY", "=")
    bb_summary = bulletin_board.get_summary()
    print(f"\n  Total entries:       {bb_summary['total_entries']}")
    print(f"  Entry breakdown:")
    for entry_type, count in bb_summary['entry_types'].items():
        print(f"    {entry_type:15s}: {count}")
    print(f"  Hash chain intact:   {'YES' if bb_summary['chain_intact'] else 'NO'}")

    # Post results to bulletin board
    bulletin_board.post_result(result)
    print(f"  Results posted to bulletin board")

    # ================================================================
    # FINAL SUMMARY
    # ================================================================
    total_time = time.time() - total_start

    print_banner("ELECTION COMPLETE", "*", 70)
    print(f"""
  Election:          {ELECTION_NAME}
  Voters:            {NUM_VOTERS}
  Candidates:        {len(CANDIDATES)}
  Key size:          {KEY_BITS} bits

  Cryptographic Operations:
    - {NUM_VOTERS * len(CANDIDATES)} ElGamal encryptions (exponential encoding)
    - {NUM_VOTERS * len(CANDIDATES)} Zero-knowledge proofs generated
    - {NUM_VOTERS * len(CANDIDATES)} Zero-knowledge proofs verified
    - {NUM_VOTERS * len(CANDIDATES)} Pedersen commitments created
    - {len(CANDIDATES)} Homomorphic tallies computed
    - {len(CANDIDATES)} Discrete log solutions (baby-step giant-step)
    - {len(CANDIDATES)} Decryption proofs generated & verified
    - 1 Complete election audit

  Timing:
    Key generation:    {setup_time:7.2f}s
    Voting:            {vote_time:7.2f}s
    Proof verification:{verify_time:7.2f}s
    Tallying:          {tally_time:7.2f}s
    Audit:             {audit_time:7.2f}s
    Total:             {total_time:7.2f}s

  Security Properties:
    - Voter anonymity:     Preserved (votes encrypted, ZK proofs reveal nothing)
    - Ballot validity:     Enforced (ZK proofs ensure each vote is 0 or 1)
    - Individual verify:   Supported (voters can check their own ballots)
    - Universal verify:    Supported (anyone can audit the full election)
    - End-to-end verify:   ACHIEVED

  Result: {'ALL CHECKS PASSED' if report.overall_valid else 'VERIFICATION ISSUES DETECTED'}
""")
    print("*" * 70)


if __name__ == "__main__":
    run_election()
