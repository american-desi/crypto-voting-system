# Cryptographic Voting System

A verifiable anonymous voting system implementing homomorphic tallying, commitment schemes, and zero-knowledge proofs for end-to-end verifiable elections.

## Quick Start

```bash
python main.py
```

No external dependencies required. Pure Python using only the standard library.

## Architecture

| Module | Purpose |
|---|---|
| `primes.py` | Miller-Rabin primality testing, safe prime generation |
| `modular.py` | Modular arithmetic, extended GCD, Chinese Remainder Theorem |
| `elgamal.py` | ElGamal encryption with homomorphic addition (exponential encoding) |
| `pedersen.py` | Pedersen commitment scheme for ballot binding |
| `zkp.py` | Zero-knowledge proofs: Schnorr protocol, valid vote proof, decryption proof |
| `voter.py` | Voter registration, credential generation, ballot creation |
| `election.py` | Election authority, voter roll, ballot collection, homomorphic tallying |
| `bulletin_board.py` | Public append-only log with hash chain for all election data |
| `audit.py` | Individual and universal verification, full election audit |
| `main.py` | Complete mock election demo with 120 voters and 4 candidates |

## Cryptographic Protocols

### ElGamal with Homomorphic Tallying

Votes are encrypted using exponential ElGamal: a vote `v` is encoded as `g^v` before encryption. The multiplicative homomorphism of ElGamal then gives additive homomorphism over votes:

```
E(g^v1) * E(g^v2) = E(g^(v1+v2))
```

This allows tallying encrypted votes without decrypting any individual vote.

### Pedersen Commitments

Each voter commits to their vote using the Pedersen commitment scheme (`C = g^v * h^r mod p`), which is both perfectly hiding and computationally binding.

### Zero-Knowledge Proofs

Each encrypted ballot includes a disjunctive Chaum-Pedersen proof demonstrating that the encrypted value is either 0 or 1, without revealing which. This prevents invalid votes while preserving voter privacy.

### End-to-End Verifiability

- **Individual verification**: Voters can check their own ballots using private verification data
- **Universal verification**: Anyone can verify the entire election using only public bulletin board data

## Security Properties

- 1024-bit safe primes for ElGamal and Pedersen schemes
- Miller-Rabin primality testing with 20 rounds (error probability < 2^-40)
- Non-interactive proofs via Fiat-Shamir heuristic (SHA-256)
- Hash-chained bulletin board for tamper evidence
- All cryptography implemented from scratch with no external dependencies
