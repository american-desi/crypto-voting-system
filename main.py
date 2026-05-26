#!/usr/bin/env python3
"""
Run the cryptographic voting system demo.

Usage:
    python main.py
"""

import sys
import os

# Ensure the package is importable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_voting_system.main import run_election

if __name__ == "__main__":
    run_election()
