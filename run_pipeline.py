#!/usr/bin/env python3
"""Convenience entry point: generate sample logs, then run the full pipeline."""

import sys
from simulate.log_generator import generate_all
from threat_lens.pipeline import run


def main():
    print("=== ThreatLens Pipeline ===\n")

    print("[1/2] Generating simulated security logs...")
    generate_all()
    print()

    print("[2/2] Running detection pipeline...")
    run()


if __name__ == "__main__":
    main()
