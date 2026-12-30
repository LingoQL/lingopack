#!/usr/bin/env python3
"""Zero-dependency Python CLI fixture."""
import sys

def main() -> int:
    print("hello from python fixture")
    return 0

if __name__ == "__main__":
    sys.exit(main())
