"""Backwards-compatible entry point. Prefer:  qdsguard evaluate [--quick]"""
from qdsguard.evaluation import main

if __name__ == "__main__":
    main()
