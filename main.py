#!/usr/bin/env python3
"""Compatibility shim — the real entry point is now `cyber-agent.py`.

`python3 main.py ...` keeps working (including `python3 main.py --stop`).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_kali.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
