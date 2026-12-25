#!/usr/bin/env python3
"""Entry point: python main.py doctor | python main.py assess ..."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_kali.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
