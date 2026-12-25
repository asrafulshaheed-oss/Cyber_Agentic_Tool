#!/usr/bin/env python3
"""Cyber Agent — entry point for any Linux distribution.

Examples:
    python3 cyber-agent.py                  # start browser GUI in the background + open browser
    python3 cyber-agent.py --stop           # stop the background GUI server
    python3 cyber-agent.py gui --foreground # run the server in the foreground (Ctrl+C stops)
    python3 cyber-agent.py run "find vulnerabilities or bugs for this website" --allow-target https://site
    python3 cyber-agent.py doctor
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agentic_kali.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
