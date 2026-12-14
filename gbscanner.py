#!/usr/bin/env python3
"""Launcher for GBScanner."""

from __future__ import annotations

import sys

from gbscanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
