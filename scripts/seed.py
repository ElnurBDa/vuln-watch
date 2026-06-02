#!/usr/bin/env python3
"""Seed the database (admin user). Requires backend deps and chdir to `backend/`."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    backend = Path(__file__).resolve().parent.parent / "backend"
    sys.path.insert(0, str(backend))
    prev = os.getcwd()
    try:
        os.chdir(backend)
        from app.seed import main as seed_main

        asyncio.run(seed_main())
    finally:
        os.chdir(prev)
