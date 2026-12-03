#!/usr/bin/env python3
"""Old name of pushguard.py, kept so existing ai-review aliases and hooks keep working."""
import runpy
import sys
from pathlib import Path

target = Path(__file__).resolve().with_name("pushguard.py")
sys.argv[0] = str(target)
runpy.run_path(str(target), run_name="__main__")
