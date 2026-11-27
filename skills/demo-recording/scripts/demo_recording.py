#!/usr/bin/env python3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "launch-check" / "scripts"))
from launchproof.media import demo_main

if __name__ == "__main__":
    sys.exit(demo_main())
