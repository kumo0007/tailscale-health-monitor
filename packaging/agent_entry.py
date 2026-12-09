"""PyInstaller entrypoint for the THM visible console agent.

Does not load or embed secrets; runtime config stays external.
"""

from __future__ import annotations

import sys

from agent.main import main

if __name__ == "__main__":
    raise SystemExit(main())
