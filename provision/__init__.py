"""THM Phase 4 local device provisioning (offline; no network).

Generates device_id/token, stores Argon2id hashes only on the server registry,
and optionally writes a client agent config. Does not start the server or agent.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.4.0"
