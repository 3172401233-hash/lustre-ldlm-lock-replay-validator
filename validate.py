#!/usr/bin/env python3
"""Root convenience entry point for the Lustre LDLM replay validator."""

from __future__ import annotations

from lustre_ldlm_replay_validator.acceptance import main


if __name__ == "__main__":
    raise SystemExit(main())
