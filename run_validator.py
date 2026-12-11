#!/usr/bin/env python3
"""Conventional root entry point for the Lustre LDLM replay validator."""

from __future__ import annotations

import sys

from lustre_ldlm_replay_validator.acceptance import main


if __name__ == "__main__":
    argv = sys.argv[1:] or ["acceptance", "--strict"]
    raise SystemExit(main(argv))
