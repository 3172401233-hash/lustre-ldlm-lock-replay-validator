#!/usr/bin/env python3
"""Print the primary Lustre lock-replay incident and safe outcome."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lustre_ldlm_replay_validator.scenarios import run_primary_scenario


def main() -> int:
    scenario = run_primary_scenario()
    for check in scenario["checks"]:
        marker = "[PASS]" if check["passed"] else "[FAIL]"
        print(f"{marker} {check['id']}: {check['title']}")
        print(f"       {check['detail']}")
    summary = scenario["summary"]
    print("\nLegacy negative control:")
    print(f"  unsafe={summary['legacy']['unsafe']}")
    print(f"  codes={','.join(summary['legacy']['violation_codes'])}")
    print(f"  legacy_final_directory={summary['legacy']['final_directory']}")
    print(f"  safe_final_directory={summary['final_directory']}")
    print(f"  recovery_duration_s={summary['recovery_duration_s']}")
    print(f"primary_ok={scenario['ok']}")
    return 0 if scenario["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
