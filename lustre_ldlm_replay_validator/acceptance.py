"""Acceptance checks, JSON report and command-line interface."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .chaos import run_chaos_suite
from .performance import (
    LoadProfile,
    benchmark_recovery,
    measure_wallclock_io_path,
    run_slo_benchmark,
)
from .scenarios import (
    run_boundary_checks,
    run_consistent_replay_scenario,
    run_primary_scenario,
)


DEFAULT_REPORT_PATH = Path("artifacts/lustre-ldlm-replay-report.json")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check(check_id: str, title: str, passed: bool, detail: str,
           evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "passed": bool(passed),
        "detail": detail,
        "evidence": evidence or {},
    }


def _public_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in scenario.items() if key != "validator"}


def run_acceptance(
    output_path: str | Path | None = str(DEFAULT_REPORT_PATH),
    *,
    quick: bool = False,
    chaos_cases: int | None = None,
) -> dict[str, Any]:
    primary = run_primary_scenario()
    consistent = run_consistent_replay_scenario()
    boundary = run_boundary_checks()
    chaos_count = chaos_cases if chaos_cases is not None else (4 if quick else 32)
    chaos = run_chaos_suite(case_count=chaos_count)
    slo = run_slo_benchmark(
        LoadProfile(operations=2_000 if quick else 12_000, seed=81432)
    )
    wall = measure_wallclock_io_path(operations=2_000 if quick else 8_000)
    recovery_bench = benchmark_recovery(operations=128 if quick else 512)
    slo_gates = slo["slo"]

    checks: list[dict[str, Any]] = []
    checks.append(_check(
        "primary-scenario",
        "Lustre 驱逐、代次变化、锁句柄变化、重复脏页和跨代目录锁主事故",
        primary["ok"],
        f"checks={sum(item['passed'] for item in primary['checks'])}/{len(primary['checks'])}",
        {"summary": primary["summary"]},
    ))
    for item in primary["checks"]:
        checks.append(_check(
            f"primary:{item['id']}", item["title"], item["passed"], item["detail"], item.get("evidence", {}),
        ))

    checks.append(_check(
        "consistent-replay",
        "存活客户端锁重放与脏页/版本一致且写回只生效一次",
        consistent["ok"],
        f"checks={sum(item['passed'] for item in consistent['checks'])}/{len(consistent['checks'])}",
        {"checks": consistent["checks"]},
    ))
    for item in consistent["checks"]:
        checks.append(_check(
            f"consistent:{item['id']}", item["title"], item["passed"], item["detail"], item.get("evidence", {}),
        ))

    checks.append(_check(
        "resource-bounds",
        "会话、锁、重放请求、写回、脏页、目录变更和字节预算硬上限",
        boundary["passed"],
        f"checks={sum(item['passed'] for item in boundary['checks'])}/{len(boundary['checks'])}",
        boundary,
    ))
    for item in boundary["checks"]:
        checks.append(_check(
            f"boundary:{item['id']}", item["title"], item["passed"], item["detail"], item.get("evidence", {}),
        ))

    checks.append(_check(
        "chaos-invariants",
        f"{chaos['case_count']} 个确定性混沌种子全部满足唯一所有者和无泄漏",
        chaos["ok"],
        f"{chaos['passed_cases']}/{chaos['case_count']} seeds passed",
        {
            "branches": {
                branch: sum(result["branch"] == branch for result in chaos["results"])
                for branch in ("new-owner-held", "revalidated-owner")
            },
            "max_recovery_duration_s": max(result["recovery_duration_s"] for result in chaos["results"]),
        },
    ))
    for result in chaos["results"]:
        checks.append(_check(
            f"chaos:seed-{result['seed']}",
            f"混沌种子 {result['seed']} ({result['branch']})",
            result["ok"],
            f"stale_rejected={result['stale_rejected']}; critical={result['critical_violations']}; "
            f"recovery={result['recovery_duration_s']:.3f}s",
            {key: value for key, value in result.items() if key != "usage"},
        ))

    checks.append(_check(
        "normal-throughput-slo",
        "正常文件 I/O 吞吐不低于基线 75%",
        slo_gates["throughput_passed"],
        f"ratio={slo_gates['throughput_ratio']:.4f} minimum={slo_gates['throughput_min_ratio']:.2f}",
        {"baseline": slo["baseline"], "safe": slo["safe"], "slo": slo_gates},
    ))
    checks.append(_check(
        "normal-p99-slo",
        "正常文件 I/O P99 增幅不超过 20%",
        slo_gates["p99_passed"],
        f"ratio={slo_gates['p99_ratio']:.4f} maximum={slo_gates['p99_max_ratio']:.2f}",
        {"baseline_p99_us": slo["baseline"]["p99_latency_us"], "safe_p99_us": slo["safe"]["p99_latency_us"]},
    ))
    wall_ok = (
        not wall["invariant_errors"]
        and wall["release_accepted"]
        and wall["active_locks_after"] == 0
        and wall["dirty_pages_after"] == 0
        and wall["within_limits"]
    )
    checks.append(_check(
        "wallclock-coordinator-probe",
        "真实 Python 协调器 I/O 路径无残留、无不变量错误且未超内存上限",
        wall_ok,
        f"{wall['io_per_second']:.0f} I/O/s, {wall['ns_per_io']:.1f} ns/I/O, "
        f"rss={wall['process_max_rss_kib']} KiB",
        wall,
    ))
    recovery_ok = (
        recovery_bench["logical_deadline_passed"]
        and not recovery_bench["invariant_errors"]
        and recovery_bench["active_locks_after"] == 0
        and recovery_bench["dirty_pages_after"] == 0
        and recovery_bench["within_limits"]
        and recovery_bench["locks_released"] == recovery_bench["operations"]
    )
    checks.append(_check(
        "recovery-replay-probe",
        "批量锁重放与脏页去重满足 5 秒恢复门限且无锁/页泄漏",
        recovery_ok,
        f"logical={recovery_bench['logical_recovery_duration_s']:.2f}s/"
        f"{recovery_bench['deadline_s']:.1f}s; wall_processing="
        f"{recovery_bench['recovery_processing_wall_ms']:.1f}ms; replayed="
        f"{recovery_bench['locks_replayed']}",
        recovery_bench,
    ))

    ok = (
        primary["ok"]
        and consistent["ok"]
        and boundary["passed"]
        and chaos["ok"]
        and slo_gates["passed"]
        and wall_ok
        and recovery_ok
    )
    report: dict[str, Any] = {
        "ok": ok,
        "generated_at": utc_now_iso(),
        "version": "1.0.0",
        "mode": "quick" if quick else "full",
        "requirements": {
            "single_valid_range_owner": True,
            "old_client_handle_writeback_cannot_reenter_new_generation": True,
            "lock_replay_bound_to_dirty_pages_and_inode_version": True,
            "failed_client_must_revalidate_cache": True,
            "idempotent_writeback_no_duplicate_effect": True,
            "no_permanent_lock_leak": True,
            "directory_and_data_locks_same_recovery_generation": True,
            "recovery_deadline_s": 5.0,
            "throughput_min_ratio": 0.75,
            "p99_max_ratio": 1.20,
            "hard_memory_caps_for_locks_replay_pages_sessions": True,
            "unaffected_filesystem_remains_accessible": True,
            "legacy_range_only_negative_control_reproduces_incident": True,
        },
        "passed_checks": sum(1 for item in checks if item["passed"]),
        "total_checks": len(checks),
        "checks": checks,
        "primary": _public_scenario(primary),
        "consistent_replay": _public_scenario(consistent),
        "boundary": boundary,
        "chaos": {key: value for key, value in chaos.items() if key != "results"},
        "chaos_results": chaos["results"],
        "slo": slo,
        "wallclock_probe": wall,
        "recovery_probe": recovery_bench,
    }
    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        report["report_path"] = str(path)
    return report


def print_summary(report: dict[str, Any]) -> None:
    print("Lustre LDLM 锁重放与未完成写回安全验证器")
    print("=" * 78)
    for check in report["checks"]:
        if check["id"].count(":") == 0 or check["id"] in {
            "primary-scenario", "consistent-replay", "resource-bounds", "chaos-invariants",
            "normal-throughput-slo", "normal-p99-slo", "wallclock-coordinator-probe",
            "recovery-replay-probe",
        }:
            marker = "[PASS]" if check["passed"] else "[FAIL]"
            print(f"{marker} {check['id']}: {check['title']}")
            print(f"       {check['detail']}")
    print("=" * 78)
    print(f"检查结果: {report['passed_checks']}/{report['total_checks']} "
          f"ok={report['ok']}")
    if "report_path" in report:
        print(f"报告: {report['report_path']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lustre-ldlm-replay-validator",
        description="Deterministic validator for Lustre LDLM lock replay and writeback recovery",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    acceptance = subparsers.add_parser("acceptance", help="run all checks and write JSON report")
    acceptance.add_argument("--output", default=str(DEFAULT_REPORT_PATH))
    acceptance.add_argument("--quick", action="store_true", help="smaller deterministic profile")
    acceptance.add_argument("--chaos-cases", type=int, default=None)
    acceptance.add_argument("--strict", action="store_true", help="exit non-zero when any gate fails")

    subparsers.add_parser("demo", help="run the primary incident and safe recovery scenario")
    subparsers.add_parser("boundary", help="run hard-cap and deadline boundary checks")
    chaos = subparsers.add_parser("chaos", help="run deterministic chaos seeds")
    chaos.add_argument("--cases", type=int, default=32)

    benchmark = subparsers.add_parser("benchmark", help="run deterministic SLO benchmark")
    benchmark.add_argument("--operations", type=int, default=12_000)

    subparsers.add_parser("probe", help="run real coordinator I/O and recovery probes")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "acceptance":
        report = run_acceptance(args.output, quick=args.quick, chaos_cases=args.chaos_cases)
        print_summary(report)
        return 0 if report["ok"] or not args.strict else 1

    if args.command == "demo":
        scenario = run_primary_scenario()
        for item in scenario["checks"]:
            marker = "[PASS]" if item["passed"] else "[FAIL]"
            print(f"{marker} {item['id']}: {item['detail']}")
        print(f"primary_ok={scenario['ok']}")
        return 0 if scenario["ok"] else 1

    if args.command == "boundary":
        result = run_boundary_checks()
        for item in result["checks"]:
            marker = "[PASS]" if item["passed"] else "[FAIL]"
            print(f"{marker} {item['id']}: {item['detail']}")
        return 0 if result["passed"] else 1

    if args.command == "chaos":
        result = run_chaos_suite(case_count=args.cases)
        print(f"chaos {result['passed_cases']}/{result['case_count']} passed")
        for item in result["results"]:
            if not item["ok"]:
                print(f"[FAIL] seed={item['seed']} errors={item['errors']}")
        return 0 if result["ok"] else 1

    if args.command == "benchmark":
        report = run_slo_benchmark(LoadProfile(operations=args.operations))
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["slo"]["passed"] else 1

    if args.command == "probe":
        io_probe = measure_wallclock_io_path()
        recovery_probe = benchmark_recovery()
        print(json.dumps({"io": io_probe, "recovery": recovery_probe}, ensure_ascii=False, indent=2, default=str))
        return 0 if (
            not io_probe["invariant_errors"] and recovery_probe["logical_deadline_passed"]
            and not recovery_probe["invariant_errors"]
        ) else 1

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
