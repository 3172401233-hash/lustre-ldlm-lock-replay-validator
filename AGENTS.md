# AGENTS.md

Zero-dependency Python (`>=3.10`) deterministic validator for Lustre LDLM
extent-lock replay, client eviction, inode/directory version changes,
duplicate dirty-page writeback, and recovery-generation separation. It models
protocol ordering and memory effects; it does not drive a real Lustre cluster.

## Verification

- `./run_checks.sh` runs compile checks, the full `unittest` suite, and the
  strict full acceptance report at
  `artifacts/lustre-ldlm-replay-report.json`.
- `python3 -m unittest discover -s tests -v` runs the focused regression suite.
- `python3 -m lustre_ldlm_replay_validator acceptance --quick --strict` runs
  the smaller deterministic profile.
- `python3 -m lustre_ldlm_replay_validator demo` prints the primary incident.
- `python3 -m lustre_ldlm_replay_validator chaos --cases 32` runs seeded chaos.
- `python3 -m lustre_ldlm_replay_validator benchmark` runs the SLO model.
- `python3 -m lustre_ldlm_replay_validator probe` runs coordinator probes.

## Invariants to preserve

- One overlapping exclusive file extent has at most one active owner in one
  recovery generation. Range equality alone is insufficient; the safe
  fingerprint includes `(fsid, resource kind, fid, range, mode, generation,
  inode/directory version, session incarnation, server handle)`.
- Failover increments the per-filesystem recovery generation and retires old
  handles/session authorizations. Evicted sessions are rejected before
  generation/handle checks and must use a new revalidated session.
- A replayed lock may succeed only for a current-generation connected session,
  a matching durable lock fingerprint, and matching recovered inode/directory
  versions. A successful replay always mints a new server handle.
- Directory and file data locks in one namespace mutation must share the same
  filesystem, recovery generation, owner, and session incarnation.
- Writebacks are idempotent by durable `writeback_id`; page offsets plus dirty
  versions prevent duplicate or stale page replay. Accepted pages are retired
  after durable acknowledgement while the dedupe record remains.
- The independent oracle applies accepted effects and must never see duplicate
  writeback/directory effects or cross-owner corruption.
- Locks, replay requests, writeback records, dirty pages, sessions, mutations,
  and byte accounting use hard caps. Live maps raise/fail closed instead of
  silently evicting protocol state; diagnostic rings may drop old samples.
- Gates are recovery logical duration `<= 5 s`, modeled normal throughput
  ratio `>= 0.75`, and P99 ratio `<= 1.20`. Prefer deterministic modeled SLOs
  plus real coordinator probes over flaky host timing.
- New protocol behavior needs a `unittest` case and, where relevant, a
  deterministic chaos seed or acceptance check. Keep the package stdlib-only.
