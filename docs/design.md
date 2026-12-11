# Lustre LDLM Lock Replay Validator Design

## 1. Threat model

The validator models a server failover/recovery window in which several state
views can disagree:

- the old primary's active lock table;
- the new primary's recovered lock/replay journal;
- client sessions and eviction state;
- lock handles issued before and after recovery;
- inode and directory version numbers;
- dirty pages and writeback operation IDs;
- directory locks and file data locks replayed through different recovery
  paths.

The unsafe property is not merely “a request has an old range”. It is that an
old identity or effect can be matched by a weak key (`fid` + extent only) and
then mutate state owned by a new generation.

The safe model uses a conjunction of fences. A request is authorized only when
all relevant identifiers point to the same current recovery epoch and the same
session/resource version.

## 2. Identity and generation hierarchy

Each filesystem (`fsid`) has a monotonic `recovery_generation`. A failover
creates a new generation and moves the domain to `RECOVERING`; completion moves
it to `COMPLETE`. A deadline violation moves it to `FAILED` and later grants
fail closed.

Within a generation:

- A client connection has a `session_id` and `session_epoch`. Eviction marks
  that exact session `EVICTED`; revalidation creates a new session incarnation.
- A lock grant has a server-issued `lock_handle`. Replaying an old handle does
  not reuse it: the coordinator verifies the durable fingerprint and mints a
  new handle bound to the current generation.
- An inode has `inode_versions[fid]`; a directory has
  `directory_versions[dir_fid]`. Failover models recovered version changes by
  advancing known versions. Accepted data/directory mutations advance the
  corresponding version.
- A writeback has a durable `writeback_id`. Each page has an offset and
  `dirty_version`. The writeback ID provides operation idempotency; the page
  version detects repeated or stale page generations even if a transport retry
  uses a new request ID.

The complete lock fingerprint is:

```text
(fsid, resource_kind, fid, [start,end), mode,
 recovery_generation, inode_version, directory_version)
```

Ownership additionally binds the lock record to `client_id` and
`session_id`.

## 3. Recovery ordering

The executable safe order is:

1. Start the new recovery generation and retire all old active lock handles.
   Mark old connected sessions as `RECOVERING`.
2. Keep per-filesystem generation state separate so an unrelated filesystem
   can continue I/O.
3. Process eviction for dead clients. Evicted sessions are rejected before any
   generation or handle lookup can authorize them.
4. Reconnect/revalidate surviving clients to the current generation and return
   current inode/directory versions plus a cache-invalidation requirement.
5. Replay lock requests only after session and generation validation. Match the
   old lock fingerprint and versions, check current range ownership, then issue
   a new handle.
6. Replay writebacks through the new active handle and current inode version.
   Deduplicate the durable writeback ID and page versions before applying any
   byte effect.
7. Validate directory/data lock bundles as one generation/owner/session unit
   before applying directory entries.
8. Ack durable writebacks and retire dirty-page records. Release locks when
   the owner finishes.
9. Complete the recovery barrier only if the logical elapsed time is within
   five seconds and no invariant error remains.

The primary scenario deliberately interleaves B's new ownership and writes
between A's old replay attempts. The safe coordinator still rejects every A
mutation and preserves B's canonical image until A is revalidated and becomes
the legitimate new owner through a fresh lock/write sequence.

## 4. Safety argument

The coordinator maintains these invariants:

1. **Unique current range owner.** For each
   `(fsid, kind, fid, range overlap)` and conflicting mode, at most one
   `ACTIVE` lock has a current generation and authorized session. `assert_invariants`
   scans all active records and reports duplicate owners.
2. **No old-generation authority.** Every active lock's generation equals its
   domain generation; every active lock's session is `ACTIVE` in that
   generation. Failover changes the generation and marks old locks `RETIRED`.
3. **No unrecorded effect.** The oracle applies only `accepted`
   `WritebackRecord` and `DirectoryMutationRecord` objects. It tracks applied
   IDs and canonical sparse images; duplicate accepted IDs produce an oracle
   violation.
4. **No stale page effect.** A page key is `(fsid, fid, offset)`. An equal
   dirty version already tracked for a live page is a duplicate; a lower
   version is stale; only a higher version replaces it.
5. **No mixed-generation namespace operation.** A directory mutation validates
   every supplied directory/data handle through `validate_lock_bundle`,
   including generation, status, filesystem, client and session.
6. **No resource growth without bound.** Every live collection has an entry
   cap and, for stateful records/payloads, a byte cap. Insertion is atomic with
   respect to the budget check; failures roll back newly created lock or
   writeback records where applicable.
7. **No leaked live state.** Successful writebacks remove page records after
   ack; releases remove lock records. Scenario and chaos end states assert zero
   active locks and zero dirty pages. Retained dedupe IDs and retired lock
   history are bounded by replay/writeback caps.

These are model-level proofs enforced by tests and acceptance checks, not a
formal proof of the Linux kernel implementation.

## 5. Bounded memory model

Default `ResourceLimits` values are deliberately small enough for deterministic
tests but explicit enough to demonstrate real caps:

| Collection | Entry cap | Byte budget |
| --- | ---: | ---: |
| filesystems/domains | 64 | 4 MiB registry budget |
| client sessions | 512 | 4 MiB |
| lock records/handles | 4,096 | 16 MiB |
| lock replay decisions | 8,192 | 16 MiB |
| writeback records | 8,192 | 32 MiB |
| dirty pages | 32,768 | 64 MiB (includes page payload) |
| directory mutations | 2,048 | 16 MiB |
| violation samples | 8,192 | diagnostic list bound |
| total accounted live bytes | — | 128 MiB |

`BoundedRegistry.add` checks both count and charged bytes before insertion.
Dirty pages charge `128 + page id/key strings + payload length`; writeback
records charge their page list; lock/session records use a dataclass-aware size
estimate. The acceptance report includes `usage.accounted_bytes` and
`usage.within_limits()`.

In a production implementation the same principle maps to per-OSD/MDS or
per-filesystem `kmem`/object limits, lock grant tables, recovery replay
queues, dirty-page tags, and session state; counters must be bounded and
over-limit requests must fail or trigger revalidation rather than grow without
limit.

## 6. SLO measurement method

The deterministic benchmark models 12,000 normal file I/O operations across
8 I/O threads. Each operation has a seeded Gaussian service time around
112 µs with a 42 µs floor. The baseline path adds 1.4 µs bookkeeping; the safe
path adds 1.4 µs baseline plus 5.6 µs validation and 1.1 µs generation-check
amortization. Per-thread completion times are accumulated to derive makespan,
throughput and P99 latency.

Full profile results on the validation host are approximately:

- throughput ratio `0.9444` vs required `>= 0.75`;
- P99 ratio `1.0466` vs required `<= 1.20`;
- primary logical recovery `4.0 s` vs `5.0 s`;
- 512-client recovery replay logical window `3.2 s`, with about `96 ms` of real
  Python state-machine processing in the probe.

The deterministic model avoids flaky single-host timing for gate decisions.
The wall-clock probes still execute the real coordinator and report operations
per second, nanoseconds per I/O, `getrusage` RSS, residual state and invariant
errors. They are overhead probes, not Lustre network/block benchmark results.

## 7. Mapping to a real Lustre fix

A production patch should translate the validator's fences into existing Lustre
mechanisms:

- Use the recovery epoch/value returned by the new master as a mandatory
  `replay_generation`; reject replay requests carrying an older epoch after
  eviction.
- Invalidate old `l_handle`/lock cookies on failover and require replay to
  receive and use new handles; do not key ownership solely by resource FID and
  extent.
- Tie lock replay to the recovered inode `i_version`/directory version or an
  equivalent MDS/OST metadata generation. Mismatch forces cache invalidation
  and `ll_inode` revalidation.
- Make writeback replay idempotent with a stable operation/request identifier
  and page generation; suppress duplicate `writepage`/writeback completion
  effects.
- Ensure directory-entry operations acquire and validate the directory lock
  and the affected file/data extent lock under one recovery barrier.
- On eviction, fence the client's session and all cached lock/page state; the
  client must reconnect and revalidate before any dirty page is reused.
- Enforce bounded recovery queues and object caches, and expose recovery
  duration, rejected stale replays, deduped writebacks, active locks and memory
  usage in telemetry.

The validator does not replace kernel testing against a real Lustre cluster;
it provides an executable specification and regression suite for the exact
ordering and invariants that such a patch must satisfy.

## 8. Test strategy

- Unit tests cover range overlap, hard caps, session eviction precedence,
  failover/handle replacement, bundle generation checks, version mismatches,
  writeback ID/page-version deduplication and CLI report generation.
- The primary scenario runs both the safe coordinator and the unsafe legacy
  control on the same incident narrative.
- The consistent replay scenario proves a surviving client can replay locks
  and dirty pages with matching versions and exactly one effect.
- Boundary checks prove caps and deadline detection.
- Thirty-two seeded chaos cases interleave failover, eviction, stale replay,
  duplicate writes, new ownership and revalidation. Every case ends with no
  invariant errors and zero active locks/dirty pages.
- `run_checks.sh` runs compilation, all `unittest` tests and the strict full
  acceptance report.
