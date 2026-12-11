# lustre-ldlm-lock-replay-validator

基于 **恢复代次 + 会话化身 + 新锁句柄 + inode/目录版本 + 写回幂等键** 的
Lustre LDLM 范围锁重放与未完成写回离线验证器。

项目用 Python 标准库实现确定性状态机、独立效果预言机、刻意保留的旧版
范围-only 阴性对照、26 个单元测试、32 个混沌种子和 68 项 JSON 验收检查。
它复现题目中的事故顺序，并证明安全协调器可以阻止旧客户端、旧锁句柄和
旧缓存写入在新恢复代次重新获得权限。

## 边界

这不是 Lustre 内核补丁，也不连接真实 MDT/OST、网络或磁盘：

- 所有事件都是离线、确定性输入；逻辑时间由事件的 `at_s` 驱动，不读取系统时钟；
- 不实现真实 LDLM 网络协议、RDMA、持久化 WAL 或内核页缓存；
- 性能数字是确定性 SLO 模型加上本机 Python 协调器探针，用于验证额外检查的
  相对开销和状态机复杂度，不能替代真实 Lustre 集群基准；
- 但锁所有权、代次栅栏、版本一致性、幂等写回、容量上限和恢复顺序均可执行、
  可回归测试，并可作为真实修复方案的协议验收模型。

## 复现的危险顺序

1. 客户端 A 在恢复代次 1 持有文件 `fid:0x1001` 的 `[0,4096)` 排他范围锁，
   并持有父目录 `fid:0x1000` 的目录锁；其脏页仍在旧缓存中。
2. 服务器主备切换到新主，恢复代次变为 2；inode 版本从 9 变为 10，目录版本
   从 4 变为 5，旧锁句柄全部退役。
3. A 已被驱逐，但迟到的旧锁/目录锁重放仍被有缺陷的范围-only 逻辑接受，
   文件数据锁甚至被错误挂到新代次，而目录锁仍标记为代次 1。
4. 客户端 B 在代次 2 取得同一文件区域和目录锁，发布 `report.txt` 并写入新内容。
5. A 的旧脏页使用旧句柄和旧 inode 版本回放；同一 `writeback_id` 被应用两次，
   旧内容覆盖 B 的新内容。
6. A 再用“代次 1 目录锁 + 代次 2 文件数据锁”的混合 bundle 修改目录，
   将 `report.txt` 指回旧 inode。

`lustre_ldlm_replay_validator/legacy.py` 完整复现该路径；运行结果包含
`LOCK_OWNER_OVERLAP`、`EVICTED_SESSION_AUTHORIZATION`、
`STALE_GENERATION_REQUEST`、`DUPLICATE_WRITEBACK_EFFECT` 和
`CROSS_GENERATION_LOCK_BUNDLE`，最终文件前缀为旧客户端内容、目录指向旧 A。

## 安全协议

安全协调器把每次授权绑定到完整指纹，而不是只比较文件 FID 或范围：

```text
(fsid, resource_kind, fid, half_open_range, lock_mode,
 recovery_generation, session_id/session_epoch,
 server_lock_handle, inode_version, directory_version,
 writeback_id / page dirty_version)
```

关键规则：

- **每文件系统独立恢复代次**：`Failover(fsid=...)` 只递增该文件系统代次并退役
  其旧锁/会话；其他 `fsid` 的正常 I/O 继续进行。
- **驱逐优先失败关闭**：`EVICTED` 会话的任何锁、写回或目录请求都返回
  `SESSION_EVICTED`；失败客户端必须通过 `RevalidateClient` 建立新会话化身并
  获取当前 inode/目录版本，不能复用旧缓存。
- **锁重放必须匹配**：旧句柄对应的持久锁记录必须有相同 FID、资源类型、范围和
  模式；请求代次、会话代次、inode 版本和目录版本必须等于新主权威值。成功重放
  总是换发新的 `ldlm-lock:<fsid>:g<gen>:<seq>` 句柄。
- **同一范围只有一个当前所有者**：冲突扫描只认真实当前代次的 `ACTIVE` 排他/写锁；
  不同会话的重叠范围返回 `LOCK_RANGE_CONFLICT`。释放后锁记录立即移除，避免泄漏。
- **锁与脏页一致**：写回必须使用当前活动且同代次的锁句柄，页范围必须被锁覆盖，
  `expected_inode_version` 必须等于权威版本；接受后版本单调递增。
- **写回恰好一次**：持久 `writeback_id` 去重；同一偏移的相同 `dirty_version`
  被视为重复页回放，更低版本被拒绝，更高版本才允许更新。确认持久后删除脏页记录，
  但保留写回去重记录。
- **目录/数据锁同代次**：目录变更的 `directory_lock_handle` 与可选
  `data_lock_handle` 必须属于同一 `fsid`、客户端、会话化身和恢复代次；混合
  代次返回 `CROSS_GENERATION_LOCK_BUNDLE`，目录状态不生效。
- **硬内存上限**：会话、锁、重放请求、写回、脏页、目录变更均有条目数和字节数
  上限；活状态满时拒绝新请求并回滚本次锁/写记录，不静默驱逐。诊断违规环可丢弃
  最旧样本，但计数和关键结论保留。

## 目录结构

- `lustre_ldlm_replay_validator/models.py`：范围、事件、记录、限制、结果和 SLO 常量。
- `lustre_ldlm_replay_validator/bounded.py`：硬上限 `BoundedRegistry`、队列和诊断环。
- `lustre_ldlm_replay_validator/errors.py`：异常、稳定拒绝码和违规码。
- `lustre_ldlm_replay_validator/oracle.py`：独立文件/目录效果预言机与重复生效检测。
- `lustre_ldlm_replay_validator/coordinator.py`：安全恢复、锁、写回、目录和不变量状态机。
- `lustre_ldlm_replay_validator/legacy.py`：范围-only 旧实现和事故阴性对照。
- `lustre_ldlm_replay_validator/scenarios.py`：主事故、一致重放和边界检查。
- `lustre_ldlm_replay_validator/chaos.py`：32 个确定性交错种子。
- `lustre_ldlm_replay_validator/performance.py`：吞吐/P99 模型和真实探针。
- `lustre_ldlm_replay_validator/acceptance.py`：68 项验收、JSON 报告和 CLI。
- `tests/`：26 个 `unittest` 回归测试。
- `docs/design.md`：协议证明、需求矩阵和容量/SLO 方法。
- `examples/run_primary_demo.py`：主场景可运行示例。

## 运行

```bash
./run_checks.sh

# 或分步运行
python3 -m compileall -q lustre_ldlm_replay_validator tests validate.py
python3 -m unittest discover -s tests -v
python3 -m lustre_ldlm_replay_validator acceptance --strict \
  --output artifacts/lustre-ldlm-replay-report.json

python3 -m lustre_ldlm_replay_validator demo
python3 -m lustre_ldlm_replay_validator boundary
python3 -m lustre_ldlm_replay_validator chaos --cases 32
python3 -m lustre_ldlm_replay_validator benchmark --operations 12000
python3 -m lustre_ldlm_replay_validator probe
python3 examples/run_primary_demo.py

# 兼容任务族常见根入口：无参数时执行完整 strict 验收
python3 run_validator.py
```

要求 Python 3.10+，无第三方依赖；当前环境为 Python 3.14 时同样通过。

## 当前验收结果

完整 `./run_checks.sh` 在本工作区得到：

- 单元测试：`26/26` 通过。
- 完整验收报告：`68/68` 通过，写入
  `artifacts/lustre-ldlm-replay-report.json`。
- 主事故安全场景：`16/16`；一致锁/脏页重放：`4/4`；边界容量/时限：`8/8`。
- 混沌：`32/32` 种子通过，覆盖 `new-owner-held` 与 `revalidated-owner` 两类分支，
  最大逻辑恢复时长约 `4.36s`。
- 确定性 SLO（12,000 次操作）：吞吐比 `0.9444`，门限 `>= 0.75`；
  P99 比 `1.0466`，门限 `<= 1.20`。
- 主场景恢复逻辑时间：`4.0s <= 5.0s`；512 客户端批量重放探针的逻辑恢复窗口为
  `3.2s`，本机 Python 状态机处理约 `96ms`，512 个锁全部重放并释放、脏页清零。
- 8,000 次真实协调器 I/O 探针无不变量错误、无活动锁/脏页残留、未超限制；
  进程最大 RSS 约 41 MiB（包含 Python 运行时，不代表 Lustre 内核/服务器内存上限）。

## API 示例

```python
from lustre_ldlm_replay_validator import (
    AckWritebackEvent, ConnectClient, Failover, LockEvent, PageWrite,
    Range, WritebackEvent, LustreReplayValidator,
)

v = LustreReplayValidator()
v.connect_client(ConnectClient("b", 101.0, "lustre", session_id="sess-b"))
lock = v.acquire_lock(LockEvent(
    request_id="lock-b", client_id="b", at_s=101.1, fid="fid:0x1001",
    rng=Range(0, 4096), session_id="sess-b",
    recovery_generation=2, inode_version=10,
))
wb = v.submit_writeback(WritebackEvent(
    writeback_id="wb-b-1", client_id="b", at_s=102.0, fid="fid:0x1001",
    pages=[PageWrite("p0", 0, b"new-data")],
    session_id="sess-b", lock_handle=lock.data["lock_handle"],
    recovery_generation=2, expected_inode_version=10,
))
v.ack_writeback(AckWritebackEvent("wb-b-1", 102.1))
print(v.assert_invariants(), v.usage().as_dict())
```

## 需求映射

| 任务要求 | 实现与验证 |
| --- | --- |
| 同一文件范围只能有一个有效锁所有者 | `coordinator.acquire_lock` 冲突扫描；`test_overlapping_exclusive_range_has_one_owner`；`assert_invariants` |
| 旧客户端/旧句柄/旧写回不能进入新代次 | 会话驱逐、代次检查、句柄退役/换发；主场景 `old-attack-blocked` |
| 锁重放与脏页和文件版本一致 | 锁指纹 + `inode_version` + 锁范围覆盖；`run_consistent_replay_scenario` |
| 失败客户端重新验证而非复用旧缓存 | `RevalidateClient` 新会话/版本；主场景 `revalidation-path`；混沌 revalidated 分支 |
| 无重复写回 | `writeback_id` 幂等、页 `dirty_version` 去重；`test_same_writeback_id_applies_once` |
| 无永久锁泄漏 | 释放/ACK 清理、`assert_invariants`、CLI/验收检查活动锁和脏页为 0 |
| 目录锁与数据锁不同代次 | `validate_lock_bundle` 和目录 mutation 联合校验；`cross-generation-bundle` |
| 恢复不超过 5 秒 | 逻辑时间门限、主场景 4.0s、边界 5.1s 失败检测、恢复探针 |
| 吞吐 >= 基线 75%，P99 增加 <=20% | `performance.run_slo_benchmark`，报告 `normal-throughput-slo`/`normal-p99-slo` |
| 锁/重放/脏页/会话内存真实上限 | `ResourceLimits` + `BoundedRegistry` 条目/字节双预算；边界测试 |
| 未受影响文件系统保持访问 | `fsid` 独立代次；主场景 `unaffected-fs` 和边界隔离测试 |
| 可复现原题缺陷 | `legacy.py` 阴性对照及 `legacy-negative-control` 验收项 |
