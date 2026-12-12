# 队列、顺序与传输恢复测试记录

日期：2026-12-12
版本：0.12.0

## 1. 测试环境

- PVE `192.168.99.9`，Rust 1.85.1，`cargo test --release --offline`。
- HTTP 边界测试使用 `EngineHandle::test_channel(capacity)`：一个真实的 `sync_channel`、真实 `Store` 和 `App`，但消费者由测试控制，不启动 UDP/DTLS。
- 没有任何测试向生产 AP 注入丢包、延迟或强制断开。

## 2. 已执行的确定性用例

| 用例 | 断言 | 结果 |
| --- | --- | --- |
| `a_full_queue_keeps_the_save_pending_and_a_later_admin_change_keeps_the_wire_work` | 队列满时无线保存已落盘但 `applied=false`；`applied_version=None`；`pending_apply=true`；随后管理项保存的队列命令 `push=false`，响应 `pending_wire=true`，且相对引擎配置仍包含无线工作 | PASS |
| `a_disconnected_consumer_keeps_the_saved_revision_pending` | 消费者断开时保存仍成功、版本只增加一次、应用保持 pending；用旧配置重试返回 409，不重复应用 | PASS |
| `a_paused_consumer_resumes_and_carries_the_skipped_wireless_work` | 暂停消费者、填满队列、无线入队失败、排空后管理项入队；恢复时引擎采用该命令并设置版本，且判定需要无线工作 | PASS |
| `a_delayed_admin_change_still_carries_skipped_wireless_work` | 引擎仍持有 V1 时，包含 V2 无线变更的管理项 V3 被判定需要下发；引擎已持有 V2 时，V3 仅管理项不重复下发 | PASS |
| `a_manual_resync_of_the_same_revision_requests_work` | 同版本手动重新同步 `push=true` 会请求工作；无变化 `push=false` 不会 | PASS |
| `resume_is_single_use_and_rejects_old_ack`、`only_a_matching_result_completes_the_step` | 旧序号、错误类型、重复 ACK 不会推进；恢复令牌只能使用一次 | PASS |

## 3. 有序事件轨迹（队列满）

1. 测试把引擎当前版本 V1 的一条命令填入容量为 1 的通道。
2. `POST /api/config/apply` 保存无线修订 V2；`Store::commit` 成功，版本变为 V2。
3. `EngineHandle::apply` 的 `try_send` 因通道满失败；响应为 `applied=false`，磁盘仍为 V2，`applied_version=None`。
4. `GET /api/status` 返回 `pending_apply=true`、`stored_version=V2`。
5. 测试排空填充命令，再保存管理项 V3；该次 `try_send` 成功。
6. 队列命令的 `push` 字段为 `false`（磁盘 V2→V3 仅是管理项），但引擎持有的仍是 V1；`wire_work_required(V1, V3, false)` 为 true，因此恢复时会重新排队无线工作。
7. 恢复消费者后采用 V3；磁盘版本没有第三次增加。

## 4. 尚未执行的环境级测试

| 测试 | 状态 | 原因 |
| --- | --- | --- |
| 真实 UDP 队列饱和、消费者暂停与恢复 | BLOCKED | 需要独立 wire-enabled 实验室和受控 AP；生产不可注入 |
| HTTP 响应在 commit 后、enqueue 后分别丢失 | BLOCKED | 需要可控 loopback 传输或代理注入；当前只在单元层验证重试幂等 |
| AP ACK 丢失/重复/超时/旧会话/重连/进程重启组合 | 部分 PASS | ACK 重复/旧序号已有单元测试；重连和重启时序未在真实 AP 上注入 |
| SSE 断开、旧标签页、浏览器网络切换 | 部分 PASS | 旧标签页冲突与草稿保留在浏览器测试中覆盖；真实 SSE 断线恢复未单独注入 |

## 5. 结论

队列顺序缺陷的修复有确定性单元/HTTP 边界证据：管理项不会再越过未入队的无线项而谎报已应用；同版本手动重新同步也能真正进入队列。真实网络故障与 AP 时序仍保持 BLOCKED，不能把模拟结果当作物理证据。
