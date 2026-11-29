# aw-cloud-sync 云端接收辅助服务：技术说明与部署

本目录与仓库根目录的 `Dockerfile`、`compose.yaml` 构成云端一侧：一个**不修改**的原版
ActivityWatch（aw-server-rust）＋一个只做“持久接收 + 可重建投影”的辅助服务。

- 电脑端负责采集与上传；云端**不采集任何数据**。
- 上传接口与设备认证沿用 v1 协议（字段完全未改）。
- 接收端 ACK 只代表 SQLite 已 `FULL` 提交；AW 侧永远是可重建的投影，AW 的 HTTP 200
  从不被当作持久提交。

## 1. 组件与数据流

```
电脑端 watcher ──TLS/POST /v1/batches──▶ receiver (Python stdlib)
                                          │  一个 SQLite 事务：事件 + 批次去重 + 变更流
                                          ▼
                                   ledger.sqlite   ← ACK 的唯一依据
                                          │  独立进程/独立数据库文件
                                          ▼
                                   projection worker ──HTTP──▶ aw-server-rust（原版）
                                          │                       events.id = 预留 ID
                                          ▼
                                   projection.sqlite（意图、ID 映射、校验状态）
```

两条写入路径**物理隔离**：`ledger.sqlite` 与 `projection.sqlite` 是两个文件、两个连接池，
投影写库不会阻塞 ACK；AW 不可达时接收端照常 ACK，投影在后台重试。

## 2. AW 原版 API 语义证据

来源：`https://github.com/ActivityWatch/aw-server-rust`，commit
`6fd29025a63ae2a81e2d3ea84672463dff5215f8`（以下行号均在该 commit 上核对）。

| 事实 | 证据 |
| --- | --- |
| 事件 ID 是 SQLite `events.id`，全库单一 rowid 空间，由服务端分配 | `aw-datastore/src/datastore.rs:922` `insert_events` 使用 `last_insert_rowid()` 回填 `event.id` |
| 带上 ID 写入等于**替换**该行，可跨 bucket 覆盖 | `aw-datastore/src/datastore.rs:939` `INSERT OR REPLACE INTO events(bucketrow, id, starttime, endtime, data)`；模型注释 `aw-models/src/event.rs:17` 明确警告 |
| 服务端从未校验“这个 ID 是否属于本 bucket”，因此外来行会被静默删除 | 同上，`WHERE` 只出现在 replace/update，insert 无 bucket 归属检查 |
| 时间以有符号 64 位纳秒存储；duration = endtime − starttime，按 `f64::round` 取整 | `aw-datastore/src/datastore.rs:408` `parse_event_row`；`aw-models/src/duration.rs` `seconds_to_nanos` |
| 创建已存在的 bucket 返回 **304 Not Modified** | `aw-server/src/endpoints/util.rs:365`（`BucketAlreadyExists → Status::NotModified`）、`bucket.rs:50` |
| `GET /events?start&end` 按 `endtime >= start AND starttime <= end` 过滤，并**裁剪**返回事件的起止 | `aw-datastore/src/datastore.rs:1267`、`:408`（`clip` 参数） |
| `GET /events/<id>` 不存在时 404；`/events/count` 返回整数 | `aw-server/src/endpoints/bucket.rs:157`、`:261` |
| 200 只代表 datastore worker 接受了写入，不保证落盘 | `bucket_events_create` 直接返回 `insert_events` 结果，无 fsync 语义承诺（`bucket.rs:172`） |

由此推出本项目必须自己保证的三件事（代码中逐条实现）：

1. **稳定全局 ID**：`projection.py` 用
   `RESERVED_BASE = 1 << 40` 以上的自分配区间；每个源事件在首次写 AW *之前*就把
   `(device, epoch, bucket, event_id) → cloud_id` 固化进 `projection.sqlite`（确定性哈希候选
   + 唯一约束探测）。崩溃重试复用同一 ID，因此写入天然幂等。
2. **绝不覆盖外来数据**：写前逐个 `GET /events/<cloud_id>`。命中且该行不是本事件已授权
   的旧版本 → 判定 ID 冲突，bucket 置为 `blocked`，不写、不删，等待人工处理。
3. **预留区间守卫**：`guard()` 汇总 AW 所有 bucket 的事件数（`rowid` 上界 ≤ 总行数），
   一旦 ≥ `2^40` 立即拒绝投影；对账时还会把任何不属于本服务映射表的预留区间 ID 判为外来
   数据并阻塞该 bucket。

## 3. 关键不变量（fail closed）

| 不变量 | 实现位置 | 违反时的行为 |
| --- | --- | --- |
| ACK 仅代表 SQLite 提交 | `ledger.accept`（单事务：事件 + 批次去重/身份索引 + 变更流） | 任何异常回滚整批，返回 503，客户端重试同批 |
| AW 200 不等于已应用 | `Projector._send_bucket` → `_verify` 写后读回 | 读不回或内容不符：`applied_revision` 不前进，保持 pending |
| 源 ID ≠ 云端 ID | `Store.allocate` + `cloud_events` 唯一约束 | 无自由预留 ID 时报错并停止 |
| 设备/epoch/源 bucket 隔离 | `cloud_bucket_name()` 注入式命名（含三元组哈希后缀） | 命名冲突/元数据不一致 → 该 bucket 阻塞 |
| 替换语义 | 同 `cloud_id` 重新 `INSERT OR REPLACE`；只允许本服务已写过的行 | 未授权差异 → 阻塞，不覆盖 |
| 崩溃可恢复 | 意图先落盘（`attempted=1` 先于 POST），变更流游标与 upsert 同事务 | 重启后 `pending` 扫描续跑，同一 ID 幂等重放 |
| 全量周期对账 | `Projector.reconcile()`：30 天窗口 + 纳秒级比对 + 计数校验 | 自动周期只重发**直接查询证明缺失**的行；篡改/外来内容 → 阻塞并保留原样，需显式 `reconcile --repair` |
| 不删除任何 AW 数据 | 全代码无 `DELETE` 调用 | — |

对账细节：窗口查询会裁剪跨界事件，因此只对“完全落在窗口内”的事件做内容比对，边界事件
退回单条 `GET /events/<id>`；窗口内的 ID 集合始终精确比对；bucket 计数与本地行数不一致时，
若总量 ≤ 20000 会全量拉取以定位外来行，否则只报告计数漂移并阻塞。

写入权限按调用方分成三档（`Projector.reconcile` 的 `repair` / `recover_missing` 参数）：

| 模式 | 触发方 | 允许写入 AW 的内容 | 篡改行／外来行 |
| --- | --- | --- | --- |
| report | 一次性 `reconcile`（默认 `--no-repair`） | 不写，只报告 | 阻塞并报告 |
| safe | `serve` 的定时对账 | 仅重发单条 `GET /events/<id>` 证明缺失的行 | 阻塞，内容原样保留 |
| repair | 人工 `reconcile --repair` | 重发缺失行，并**覆盖**漂移行 | 覆盖漂移行；外来行仍阻塞 |

即：**自动路径永远不会覆盖已存在的内容**；`--repair` 是唯一允许改写漂移行的入口，属于
破坏性操作，只应在读过 `reconcile --no-repair` 的差异输出后人工执行。缺失与篡改同时出现时，
safe 模式整批不重发（`ambiguous`），避免把“部分缺失”当成可安全重建。

## 4. 部署（NAS / Arcane）

> 本次实现**没有**读取或使用 Arcane 密钥，也**没有**操作 NAS。域名、宿主路径、宿主端口
> 全部留空，由研发负责人按 NAS 现有项目约定赋值。

### 4.1 准备镜像

1. 受控构建原版 AW（不修改上游）：

   ```bash
   ./deploy/build-aw-image.sh
   # 或复用已有镜像，然后把 AW_SERVER_IMAGE 指过去
   ```

2. 构建接收端（仅标准库，无需 pip）：

   ```bash
   docker build -t aw-cloud-sync:local .
   ```

### 4.2 准备文件

| 作用 | 仓库内模板 | 放置位置（宿主，**不入库**） |
| --- | --- | --- |
| 接收端配置（含设备令牌摘要） | `deploy/receiver.example.json` | `${AWCS_CONFIG_FILE}` |
| TLS 证书链 | — | `${AWCS_TLS_CERT_FILE}` |
| TLS 私钥 | — | `${AWCS_TLS_KEY_FILE}` |
| 环境变量 | `deploy/production.env.example` | `deploy/production.env`（已 gitignore） |

设备令牌只以 SHA-256 摘要出现在配置里，生成方式：

```bash
printf '%s' "$TOKEN" | docker compose run --rm --no-deps -T receiver digest-token
# 或本机： PYTHONPATH=src python3 -m aw_cloud_sync.service digest-token
```

### 4.3 启动

```bash
docker compose --env-file deploy/production.env up -d
docker compose --env-file deploy/production.env ps
curl --cacert <你的证书> https://<你定的域名或IP>:<你定的端口>/healthz
```

`/healthz` 同时返回接入状态与投影计数（`receiver`、`projection.events.*`、`projection.aw`），
不包含任何活动内容。

### 4.4 端口与网络

- **AW 不发布任何宿主端口**，只挂在 `internal`（`internal: true`，无网关）网络上。
- 接收端同时挂 `internal`（访问 AW）与 `edge`（仅用于发布 ingress）。
- 宿主端口通过 `${AWCS_PUBLISH_PORT}` 指定，按现有项目端口分配顺序递增。
- `init-perms` 一次性把两个宿主目录的属主改为 AW `10001` / 接收端 `10002`；若 NAS 共享
  不允许容器改属主，请先在宿主侧 `chown` 后删除该服务。

## 5. TLS 与安全说明

- 接收端用 Python `ssl` 直接终止 TLS（`TLSv1_2` 起），不依赖反向代理；也可放在现有反代
  之后，但**不要**让明文监听暴露到非回环地址。
- 配置校验会在 `listen` 为非回环且未提供证书时**拒绝启动**，除非显式
  `allow_plaintext: true`（仅用于同机调试）。
- 需要双向认证时设 `tls.client_ca`，此时客户端证书是第二道门；设备身份仍以
  `X-AW-Device` + `Authorization: Bearer` 为准，服务端用摘要常量时间比对。
- 日志不记录请求路径、请求头或活动内容；`/healthz` 只暴露计数与错误类别。
- `receiver` 容器 `read_only: true` + `no-new-privileges`，唯一可写卷是数据目录。
- AW 若配置了 `[auth] api_key`，用 `AWCS_AW_TOKEN` 传入；默认内网无鉴权，靠网络隔离。

## 6. 运维

```bash
# 立刻推一轮（宿主上或容器内）
docker compose exec receiver python3 -m aw_cloud_sync.service sync
# 只对账不写 AW（有漂移时退出码 2）
docker compose exec receiver python3 -m aw_cloud_sync.service reconcile --no-repair
# 人工确认差异后显式修复：重发缺失行并覆盖漂移行（破坏性）
docker compose exec receiver python3 -m aw_cloud_sync.service reconcile --repair
# 计数与预留区间守卫
docker compose exec receiver python3 -m aw_cloud_sync.service status
```

退出码：`0` 正常，`2` 配置错误或存在阻塞/漂移，`3` AW 不可达（可重试），`1` 其他异常。
`serve` 在收到 `SIGTERM` 后停止接收新连接、等待 5 秒退出；`stop_grace_period: 20s`。

### 备份与恢复

- **必须一起备份** `ledger.sqlite` 与 `projection.sqlite`（同一 `AWCS_DATA_DIR`）。只恢复
  ledger 会丢失 ID 映射：重建时会生成新的确定性 ID，AW 中已存在的旧行将被当作外来数据
  阻塞（安全但需要人工处理）。
- **整库恢复已在隔离 NAS 复验通过（2026-11-20）**：保留 ledger/projection、移走隔离 AW 的
  `sqlite.db` 后，修复版定时安全对账从账本重建 2 个合成桶、4 条事件，沿用已预留 ID；账本文件
  SHA256 不变。恢复探针 15 项、恢复后容器重建与重复 ACK 探针 16 项均通过，容器自身退出码 0。
  自动重建必须同时证明账本元数据一致、该桶全部预留 ID 在 AW 全局均为空；外来 ID 占用、元数据
  漂移、全局扫描超过 20000 条或无法证明安全时阻断。默认只读对账不重建，serve 安全模式或显式
  repair 才推进恢复。仍需保留 AW 备份；本次合成验收不能代替生产规模的恢复演练。
  原 404 阻断的历史证据保留于 `docs/lead-nas-acceptance-20261120.md`，复验见
  `docs/lead-recovery-closeout-20261120.md`。
- 备份前无需停服；SQLite 处于 WAL 模式，`sqlite3 <db> ".backup <target>"` 可在线备份。

## 7. 测试证据（本次实跑）

环境：WSL Ubuntu-22.04，2026-11-20，`.venv/bin/python` 3.12.13，`PYTHONPATH=src .venv/bin/python -m unittest ...`。

| 命令 | 结果 |
| --- | --- |
| `PYTHONPATH=src .venv/bin/python -m unittest tests.test_ledger` | 20 tests, OK（0.5s） |
| `PYTHONPATH=src:tests .venv/bin/python -m unittest test_service` | 15 tests, OK（4.5s） |
| 全量 `PYTHONPATH=src:tests .venv/bin/python -m unittest discover -s tests` | 恢复修复后负责人整合复跑：283 tests，123.080s，OK，RC=0；原始输出见 `docs/lead-recovery-full-20261120.txt`。此前276项版本质量独立复验记录保留于 `docs/qa02-verify-20261120.txt` |

覆盖到的行为（全部对**本地假 AW**，不接触真实数据）：

- 预留 ID 写入 + 逐条读回校验；bucket 只创建一次且元数据取自源；
- AW 返回 200 但不落盘 → 不计 applied，恢复后重试成功；
- 崩溃后重放复用同一 `cloud_id`；revision 更新替换同一行；
- 设备/epoch 隔离；bucket 元数据冲突阻塞；外来行占位绝不覆盖；守卫拒绝写入；
- 503 重试保持 pending；对账三档口径均有用例：report 只报告并阻塞、safe 仅重发确认缺失的
  行、篡改/外来内容保留并阻塞、`--repair` 才覆盖漂移行；
- 批次身份不看数组顺序（QA-02）：同 `device/epoch/batch_id` 的事件或桶重排仍 `duplicate=true`
  且不重复写入/不新增变更流；任何字段变化仍 409；重复事件 ID（即使内容完全相同）与重复桶 ID
  仍严格拒绝；旧摘要按旧算法比对，字节一致重放时补写 `batch_identities` 索引行；升级旧库
  只新建索引表、不会重播变更流种子（已有 4 表 + 已清空 feed 的库有专门用例）；
- 变更流种子与游标、`prune_changes`；
- 两个投影进程并发跑同一数据目录仍收敛到同一 ID 集合（`pin_event` 单事务分配）；
- 写后崩溃重放：`attempted` 在 POST 之前提交，所以“AW 已写、本地未标记”的窗口不再存在；
- 真实 TLS 握手（openssl 自签、HTTP 客户端被拒、不受信证书被拒）、健康检查内容、
  `serve` 启停、CLI `sync/status/reconcile/digest-token` 与退出码；
- AW 不可达时接收端仍返回 `durably_received`（ACK 与投影解耦）。

**未验证（明确记录）**：本机 `docker` 不存在（`docker --version` → `command not found`，
无 `/var/run/docker.sock`），因此 `Dockerfile`、`compose.yaml`、`build-aw-image.sh` **未构建、
未运行**；真实 aw-server-rust 实例的联调未执行；NAS/Arcane 未接触。上述结论只来自源码核对
与本地假 AW 单测，不能替代真实部署验收。

## 8. 已知限制

- 投影吞吐约“每批 1 次写 + 1 次窗口读”，首次全量同步是 O(事件数)；对账按 30 天窗口串行。
- 同一 `AWCS_DATA_DIR` 只允许一个 projector（`projector.lock` 文件锁）；不要水平扩容接收端
  的写入路径。
- 云端 AW 必须是本服务的专用实例：任何其它 watcher 写入都会在对账时被判为外来数据并阻塞
  对应 bucket（这是有意为之）。
- `duration` 必须能经受 AW 的 f64 秒往返；不能精确往返的事件会被标记
  `unprojectable` 并在 `status` 的 `blocked` 计数中体现，不会静默丢精度。
- 若 `projection.sqlite` 从旧备份恢复（AW 已有更晚的行、本地 `attempted=0`），
  `_preflight` 会把这些行判为外来占用并阻塞 bucket。这是有意的 fail-closed：先用
  `reconcile --no-repair` 看清差异，再人工确认是否需要 `reconcile --repair` 重建投影。
  质量审计中的 QA-05/QA-06 正是这两条边界；两者已修复并有回归覆盖
  （`docs/qa-final-20261120.md`），但“自动路径不覆盖已存在内容”的判定语义保持不变。
- 同一数据目录的 `serve`、一次性 `sync/reconcile/status` 使用同一 `ProcessLock`，
  与在线 worker 互斥；占用时拒绝并发进入。原子 ID 分配与幂等写另有并发单测覆盖。
- 批次摘要索引（QA-02）是可回退的：`batches.digest` 始终保存旧口径的摘要，顺序无关摘要
  只写入新增的 `batch_identities` 表（可丢弃、可重建，回退到旧版本时旧代码根本不会读它）。
  升级前已 ACK 的批次首次字节一致重放时补写索引行；未补写前其“仅重排”的重试仍按旧口径
  409，属于单向摘要无法反推顺序的固有限制，不会误接受内容变化。
