# 批次协议 v1

设备 → 服务端只有一个写入口：`POST /v1/batches`。所有设备（PC 模块、手机 App、脚本）都用它，
服务端不关心对方是谁，只认两个头：

```
POST /v1/batches
Authorization: Bearer <device token>
X-AW-Device: <device id>
Content-Type: application/json
```

- 两个头都必须恰好出现一次；设备必须在 `devices` 里（或 `auto_enroll` 打开时首次自动登记）。
- 请求体必须是一个 JSON 对象，且只有下面这些键：

```json
{
  "protocol": 1,
  "epoch": "0f0c0f2e-6d3a-4b7e-9d4b-2f0b9a1c5e77",
  "batch_id": "b-2026-11-29T08-15-03Z-0007",
  "priority": 0,
  "buckets": [
    {
      "id": "aw-watcher-window_host",
      "metadata": {"type": "currentwindow",
                   "client": "aw-watcher-window",
                   "hostname": "host"},
      "events": [
        {"id": 1, "revision": 1,
         "event": {"timestamp": "2026-11-29T08:14:02Z", "duration": 12.5,
                   "data": {"app": "Code", "title": "main.py"}}}
      ]
    }
  ]
}
```

`priority` 可省略（默认 `0` 实时；`1` 表示历史导入，投影会让实时流量先走）。

## 语义

| 字段 | 规则 |
|---|---|
| `protocol` | 必须是 `1` |
| `epoch` | 这台设备数据存储的标识（ActivityWatch 的 `device_id`）；同一 epoch 内 `batch_id` 不能复用 |
| `batch_id` | 幂等键：同一 `(device, epoch, batch_id)` 重发只会被确认，不会再写一次（即使数组顺序不同） |
| `buckets` | 1–100 个，桶 id 不能重复；`metadata` 固定三个字段，且**同一 epoch 内不可修改**（改了请换 epoch） |
| `events` | 每个桶内事件 id 不能重复；`revision` 只能递增，服务端拒绝更小的 revision |
| 事件 id | 整数，0…2^53-1 |
| 事件体 | `timestamp`（RFC3339，UTC 或带偏移）、`duration`（秒，非负数字）、`data`（对象） |

`revision` 的用途：同一个事件（例如正在进行的窗口会话）变长时，用更大的 `revision` 重发同一 `id`，
服务端只保留最新的完整事件。**不要**用 revision 表达删除；删除走下面的 reset。

## 响应

```json
{"state": "durably_received", "aw_applied": false}
```

`200` 表示已经写进 SQLite 并提交（`ledger.sqlite`），**不是**“已经出现在投影里”。
投影落后是正常状态，`GET /healthz` 的 `backlog_rows` 会显示还有多少待写入。

失败：

| 状态 | 含义 |
|---|---|
| `400` | 批次结构不合法（键多了/少了、类型错、重复 id、revision 倒退） |
| `401` | 设备头缺失/重复，或 token 不匹配 |
| `413` | 批次太大 |
| `500` | 落盘失败，可以原样重试（`batch_id` 保证幂等） |

## 设置通道（可选）

`POST /v1/settings`，同样的两个头，body 是 ActivityWatch 的设置对象（白名单键：`classes`、
`category_sets`、`active_set_ids`、`startOfDay`、`startOfWeek`、`views`、`theme`、`durationDefault`、
`showYearly`、`useColorFallback`、`alerts`）。最新值覆盖旧值，没有 revision；服务端不接受白名单外的键。

## 读取（只读）

设备令牌不能读。读接口用管理员会话（网页）或只读 reader token：

```
GET /api/0/buckets/
GET /api/0/buckets/<id>/events?start=…&end=…&limit=-1
GET /api/1/meta
POST /api/0/query/        # AWQL，需要 aw-core
```

`limit=-1` 表示全部。返回的事件形状与 ActivityWatch 的 `/api/0` 一致。
