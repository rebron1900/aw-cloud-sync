# aw-cloud-sync

自己搭一个 ActivityWatch 云端：多台设备（Windows / Linux / 手机）把活动数据单向汇总到一台服务器，
服务器用原版 aw-webui 展示、支持 AWQL 查询，并且**随时可以从账本整库重建**。

- 设备端是 ActivityWatch 的原生模块（[aw-cloud-sync-module](https://github.com/rebron1900/aw-cloud-sync-module)）或手机上的 ControlFree；
- 服务端就是本仓库，一个进程同时负责接收（8443）、账本、投影和网页/API（5602）。

```
  PC 模块 ─┐
           ├─ POST /v1/batches ──► 8443 入口 ──► ledger.sqlite（唯一真源，先落盘再 ACK）
  手机 App ─┘                                    │
                                                 ▼
                                        projection.duckdb（可整库重建）
                                                 │
                                                 ▼
                                        5602  aw-webui + 只读 HTTP API
                                              （时间线 / 活动 / 分类 / AWQL）
```

## 特点

| | |
|---|---|
| **先落盘再确认** | 批次写进 SQLite 并提交后才 ACK；网络重试、重复批次不会写两次 |
| **账本是唯一真源** | DuckDB 只是投影，删掉可以从账本重建；重建后会逐桶校验行数 |
| **原版界面** | 直接托管 ActivityWatch 的 aw-webui（含 AWQL）；也可以不构建，用仓库自带的轻量界面 |
| **单管理员 + 只读令牌** | 网页登录（30 天会话），机器访问用只读 reader token，写接口需要管理员会话 + CSRF |
| **按桶/时间窗重置** | 删除带 tombstone，旧批次重放不会把数据复活 |
| **设备自动登记** | 打开 `auto_enroll` 后，新手机第一次上报即登记 token 摘要 |

## 快速开始（本机 Python，3 步）

需要 Python 3.12+。

```bash
git clone https://github.com/rebron1900/aw-cloud-sync && cd aw-cloud-sync
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

1. **生成管理员密码哈希**（输入两次密码，输出一行 `scrypt$…`）：

   ```bash
   python -m aw_cloud_sync.http_api hash-password
   ```

2. **写配置**：复制 `config.example.json` 为 `config.json`，把上一步的输出填进
   `api.admin_password_hash`，把 `data_dir`/`api.store`/`api.ledger` 指到一个空目录。

3. **启动**：

   ```bash
   python -m aw_cloud_sync.cli serve-r5 --config config.json
   ```

   打开 <http://127.0.0.1:5602/>，用 `admin` + 你刚设的密码登录；接一个客户端后就能看到数据。

## 快速开始（Docker）

`compose.yaml` 只起一个容器：同一个 `serve-r5` 进程负责入口、账本、DuckDB 投影和网页/API。
不需要额外的 ActivityWatch 服务端——前端就是原版 aw-webui，查询走 AWQL（只读适配 DuckDB）。
部署相关的值全部来自 env 文件，仓库里不写死域名、端口或路径：

```bash
cp deploy/production.env.example deploy/production.env   # 按注释填写，AWCS_IMAGE 指向 CI 镜像
docker compose --env-file deploy/production.env pull
docker compose --env-file deploy/production.env up -d
```

TLS、反向代理、数据目录、镜像 tag 都见 `deploy/README.md`。只想先跑起来时，可以不用 TLS
（`allow_plaintext: true`，仅限本机/内网），并把 `AWCS_PUBLISH_ADDR` 设成 `127.0.0.1`。

## 配置

完整字段见 `config.example.json`，常用项：

| 键 | 说明 |
|---|---|
| `listen` | 接收入口，默认 `127.0.0.1:8443`；对手机开放时改成 `0.0.0.0:8443`（建议配 TLS） |
| `allow_plaintext` | 允许非 TLS 的连接（本机/内网先用它起步） |
| `data_dir` | 数据目录；账本与投影默认放在这里 |
| `devices` | 固定设备表 `{设备ID: token 的 sha256}`，适合少量设备；批量/吊销用 `device` 命令 |
| `devices_path` | 运行时签发的 key 存放位置（默认 `<data_dir>/devices.json`，0600） |
| `api.listen` | 网页/API 端口，默认 `127.0.0.1:5602` |
| `api.admin_password_hash` | 管理员密码哈希，用上面的 `hash-password` 生成 |
| `api.store` / `api.ledger` | 投影 DuckDB / 账本 SQLite 的路径 |
| `api.webui_dist` | 原版 aw-webui 的 `dist`；镜像里已内置（`/app/webui-dist`），不填则用内置的 |
| `api.readers` | 只读令牌：`{"webui": {"token_sha256": "…"}}` |
| `api.session_ttl` | 网页登录有效期（秒），默认 30 天 |

`readers` 里的 token 只用于读接口（`/api/0/*`、`/api/1/*`）。生成只读令牌时，把明文交给使用者，
配置里只存它的 sha256：

```bash
printf '%s' "$TOKEN" | python -m aw_cloud_sync.cli digest-token
```

## API key

上传用的是一个独立的 token，不是设备 ID：

```bash
python -m aw_cloud_sync.cli key add laptop               # 自由 key：任何设备 ID 都能用
python -m aw_cloud_sync.cli key add laptop --device my-pc # 绑定 key：只接受这个设备 ID
python -m aw_cloud_sync.cli key list                     # label / source / 绑定 / 签发时间
python -m aw_cloud_sync.cli key revoke laptop            # 立即失效
```

- 服务端只存 token 的 SHA-256，token 只在签发时打印一次；
- 设备 ID 不再是凭证，只用来决定事件落在哪个命名空间（桶名和账本里的 device 列）；
- `source=config` 的 key 来自配置文件的 `devices` 表（设备→摘要，天然绑定），命令不能改；
- `source=issued` 的 key 写在 `devices_path`，重启后仍有效；
- `auto_enroll` 已废弃：它接受任何 32 位以上的 token 并绑定到它声称的设备 ID，公网监听不要打开。

## 接入设备

| 设备 | 怎么接 |
|---|---|
| Windows / Linux | 安装 [aw-cloud-sync-module](https://github.com/rebron1900/aw-cloud-sync-module)，在 `config.json` 里填 `server`、`device` 和 token 文件 |
| Android | ControlFree 的“云同步”：填 `http://<服务器>:<端口>`，token 留空（`auto_enroll` 打开时自动登记） |
| 其它 | `POST /v1/batches`，鉴权头 `Authorization: Bearer <device token>`、`X-AW-Device: <设备ID>`，协议见 `docs/protocol.md` |

接入后：

```bash
curl -s http://127.0.0.1:8443/healthz            # 入口与投影是否追平
curl -s -H "Authorization: Bearer $READER" \
     http://127.0.0.1:5602/api/1/meta             # 每个桶的行数
```

## 数据、备份与重建

```
data_dir/
├── ledger.sqlite      # 每条事件的最新状态 + 变更流 + reset 墓碑（唯一真源）
├── projection.duckdb  # 读接口用；可随时重建
└── devices.json       # auto_enroll 登记的设备（开启时）
```

- **热备份**：`python -m aw_cloud_sync.cli backup --config config.json`
  （通过 SQLite backup API 复制，运行中也能安全备份；不要直接 `cp` 主文件）。
- **重建投影**：停服务，删掉 `projection.duckdb*`，再启动；服务会发现账本非空、投影为空并整库重建，
  完成后逐桶校验。
- **按桶重置**：管理员登录后 `POST /api/0/reset`（带 CSRF），可按桶和时间窗删除；删除会写墓碑，
  被重放的旧批次不会复活。

## 运维

| 命令 | 用途 |
|---|---|
| `python -m aw_cloud_sync.cli serve-r5 --config config.json` | 一个进程跑入口 + 账本 + 投影 + API |
| `python -m aw_cloud_sync.cli backup --config …` | 一致性备份 |
| `python -m aw_cloud_sync.cli checkpoint --config …` | 把 WAL 并回主文件 |
| `python -m aw_cloud_sync.cli status --config …` | 打印账本计数（投影计数看 `/healthz`） |

健康检查：`GET /healthz` 返回 `receiver` 状态、账本/投影行数、待写入数量、最近错误；
`projection.applied_events` 是写入行数（重放会多计），一致性以账本与 `/api/1/meta` 的逐桶合计为准。

## 目录

```
src/aw_cloud_sync/
├── receiver.py      # /v1/batches、设备鉴权、批次幂等
├── ledger.py        # 账本 schema、变更流、reset 墓碑
├── service.py       # 配置、进程编排（serve-r5）、备份命令
├── duckstore.py     # DuckDB 投影与重建
├── locking.py       # 数据目录单实例锁
├── http_api.py      # 只读 AW 形状 API、登录、静态界面、AWQL
├── awql.py          # AWQL → DuckDB 只读适配
├── auth.py          # 管理员密码 / 会话 / CSRF
└── cli.py           # 命令行入口（serve-r5 / backup / checkpoint）
deploy/              # Docker 构建、健康检查、env 模板
tests/               # 服务端测试（pytest）
```

## 测试

```bash
pip install -e ".[dev]"
pytest -q
```

## 兼容性

- 批次协议：`v1`（`docs/protocol.md`），与 [aw-cloud-sync-module](https://github.com/rebron1900/aw-cloud-sync-module) 的 `sender` 对应；
- 读接口：ActivityWatch 的 `/api/0/*` 形状；`POST /api/0/query/` 用 AWQL（需要 `aw-core`）。

## 许可

AGPL-3.0-or-later，见 `LICENSE`。
