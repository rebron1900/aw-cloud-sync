# 部署

一个容器就够了：`serve-r5` 在同一个进程里做四件事——接收批次、写账本、把账本投影到 DuckDB、
提供 aw-webui 与只读 API。**不需要**另外跑一个 ActivityWatch 服务端。

```
设备 ──POST /v1/batches──▶ :8443 入口 ──▶ ledger.sqlite ──▶ projection.duckdb ──▶ :5602 网页/API
```

## 快速开始

```bash
cp deploy/production.env.example deploy/production.env   # 填 AWCS_IMAGE / AWCS_DATA_DIR / AWCS_CONFIG_FILE
cp deploy/receiver.example.json /srv/awcs/config.json    # 换掉两个 REPLACE_ 值
printf '%s' 'your-admin-password' | python -m aw_cloud_sync.http_api hash-password   # 填 admin_password_hash
docker compose --env-file deploy/production.env pull
docker compose --env-file deploy/production.env up -d
```

打开 `http://127.0.0.1:5602/` 用 `admin` 登录；设备往 `http://<这台机器>:8443` 发批次。

## 端口

| 端口 | 用途 | 建议 |
|---|---|---|
| 8443 | 设备上传（`/v1/batches`）、`/healthz` | 暴露给设备；公网必须走 TLS |
| 5602 | aw-webui、只读 API、登录 | 只给管理员；默认只发布到 127.0.0.1 |

默认 compose 把两个端口都发布到 `127.0.0.1`，容器内监听 `0.0.0.0`、`allow_plaintext: true`：

- 本机用：直接开 `http://127.0.0.1:5602/`；
- 给手机/其它电脑用：要么把 `AWCS_PUBLISH_ADDR` 改成 `0.0.0.0`（仅限可信内网），
  要么在前面放一个反向代理（Caddy/Nginx/Traefik）做 TLS，再把 8443 转给容器。

想在本进程里直接做 TLS，去掉 compose 里的 `AWCS_ALLOW_PLAINTEXT`，把证书挂进容器并设置
`AWCS_TLS_CERT` / `AWCS_TLS_KEY`（配置里的 `tls` 段同名字段也生效）。

## 配置

`AWCS_CONFIG` 指向的 JSON 见 `deploy/receiver.example.json`。环境变量会覆盖文件里的同名项：

| 变量 | 对应配置 |
|---|---|
| `AWCS_LISTEN` | `listen` |
| `AWCS_DATA_DIR` | `data_dir` |
| `AWCS_API_LISTEN` | `api.listen` |
| `AWCS_API_STORE` / `AWCS_API_LEDGER` | `api.store` / `api.ledger` |
| `AWCS_DEVICES`（JSON 对象） / `AWCS_AUTO_ENROLL` | `devices` / `auto_enroll` |
| `AWCS_TLS_CERT` / `AWCS_TLS_KEY` / `AWCS_TLS_CLIENT_CA` | `tls.*` |
| `AWCS_BATCH` / `AWCS_SYNC_INTERVAL` | 每批事件数 / 投影节流秒数 |
| `AWCS_ALLOW_PLAINTEXT` | `allow_plaintext` |

`api.admin_password_hash` 只能用 `python -m aw_cloud_sync.http_api hash-password` 生成（读 stdin）。

## 首次接入设备

- 打开 `auto_enroll: true`：设备第一次上报时自动登记 token 的 sha256（写入 `<data_dir>/devices.json`，
  0600），适合先跑起来再收紧；
- 或者手工登记：`printf '%s' "$TOKEN" | python -m aw_cloud_sync.cli digest-token`，把结果写进 `devices`。

## 数据与备份

| 文件 | 说明 |
|---|---|
| `ledger.sqlite` | 唯一真源：事件最新状态、批次幂等记录、reset 墓碑 |
| `projection.duckdb` | 读接口用的投影；删掉可从账本重建 |
| `devices.json` | 自动登记的设备（开启 auto_enroll 时） |

热备份用 `python -m aw_cloud_sync.cli backup --config …`（走 SQLite backup API），不要直接 `cp` 主文件。
重建：停容器 → 删 `projection.duckdb*` → 启动，服务会整库重建并逐桶校验。

## 升级与回滚

```bash
docker compose --env-file deploy/production.env pull   # 拉到新的 AWCS_IMAGE
docker compose --env-file deploy/production.env up -d
```

回滚就是换回上一个镜像 tag（`AWCS_IMAGE=ghcr.io/rebron1900/aw-cloud-sync:sha-<commit>`，或直接写 digest）；账本格式向后兼容，投影会按需重建。

## 排错

| 现象 | 检查 |
|---|---|
| 设备 401 | `devices`/`auto_enroll`、设备 ID 与 token 是否配对 |
| 设备 400 | 批次结构（见 `docs/protocol.md`），常见是 metadata 被改或 revision 倒退 |
| 网页空白 | `api.webui_dist` 是否指向 aw-webui 的 `dist`；或设置 `api.webui_v1` 用自带界面 |
| `/healthz` 里 `backlog_rows` 一直涨 | 看容器日志里投影报错；必要时停容器后重建投影 |
| 登录要求重新输入 | 检查 `api.sessions_path` 所在目录是否可写（`read_only: true` 时用数据卷里的路径） |
