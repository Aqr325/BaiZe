# 白泽 BaiZe · Linux 命令行安装并启动 Web 界面

> 基线：**v0.3.60**（按实际 Release 调整）· 仓库 `Aqr325/BaiZe` · AGPL-3.0
> 目标：在**一台 Linux 服务器/虚机**上，用命令行从零装好 PostgreSQL + 白泽二进制，`systemd` 常驻，浏览器打开 **http://127.0.0.1:8787** 看到 Web 界面。
> ⚠️ **合规红线**：仅限你拥有或已获书面授权、且**不承载真实生产数据**的隔离环境。严禁对线上系统实际测试。

---

## ⚡ 不想逐步操作？一行命令全装（Linux amd64）

一台干净 Linux（amd64）上，一条命令完成本教程下面的全部步骤（下载校验 → skills → PostgreSQL → 配置 → systemd 常驻 → 健康检查）：

```bash
curl -fsSL https://raw.githubusercontent.com/Aqr325/BaiZe/main/install-online.sh | sudo bash
```

- 非交互；二进制、内置 skills、PostgreSQL（Docker 起或复用 `ARTEX_PG_DSN`）、`config.json`、`baize.service` 一步到位。
- 安装到 `/opt/baize`，监听 `127.0.0.1:8787`（可用 `BAIZE_DIR` / `BAIZE_ADDR` / `BAIZE_VERSION` 等环境变量覆盖，见脚本头部 `--help`）。
- 先看后跑：`curl -fsSL <上面的URL> -o install-online.sh && sudo bash install-online.sh --help`；空跑演练加 `--dry-run`。
- **arm64 无预编译包**，请按下面步骤走源码编译。

下面仍是**手动分步版**，适合要逐项控制（自定义 PG、密钥目录、隔离用户等）的场景。

---

## 0. 端口与产物约定

| 项 | 值 |
|---|---|
| 安装目录 | `/opt/artex`（可执行文件 `/opt/artex/baize`） |
| 系统用户 | `artex`（非 root、无登录 shell） |
| Web 界面 | `http://127.0.0.1:8787` |
| 流量记录代理 | `127.0.0.1:8788`（`-proxy` 关闭则不用） |
| 数据库 | PostgreSQL，库/用户 `artex` |
| 密钥目录 | `/opt/artex/keys`（`ARTEX_JWT_KEY_DIR`） |

> **本 fork 命名说明**：入口已重命名为 `cmd/baize`，`build.sh`/`install.sh`/`update.sh` 的产物都是 `baize`，`./install.sh` 可以正常跑（本地编译选 ② 时产出 `./baize`）。
> 但 **Release 程序包仍沿用 `artex-` 命名**：包为 `artex-<版本>-<os>-<arch>.zip`、包内二进制为 `artex`/`artex.exe`，页面一键更新找的也是这个资产名。`start.sh`/`start.bat` 同时接受 `baize` 与 `artex`，所以 Release 包解压后不改名也能用。
> ⚠️ 不要对脚本做通杀 `artex`→`baize` 的 `sed`：Docker 服务名、Release 资产名、`selfupdate` 包内提取目标都必须保留 `artex`。

---

## 1. 安装依赖

```bash
# Debian / Ubuntu
sudo apt update
sudo apt install -y git curl ca-certificates postgresql postgresql-contrib

# 源码编译还需要 Go + Node（用 Release 二进制可跳过这一步）
sudo apt install -y golang-go nodejs npm
# 若系统 Go 太旧，去 https://go.dev/dl 装 ≥1.27；Node 用 LTS（nvm 或发行版包）

# 检查版本
go version          # 期望 ≥ go1.27
node -v && npm -v
pg_lsclusters       # 看 PG 集群名，如 18/main（后面 <pg-unit> 用 postgresql@18-main）
```

> 用 Release 二进制的话，Go/Node 不需要装；但 PostgreSQL 必须装。

---

## 2. 准备目录与系统用户

```bash
sudo useradd --system --user-group --home-dir /opt/artex --shell /usr/sbin/nologin artex
sudo install -d -o root -g artex -m 0755 /opt/artex
sudo install -d -o artex -g artex -m 0770 /opt/artex/data
sudo install -d -o artex -g artex -m 0700 /opt/artex/keys
```

---

## 3. 建数据库

```bash
# 启动本地 PG 集群（Debian 常见 postgresql@18-main，按 pg_lsclusters 调整）
sudo systemctl start postgresql@18-main
sudo systemctl enable postgresql@18-main

# 创建角色与库（密码交互输入，记下来）
sudo -u postgres createuser --pwprompt artex
sudo -u postgres createdb --owner=artex artex
```

---

## 4. 配置 config.json（PG 连接 + 技能目录）

```bash
sudo tee /opt/artex/config.json >/dev/null <<'EOF'
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "artex",
    "password": "这里填第3步的密码",
    "dbname": "artex",
    "sslmode": "disable"
  },
  "skill_dir": "/opt/artex/skills"
}
EOF
sudo chown artex:artex /opt/artex/config.json
sudo chmod 0600 /opt/artex/config.json
```

> 也可以不用 config.json，改用环境变量 `ARTEX_PG_DSN=postgres://artex:PASS@127.0.0.1:5432/artex?sslmode=disable`（优先级高于 config.json）。
> 技能目录如不存在可 `sudo install -d -o artex -g artex /opt/artex/skills`（源码 checkout 有现成 `skills/`，拷进去即可）。

---

## 5. 部署二进制（二选一）

### 5.1 方式 A：源码编译（推荐，已实测）

```bash
cd /opt
sudo git clone https://github.com/Aqr325/BaiZe.git artex-src && cd artex-src
cd web && sudo npm ci && sudo npm run build:static && cd ..
sudo mkdir -p server/webui/dist && sudo cp -r web/out/. server/webui/dist
# 本 fork 用 ./cmd/baize（不要用 ./cmd/artex，那是空目录）
CGO_ENABLED=0 go build -tags embedui -trimpath -o baize ./cmd/baize
sudo install -o root -g artex -m 0755 baize /opt/artex/baize
# 技能目录拷过去
sudo cp -r skills /opt/artex/skills && sudo chown -R artex:artex /opt/artex/skills
```

### 5.2 方式 B：Release 程序包（已实测）

Release 提供的是 zip 程序包（不是裸二进制），资产名 `artex-<版本>-<os>-<arch>.zip`，并附 `SHA256SUMS`：

```bash
# 版本号按实际 Release 调整（这里用 0.3.60 示例，注意资产名不带 v、二进制名是 artex）
VER=0.3.60
cd /tmp
curl -fsSLO "https://github.com/Aqr325/BaiZe/releases/download/v${VER}/artex-${VER}-linux-amd64.zip"
curl -fsSLO "https://github.com/Aqr325/BaiZe/releases/download/v${VER}/SHA256SUMS"
sha256sum -c SHA256SUMS 2>&1 | grep "artex-${VER}-linux-amd64.zip"   # → OK 才继续
unzip "artex-${VER}-linux-amd64.zip" && cd "artex-${VER}-linux-amd64"
# 包内二进制叫 artex，安装为 /opt/artex/baize（也可沿用 artex，两种名字 start.sh 都认）
sudo install -o root -g artex -m 0755 artex /opt/artex/baize
sudo cp -r skills /opt/artex/skills && sudo chown -R artex:artex /opt/artex/skills
```

> ⚠️ 若以 systemd 直接拉起 `/opt/artex/baize`（如第 7 节的 unit），**页面一键更新仍能工作**：它按当前可执行文件名推导 `baize.new`/`baize.old`，但换装后由谁重起取决于你的 unit——systemd 的 `Restart=on-failure` 对退出码 `75` 也按失败处理并重启，链路可闭环。若想完全走守护脚本协议，把 unit 的 `ExecStart` 指向 `/opt/artex/start.sh`。

---

## 6. 配置 LLM（不配 agent 不干活）

两种方式任选：

### 方式 ①：systemd 环境变量（推荐，写入 unit 的 `[Service]` 段）

```ini
Environment=ARTEX_LLM_PROVIDER=openai
Environment=ARTEX_LLM_MODEL=sensenova-6.8-flash
Environment=ARTEX_LLM_BASE_URL=https://token.sensenova.cn/v1
Environment=OPENAI_API_KEY=sk-你的key
```

### 方式 ②：网页里配

启动后到「系统配置 → LLM」填通道。**建议配 ≥2 通道 + 轮询**更稳。

> ⚠️ 实测：`sensenova-6.8-flash` 推理模型带工具 schema 时单次调用可烧 10+ 分钟；生产建议换非推理模型或精简 worker 提示词。

---

## 7. systemd 常驻（unit 已按 baize 适配）

```bash
sudo tee /etc/systemd/system/baize.service >/dev/null <<'EOF'
[Unit]
Description=BaiZe autonomous pentest platform
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=artex
Group=artex
WorkingDirectory=/opt/artex
Environment=ARTEX_JWT_KEY_DIR=/opt/artex/keys
# 如果第6步用环境变量配 LLM，把 Environment=... 加到这一行下面
ExecStart=/opt/artex/baize -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
KillSignal=SIGTERM
KillMode=control-group
UMask=0002
StandardOutput=journal
StandardError=journal
SyslogIdentifier=baize

[Install]
WantedBy=multi-user.target
EOF

# 若本机跑 PG，加一条依赖（把 <pg-unit> 换成第3步实际集群，如 postgresql@18-main）
sudo systemctl edit baize.service
#   写入：
#   [Unit]
#   Requires=<pg-unit>
#   After=<pg-unit>

sudo systemctl daemon-reload
sudo systemctl enable --now baize.service
systemctl status baize.service --no-pager
```

> **注意**：服务以非 root 的 `artex` 用户跑，启动时会进入**降级隔离模式**（`[isolation] !!! AGENT ISOLATION IS DEGRADED` 横幅 + 网页顶部红条）。学习/隔离环境可接受；**承载真实目标或凭据的机器请改用 Docker 部署**（保持 root 提权隔离）。不要给该 unit 加 `-exec-uid/-exec-gid`（非 root 会报错）。

---

## 8. 验证（浏览器打开前）

```bash
# ① 端口与进程
ss -ltnp '( sport = :8787 or sport = :8788 )'
systemctl status baize.service --no-pager

# ② 健康检查（返回 2xx 即通过；无 Basic Auth 时可能 401 challenge，属正常）
curl -fsS http://127.0.0.1:8787/api/health && echo " → health OK"

# ③ 找一次性 setup token（首次初始化用）
journalctl -u baize.service -b --no-pager | grep -iE "setup|token" | tail -5
```

**然后**：浏览器打开 `http://127.0.0.1:8787/setup` → 输入日志里的 **setup token** → 用户名 `ARTEX` → 设置密码（**≥12 位**，用密码管理器存，别写明文文件）。

---

## 9. 开机自启验证（可选，但建议）

```bash
systemctl is-enabled baize.service      # 期望 enabled
systemctl is-active baize.service       # 期望 active
curl -fsS http://127.0.0.1:8787/api/health
# 认证是否已初始化
curl -s http://127.0.0.1:8787/api/auth/status
```

---

## 10. 常用运维

```bash
sudo systemctl restart baize.service          # 重启
journalctl -u baize.service -f                # 看实时日志
journalctl -b -u baize.service --no-pager     # 本次启动日志
sudo systemctl reset-failed baize.service && sudo systemctl start baize.service   # 从 start-limit 恢复
```

**备份**（升级前）：PG 的 `artex` 库 + `/opt/artex/config.json` + `/opt/artex/data` + `/opt/artex/keys`（`jwt.key`/`secret.key`）。丢失 `secret.key` 将无法解密已存密钥。

---

## 11. 合规提醒

- 保持 `-addr 127.0.0.1`（仅本机）；远程访问需另行加 Nginx/Caddy TLS 反代或隧道，**勿直接暴露公网**。
- 该 unit 处于降级隔离模式：agent 以 `artex` 用户运行，可读 `config.json`/`keys/`/`data/`。**不要在存有真实目标/凭据的机器上这样跑**。
- AGPL-3.0：修改后对外提供服务需开源修改。
