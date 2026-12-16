# Install BaiZe

BaiZe (`Aqr325/BaiZe`) is self-hosted: one Go binary with the UI embedded, plus PostgreSQL.
An LLM key is needed for exploration, but the console starts without one and you can add it
later in **System → LLM**. Only test targets you own or are explicitly authorized to test —
see the compliance note at the end of this file and in the [README](README.md).

## ⚡ One-line install (Linux amd64, fastest)

On a clean Linux host (amd64) one command installs and starts everything — binary, built-in
skills, PostgreSQL and a systemd unit:

```bash
curl -fsSL https://raw.githubusercontent.com/Aqr325/BaiZe/main/install-online.sh | sudo bash
```

It downloads the latest Release **zip and verifies SHA256**, extracts `artex`, fetches the
built-in **skills** from the source tarball (the release zip does not ship them), starts
`postgres:16-alpine` via Docker (or reuses `ARTEX_PG_DSN` if you set it), writes a `0600
config.json`, installs and starts a systemd service, then polls `/api/health`. Review first
with `curl -fsSL <url> -o install-online.sh && less install-online.sh`, or rehearse with
`bash install-online.sh --dry-run` (makes no system changes).

Non-interactive by design (`curl | bash` owns stdin). All options are env vars:
`BAIZE_VERSION` (default `latest`), `BAIZE_DIR` (`/opt/baize`), `BAIZE_ADDR`
(`127.0.0.1:8787`), `BAIZE_PG` (`auto|docker|external`), `ARTEX_PG_DSN`,
`BAIZE_PG_PORT` (`5432`), `BAIZE_SKIP_SYSTEMD=1` (use nohup instead).
arm64 has no prebuilt release — use the source build below.

| Path | Needs | Use it when |
| --- | --- | --- |
| **One-line `install-online.sh`** | Docker (for PostgreSQL) *or* an existing PG via `ARTEX_PG_DSN` | You want a single command on Linux amd64 |
| One-click script | Docker with Compose v2 + buildx, or Go 1.26+ and Node 22 | You want the script to pick Docker or a local build |
| Release package | `unzip`, `sha256sum`/`shasum` | You want a prebuilt binary with no toolchain |
| Docker Compose manual | Docker Engine 24+, Compose v2, buildx | You want to see and control every step |
| Source build | Go 1.26+, Node 22, an existing PostgreSQL | You are developing or want to build from this checkout |

> **Naming note (fork legacy).** The Go entry point is `./cmd/baize` and locally built binaries
> are named `baize` / `baize.exe`. Release packages and the in-app updater still use the
> historical `artex-` prefix (`artex-<version>-<os>-<arch>.zip`), and the binary inside the
> package is `artex` / `artex.exe`. This is intentional: the release CI and the updater share
> the same asset name. `start.sh` / `start.bat` accept **both** names, so a fresh unpack runs
> without renaming.

## Requirements

- PostgreSQL 16: started by the Compose stack, or an existing database for a binary/source build.
- An Anthropic / OpenAI-compatible API key for exploration (`.env`, environment, or set in the UI).
- Ports 8787 (console) and 8788 (recording proxy) free on the host.
- Docker path: Docker Engine with the Compose v2 and buildx plugins. Docker Desktop includes both.
  A checkout build stops at `failed to parse platform` when buildx is missing.
- Rootless Podman works as the container engine when its API socket is a Unix socket. `install.sh`
  and `update.sh` resolve a rootless Podman socket via `podman info`, validate it and write it to
  `.env`. Task networking, cgroup limits and port publishing under rootless Podman are not
  verified yet, so the scripts warn rather than claiming full support.

## Option 1: one-click script, recommended

```bash
git clone https://github.com/Aqr325/BaiZe.git && cd BaiZe
./install.sh
```

Choose **1) all-Docker** (creates `.env`, builds the stack, prints the URL) or **2) local build**
(prompts for PostgreSQL, writes a `0600 config.json`, builds the embedded frontend and compiles
`./baize` from `./cmd/baize`).

Open <http://localhost:8787>. The first visit to `/setup` asks for the one-time setup token
printed at startup:

```bash
journalctl -u baize.service | grep -i "setup token"     # systemd install
docker compose logs artex | grep -i "setup token"       # Docker install
```

Username is **`ARTEX`**; choose a strong password (12+ characters).

**Windows**: double-click `install.bat` (requests UAC). It calls `install.ps1`, which finds the
newest `baize*.exe` / `artex*.exe` under `.`, `dist\windows\`, `dist\amd64\`, `dist\`,
rejects binaries under 10 MB, warns under 30 MB (usually built without the embedded UI), reuses
an existing `config.json` without overwriting it, tightens its ACL, starts the server via
`start.bat` and polls `/api/health` for up to 30 seconds. Switches: `-Autostart`, `-SkipDb`,
`-Binary "C:\path\to\baize.exe"`.

## Option 2: Release package

Download the package and its checksum list from
[Releases](https://github.com/Aqr325/BaiZe/releases). Packages exist for linux/darwin amd64+arm64
and windows-amd64. Verify before unpacking:

```bash
VER=0.3.60   # use the actual released version
curl -fsSLO "https://github.com/Aqr325/BaiZe/releases/download/v${VER}/artex-${VER}-linux-amd64.zip"
curl -fsSLO "https://github.com/Aqr325/BaiZe/releases/download/v${VER}/SHA256SUMS"
sha256sum -c SHA256SUMS 2>&1 | grep "artex-${VER}-linux-amd64.zip"   # → OK
unzip "artex-${VER}-linux-amd64.zip" && cd "artex-${VER}-linux-amd64"
cp config.example.json config.json  # set the database connection
./start.sh                          # guardian loop; or run ./baize directly
```

The package contains the binary, `start.sh` / `start.bat`, `skills/`, `config.example.json` and
README. Prefer the guardian script in production: the in-app updater exits with code `75` and
expects the script to relaunch the process. A bare binary is not restarted automatically.

## Option 3: Docker Compose manual

```bash
git clone https://github.com/Aqr325/BaiZe.git && cd BaiZe
cp .env.example .env
# set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN (openssl rand -hex 32);
# Compose refuses to start while ARTEX_RUNNER_TOKEN is empty. Optionally set an LLM key.
docker compose up -d --build
docker compose logs artex | grep -i "setup token"
```

Check the stack:

```bash
docker compose ps
curl -sS http://127.0.0.1:8787/api/health        # {"ok":true}
```

`/api/health` answers without a session. Note `/healthz` does **not** exist — the SPA fallback
returns 200 for it, so probing that path reports a healthy backend even when it is down.

### Docker Desktop on Windows and macOS

Docker Desktop host bind mounts defeat the agent isolation self-test and the `artex` container
can restart in a loop with `self-test failed`. Layer the named-volume file and use the same
`-f` pair for later commands:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build
```

Docker Engine inside WSL2 with the checkout under `/mnt/c` has the same problem: use the overlay
or move the checkout into the WSL2 native filesystem.

### Access from another machine

The console binds `127.0.0.1` by default. Use a tunnel, or expose it deliberately:

```bash
ssh -L 8787:127.0.0.1:8787 user@server        # then open localhost:8787 locally
# or in .env:
ARTEX_BIND_ADDR=0.0.0.0
```

Only expose it behind a firewall or TLS reverse proxy. The setup token protects first-run
claim, not the console afterwards.

## Option 4: source build

```bash
git clone https://github.com/Aqr325/BaiZe.git baize && cd baize
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o baize ./cmd/baize
```

`-tags embedui` embeds the UI; without it the binary opens blank. This checkout ships a Go
toolchain at `.toolchain/go/bin` on Windows if `go` is not on PATH.

## Other installation paths

- Full platform walkthrough and verification checklist:
  [`docs/白泽安装教程.md`](docs/白泽安装教程.md).
- Linux server with systemd:
  [`docs/白泽Linux命令行安装启动教程.md`](docs/白泽Linux命令行安装启动教程.md).
- Prebuilt GHCR images: the release workflow publishes the Docker Hub image referenced by
  `ARTEX_DOCKER_IMAGE` for each tag. Check the [Releases](https://github.com/Aqr325/BaiZe/releases)
  page for the current image tag; the checkout build above always works.

## Update and back up

Two paths, depending on how you installed:

- **Release / one-click binary install** — use the **in-app updater** (System → Version & Update →
  Check / Apply). It downloads `artex-<ver>-<os>-<arch>.zip`, verifies it against `SHA256SUMS`,
  smoke-tests with `-h`, stages `<exe>.new`, exits with code `75` and lets `start.sh` / `start.bat`
  swap it in on the next launch. Three failed starts after the swap trigger an automatic rollback
  to `<exe>.old`; a manual rollback is also available when a backup exists. Development versions
  (`dev`, git-describe suffixes) disable the one-click path on purpose.
- **Source checkout** — run `./update.sh`: it first `git pull --ff-only`, then either rebuilds the
  Docker images or rebuilds the frontend and `./baize` binary. `git pull` + `docker compose up -d
  --build` is equivalent. A failed fast-forward aborts the update rather than silently rebuilding
  a stale tree.

No manual database migration is needed — schemas are applied idempotently at startup. Back up
PostgreSQL, `./data`, `./keys` and `./skills`. A dump without `keys/secret.key` cannot restore
encrypted secrets. See the backup/restore section in [`docs/OPS.md`](docs/OPS.md).

## Troubleshooting

### `http://localhost:8787` does not answer

1. `docker compose ps` must show `postgres` and `artex` running, not restarting.
2. `curl -sS http://127.0.0.1:8787/api/health` must return `{"ok":true}`. Do not use `/healthz`.
3. Read the startup log: `docker compose logs --tail=120 artex`. Do not share the setup token.
4. If the browser is not on the Docker host, see [Access from another machine](#access-from-another-machine).

### The `artex` container restarts in a loop

Look for `self-test failed` or `crash` in the logs. On Docker Desktop, or Docker Engine inside
WSL2 on `/mnt/c`, use the [Desktop overlay](#docker-desktop-on-windows-and-macos). On native Linux,
check that `./data`, `./keys` and `./skills` are on a filesystem enforcing POSIX ownership.

### SELinux denies access to `./data`, `./keys` or `./skills`

Layer the opt-in overlay, which applies private `:Z` labels:

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Do not add `:z` to the base file: a shared label lets other containers read the encryption keys.

### `docker buildx version` fails

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS with Colima: `brew install docker-buildx`

### `fork/exec /usr/bin/bash: no such file or directory`

The agent Bash tool starts `bash` before running your command. Check `ls -l /usr/bin/bash /bin/bash`,
install bash if missing, or symlink `/bin/bash` to `/usr/bin/bash` as root. Restart BaiZe after.

### The top right says `dev`

`dev` means the build carried no version stamp. `install.sh` / `update.sh` stamp
`ARTEX_VERSION` from `git describe` and `ARTEX_REVISION` from `git rev-parse HEAD`; a manual
`docker compose build` without them reports `dev`. A dev version cannot use the in-app updater —
rebuild through `update.sh` or install a Release package.

### Port 8787 or 8788 is already allocated

`ss -ltnp | grep 8787`, then stop that process or change the host side of the mapping in
`docker-compose.yml`. The container side stays 8787.

### I lost the setup token

Read it from the current container log (`docker compose logs artex | grep -i "setup token"`) or
service log (`journalctl -u baize.service | grep -i "setup token"`). If first-run setup is already
complete, use the console password instead. Restarting does not reset an existing password.

## Compliance

BaiZe is for personal learning, code research and validation in local isolated environments.
Do not run it against live systems or websites. You are responsible for complying with applicable
law (in mainland China, including the Cybersecurity Law, Data Security Law and PIPL). BaiZe is
AGPL-3.0: if you modify it and serve users over a network, you must make the corresponding source
available to them.

## Getting help

Open an issue with your OS, Docker setup, install method, `docker compose ps`, the exact error
and the last 120 log lines. Remove setup tokens, passwords, API keys and target data first.
