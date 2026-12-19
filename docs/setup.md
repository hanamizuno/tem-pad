# セットアップ (Mac Studio)

前提: macOS、[uv](https://docs.astral.sh/uv/)、Docker Desktop (または Docker Sandboxes を含む Docker 環境)、Homebrew。

## 1. tem-pad のインストール

```bash
git clone https://github.com/hanamizuno/tem-pad.git ~/develop/tem-pad
cd ~/develop/tem-pad
uv tool install .                # ~/.local/bin/tem-pad
tem-pad --help
```

開発しながら使う場合は、`uv sync` してから `uv run tem-pad ...` で実行してもよい。

## 2. 設定ファイル

```bash
mkdir -p ~/.config/tem-pad
cp docs/config.example.toml ~/.config/tem-pad/config.toml
chmod 700 ~/.config/tem-pad
mkdir -p ~/.local/share/tem-pad && chmod 700 ~/.local/share/tem-pad
```

`general.host` を自分のホスト名にし、不要な source は `enabled = false` にする。secret の値は設定ファイルに書かない (次節)。

## 3. Tailscale

### OAuth client の作成

長く運用するため、API access token ではなく OAuth client を使う。

1. Tailscale 管理コンソール → Settings → Trust credentials → **Credential** → **OAuth** を選ぶ (以前の「OAuth clients」ページは Trust credentials に統合された)。作成できるのは Owner / Admin / Network admin / IT admin で、Network admin は `devices:core` 系の scope を付けられない。
2. scope は **読み取りのみ** を選ぶ。必要なのは device 一覧と Configuration audit log の読み取りで、scope 名は `devices:core:read` と `logs:configuration:read`。作成画面では操作ごとに Read / Write を選ぶので、該当する 2 つを Read にする。書き込み系の scope は付けない。tag は device の書き込み scope でのみ必須なので不要。
3. **Generate credential** を押し、表示された client ID と client secret を控える。secret はこの画面を閉じると再表示できない。

### secret の保存

macOS キーチェーンに入れる例:

```bash
security add-generic-password -a "$USER" -s tem-pad-tailscale-client-id -w      # 対話入力
security add-generic-password -a "$USER" -s tem-pad-tailscale-client-secret -w
```

`config.toml`:

```toml
[tailscale]
oauth_client_id     = { command = ["security", "find-generic-password", "-w", "-s", "tem-pad-tailscale-client-id"] }
oauth_client_secret = { command = ["security", "find-generic-password", "-w", "-s", "tem-pad-tailscale-client-secret"] }
```

環境変数 `TAILSCALE_OAUTH_CLIENT_ID` / `TAILSCALE_OAUTH_CLIENT_SECRET` で渡してもよい (ただし launchd の plist には直接書かない)。Proton Pass に保存して `pass-cli item view pass://…` で読むこともできる (利用者セッションが必要)。

`tem-pad doctor` で `Tailscale API reachable: devices=N` が出れば完了。初回の `collect tailscale` は device 一覧を基準として保存するだけで、差分イベントは 2 回目以降に出る。

### 自分の access token 発行記録を除外する

OAuth client は API を呼ぶたびに access token を発行し、Tailscale はそれを監査ログに `CREATE` / `OAUTH_ACCESS_TOKEN` として記録する。tem-pad 自身の発行記録がイベントに混ざらないよう、tem-pad 用 OAuth client の actor を指定する。

1. 一度収集してから、発行記録の `payload.actor_id` を確認する。

   ```bash
   tem-pad inspect -s tailscale -g OAUTH_ACCESS_TOKEN -n 1 --json
   ```

2. その値を `config.toml` に書く。

   ```toml
   [tailscale]
   audit_ignore_token_actors = ["<actor_id>"]
   ```

   環境変数 `TEM_PAD_TAILSCALE_AUDIT_IGNORE_TOKEN_ACTORS` (カンマ区切り) でも指定できる。両方あれば `config.toml` が優先される。

除外するのは、指定した actor による access token の発行記録だけ。他の actor による発行や、同じ actor の他の操作はイベントになる。除外した記録も `raw/tailscale/` には残る。

## 4. Proton Pass

1. `pass-cli` をインストールし、**利用者アカウント**でログインする (`pass-cli login`)。Agent 自身のセッションでは他の Agent の監査ログが見えないため、利用者セッションが必要。
2. `pass-cli agent list --output json` と `pass-cli agent monitor <name> --output json --limit 5` が動くことを確認する。
3. `tem-pad collect proton-pass --dry-run -v` で取得できることを確認する。

セッションは数時間で切れるため、launchd で定期実行する場合は定期的な再ログインが必要 (切れたことは `doctor` の `Proton Pass authenticated` で検知できる)。`redact_mode = "hash"` にすると item / vault / reason をハッシュ化して保存する。

## 5. Little Snitch

Little Snitch の CLI は root 権限を要求する。tem-pad 全体を root で動かさず、`log-traffic` サブコマンドだけを sudoers で許可する。

1. Little Snitch → Settings → Security で「Allow access from terminal」(ターミナルからのアクセス) を有効にする。
2. sudoers に設定ファイルを追加する (`__USER__` は自分のユーザー名に置き換える):

   ```bash
   sudo visudo -f /etc/sudoers.d/tem-pad
   # deploy/launchd/sudoers.d-tem-pad.example の内容を貼り付ける
   ```

3. 確認:

   ```bash
   sudo -n "/Applications/Little Snitch.app/Contents/Components/littlesnitch" log-traffic \
     --begin-date "$(date -v-2M '+%Y-%m-%d %H:%M:%S')" --end-date "$(date -v-1M '+%Y-%m-%d %H:%M:%S')" | head -3
   tem-pad collect little-snitch --dry-run -v
   ```

CSV の 1 行目 (ヘッダ) を `docs/implementation-notes.md` の想定と比べ、違いがあれば fixture (`tests/fixtures/little_snitch/log_traffic.csv`) を実際の出力 (個人情報は除く) に置き換える。

root の LaunchDaemon で `tem-pad collect little-snitch` だけを動かす方法もあるが、`~/.local/share/tem-pad` に root 所有のファイルが混ざるため、既定では sudoers 方式を採る。

## 6. Docker Sandboxes

- native audit JSONL が生成されない環境では、`mode = "auto"` は `sbx policy log --json` を使う。`sbx policy log --json --limit 5` が動くことを確認する。どちらになるかは `tem-pad doctor` の `Docker Sandbox audit mode` で分かる。
- AI Governance が有効な環境では、`~/Library/Logs/com.docker.sandboxes/sandboxes/auditkit/*.jsonl` を Alloy が直接読む。このとき `tem-pad doctor` の `Docker Sandbox audit mode` は `native` と表示され、Collector は自動的に収集しなくなる。

## 7. Loki / Grafana (Docker Compose)

```bash
cp example.env .env
$EDITOR .env                      # GRAFANA_ADMIN_PASSWORD を設定
docker compose up -d
docker compose ps
curl -s http://127.0.0.1:13100/ready
open http://127.0.0.1:13000        # admin / .env のパスワード
```

- どちらも `127.0.0.1` にだけ bind しており、LAN には公開しない。
- 保持期間は Loki 側で 90 日 (`deploy/loki/config.yaml` の `retention_period`)。
- Data Source (Loki) と dashboard (`deploy/grafana/dashboards/*.json`) は起動時に自動で provision される。
- 初期化するには `docker compose down -v`。JSONL と raw は残るので、Alloy の positions を消せば再投入できる (`rm -rf ~/.local/share/tem-pad/alloy`)。

## 8. Grafana Alloy (macOS ネイティブ)

```bash
brew install grafana/grafana/alloy
```

Homebrew の service で動かすには、`/opt/homebrew/etc/alloy/config.alloy` を本リポジトリの `deploy/alloy/config.alloy` へのシンボリックリンクにし、`brew services` の plist に環境変数を足す必要があり手間がかかる。本リポジトリの LaunchAgent を使う方が簡単:

```bash
deploy/launchd/install.sh --load
```

これで次の 2 つが `~/Library/LaunchAgents` に置かれ、登録される。

| Label | 内容 |
|---|---|
| `com.tem-pad.alloy` | `alloy run deploy/alloy/config.alloy` を常駐させる。`TEM_PAD_DATA_DIR` などの環境変数は設定済み |
| `com.tem-pad.collect` | `tem-pad collect all` を 60 秒ごとに実行 |

Alloy を手動で起動して確認する場合:

```bash
TEM_PAD_DATA_DIR=$HOME/.local/share/tem-pad \
TEM_PAD_LOKI_URL=http://127.0.0.1:13100 \
TEM_PAD_HOST=$(hostname -s) \
TEM_PAD_DOCKER_AUDIT_DIR=$HOME/Library/Logs/com.docker.sandboxes/sandboxes/auditkit \
alloy run --server.http.listen-addr=127.0.0.1:12345 --storage.path=$HOME/.local/share/tem-pad/alloy deploy/alloy/config.alloy
```

`http://127.0.0.1:12345` で Alloy の UI とコンポーネントの状態が見える。

### サンプルデータで経路を確認する

実データを入れる前に、fixture から作ったサンプル JSONL で `Alloy → Loki → Grafana` を確認できる。

```bash
uv run python scripts/make_sample_events.py /tmp/tem-pad-sample/events --now
TEM_PAD_DATA_DIR=/tmp/tem-pad-sample TEM_PAD_LOKI_URL=http://127.0.0.1:13100 TEM_PAD_HOST=sample \
TEM_PAD_DOCKER_AUDIT_DIR=/tmp/tem-pad-sample/auditkit \
alloy run --storage.path=/tmp/tem-pad-sample/alloy deploy/alloy/config.alloy
# Grafana Explore で {source="docker-sandbox"} | json
```

## 9. 収集の定期実行

`deploy/launchd/install.sh --load` で登録した `com.tem-pad.collect` が 60 秒ごとに `tem-pad collect all` を実行する。source ごとの実効間隔は次の通り。

| source | 実効間隔 | 仕組み |
|---|---|---|
| Tailscale audit | 10 分 (`audit_interval_seconds`、60 秒 overlap) | state の `audit_cursor` で抑制。API を呼ぶたびに access token の発行が監査ログに残るため、毎回は呼ばない |
| Tailscale devices | 10 分 (`devices_interval_seconds`) | state の `devices_fetched_at` で抑制 |
| Proton Pass | 60 秒ごと | Agent ごとに `agent monitor` を実行 |
| Little Snitch | 60 秒ごと (終端は現在時刻の 90 秒前) | 完了した 1 分区間だけを取る |
| Docker policy log | 60 秒ごと | 前回集計との差分のみイベント化 |

ログは `~/Library/Logs/tem-pad/collect.log` に出る。`tem-pad doctor` を定期的に実行し、NG がないか確認する。手動の `tem-pad collect` が定期実行と重なった場合は、後から始まった方が `skip (… 別プロセスが収集中です)` となる。

raw ログは `general.raw_retention_days` (既定 180 日) を過ぎると、`collect` の実行時に削除される。

## 10. リモートから Grafana を見る (Tailscale Serve)

Grafana は `127.0.0.1:13000` にしか bind していない。Tailnet 内から見るには Mac Studio で Tailscale Serve を使う。

```bash
tailscale serve --bg https+insecure://127.0.0.1:13000   # または: tailscale serve --bg 13000
tailscale serve status
```

`https://mac-studio.<tailnet>.ts.net/` で開ける。`.env` の `GRAFANA_ROOT_URL` をその URL にすると Grafana のリンクが正しくなる。tem-pad は Serve を自動では設定しない。Funnel (インターネット公開) は使わない。

## 11. 動作確認チェックリスト

```bash
tem-pad doctor                       # すべて OK か WARN
tem-pad collect all                  # 各 source の fetched/written が出る
tem-pad inspect -n 20                # JSONL に書かれている
curl -s 'http://127.0.0.1:13100/loki/api/v1/label/source/values'   # 4 source が見える
```

Grafana → Dashboards → tem-pad フォルダに Overview / AI Agent / Mac Network / Tailscale がある。

## トラブルシューティング

| 症状 | 対処 |
|---|---|
| `Tailscale API reachable: HTTP 403` | OAuth client の scope に読み取り権限がない。`logs:configuration:read` / `devices:core:read` を確認 |
| `Proton Pass authenticated: NG` | 利用者アカウントで `pass-cli login` する。PAT セッションでは他の Agent のログが見えない |
| `Little Snitch access available: NG` | sudoers の設定、Little Snitch のターミナルアクセス許可、`cli_path` を確認 |
| `Docker / sbx CLI available: NG` | `sbx ls` で認証状態を確認し、必要なら `sbx login` |
| Alloy が送信できない (`timestamp too old`) | JSONL の timestamp が 7 日以上前。`reject_old_samples_max_age` を延ばすか、古い行を別の場所へ移す |
| `http://127.0.0.1:13000` に接続できない | `docker compose ps` の PORTS が空なら、起動時にポートが衝突して公開されていない。`lsof -nP -iTCP:13000 -sTCP:LISTEN` で使用中のプロセスを確認して止め、`docker compose up -d --force-recreate grafana` で作り直す |
| Grafana に何も出ない | `http://127.0.0.1:12345` で `loki.source.file` の targets を確認する。`TEM_PAD_DATA_DIR` と glob が合っているかも確認 |
