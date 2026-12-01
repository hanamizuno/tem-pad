# Knowledge Bundle Update Log

## 2026-06-30

* **Bootstrap**: Created `docs/knowledge/` as an OKF v0.1 bundle skeleton.
* **Sample**: Seeded one example document per subdirectory to demonstrate the expected shape. Replace them as real knowledge is added.
  * [architecture/sample-service-overview.md](/docs/knowledge/architecture/sample-service-overview.md)
  * [adr/0001-sample-decision.md](/docs/knowledge/adr/0001-sample-decision.md)
  * [conventions/sample-convention.md](/docs/knowledge/conventions/sample-convention.md)
  * [runbooks/sample-runbook.md](/docs/knowledge/runbooks/sample-runbook.md)
  * [research/sample-research.md](/docs/knowledge/research/sample-research.md)

<!--
Going forward, append entries here when you add, move, or retire a document, or
when a decision in this bundle changes status. Group entries under an ISO date
heading (`## YYYY-MM-DD`). Keep each bullet terse and link to the concrete file.
-->

## 2026-09-05

* **Moved from `.devcontainer/README.md`**: pulled agent/reference-only detail out of the human-facing README into the knowledge bundle; the README keeps only setup steps and pointers.
  * `architecture/devcontainer-agent-runtime.md` (retired 2026-12-01) — host config inheritance, isolation modes and limits, venv/cache isolation.
  * `runbooks/devcontainer-github-pat.md` (retired 2026-12-01) — scoped GitHub PAT setup.
  * `runbooks/devcontainer-secrets-proton-pass.md` (retired 2026-12-01) — Proton Pass task-secrets flow.
* **Moved from `.sandbox/README.md`**: same trim, for the sbx setup added on this branch — the README keeps setup, day-to-day, and host hand-off steps only.
  * [runbooks/agent-sandbox-sbx.md](/docs/knowledge/runbooks/agent-sandbox-sbx.md) — YOLO override, clone mode, mounting, secrets, orchestration, auth troubleshooting, first-run checklist.
  * [research/sbx-verification.md](/docs/knowledge/research/sbx-verification.md) — verified-elsewhere vs. unverified-here facts.
  * [adr/0002-coexist-sbx-with-devcontainer.md](/docs/knowledge/adr/0002-coexist-sbx-with-devcontainer.md) — the coexistence decision and Dev Container retirement criteria.

## 2026-09-06

* tem-pad の初期実装 (Phase 1〜7)。ADR-0003 (JSONL 経由の疎結合パイプライン)、ADR-0004 (src レイアウト) を追加し、テンプレートのサンプル文書を削除。
* ルートの `Dockerfile` / `.dockerignore` を復元。初期実装で不要と判断して削除していたが、Dev Container のビルドが `devcontainer` ターゲットを使っており、Lint Docker (hadolint) も対象ファイルがなく失敗していたため。

## 2026-12-01

* **sbx を kit spec v3 / 環境ファイルへ更新** (テンプレート python-uv-template に追従)。組み込みの claude / codex が v3 kit になり、v2 kit や fork kit (`extends`) と組み合わせられなくなったため。
  * [runbooks/agent-sandbox-sbx.md](/docs/knowledge/runbooks/agent-sandbox-sbx.md) — `sbx create` + `sbx exec` をやめ、環境ファイル (`sbx env run`) で起動する。fork kit は廃止。ホストの Claude Code 設定は `host-claude` overlay でコピーする。
  * [research/sbx-verification.md](/docs/knowledge/research/sbx-verification.md) — v0.51.0 での実測 (テンプレート側) に差し替え、このリポジトリでは v0.53.0 で `sbx kit validate` / `sbx env plan` のみ確認。
* **Dev Container を廃止**。AI エージェントの実行環境は sbx だけになった。Dev Container のためだけに残していた `Dockerfile` / `.dockerignore` と Lint Docker の workflow も削除。
  * [adr/0005-retire-devcontainer.md](/docs/knowledge/adr/0005-retire-devcontainer.md) — 決定の内容。[ADR-0002](/docs/knowledge/adr/0002-coexist-sbx-with-devcontainer.md) は Superseded。
  * `architecture/devcontainer-agent-runtime.md`、`runbooks/devcontainer-github-pat.md`、`runbooks/devcontainer-secrets-proton-pass.md` を削除。PAT の権限の絞り方は [runbooks/agent-sandbox-sbx.md](/docs/knowledge/runbooks/agent-sandbox-sbx.md) の "Restricting GitHub permissions (PAT)" に移した。
