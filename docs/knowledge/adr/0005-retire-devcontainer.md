---
type: ADR
title: Dev Container を廃止し、AI エージェントの実行環境を sbx に一本化する
description: Dev Container を丸ごと削除し、Docker Sandboxes (sbx) だけを残す決定とその理由
tags: [sbx, devcontainer, agents, accepted]
timestamp: 2026-12-01T00:00:00Z
---

# ADR-0005: Dev Container を廃止し、AI エージェントの実行環境を sbx に一本化する

## Status

Accepted — 2026-12-01。[ADR-0002](/docs/knowledge/adr/0002-coexist-sbx-with-devcontainer.md) を置き換える。

## 状況

[ADR-0002](/docs/knowledge/adr/0002-coexist-sbx-with-devcontainer.md) では、段階的な移行として [sbx](/docs/knowledge/runbooks/agent-sandbox-sbx.md) を Dev Container と併用していた。その後 sbx は kit spec v3 と環境ファイル (`sbx env run`) に移り、テストと lint、`gh` / PR 操作、Codex の無人実行、proxy による credential 注入といったエージェントの作業をひととおり担えるようになった。両方を残すと、ツールチェーンの定義、Codex の設定、secret の渡し方 (pass-cli と `sbx secret`) をそれぞれ二重に保守することになる。元になったテンプレート (python-uv-template) も 2026-11-13 に Dev Container を廃止している。

## 決定

エージェント用のツールだけでなく、Dev Container を丸ごと削除する。対象は `.devcontainer/`、`Dockerfile` と `.dockerignore`、Lint Docker (hadolint) の workflow、Proton Pass / pass-cli で secret を渡す仕組み、Dependabot の `devcontainers` / `docker` ecosystem (代わりに `compose.yaml` 用の `docker-compose` を追加)、Dev Container 関連のドキュメント。`Dockerfile` は Dev Container のビルドのためだけに残していたもので (2026-09-06 の log を参照)、tem-pad 自体は macOS でネイティブに動くため、`dev` / `prod` ステージごと削除する。人はホストで `uv` を使って開発し、AI エージェントは sbx で動かす。

テンプレートと違い、`example.env` は残す。このリポジトリでは Loki / Grafana スタック (`compose.yaml`) の環境変数の例であり、pass-cli とは関係がないため。

## 影響

* 保守するエージェント実行環境が 1 つになる。PAT の権限の絞り方は sbx の runbook に移した。
* VS Code の "Reopen in Container" は使えなくなる。
* sbx はホストでしか動かず、Docker アカウントと対応 OS が要る。sbx が使えないマシンではエージェントを動かせない。
* tem-pad のコンテナイメージはビルドできなくなる。必要になったら `Dockerfile` を新しく書く。
* `compose.yaml` のイメージ (Loki / Grafana) は、Dependabot の `docker-compose` ecosystem で更新する (これまでの `docker` ecosystem では対象外だった)。
