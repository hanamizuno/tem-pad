---
type: Index
title: Architecture
description: System structure, data flow, and staged-build plans
tags: [architecture]
timestamp: 2026-06-30T00:00:00Z
---

# Architecture

Notes that explain **how the system is put together and why**. Use this directory for service topologies, data-flow diagrams, staged-build plans, and other structural decisions whose rationale is not obvious from the code.

Keep these documents complementary to the code and to `README.md` — record the *why* and the *operational implications*, not the configuration values themselves.

## Index

tem-pad 自体のアーキテクチャ (収集 → JSONL → Alloy → Loki → Grafana) は利用者向けの [/docs/architecture.md](/docs/architecture.md) を参照。このディレクトリには sbx など、開発環境のノートだけを置く (現在は該当なし)。
