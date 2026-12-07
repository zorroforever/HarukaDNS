<div align="center">

<img src="docs/assets/harukadns-icon.svg" width="112" height="112" alt="HarukaDNS Icon" />

# HarukaDNS

**Rust 製フルプロトコル対応スプリット DNS・多段パイプラインエンジン（Liquid Glass Web コンソール内蔵・シングルバイナリ）。**

[English](README.md) | [简体中文](README.zh-CN.md) | 日本語

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Protocols](https://img.shields.io/badge/DNS-Do53%20%7C%20DoT%20%7C%20DoH%20%7C%20DoQ-0071e3)](#主な機能)

</div>

---

## 概要

**HarukaDNS** は **Rust** でゼロから実装されたクロスプラットフォーム・シングルバイナリの高機能 DNS サーバー（GC レス・超低メモリ）です。`rust-embed` により **Liquid Glass** デザインのモダンな Web 管理コンソールをバイナリ内部に同梱しています。

`mosdns` や `luci-app-mosdns` の柔軟なスプリット DNS 設計をベースに、OpenWrt 依存や手書き YAML の煩雑さを解消。単一の宣言的 IR 上で **ワンクリックのプリセット設定** と **ドラッグ＆ドロップ可能な DAG パイプラインスタジオ（`@xyflow/react`）** をシームレスに切り替えられ、`ArcSwap` による無停止ホットリロード、ノード単位の **Waterfall Query Trace**、ライブキャッシュインスペクターを備えています。

## スクリーンショット

| ダッシュボード（ライト・Liquid Glass） | クイック設定・カスタム上流 DNS |
| :---: | :---: |
| ![ダッシュボード](docs/assets/screenshot-overview-light.png) | ![クイック設定](docs/assets/screenshot-quick-setup.png) |

| DAG パイプラインスタジオ（ダーク・Liquid Glass） | リアルタイムログ＆Query Trace |
| :---: | :---: |
| ![DAG スタジオ](docs/assets/screenshot-studio-dark.png) | ![クエリトレース](docs/assets/screenshot-trace-dark.png) |

## 主な機能

### フルプロトコル DNS スタック
- **インバウンド**：Do53（`UDP` + パイプライン `TCP`）、DoT（RFC 7858）、DoH（RFC 8484 `GET`/`POST`）、DoQ（RFC 9250）。
- **アウトバウンド**：`UDP`（`TC=1` 時の自動 TCP フォールバック）、`TCP` / `TCP-Pipeline`、`DoT`、`DoH`（H2/H1）、`DoH3`（HTTP/3 over QUIC）、`DoQ`。
- **プロキシトンネリング＆Bootstrap**：グループ単位の独立 Bootstrap DNS、**SOCKS5**（RFC 1929 ユーザー名／パスワード認証対応）および **HTTP CONNECT**（Basic 認証対応）プロキシ。
- **ディスパッチ戦略**：`concurrent`（並行レース）、`fastest`（EWMA RTT 動的最適化）、`sequential`（順次フェイルオーバー）とアクティブヘルスプローブ。

### デュアルモード・ルーティング（プリセット + ビジュアル DAG）
- **クイックシナリオ**：ワンクリックのプリセット（`CN / 海外スマート分割`、`IPv4 専用透過プロキシ`、`厳格 DNS リーク防止`、`高速キャッシュ＋広告ブロック`）。AAAA 完全除去／IPv4 優先、Type 65（`HTTPS`/`SVCB`）ブロック、Apple 最適化、ストリーミング分割、Cloudflare IP 最適化（Fisher-Yates シャッフル）、ECS に対応。
- **DAG パイプラインスタジオ**：10 種類の標準ノード（`entry` / `hosts` / `redirect` / `cache` / `rule_router` / `reject` / `upstream_pool` / `fallback_race` / `response_modifier` / `accept`）、Kahn＋3 色 DFS ループ検出、UI 座標の双方向同期、`ArcSwap` 無停止ホットリロード。

### 高速ルールエンジン＆スコープ分離マルチティアキャッシュ
- **純 Rust ルールエンジン**：`prost` により V2Ray の `geosite.dat` / `geoip.dat` をメモリ上で直接読み込み（`geo2txt`・`protoc` 不要）。ラベル反転 Suffix Trie、IPv4/IPv6 統合 LPM トライ、AdBlock（`@@` 許可ルール最優先）、Hosts、Redirect、`notify` によるファイル変更自動リロード。
- **スコープ分離キャッシュ**：`qname` / `qtype` / `ecs_subnet` / `pipeline_node` / `client_cidr` / `dnssec_flags` 単位の分離キー、Lazy キャッシュ、RAII 非同期 Singleflight（スタンピード防止）、ホットエントリの能動的 Prefetch、圧縮永続化（`cache.dump`）、検索・単体リフレッシュ／削除 API。

### Liquid Glass Web コンソール＆認証
- **3 層光学 Liquid Glass UI**：ライト／ダーク両テーマ対応、Chromium 限定のプログレッシブ SVG 屈折＋Safari/Firefox 向け高彩度フロストガラスフォールバック、WCAG AA コントラスト確保、`prefers-reduced-motion` / `prefers-reduced-transparency` およびモバイル表示に対応。
- **完全な可観測性**：WebSocket によるリアルタイムメトリクス・クエリログ配信、対話型 DNS プローブ、ネスト対応の **Waterfall Query Trace**、ワンクリックのホワイトリスト／ブロックリスト追加。
- **組み込み認証**：初回セットアップウィザード、Argon2id パスワードハッシュ、HS256 JWT セッション（`HttpOnly` Cookie + Bearer）、SHA-256 ハッシュ保存のスコープ付き API トークン（`hk_live_...`：`read` / `write` / `cache`）。

## アーキテクチャ

詳細な設計と API 仕様は [docs/architecture.md](docs/architecture.md) を参照してください。

```mermaid
flowchart LR
    C["クライアント (Do53 / DoT / DoH / DoQ)"] --> S["haruka-server (ArcSwap スナップショット)"]
    S --> P["haruka-pipeline (10 ノード DAG 実行器)"]
    P --> R["haruka-rules (GeoSite / GeoIP / AdBlock)"]
    P --> CA["haruka-cache (スコープ分離 Lazy / Singleflight / Prefetch)"]
    P --> U["haruka-upstream (全プロトコル + SOCKS5/HTTP プロキシ)"]
    S -.-> O["haruka-api (メトリクス / Waterfall Trace / 認証 / WS)"]
    W["Liquid Glass Web コンソール (rust-embed)"] <--> O
```

## クイックスタート

### 方法 1：ソースからシングルバイナリをビルド

前提環境：**Rust 1.88+** および **Bun 1.3+**（または Node.js 22+）。

```bash
# 1. Liquid Glass Web コンソールをビルド（web/dist は自動的にバイナリへ埋め込まれます）
cd web && bun install && bun run build && cd ..

# 2. シングルバイナリをビルドして起動
cargo build --release --bin haruka-dns
./target/release/haruka-dns --data-dir ./data --api-listen 127.0.0.1:9090
```

ブラウザで `http://127.0.0.1:9090/` を開いて初回管理者セットアップを完了してください。デフォルトの Do53 は `0.0.0.0:5335` で待ち受けます（OpenWrt / iStoreOS の `dnsmasq` アップストリームとしてそのまま接続可能）。

### 方法 2：Docker Compose

```bash
docker compose up -d --build
```

デフォルトの [compose.yaml](compose.yaml) は管理コンソールを `127.0.0.1:9090` にバインドし（Caddy / Nginx 経由の HTTPS 公開を推奨）、設定・ルール・キャッシュダンプを `./data` に永続化します。

## ライセンス

本プロジェクトは [MIT License](LICENSE) のもとで公開されています。
