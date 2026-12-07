<div align="center">

<img src="docs/assets/harukadns-icon.svg" width="112" height="112" alt="HarukaDNS Icon" />

# HarukaDNS

**A high-performance, full-protocol Rust DNS router & multi-stage pipeline engine with an embedded Liquid Glass Web Console.**

English | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Protocols](https://img.shields.io/badge/DNS-Do53%20%7C%20DoT%20%7C%20DoH%20%7C%20DoQ-0071e3)](#features)

</div>

---

## Overview

**HarukaDNS** is a self-contained, single-binary DNS server written in **Rust** (zero GC, ultra-low memory footprint) with a modern **Liquid Glass** graphical Web Console embedded directly into the executable (`rust-embed`).

Inspired by split-DNS workflows such as `mosdns` / `luci-app-mosdns`, HarukaDNS removes OpenWrt/YAML friction by unifying **one-click scenario presets** and a **visual draggable DAG pipeline studio** (`@xyflow/react`) over one declarative configuration IR, backed by zero-downtime `ArcSwap` hot reload, real-time Waterfall Query Trace, and a live Cache Inspector.

## Screenshots

| Overview (Glacier Light Liquid Glass) | Quick Setup & Custom Upstreams |
| :---: | :---: |
| ![Overview](docs/assets/screenshot-overview-light.png) | ![Quick Setup](docs/assets/screenshot-quick-setup.png) |

| Visual DAG Pipeline Studio (Obsidian Dark) | Real-Time Logs & Query Trace |
| :---: | :---: |
| ![DAG Studio](docs/assets/screenshot-studio-dark.png) | ![Query Trace](docs/assets/screenshot-trace-dark.png) |

## Features

### Full-Protocol DNS Stack
- **Inbound**: Do53 (`UDP` + pipelined `TCP`), DoT (RFC 7858), DoH (RFC 8484 `GET`/`POST`), and DoQ (RFC 9250).
- **Outbound**: `UDP` (automatic TCP fallback on `TC=1`), `TCP` / `TCP-Pipeline`, `DoT`, `DoH` (HTTP/2 & HTTP/1.1), `DoH3` (HTTP/3 over QUIC), and `DoQ`.
- **Proxy Tunneling & Bootstrap**: Independent Bootstrap DNS per group; outbound **SOCKS5** (with RFC 1929 username/password auth) and **HTTP CONNECT** (Basic Auth) tunneling.
- **Dispatch Strategies**: `concurrent` racing, `fastest` (EWMA RTT with automatic degradation), and `sequential` failover, with active health probing.

### Dual-Mode Routing Engine (Preset + Visual DAG)
- **Quick Scenario Presets**: One-click profiles (`CN / Overseas Smart Split`, `IPv4-Only Transparent Proxy`, `Strict Anti-DNS-Leak`, `Speed Cache + AdBlock`), complete with `strip_aaaa` / `prefer_ipv4`, Type 65 (`HTTPS`/`SVCB`) blocking, Apple domain racing, streaming split, Cloudflare IP optimization (Fisher-Yates shuffle), and EDNS Client Subnet (ECS).
- **Visual DAG Pipeline Studio**: 10 composable node types (`entry`, `hosts`, `redirect`, `cache`, `rule_router`, `reject`, `upstream_pool`, `fallback_race`, `response_modifier`, `accept`), Kahn + 3-color DFS cycle detection, lossless UI coordinate sync, and zero-downtime `ArcSwap` hot reload.

### High-Performance Rules & Scoped Multi-Tier Cache
- **Pure-Rust Rule Engine**: Reads V2Ray `geosite.dat` and `geoip.dat` directly in memory via `prost` (no external `geo2txt` or `protoc` required), label-reversed Suffix Trie, unified IPv4/IPv6 Longest-Prefix-Match trie, AdBlock (`@@` allowlist precedence), Hosts, Redirect, and `notify` hot file watcher.
- **Scoped Multi-Tier Cache**: Policy-isolated cache keys (`qname`, `qtype`, `ecs_subnet`, `pipeline_node`, `client_cidr`, `dnssec_flags`), Lazy Cache (serve stale with short TTL + async refresh), RAII async Singleflight stampede protection, proactive hotspot Prefetch, compressed disk persistence (`cache.dump`), and live search/refresh/evict API.

### Liquid Glass Web Console & Security
- **Three-Tier Optical Liquid Glass UI**: Glacier Light & Obsidian Dark themes, progressive Chromium SVG refraction with graceful Safari/Firefox fallback, WCAG AA high-contrast data surfaces, `prefers-reduced-motion` & `prefers-reduced-transparency` accessibility support, and full mobile responsiveness.
- **Full Observability**: Real-time WebSocket metrics/logs stream, interactive DNS probe, nested **Waterfall Query Trace** (showing `fallback_race` winner/loser spans), and one-click allow/block quick actions.
- **Built-in Auth**: First-run setup wizard, Argon2id password hashing, HS256 JWT sessions (`HttpOnly` Cookie + Bearer), and SHA-256 hashed scoped static API Tokens (`hk_live_...` with `read` / `write` / `cache` scopes).

## Architecture

See [docs/architecture.md](docs/architecture.md) for the full technical design and API contract.

```mermaid
flowchart LR
    C["Clients (Do53 / DoT / DoH / DoQ)"] --> S["haruka-server (ArcSwap Snapshot)"]
    S --> P["haruka-pipeline (10-Node DAG Executor)"]
    P --> R["haruka-rules (GeoSite / GeoIP / AdBlock)"]
    P --> CA["haruka-cache (Scoped Lazy / Singleflight / Prefetch)"]
    P --> U["haruka-upstream (Do53 / DoT / DoH / DoH3 / DoQ + Proxy)"]
    S -.-> O["haruka-api (Metrics / Waterfall Trace / Auth / WS)"]
    W["Liquid Glass Web Console (rust-embed)"] <--> O
```

## Quick Start

### Option 1: Build from Source (Single Binary)

Prerequisites: **Rust 1.88+** and **Bun 1.3+** (or Node.js 22+).

```bash
# 1. Build the embedded Liquid Glass Web Console
cd web && bun install && bun run build && cd ..

# 2. Build and run the single binary
cargo build --release --bin haruka-dns
./target/release/haruka-dns --data-dir ./data --api-listen 127.0.0.1:9090
```

Open `http://127.0.0.1:9090/` in your browser to complete the first-run admin setup.  
By default, Do53 listens on `0.0.0.0:5335` (ready to be used as an upstream for OpenWrt / iStoreOS `dnsmasq`).

### Option 2: Docker Compose

```bash
docker compose up -d --build
```

The default [compose.yaml](compose.yaml) binds the Web Console to `127.0.0.1:9090` (recommended behind Caddy / Nginx for HTTPS) and persists configuration, rules, and cache snapshots in `./data`.

## License

This project is licensed under the [MIT License](LICENSE).
