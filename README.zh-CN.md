<div align="center">

<img src="docs/assets/harukadns-icon.svg" width="112" height="112" alt="HarukaDNS Icon" />

# HarukaDNS

**基于 Rust 自研的全协议智能分流、多级管道 DNS 引擎，内嵌液态玻璃（Liquid Glass）图形化控制台。**

[English](README.md) | 简体中文 | [日本語](README.ja.md)

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Protocols](https://img.shields.io/badge/DNS-Do53%20%7C%20DoT%20%7C%20DoH%20%7C%20DoQ-0071e3)](#核心特性)

</div>

---

## 项目简介

**HarukaDNS** 是一款使用 **Rust** 从零构建的跨平台单二进制智能 DNS 服务器（零 GC、极低内存占用），通过 `rust-embed` 内嵌现代化的 **液态玻璃（Liquid Glass）** Web 控制台。

在吸收 `mosdns` / `luci-app-mosdns` 经典分流理念的基础上，HarukaDNS 彻底解耦了 OpenWrt 平台限制与手写 YAML 门槛：通过统一声明式中间表示（Pipeline IR），同时提供 **一键快捷场景预设** 与 **可自由拖拽连线的可视化 DAG 分流画布（`@xyflow/react`）**，并原生具备 `ArcSwap` 零停机热重载、逐节点 **Waterfall Query Trace** 链路追踪以及可视化缓存检视器。

## 界面预览

| 态势总览（浅色冰川液态玻璃） | 快捷场景与自定义国内外上游 DNS |
| :---: | :---: |
| ![态势总览](docs/assets/screenshot-overview-light.png) | ![快捷场景与自定义上游](docs/assets/screenshot-quick-setup.png) |

| 多级分流 DAG 画布（深色曜石液态玻璃） | 实时日志与 Waterfall Query Trace |
| :---: | :---: |
| ![多级分流画布](docs/assets/screenshot-studio-dark.png) | ![实时日志与追踪](docs/assets/screenshot-trace-dark.png) |

## 核心特性

### 全协议 DNS 入站与出站
- **四协议入站**：Do53（`UDP` + 流水线 `TCP`）、DoT（RFC 7858）、DoH（RFC 8484 `GET`/`POST`）、DoQ（RFC 9250）。
- **全协议出站**：`UDP`（`TC=1` 截断自动回退 TCP）、`TCP` / `TCP-Pipeline`、`DoT`、`DoH`（H2/H1）、`DoH3`（HTTP/3 over QUIC）、`DoQ`。
- **代理隧道与独立 Bootstrap**：支持按上游分组独立配置 Bootstrap DNS，以及 **SOCKS5（含 RFC 1929 用户名/密码鉴权）** 和 **HTTP CONNECT（Basic Auth）** 代理隧道。
- **多策略调度与健康探针**：支持 `concurrent` 并发竞速、`fastest`（EWMA RTT 动态优选与自动降级）、`sequential` 顺序容灾及主动健康拨测。

### 双模分流引擎（快捷预设 + 可视化 DAG）
- **快捷场景模式**：内置「CN / 海外智能分流」「家庭仅 IPv4 透明分流」「防 DNS 泄漏严控」「极速缓存 + 广告净化」四大预设，支持自由增删国内外上游 DNS、彻底剥离 AAAA / IPv4 优先、拦截 Type 65（HTTPS/SVCB）、Apple 域名竞速、流媒体分流、Cloudflare IP 洗牌优选与 ECS。
- **可视化 DAG 分流画布**：完整支持 10 类标准节点（`entry` / `hosts` / `redirect` / `cache` / `rule_router` / `reject` / `upstream_pool` / `fallback_race` / `response_modifier` / `accept`），内置 Kahn + 三色 DFS 环路校验、节点坐标无损双向同步与 `ArcSwap` 零停机原子热重载。

### 高性能规则引擎与策略隔离多级缓存
- **纯 Rust 规则引擎**：通过 `prost` 直接在内存解析 V2Ray `geosite.dat` / `geoip.dat`（**无需 `geo2txt` 或 `protoc`**），自研标签反转后缀 Trie、IPv4/IPv6 统一最长前缀树、AdBlock（`@@` 白名单严格优先）、Hosts、Redirect 与 `notify` 文件热监听。
- **策略隔离多级缓存**：支持按 `qname` / `qtype` / `ecs_subnet` / `pipeline_node` / `client_cidr` / `dnssec_flags` 隔离缓存作用域，内置 Lazy 乐观缓存、RAII 异步 Singleflight 防击穿、热点主动 Prefetch、纯 Rust 压缩持久化（`cache.dump`）与分页检视/单条刷新驱逐。

### 液态玻璃控制台与安全鉴权
- **三层光学液态玻璃视觉**：冰川浅色 / 曜石深色双主题，Chromium 渐进式 SVG 折射 + Safari/Firefox 高饱和磨砂优雅降级，数据密集区 WCAG AA 高对比度保障，完整支持 `prefers-reduced-motion` / `prefers-reduced-transparency` 与移动端适配。
- **全链路可观测**：WebSocket 实时遥测与查询流、交互式 DNS 拨测、嵌套式 **Waterfall Query Trace**（清晰展示 `fallback_race` 主备竞速耗时与胜负）及一键加白/拉黑。
- **内置双轨鉴权**：首次启动初始化引导、Argon2id 密码哈希、HS256 JWT 会话（`HttpOnly` Cookie + Bearer），以及仅存 SHA-256 摘要的分权静态 API Token（`hk_live_...`，支持 `read` / `write` / `cache` 作用域）。

## 架构概览

详细架构设计与 API 契约请参阅 [docs/architecture.md](docs/architecture.md)。

```mermaid
flowchart LR
    C["客户端 (Do53 / DoT / DoH / DoQ)"] --> S["haruka-server (ArcSwap 原子快照)"]
    S --> P["haruka-pipeline (10 类节点 DAG 执行器)"]
    P --> R["haruka-rules (GeoSite / GeoIP / AdBlock)"]
    P --> CA["haruka-cache (策略隔离 Lazy / Singleflight / Prefetch)"]
    P --> U["haruka-upstream (全协议出站 + SOCKS5/HTTP 代理)"]
    S -.-> O["haruka-api (遥测 / Waterfall Trace / 鉴权 / WS)"]
    W["液态玻璃 Web 控制台 (rust-embed)"] <--> O
```

## 快速开始

### 方式一：源码构建单二进制

环境要求：**Rust 1.88+** 与 **Bun 1.3+**（或 Node.js 22+）。

```bash
# 1. 构建前端（产物 web/dist 由 haruka-api build.rs 自动内嵌）
cd web && bun install && bun run build && cd ..

# 2. 编译并启动单二进制
cargo build --release --bin haruka-dns
./target/release/haruka-dns --data-dir ./data --api-listen 127.0.0.1:9090
```

浏览器访问 `http://127.0.0.1:9090/` 完成首次管理员初始化即可使用；默认 Do53 监听 `0.0.0.0:5335`（可直接作为 OpenWrt / iStoreOS `dnsmasq` 上游旁挂接入）。

### 方式二：Docker Compose 部署

```bash
docker compose up -d --build
```

默认 [compose.yaml](compose.yaml) 将控制台绑定于 `127.0.0.1:9090`（建议配合 Caddy / Nginx 提供 HTTPS 反代），配置、规则与缓存快照持久化保存在 `./data`。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
