# HarukaDNS

基于 **Rust** 自研的全协议智能分流、多级管道与可观测 DNS 引擎，内嵌 **液态玻璃（Liquid Glass）** 图形化 Web 控制台单二进制交付。

## 核心特性

- **全协议入站与出站**
  - 入站：Do53（UDP / TCP 流水线）、DoT（RFC 7858）、DoH（RFC 8484 GET/POST）、DoQ（RFC 9250）
  - 出站：UDP（`TC=1` 自动回退 TCP）、TCP / TCP-Pipeline、DoT、DoH（H2/H1）、DoH3（QUIC）、DoQ，支持独立 Bootstrap DNS 与 **SOCKS5（含 RFC 1929 账密鉴权）/ HTTP CONNECT 代理隧道**
- **双模分流引擎（快捷预设 + 可视化 DAG 画布）**
  - **快捷场景模式**：内置 `CN / 海外智能分流`、`家庭仅 IPv4 透明分流`、`防 DNS 泄漏严控`、`广告净化` 等一键预设，支持彻底剥离 AAAA、拦截 Type 65（HTTPS/SVCB）、Apple 100ms 竞速、流媒体独立分流、Cloudflare IP 洗牌优选与 ECS
  - **自定义 DAG 画布（`@xyflow/react`）**：10 类标准节点（`entry` / `hosts` / `redirect` / `cache` / `rule_router` / `reject` / `upstream_pool` / `fallback_race` / `response_modifier` / `accept`）自由拖拽与连线，Kahn + 三色 DFS 环路校验，支持 `ArcSwap` 零停机热重载
- **高性能规则与策略隔离多级缓存**
  - 纯 Rust `prost` 直读 V2Ray `geosite.dat` / `geoip.dat`（零 `geo2txt` / `protoc` 依赖）、标签后缀 Trie、IPv4/IPv6 前缀树、AdBlock（`@@` 放行优先）、Hosts/Redirect 与 `notify` 文件热监听
  - `moka` 多级缓存：策略作用域隔离（`qname`/`qtype`/`ecs_subnet`/`pipeline_node`/`client_cidr`）、Lazy 乐观缓存、RAII 异步 Singleflight 防击穿、热点主动 Prefetch、纯 Rust 压缩持久化（`cache.dump`）与实时分页检视/单条刷新驱逐
- **全链路可观测与液态玻璃控制台**
  - 内置 Argon2id + HS256 JWT + Scoped 静态 API Token（`hk_live_...`）鉴权
  - 实时 WebSocket 遥测流、上游主动健康拨测、逐节点嵌套 **Waterfall Query Trace** 瀑布流与一键加白/拉黑
  - 冰川浅色 / 曜石深色液态玻璃双主题，Chromium 渐进式 SVG 折射 + Safari/Firefox 高饱和磨砂降级 + `prefers-reduced-transparency` / `prefers-reduced-motion` 无障碍支持

## 架构概览

完整架构与 API 契约见 [docs/architecture.md](docs/architecture.md)。

```text
HarukaDNS/
├── crates/
│   ├── haruka-proto/      # DNS 编解码、EDNS0/ECS、Type65/AAAA 剥离、QueryContext & TraceSpan
│   ├── haruka-pipeline/   # 10 类 DAG IR、环路/可达性校验、Preset 编译器与异步执行器
│   ├── haruka-rules/      # 纯 Rust GeoData、SuffixTrie、IP 前缀树、AdBlock/Hosts/Redirect、ArcSwap 热重载
│   ├── haruka-cache/      # 策略隔离缓存、Lazy/Singleflight/Prefetch、持久化与检视 API
│   ├── haruka-upstream/   # 全协议出站传输层、Bootstrap、SOCKS5/HTTP 代理、3 策略池与探针
│   ├── haruka-server/     # Do53/DoT/DoH/DoQ 入站监听与 ArcSwap<RuntimeSnapshot>
│   ├── haruka-api/        # REST + WebSocket + Argon2/JWT/Token 鉴权 + rust-embed SPA
│   └── haruka-dns/        # 主二进制入口、CLI、数据目录自动引导与优雅停机
├── web/                   # React 19 + TS + Vite + Tailwind v4 + @xyflow/react 液态玻璃控制台
├── Dockerfile             # Bun + cargo-chef Rust 多阶段单二进制构建
└── compose.yaml           # Docker Compose 部署模板
```

## 快速开始

### 1. 本地源码构建与运行

```bash
# 构建前端（产出 web/dist，由 haruka-api build.rs 自动内嵌）
cd web && bun install && bun run build && cd ..

# 构建并启动单二进制
cargo build --release --bin haruka-dns
./target/release/haruka-dns --data-dir ./data --api-listen 127.0.0.1:9090
```

首次启动会自动初始化 `./data/config.yaml` 与规则目录，访问 `http://127.0.0.1:9090/` 完成管理员引导设置即可使用；默认 Do53 监听 `0.0.0.0:5335`（可供 iStoreOS / OpenWrt 的 `dnsmasq` 作为上游旁挂接入）。

### 2. Docker Compose 部署

```bash
docker compose up -d --build
```

默认将控制台绑定于 `127.0.0.1:9090`（推荐经 Caddy / Nginx 反向代理提供 HTTPS），持久化数据挂载于 `./data`。
