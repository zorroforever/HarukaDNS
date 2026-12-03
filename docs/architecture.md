# HarukaDNS Architecture & Engineering Contract

## 1. Confirmed Product Scope
1. **Engine**: Self-contained Rust single-binary DNS engine (low memory, zero GC).
2. **Deployment**: Cross-platform standalone (`Docker` / `Linux VPS` / `macOS` / `Windows`), router sidecar friendly (e.g. iStoreOS `:5335`).
3. **Inbound Protocols & Security**: Full protocol inbound in v1 — **Do53 (UDP/TCP) + DoH (RFC 8484) + DoT (RFC 7858) + DoQ (RFC 9250)** — plus **Web Console Authentication** (Argon2id password + JWT + scoped static API Tokens).
4. **Web Console**: Embedded SPA (`rust-embed`) with **Liquid Glass** design system (`@prototype:harukadns-liquid-glass-console`), delivering both **Quick Scenario Preset Mode** and **Full Interactive Draggable DAG Pipeline Studio**, plus **Real-time Waterfall Query Trace** and **Scoped Cache Inspector**.

## 2. Build & Verification Host Policy
- **Source Editing**: Always edit files on this VPS under `/home/belay/workspace/HarukaDNS`.
- **Build / Check / Test / Run**: Always execute on the user's lent Windows computer `GEEX62#a85dbf38d30272920475095d2875df3ea746733fb63b7daefc6309b7c6e78857` via `belay_device_execute` with `mirror: "HarukaDNS"` (installed: `rustc 1.97.1`, `cargo 1.97.1`, `node v22.17.0`, `bun 1.3.5`, `docker`).
- Never modify files directly on the mirror.
- Keep build portable across Windows MSVC, Linux (`x86_64`/`aarch64`), and macOS:
  - Avoid requiring external `protoc` binary (define V2Ray `GeoSiteList`/`GeoIPList` structs directly with `#[derive(prost::Message)]`).
  - Use a single consistent `rustls 0.23` CryptoProvider across all TLS/QUIC/HTTP crates (prefer `ring` on cross-platform builds where `cmake`/`nasm` are not in default PATH, or document explicit provider feature alignment).

## 3. Cargo Workspace Layout (Acyclic Crate Graph)
```text
HarukaDNS/
├── Cargo.toml                 # Workspace root + workspace.dependencies
├── docs/architecture.md       # This contract
├── web/                       # React + TypeScript + Vite + Tailwind + @xyflow/react
└── crates/
    ├── haruka-proto/          # DNS wire wrappers (hickory-proto), EDNS/ECS, Type65/AAAA strip, QueryContext, TraceSpan
    ├── haruka-rules/          # V2Ray geosite/geoip .dat (prost), AdBlock, Hosts, Redirect, SuffixTrie, PrefixSet, notify reload
    ├── haruka-cache/          # Scoped CacheKey, Lazy Cache + Singleflight + Prefetch, zstd persistence, search/evict API
    ├── haruka-upstream/       # UpstreamTransport trait: UDP/TCP(+pipeline)/DoT/DoH(H2,H3)/DoQ, Bootstrap, SOCKS5/HTTP proxy, health probe
    ├── haruka-pipeline/       # Pipeline DAG IR, Kahn+DFS cycle & reachability validator, Preset->DAG compiler, async DAG executor
    ├── haruka-server/         # Do53 (UDP/TCP), DoT, DoH (axum), DoQ (quinn) inbound listeners sharing ArcSwap<RuntimeSnapshot>
    ├── haruka-api/            # Axum REST + WS + Argon2/JWT/API Token auth + /trace/test + rust-embed SPA
    └── haruka-dns/            # Main binary: CLI, config load, ArcSwap hot reload, graceful shutdown
```

## 4. Pipeline DAG IR & Preset Compiler Specification
### 4.1 Top-Level Configuration (`HarukaConfig`)
- `version`: `u32` (currently `1`)
- `mode`: `"preset"` | `"custom"`
- `listeners`: inbound protocol listeners (`udp`, `tcp`, `dot`, `doh`, `doq`)
- `proxies`: outbound proxies (`socks5` with optional username/password, `http` CONNECT with optional basic auth)
- `rule_sets`: domain / ip / adblock / hosts / redirect rule sources (`geodata`, `file`, `inline`, `subscription`)
- `upstream_groups`: grouped upstreams with independent `bootstrap`, `strategy` (`concurrent` | `fastest` | `sequential`), `proxy_ref`, `ecs`
- `caches`: bounded cache configs (`size`, `lazy_ttl`, `lazy_return_ttl`, `prefetch`, `scope_by`, `persistence`)
- `preset_profile`: quick scenario parameters (scenario preset, `dns_leak_guard`, `apple_optimization`, `stream_media_split`, `ipv6_policy`, `block_type65`, `adblock`, `cloudflare_opt`, `ecs`)
- `pipelines`: named `PipelineGraph` map (at minimum `"main"`)
- `auth`: admin credential hash, JWT secret/TTL, hashed API tokens

### 4.2 Standard Node Types (10 Types)
| `type` | Output Handles | Responsibility |
|---|---|---|
| `entry` | `next` | Unique pipeline entry point |
| `hosts` | `hit`, `miss` | Static Hosts lookup |
| `redirect` | `rewritten`, `miss` | Rewrite QNAME downstream and attach CNAME on response |
| `cache` | `hit`, `miss` | Scoped cache lookup (Fresh / Lazy) & write-back on response |
| `rule_router` | `match`, `miss` | Match QNAME sets, QType list, or Client IP sets |
| `reject` | `done` (optional) | Terminate with `null_ip` (`0.0.0.0`/`::`), `nxdomain`, `refused`, or `drop`; optionally block Type 65 (`HTTPS`/`SVCB`) |
| `upstream_pool` | `ok`, `invalid_resp`, `error` | Query an upstream group; optionally validate response IPs (`verify_resp_ip_in`, e.g., reject non-CN IPs to `invalid_resp`) |
| `fallback_race` | `primary`, `secondary`, `done` | Race primary & secondary sub-branches with `threshold_ms` and `always_standby`; winner flows to `done` |
| `response_modifier` | `next` | Apply `ipv6_policy` (`normal` / `prefer_ipv4` / `strip_aaaa`), TTL clamp (`min`/`max`/DDNS override), and Cloudflare IP optimization (Fisher-Yates shuffle) |
| `accept` | none | Terminal node returning final response and trace |

### 4.3 Graph Validation Rules
1. Exactly one `entry` node per pipeline.
2. All referenced `rule_set_id`, `cache_id`, `group_id`, `proxy_id` must exist in config (when full config validation runs).
3. Zero cycles: verified via Kahn's topological sort + 3-color DFS returning `cycle_nodes` on failure.
4. Reachability & termination: every active node must be reachable from `entry` (or reported as unreachable warning/error), and every execution path must terminate at `accept` or `reject`.
5. Each `PipelineNode` preserves optional `ui: { x, y, label?, collapsed? }` for lossless two-way serialization with `@xyflow/react`.

## 5. REST + WebSocket + Auth API Contract
- **Auth**: `GET /api/v1/auth/status`, `POST /api/v1/auth/setup`, `POST /api/v1/auth/login`, `POST /api/v1/auth/password`, `GET/POST/DELETE /api/v1/tokens`
- **Config**: `GET /api/v1/config`, `POST /api/v1/config/validate`, `POST /api/v1/config/apply`, `POST /api/v1/config/preset/preview`
- **Rules & GeoData**: `GET /api/v1/rules`, `GET/PUT /api/v1/rules/{id}/content`, `POST /api/v1/rules/quick-action`, `POST /api/v1/geodata/update`, `GET /api/v1/geodata/tasks/{id}`
- **Cache**: `GET /api/v1/cache`, `POST /api/v1/cache/refresh`, `DELETE /api/v1/cache/entry`, `POST /api/v1/cache/flush`
- **Observability & Trace**: `GET /api/v1/stats/overview`, `GET /api/v1/upstreams/health`, `POST /api/v1/upstreams/{id}/probe`, `GET /api/v1/logs`, `GET /api/v1/logs/{id}/trace`, `POST /api/v1/trace/test`
- **WebSocket**: `GET /api/v1/ws/live?topics=metrics,logs,pipeline,tasks`

## 6. Five-Milestone Delivery Plan
- **M1**: Workspace scaffold + `haruka-proto` + `haruka-pipeline` (10 node types, validator, Preset compiler, async DAG executor with `TraceSpan`, offline mock tests).
- **M2**: `haruka-rules` (V2Ray `.dat` via `prost`, AdBlock, Hosts, Redirect, SuffixTrie, PrefixSet, `notify`) + `haruka-cache` (Scoped Lazy Cache, Singleflight, Prefetch, zstd persistence, inspect/evict API) + `ArcSwap` hot reload.
- **M3**: `haruka-upstream` (UDP/TCP+pipeline/DoT/DoH H2&H3/DoQ, Bootstrap, SOCKS5 auth, HTTP CONNECT, health probes) + `haruka-server` (Do53/DoT/DoH/DoQ inbound).
- **M4**: `haruka-api` (Auth, Config, Rules, Cache, Stats, Logs, `/trace/test`, WS) + `haruka-dns` binary + `Dockerfile` & `compose.yaml`.
- **M5**: `web/` Liquid Glass SPA (5 views + `@xyflow/react` DAG Studio + `rust-embed`) + Inspector browser E2E verification.
