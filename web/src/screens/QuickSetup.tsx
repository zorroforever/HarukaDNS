import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router";
import {
  Shield,
  Sparkles,
  ArrowRight,
  Check,
  Server,
  Radio,
  Layers,
  RefreshCw,
  AlertTriangle,
  Globe,
  Plus,
  Trash2,
  KeyRound,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import type {
  HarukaConfig,
  Ipv6Policy,
  PipelineGraph,
  PresetProfile,
  PresetScenario,
  ProxyConfig,
  ProxyKind,
  UpstreamEndpointConfig,
  UpstreamGroupConfig,
  UpstreamStrategy,
  ValidationReport,
} from "../types/api";

interface QuickSetupProps {
  onConfigSynced: (cfg: HarukaConfig) => void;
}

const SCENARIO_CARDS: {
  id: PresetScenario;
  title: string;
  desc: string;
  badge: string;
  patch: Partial<PresetProfile>;
}[] = [
  {
    id: "cn_split",
    title: "CN / 海外智能分流",
    desc: "GeoSite + GeoIP:CN 双向校验分流，支持 Apple 竞速与缓存隔离",
    badge: "默认均衡",
    patch: {
      scenario: "cn_split",
      dns_leak_guard: true,
      apple_optimization: true,
      ipv6_policy: "normal",
      adblock: true,
    },
  },
  {
    id: "pure_ipv4_transparent",
    title: "家庭仅 IPv4 透明分流",
    desc: "彻底剥离 AAAA 与 Type65，适配旁挂透明代理网关",
    badge: "推荐旁挂",
    patch: {
      scenario: "pure_ipv4_transparent",
      dns_leak_guard: false,
      apple_optimization: false,
      ipv6_policy: "strip_aaaa",
      block_type65: true,
      adblock: true,
    },
  },
  {
    id: "anti_leak",
    title: "防 DNS 泄漏严控",
    desc: "未命中 CN 域名全部强制走海外加密上游，支持流媒体独立分组",
    badge: "高隐私",
    patch: {
      scenario: "anti_leak",
      dns_leak_guard: true,
      stream_media_split: true,
      ipv6_policy: "normal",
      adblock: true,
    },
  },
  {
    id: "adblock_only",
    title: "极速缓存 + 广告净化",
    desc: "轻量化单上游组 + AdBlock 拦截 + Lazy/Prefetch 极速缓存",
    badge: "低延迟",
    patch: {
      scenario: "adblock_only",
      dns_leak_guard: false,
      apple_optimization: false,
      stream_media_split: false,
      ipv6_policy: "normal",
      adblock: true,
    },
  },
];

const CN_UPSTREAM_TEMPLATES: { label: string; id: string; url: string }[] = [
  { label: "阿里 DoH", id: "alidns_doh", url: "https://dns.alidns.com/dns-query" },
  { label: "阿里 DoQ", id: "alidns_doq", url: "quic://dns.alidns.com:853" },
  { label: "腾讯 DoH", id: "dnspod_doh", url: "https://doh.pub/dns-query" },
  { label: "阿里 UDP", id: "alidns_udp", url: "udp://223.5.5.5:53" },
  { label: "腾讯 UDP", id: "dnspod_udp", url: "udp://119.29.29.29:53" },
];

const OVERSEAS_UPSTREAM_TEMPLATES: { label: string; id: string; url: string }[] = [
  { label: "Cloudflare DoH", id: "cf_doh", url: "https://1.1.1.1/dns-query" },
  { label: "Cloudflare DoT", id: "cf_dot", url: "tls://1.1.1.1:853" },
  { label: "Google DoH", id: "google_doh", url: "https://dns.google/dns-query" },
  { label: "Google DoT", id: "google_dot", url: "tls://8.8.8.8:853" },
  { label: "Quad9 DoH", id: "quad9_doh", url: "https://dns.quad9.net/dns-query" },
  { label: "AdGuard DoQ", id: "adguard_doq", url: "quic://dns.adguard-dns.com:853" },
];

function nextUniqueEndpointId(existing: UpstreamEndpointConfig[], base: string): string {
  const taken = new Set(existing.map((e) => e.id));
  if (!taken.has(base)) return base;
  let idx = 2;
  while (taken.has(`${base}_${idx}`)) idx += 1;
  return `${base}_${idx}`;
}

function isGroupReferencedByPipelines(cfg: HarukaConfig, groupId: string): boolean {
  for (const graph of Object.values(cfg.pipelines)) {
    for (const node of graph.nodes) {
      if (node.type === "upstream_pool" && node.group_id === groupId) return true;
      if (node.type === "response_modifier" && node.prefer_ipv4_probe_group_id === groupId) {
        return true;
      }
    }
  }
  return false;
}

export function QuickSetupScreen({ onConfigSynced }: QuickSetupProps) {
  const navigate = useNavigate();
  const [config, setConfig] = useState<HarukaConfig | null>(null);
  const [previewPipeline, setPreviewPipeline] = useState<PipelineGraph | null>(null);
  const [previewReport, setPreviewReport] = useState<ValidationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);

  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [expandedProxyAuth, setExpandedProxyAuth] = useState<Record<string, boolean>>({});
  const [bootstrapDrafts, setBootstrapDrafts] = useState<Record<string, string>>({});
  const [customTplScope, setCustomTplScope] = useState<Record<string, "cn" | "overseas">>({});

  const syncBootstrapDrafts = (cfg: HarukaConfig) => {
    const drafts: Record<string, string> = {};
    for (const [gid, g] of Object.entries(cfg.upstream_groups)) {
      drafts[gid] = (g.bootstrap ?? []).join(", ");
    }
    setBootstrapDrafts(drafts);
  };

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const cfg = await api.getConfig();
        if (!active) return;
        setConfig(cfg);
        syncBootstrapDrafts(cfg);
        onConfigSynced(cfg);
      } catch (err) {
        if (!active) return;
        setToast({
          kind: "err",
          text: err instanceof ApiClientError ? err.message : "读取配置失败",
        });
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [onConfigSynced]);

  const runPreview = useCallback(async (profile: PresetProfile) => {
    try {
      const res = await api.previewPreset(profile);
      setPreviewPipeline(res.pipeline);
      setPreviewReport(res.report);
    } catch (err) {
      setToast({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "预览编译失败",
      });
    }
  }, []);

  useEffect(() => {
    if (!config) return;
    const timer = window.setTimeout(() => {
      void runPreview(config.preset_profile);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [config?.preset_profile, runPreview]);

  if (loading || !config) {
    return (
      <div className="glass-dense rounded-[24px] p-8 text-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
        正在加载实时配置与编译预览...
      </div>
    );
  }

  const profile = config.preset_profile;
  const primaryCacheId = profile.cache_id;
  const primaryCache = config.caches[primaryCacheId];
  const proxies = config.proxies ?? {};

  const updateProfile = (patch: Partial<PresetProfile>) => {
    setConfig((prev) =>
      prev
        ? {
            ...prev,
            preset_profile: { ...prev.preset_profile, ...patch },
          }
        : prev
    );
  };

  const handleApply = async (targetMode?: "preset" | "custom") => {
    for (const [gid, grp] of Object.entries(config.upstream_groups)) {
      if (grp.upstreams.length === 0) {
        setToast({ kind: "err", text: `上游分组 ${gid} 至少需要保留 1 条 DNS 服务器` });
        return;
      }
      for (const ep of grp.upstreams) {
        if (!ep.id.trim() || !ep.url.trim()) {
          setToast({ kind: "err", text: `上游分组 ${gid} 存在未填写 ID 或 URL 的端点` });
          return;
        }
      }
    }

    setSaving(true);
    setToast(null);
    setValidationErrors([]);
    try {
      const nextMode = targetMode ?? "preset";
      const candidate: HarukaConfig = {
        ...config,
        mode: nextMode,
        pipelines:
          nextMode === "custom" && previewPipeline
            ? { ...config.pipelines, main: previewPipeline }
            : config.pipelines,
      };
      const res = await api.applyConfig(candidate);
      setConfig(res.config);
      syncBootstrapDrafts(res.config);
      onConfigSynced(res.config);
      if (nextMode === "custom") {
        navigate("/studio");
        return;
      }
      setToast({ kind: "ok", text: "已原子热重载（ArcSwap），在线查询零中断" });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setToast({ kind: "err", text: err.message });
        if (err.report?.errors?.length) {
          setValidationErrors(err.report.errors.map((e) => `[${e.code}] ${e.message}`));
        }
      } else {
        setToast({ kind: "err", text: "应用配置失败" });
      }
    } finally {
      setSaving(false);
    }
  };

  const addProxy = () => {
    let idx = Object.keys(proxies).length + 1;
    let key = `proxy_${idx}`;
    while (proxies[key]) {
      idx += 1;
      key = `proxy_${idx}`;
    }
    setConfig((prev) =>
      prev
        ? {
            ...prev,
            proxies: {
              ...(prev.proxies ?? {}),
              [key]: { kind: "socks5", addr: "127.0.0.1:7890" },
            },
          }
        : prev
    );
  };

  const updateProxy = (name: string, patch: Partial<ProxyConfig>) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const cur = prev.proxies?.[name] ?? { kind: "socks5" as ProxyKind, addr: "127.0.0.1:7890" };
      return {
        ...prev,
        proxies: {
          ...(prev.proxies ?? {}),
          [name]: { ...cur, ...patch },
        },
      };
    });
  };

  const removeProxy = (name: string) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const nextProxies = { ...(prev.proxies ?? {}) };
      delete nextProxies[name];
      const nextGroups = { ...prev.upstream_groups };
      for (const [gk, gv] of Object.entries(nextGroups)) {
        if (gv.proxy_ref === name) {
          nextGroups[gk] = { ...gv, proxy_ref: undefined };
        }
      }
      return { ...prev, proxies: nextProxies, upstream_groups: nextGroups };
    });
  };

  const updateGroup = (gid: string, updater: (cur: UpstreamGroupConfig) => UpstreamGroupConfig) => {
    setConfig((prev) => {
      if (!prev || !prev.upstream_groups[gid]) return prev;
      return {
        ...prev,
        upstream_groups: {
          ...prev.upstream_groups,
          [gid]: updater(prev.upstream_groups[gid]),
        },
      };
    });
  };

  const handleCreateGroup = () => {
    const clean = newGroupName.trim();
    if (!clean) {
      setToast({ kind: "err", text: "请输入新上游分组名称（如 stream_media / domestic_bak）" });
      return;
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(clean)) {
      setToast({ kind: "err", text: "分组名称仅支持字母、数字、下划线或连字符" });
      return;
    }
    if (config.upstream_groups[clean]) {
      setToast({ kind: "err", text: `上游分组 '${clean}' 已存在` });
      return;
    }
    setConfig((prev) =>
      prev
        ? {
            ...prev,
            upstream_groups: {
              ...prev.upstream_groups,
              [clean]: {
                upstreams: [{ id: "dns_1", url: "https://1.1.1.1/dns-query" }],
                bootstrap: [],
                strategy: "concurrent",
                timeout_ms: 2500,
              },
            },
          }
        : prev
    );
    setBootstrapDrafts((prev) => ({ ...prev, [clean]: "" }));
    setNewGroupName("");
    setAddingGroup(false);
    setToast(null);
  };

  const handleDeleteGroup = (gid: string) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const nextGroups = { ...prev.upstream_groups };
      delete nextGroups[gid];
      return { ...prev, upstream_groups: nextGroups };
    });
    setBootstrapDrafts((prev) => {
      const next = { ...prev };
      delete next[gid];
      return next;
    });
  };

  const addBlankEndpoint = (gid: string) => {
    updateGroup(gid, (group) => ({
      ...group,
      upstreams: [
        ...group.upstreams,
        { id: nextUniqueEndpointId(group.upstreams, "dns"), url: "" },
      ],
    }));
  };

  const addTemplateEndpoint = (gid: string, tpl: { id: string; url: string }) => {
    updateGroup(gid, (group) => {
      if (group.upstreams.some((u) => u.url.trim().toLowerCase() === tpl.url.toLowerCase())) {
        return group;
      }
      return {
        ...group,
        upstreams: [
          ...group.upstreams,
          { id: nextUniqueEndpointId(group.upstreams, tpl.id), url: tpl.url },
        ],
      };
    });
  };

  const updateEndpoint = (gid: string, epIdx: number, patch: Partial<UpstreamEndpointConfig>) => {
    updateGroup(gid, (group) => {
      const nextUps = [...group.upstreams];
      nextUps[epIdx] = { ...nextUps[epIdx], ...patch };
      return { ...group, upstreams: nextUps };
    });
  };

  const removeEndpoint = (gid: string, epIdx: number) => {
    updateGroup(gid, (group) => {
      if (group.upstreams.length <= 1) return group;
      return {
        ...group,
        upstreams: group.upstreams.filter((_, idx) => idx !== epIdx),
      };
    });
  };

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
      {/* Left 8 cols */}
      <div className="flex flex-col gap-4 xl:col-span-8">
        {/* Scenario Presets */}
        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-[15px] font-semibold">一键分流场景预设</h2>
              <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                切换预设或微调开关后，右侧实时调用后端编译器生成标准 DAG 并校验
              </p>
            </div>
            <span className="rounded-full bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
              {config.mode === "preset" ? "Preset 驱动中" : "当前为自定义画布"}
            </span>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            {SCENARIO_CARDS.map((item) => {
              const active = profile.scenario === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => updateProfile(item.patch)}
                  className={[
                    "cursor-pointer rounded-2xl border p-3.5 text-left transition-all",
                    active
                      ? "border-[var(--color-accent)] bg-sky-500/12 shadow-[0_8px_24px_-8px_rgba(0,113,227,0.35)]"
                      : "hover:bg-white/35 dark:hover:bg-white/6",
                  ].join(" ")}
                  style={
                    active
                      ? undefined
                      : { borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }
                  }
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold">{item.title}</span>
                    <span className="rounded-full bg-sky-500/15 px-2 py-0.5 text-[10px] font-medium text-sky-600 dark:text-sky-400">
                      {item.badge}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[12px] leading-relaxed" style={{ color: "var(--ink-muted)" }}>
                    {item.desc}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        {/* Inbound Listeners */}
        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 text-sky-500" />
            <h2 className="text-[15px] font-semibold">全协议入站监听端口</h2>
          </div>
          <div className="mt-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {config.listeners.map((l, idx) => (
              <div
                key={l.id}
                className="flex flex-col gap-2 rounded-2xl border p-3"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[12px] font-semibold uppercase">
                    {l.id} · {l.protocol}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setConfig((prev) => {
                        if (!prev) return prev;
                        const next = [...prev.listeners];
                        next[idx] = { ...next[idx], enabled: !next[idx].enabled };
                        return { ...prev, listeners: next };
                      })
                    }
                    className={[
                      "cursor-pointer rounded-full px-2.5 py-0.5 text-[11px] font-medium",
                      l.enabled
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                        : "bg-slate-400/20 text-slate-500",
                    ].join(" ")}
                  >
                    {l.enabled ? "启用" : "停用"}
                  </button>
                </div>
                <input
                  type="text"
                  value={l.listen}
                  onChange={(e) => {
                    const val = e.target.value;
                    setConfig((prev) => {
                      if (!prev) return prev;
                      const next = [...prev.listeners];
                      next[idx] = { ...next[idx], listen: val };
                      return { ...prev, listeners: next };
                    });
                  }}
                  className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px] outline-none"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                />
              </div>
            ))}
          </div>
        </section>

        {/* Upstreams & Proxies */}
        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-sky-500" />
              <div>
                <h2 className="text-[15px] font-semibold">上游分组与出站代理配置</h2>
                <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                  支持任意增删 DNS 服务器（UDP / TCP / DoT / DoH / DoH3 / DoQ）、Bootstrap 与代理账密
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setAddingGroup((v) => !v)}
                className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1 text-[11px] font-medium text-[var(--color-accent)]"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>新增上游分组</span>
              </button>
              <button
                type="button"
                onClick={addProxy}
                className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1 text-[11px] font-medium"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>新增代理</span>
              </button>
            </div>
          </div>

          {addingGroup && (
            <div
              className="mt-3 flex flex-col gap-2 rounded-2xl border p-3 sm:flex-row sm:items-center"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              <input
                type="text"
                value={newGroupName}
                onChange={(e) => setNewGroupName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleCreateGroup();
                  }
                }}
                placeholder="输入新分组名称，例如 stream_media 或 domestic_bak"
                className="min-w-0 flex-1 rounded-xl border px-3 py-1.5 font-mono text-[12px] outline-none"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
              />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCreateGroup}
                  className="cursor-pointer rounded-xl bg-[var(--color-accent)] px-3 py-1.5 text-[12px] font-medium text-white"
                >
                  创建分组
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAddingGroup(false);
                    setNewGroupName("");
                  }}
                  className="glass-pill cursor-pointer rounded-xl px-3 py-1.5 text-[12px]"
                >
                  取消
                </button>
              </div>
            </div>
          )}

          {/* Preset Group Bindings */}
          <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <label
              className="flex items-center justify-between gap-2 rounded-2xl border px-3 py-2 text-[12px]"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              <span className="shrink-0 font-medium text-emerald-600 dark:text-emerald-400">
                国内分流绑定
              </span>
              <select
                value={profile.cn_upstream_group}
                onChange={(e) => updateProfile({ cn_upstream_group: e.target.value })}
                className="min-w-0 max-w-[180px] rounded-lg border px-2 py-1 font-mono text-[11px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
              >
                {!config.upstream_groups[profile.cn_upstream_group] && (
                  <option value={profile.cn_upstream_group}>{profile.cn_upstream_group}</option>
                )}
                {Object.keys(config.upstream_groups).map((gid) => (
                  <option key={gid} value={gid}>
                    {gid}
                  </option>
                ))}
              </select>
            </label>

            <label
              className="flex items-center justify-between gap-2 rounded-2xl border px-3 py-2 text-[12px]"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              <span className="shrink-0 font-medium text-indigo-600 dark:text-indigo-400">
                海外分流绑定
              </span>
              <select
                value={profile.overseas_upstream_group}
                onChange={(e) => updateProfile({ overseas_upstream_group: e.target.value })}
                className="min-w-0 max-w-[180px] rounded-lg border px-2 py-1 font-mono text-[11px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
              >
                {!config.upstream_groups[profile.overseas_upstream_group] && (
                  <option value={profile.overseas_upstream_group}>
                    {profile.overseas_upstream_group}
                  </option>
                )}
                {Object.keys(config.upstream_groups).map((gid) => (
                  <option key={gid} value={gid}>
                    {gid}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {Object.keys(proxies).length > 0 && (
            <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {Object.entries(proxies).map(([name, px]) => {
                const authOpen =
                  expandedProxyAuth[name] || Boolean(px.username) || Boolean(px.password);
                return (
                  <div
                    key={name}
                    className="flex flex-col gap-2 rounded-2xl border p-2.5"
                    style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[11px] font-semibold">{name}</span>
                      <select
                        value={px.kind}
                        onChange={(e) => updateProxy(name, { kind: e.target.value as ProxyKind })}
                        className="rounded-lg border px-2 py-1 font-mono text-[11px]"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      >
                        <option value="socks5">socks5</option>
                        <option value="http">http</option>
                      </select>
                      <input
                        type="text"
                        value={px.addr}
                        onChange={(e) => updateProxy(name, { addr: e.target.value })}
                        placeholder="127.0.0.1:7890"
                        className="min-w-[110px] flex-1 rounded-lg border px-2 py-1 font-mono text-[11px] outline-none"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedProxyAuth((prev) => ({ ...prev, [name]: !authOpen }))
                        }
                        title="展开/折叠可选用户名与密码"
                        className="inline-flex cursor-pointer items-center gap-0.5 rounded-lg border px-2 py-1 text-[10px] font-medium"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      >
                        <KeyRound className="h-3 w-3" />
                        <span>账密</span>
                        {authOpen ? (
                          <ChevronUp className="h-3 w-3" />
                        ) : (
                          <ChevronDown className="h-3 w-3" />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => removeProxy(name)}
                        title="删除代理"
                        className="cursor-pointer rounded-lg p-1 text-rose-500 hover:bg-rose-500/15"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>

                    {authOpen && (
                      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                        <input
                          type="text"
                          value={px.username ?? ""}
                          onChange={(e) =>
                            updateProxy(name, { username: e.target.value || undefined })
                          }
                          placeholder="可选用户名"
                          autoComplete="off"
                          className="min-w-0 rounded-lg border px-2 py-1 font-mono text-[11px] outline-none"
                          style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                        />
                        <input
                          type="password"
                          value={px.password ?? ""}
                          onChange={(e) =>
                            updateProxy(name, { password: e.target.value || undefined })
                          }
                          placeholder="可选密码"
                          autoComplete="new-password"
                          className="min-w-0 rounded-lg border px-2 py-1 font-mono text-[11px] outline-none"
                          style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                        />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          <div className="mt-3.5 grid grid-cols-1 gap-3">
            {Object.entries(config.upstream_groups).map(([gid, group]) => {
              const isCnPrimary = gid === profile.cn_upstream_group;
              const isOverseasPrimary = gid === profile.overseas_upstream_group;
              const referenced =
                isCnPrimary || isOverseasPrimary || isGroupReferencedByPipelines(config, gid);
              const tplScope = isCnPrimary
                ? "cn"
                : isOverseasPrimary
                ? "overseas"
                : customTplScope[gid] ?? "overseas";
              const templates =
                tplScope === "cn" ? CN_UPSTREAM_TEMPLATES : OVERSEAS_UPSTREAM_TEMPLATES;

              return (
                <div
                  key={gid}
                  className="flex flex-col gap-3 rounded-2xl border p-3.5"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                >
                  {/* Group Header */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[13px] font-semibold">{gid}</span>
                      {isCnPrimary && (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
                          国内主用
                        </span>
                      )}
                      {isOverseasPrimary && (
                        <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-medium text-indigo-600 dark:text-indigo-400">
                          海外主用
                        </span>
                      )}
                      {!isCnPrimary && !isOverseasPrimary && (
                        <span
                          className="rounded-full bg-slate-500/15 px-2 py-0.5 text-[10px] font-medium"
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          自定义分组
                        </span>
                      )}
                      <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                        {group.upstreams.length} 个端点
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <select
                        value={group.strategy}
                        onChange={(e) =>
                          updateGroup(gid, (cur) => ({
                            ...cur,
                            strategy: e.target.value as UpstreamStrategy,
                          }))
                        }
                        className="rounded-lg border px-2 py-1 text-[11px]"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      >
                        <option value="concurrent">concurrent</option>
                        <option value="fastest">fastest</option>
                        <option value="sequential">sequential</option>
                      </select>
                      <select
                        value={group.proxy_ref ?? ""}
                        onChange={(e) =>
                          updateGroup(gid, (cur) => ({
                            ...cur,
                            proxy_ref: e.target.value || undefined,
                          }))
                        }
                        className="rounded-lg border px-2 py-1 text-[11px]"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      >
                        <option value="">直连</option>
                        {Object.keys(proxies).map((pk) => (
                          <option key={pk} value={pk}>
                            代理: {pk}
                          </option>
                        ))}
                      </select>
                      {!referenced && (
                        <button
                          type="button"
                          onClick={() => handleDeleteGroup(gid)}
                          title="删除未被引用的自定义分组"
                          className="cursor-pointer rounded-lg p-1 text-rose-500 transition hover:bg-rose-500/15"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Endpoints List */}
                  <div className="flex flex-col gap-2">
                    {group.upstreams.map((ep, epIdx) => {
                      const canDelete = group.upstreams.length > 1;
                      return (
                        <div
                          key={`${gid}-${epIdx}`}
                          className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-2"
                        >
                          <input
                            type="text"
                            value={ep.id}
                            onChange={(e) => updateEndpoint(gid, epIdx, { id: e.target.value })}
                            placeholder="标识 id"
                            aria-label="上游标识"
                            className="w-full rounded-xl border px-2.5 py-1.5 font-mono text-[11px] outline-none sm:w-32 sm:shrink-0"
                            style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                          />
                          <div className="flex min-w-0 flex-1 items-center gap-1.5">
                            <input
                              type="text"
                              value={ep.url}
                              onChange={(e) => updateEndpoint(gid, epIdx, { url: e.target.value })}
                              placeholder="udp:// | tcp:// | tcp+pipeline:// | tls:// | https:// | h3:// | quic:// | doq://"
                              aria-label="上游 URL"
                              className="min-w-0 flex-1 rounded-xl border px-2.5 py-1.5 font-mono text-[11px] outline-none"
                              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                            />
                            <button
                              type="button"
                              disabled={!canDelete}
                              onClick={() => removeEndpoint(gid, epIdx)}
                              title={canDelete ? "删除此上游 DNS" : "每个分组至少保留 1 条上游 DNS"}
                              className="shrink-0 cursor-pointer rounded-lg p-1.5 text-rose-500 transition hover:bg-rose-500/15 disabled:cursor-not-allowed disabled:opacity-35"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {/* Quick Add + Templates */}
                  <div className="flex flex-col gap-2 border-t pt-2.5" style={{ borderColor: "var(--glass-border-subtle)" }}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => addBlankEndpoint(gid)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-full bg-[var(--color-accent)]/12 px-2.5 py-1 text-[11px] font-medium text-[var(--color-accent)] transition hover:bg-[var(--color-accent)]/20"
                      >
                        <Plus className="h-3 w-3" />
                        <span>+ 添加上游 DNS</span>
                      </button>

                      {!isCnPrimary && !isOverseasPrimary && (
                        <div className="inline-flex rounded-full border p-0.5 text-[10px]" style={{ borderColor: "var(--glass-border-subtle)" }}>
                          <button
                            type="button"
                            onClick={() =>
                              setCustomTplScope((prev) => ({ ...prev, [gid]: "cn" }))
                            }
                            className={[
                              "cursor-pointer rounded-full px-2 py-0.5",
                              tplScope === "cn" ? "bg-[var(--color-accent)] text-white" : "",
                            ].join(" ")}
                          >
                            国内模板
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setCustomTplScope((prev) => ({ ...prev, [gid]: "overseas" }))
                            }
                            className={[
                              "cursor-pointer rounded-full px-2 py-0.5",
                              tplScope === "overseas" ? "bg-[var(--color-accent)] text-white" : "",
                            ].join(" ")}
                          >
                            海外模板
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[10px] font-medium" style={{ color: "var(--ink-muted)" }}>
                        常用模板一键添加：
                      </span>
                      {templates.map((tpl) => {
                        const exists = group.upstreams.some(
                          (u) => u.url.trim().toLowerCase() === tpl.url.toLowerCase()
                        );
                        return (
                          <button
                            key={tpl.url}
                            type="button"
                            disabled={exists}
                            onClick={() => addTemplateEndpoint(gid, tpl)}
                            title={exists ? `已包含 ${tpl.url}` : `添加 ${tpl.url}`}
                            className={[
                              "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium transition",
                              exists
                                ? "cursor-default border-emerald-500/30 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                                : "cursor-pointer hover:bg-white/50 dark:hover:bg-white/10",
                            ].join(" ")}
                            style={
                              exists
                                ? undefined
                                : { borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }
                            }
                          >
                            {exists ? <Check className="h-2.5 w-2.5" /> : <Plus className="h-2.5 w-2.5" />}
                            <span>{tpl.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Bootstrap DNS & Timeout */}
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    <label className="flex flex-col gap-1 text-[11px] sm:col-span-2">
                      <span style={{ color: "var(--ink-muted)" }}>Bootstrap DNS（逗号分隔 IP:Port）</span>
                      <input
                        type="text"
                        value={bootstrapDrafts[gid] ?? (group.bootstrap ?? []).join(", ")}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setBootstrapDrafts((prev) => ({ ...prev, [gid]: raw }));
                          const parsed = raw
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean);
                          updateGroup(gid, (cur) => ({ ...cur, bootstrap: parsed }));
                        }}
                        placeholder="如 223.5.5.5:53, 119.29.29.29:53"
                        className="min-w-0 rounded-xl border px-2.5 py-1 font-mono text-[11px] outline-none"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      />
                    </label>
                    <label className="flex flex-col gap-1 text-[11px]">
                      <span style={{ color: "var(--ink-muted)" }}>超时 timeout_ms</span>
                      <input
                        type="number"
                        min={100}
                        max={30000}
                        value={group.timeout_ms}
                        onChange={(e) =>
                          updateGroup(gid, (cur) => ({
                            ...cur,
                            timeout_ms: Math.max(100, Number(e.target.value) || 2500),
                          }))
                        }
                        className="min-w-0 rounded-xl border px-2.5 py-1 font-mono text-[11px] outline-none"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      />
                    </label>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Fine-Grained Switches */}
        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-sky-500" />
              <h2 className="text-[15px] font-semibold">核心分流、缓存与 IPv6 策略</h2>
            </div>

            <div
              className="inline-flex rounded-full border p-0.5 text-[11px] font-medium"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              {(
                [
                  { id: "strip_aaaa", label: "彻底剥离 AAAA" },
                  { id: "prefer_ipv4", label: "IPv4 优先" },
                  { id: "normal", label: "双栈放行" },
                ] as { id: Ipv6Policy; label: string }[]
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => updateProfile({ ipv6_policy: opt.id })}
                  className={[
                    "cursor-pointer rounded-full px-2.5 py-1 transition",
                    profile.ipv6_policy === opt.id ? "bg-[var(--color-accent)] text-white" : "",
                  ].join(" ")}
                  style={profile.ipv6_policy === opt.id ? undefined : { color: "var(--ink-secondary)" }}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {(
              [
                {
                  label: "拦截 Type 65 (HTTPS/SVCB)",
                  desc: "防止客户端经由 ipv6hint / ECH 绕过分流",
                  checked: profile.block_type65,
                  toggle: () => updateProfile({ block_type65: !profile.block_type65 }),
                },
                {
                  label: "Apple 域名竞速优化",
                  desc: "优先国内 CDN，主路超时自动回退备用上游",
                  checked: profile.apple_optimization,
                  toggle: () => updateProfile({ apple_optimization: !profile.apple_optimization }),
                },
                {
                  label: "严格防 DNS 泄漏",
                  desc: "未知域名不发国内上游，直走海外加密组",
                  checked: profile.dns_leak_guard,
                  toggle: () => updateProfile({ dns_leak_guard: !profile.dns_leak_guard }),
                },
                {
                  label: "流媒体独立分流",
                  desc: "匹配流媒体规则集后指向海外代理组",
                  checked: profile.stream_media_split,
                  toggle: () => updateProfile({ stream_media_split: !profile.stream_media_split }),
                },
                {
                  label: "AdBlock 广告过滤",
                  desc: "启用广告与追踪规则集阻断（返回 0.0.0.0）",
                  checked: profile.adblock,
                  toggle: () => updateProfile({ adblock: !profile.adblock }),
                },
                {
                  label: "静态 Hosts 与 Domain Redirect",
                  desc: "优先匹配本地 Hosts 与 CNAME 重定向映射",
                  checked: profile.enable_hosts && profile.enable_redirect,
                  toggle: () => {
                    const next = !(profile.enable_hosts && profile.enable_redirect);
                    updateProfile({ enable_hosts: next, enable_redirect: next });
                  },
                },
                {
                  label: "Cloudflare IP 优选",
                  desc: "对命中 Cloudflare CIDR 的响应进行节点优选洗牌",
                  checked: Boolean(profile.cloudflare_opt?.enabled),
                  toggle: () =>
                    updateProfile({
                      cloudflare_opt: {
                        ...(profile.cloudflare_opt ?? {}),
                        enabled: !profile.cloudflare_opt?.enabled,
                      },
                    }),
                },
                {
                  label: "策略隔离缓存 & Prefetch 预取",
                  desc: "启用 Scoped Lazy Cache 并开启热点过期前主动续期",
                  checked: profile.enable_cache && Boolean(primaryCache?.prefetch ?? true),
                  toggle: () => {
                    const nextEnable = !profile.enable_cache;
                    updateProfile({ enable_cache: nextEnable });
                    if (primaryCache) {
                      setConfig((prev) =>
                        prev
                          ? {
                              ...prev,
                              caches: {
                                ...prev.caches,
                                [primaryCacheId]: { ...primaryCache, prefetch: nextEnable },
                              },
                            }
                          : prev
                      );
                    }
                  },
                },
              ] as const
            ).map((item) => (
              <button
                key={item.label}
                type="button"
                onClick={item.toggle}
                className="flex cursor-pointer items-center justify-between gap-3 rounded-2xl border p-3.5 text-left transition hover:bg-white/35 dark:hover:bg-white/6"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <div className="min-w-0">
                  <div className="text-[13px] font-medium">{item.label}</div>
                  <div className="mt-0.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    {item.desc}
                  </div>
                </div>
                <span
                  className={[
                    "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors",
                    item.checked ? "bg-[var(--color-accent)]" : "bg-slate-400/40",
                  ].join(" ")}
                >
                  <span
                    className={[
                      "inline-block h-4.5 w-4.5 transform rounded-full bg-white shadow transition-transform",
                      item.checked ? "translate-x-5.5" : "translate-x-1",
                    ].join(" ")}
                  />
                </span>
              </button>
            ))}
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <label className="flex flex-col gap-1 text-[12px]">
              <span style={{ color: "var(--ink-muted)" }}>Fallback 触发阈值 (ms)</span>
              <input
                type="number"
                min={20}
                max={10000}
                value={profile.fallback_threshold_ms}
                onChange={(e) =>
                  updateProfile({ fallback_threshold_ms: Math.max(20, Number(e.target.value) || 250) })
                }
                className="rounded-xl border px-3 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1 text-[12px]">
              <span style={{ color: "var(--ink-muted)" }}>TTL Min / Max (s)</span>
              <div className="flex items-center gap-1.5">
                <input
                  type="number"
                  min={0}
                  value={profile.ttl_min ?? 60}
                  onChange={(e) => updateProfile({ ttl_min: Number(e.target.value) || 0 })}
                  className="w-1/2 rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                />
                <input
                  type="number"
                  min={1}
                  value={profile.ttl_max ?? 3600}
                  onChange={(e) => updateProfile({ ttl_max: Number(e.target.value) || 3600 })}
                  className="w-1/2 rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                />
              </div>
            </label>
            <label className="flex flex-col gap-1 text-[12px]">
              <span style={{ color: "var(--ink-muted)" }}>静态 ECS / 模式</span>
              <select
                value={profile.ecs?.mode ?? "pass_through"}
                onChange={(e) =>
                  updateProfile({
                    ecs: {
                      mode: e.target.value as "pass_through" | "strip" | "client_ip" | "static",
                      static_subnet: profile.ecs?.static_subnet ?? "110.34.181.0/24",
                      v4_prefix: profile.ecs?.v4_prefix ?? 24,
                      v6_prefix: profile.ecs?.v6_prefix ?? 56,
                    },
                  })
                }
                className="rounded-xl border px-3 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <option value="pass_through">pass_through</option>
                <option value="client_ip">client_ip</option>
                <option value="static">static</option>
                <option value="strip">strip</option>
              </select>
            </label>
          </div>
        </section>
      </div>

      {/* Right 4 cols: Live Compiled DAG Preview */}
      <aside className="flex flex-col gap-4 xl:col-span-4">
        <div className="glass-panel sticky top-5 flex flex-col gap-4 rounded-[24px] p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-sky-500" />
              <h2 className="text-[15px] font-semibold">编译后 DAG 阶段预览</h2>
            </div>
            <span className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
              {previewPipeline ? `${previewPipeline.nodes.length} 节点 · ${previewPipeline.edges.length} 边` : "编译中"}
            </span>
          </div>

          {previewReport && !previewReport.valid && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/12 p-3 text-[11px] text-amber-700 dark:text-amber-300">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-3.5 w-3.5" />
                <span>预设校验警告/错误</span>
              </div>
              <ul className="mt-1 list-disc pl-4">
                {(previewReport.errors ?? []).map((e, i) => (
                  <li key={i}>{e.message}</li>
                ))}
              </ul>
            </div>
          )}

          <ol className="relative flex max-h-[340px] flex-col gap-2 overflow-y-auto pl-4 before:absolute before:bottom-3 before:left-1.5 before:top-3 before:w-[2px] before:bg-sky-500/30">
            {(previewPipeline?.nodes ?? []).map((node) => (
              <li
                key={node.id}
                className="relative rounded-xl border px-3 py-2 text-[12px] leading-snug"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
              >
                <span className="absolute -left-[15px] top-3 h-2.5 w-2.5 rounded-full border-2 border-white bg-sky-500 dark:border-slate-900" />
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium">{node.ui?.label ?? node.id}</span>
                  <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                    {node.type}
                  </span>
                </div>
              </li>
            ))}
          </ol>

          {toast && (
            <div
              className={[
                "rounded-xl border px-3 py-2 text-[12px]",
                toast.kind === "ok"
                  ? "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/12 text-rose-600 dark:text-rose-400",
              ].join(" ")}
            >
              {toast.text}
            </div>
          )}

          {validationErrors.length > 0 && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-2.5 text-[11px] text-rose-600 dark:text-rose-400">
              {validationErrors.map((msg, i) => (
                <div key={i}>{msg}</div>
              ))}
            </div>
          )}

          <div className="flex flex-col gap-2 pt-1">
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleApply("preset")}
              className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-2xl bg-[var(--color-accent)] px-4 py-2.5 text-[13px] font-semibold text-white shadow-[0_10px_24px_-6px_rgba(0,113,227,0.55)] transition hover:brightness-110 disabled:opacity-60"
            >
              {toast?.kind === "ok" ? <Check className="h-4 w-4" /> : <RefreshCw className={["h-4 w-4", saving ? "animate-spin" : ""].join(" ")} />}
              <span>{saving ? "正在校验并热重载..." : "保存并原子热重载"}</span>
            </button>

            <button
              type="button"
              disabled={saving}
              onClick={() => void handleApply("custom")}
              className="glass-pill inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-2xl px-4 py-2.5 text-[13px] font-medium transition hover:bg-white/60 dark:hover:bg-white/12 disabled:opacity-60"
              style={{ color: "var(--ink-primary)" }}
            >
              <Sparkles className="h-4 w-4 text-indigo-500" />
              <span>转为自定义 DAG 画布编排</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div
            className="flex items-center gap-2 rounded-xl border p-2.5 text-[11px]"
            style={{ borderColor: "var(--glass-border-subtle)", color: "var(--ink-muted)" }}
          >
            <Server className="h-4 w-4 shrink-0 text-emerald-500" />
            <span>转为自定义画布后将保留当前已编译 DAG、规则集与内存缓存。</span>
          </div>
        </div>
      </aside>
    </div>
  );
}
