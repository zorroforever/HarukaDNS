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
import { useI18n } from "../lib/i18n";
import type { MessageKey } from "../locales/zh";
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
  titleKey: MessageKey;
  descKey: MessageKey;
  badgeKey: MessageKey;
  patch: Partial<PresetProfile>;
}[] = [
  {
    id: "cn_split",
    titleKey: "quick.sc.cnSplit.title",
    descKey: "quick.sc.cnSplit.desc",
    badgeKey: "quick.sc.cnSplit.badge",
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
    titleKey: "quick.sc.ipv4.title",
    descKey: "quick.sc.ipv4.desc",
    badgeKey: "quick.sc.ipv4.badge",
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
    titleKey: "quick.sc.antiLeak.title",
    descKey: "quick.sc.antiLeak.desc",
    badgeKey: "quick.sc.antiLeak.badge",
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
    titleKey: "quick.sc.adblock.title",
    descKey: "quick.sc.adblock.desc",
    badgeKey: "quick.sc.adblock.badge",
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

const CN_UPSTREAM_TEMPLATES: { labelKey: MessageKey; id: string; url: string }[] = [
  { labelKey: "quick.tpl.alidnsDoh", id: "alidns_doh", url: "https://dns.alidns.com/dns-query" },
  { labelKey: "quick.tpl.alidnsDoq", id: "alidns_doq", url: "quic://dns.alidns.com:853" },
  { labelKey: "quick.tpl.dnspodDoh", id: "dnspod_doh", url: "https://doh.pub/dns-query" },
  { labelKey: "quick.tpl.alidnsUdp", id: "alidns_udp", url: "udp://223.5.5.5:53" },
  { labelKey: "quick.tpl.dnspodUdp", id: "dnspod_udp", url: "udp://119.29.29.29:53" },
];

const OVERSEAS_UPSTREAM_TEMPLATES: { labelKey: MessageKey; id: string; url: string }[] = [
  { labelKey: "quick.tpl.cfDoh", id: "cf_doh", url: "https://1.1.1.1/dns-query" },
  { labelKey: "quick.tpl.cfDot", id: "cf_dot", url: "tls://1.1.1.1:853" },
  { labelKey: "quick.tpl.googleDoh", id: "google_doh", url: "https://dns.google/dns-query" },
  { labelKey: "quick.tpl.googleDot", id: "google_dot", url: "tls://8.8.8.8:853" },
  { labelKey: "quick.tpl.quad9Doh", id: "quad9_doh", url: "https://dns.quad9.net/dns-query" },
  { labelKey: "quick.tpl.adguardDoq", id: "adguard_doq", url: "quic://dns.adguard-dns.com:853" },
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
  const { t } = useI18n();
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
          text: err instanceof ApiClientError ? err.message : t("quick.errLoad"),
        });
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [onConfigSynced, t]);

  const runPreview = useCallback(async (profile: PresetProfile) => {
    try {
      const res = await api.previewPreset(profile);
      setPreviewPipeline(res.pipeline);
      setPreviewReport(res.report);
    } catch (err) {
      setToast({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("quick.errPreview"),
      });
    }
  }, [t]);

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
        {t("quick.loading")}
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
        setToast({ kind: "err", text: t("quick.errEmptyGroupUpstreams", { gid }) });
        return;
      }
      for (const ep of grp.upstreams) {
        if (!ep.id.trim() || !ep.url.trim()) {
          setToast({ kind: "err", text: t("quick.errEmptyEndpoint", { gid }) });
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
      setToast({ kind: "ok", text: t("quick.okReloaded") });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setToast({ kind: "err", text: err.message });
        if (err.report?.errors?.length) {
          setValidationErrors(err.report.errors.map((e) => `[${e.code}] ${e.message}`));
        }
      } else {
        setToast({ kind: "err", text: t("quick.errApply") });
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
      setToast({ kind: "err", text: t("quick.errEmptyGroupName") });
      return;
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(clean)) {
      setToast({ kind: "err", text: t("quick.errInvalidGroupName") });
      return;
    }
    if (config.upstream_groups[clean]) {
      setToast({ kind: "err", text: t("quick.errDuplicateGroup", { name: clean }) });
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
              <h2 className="text-[15px] font-semibold">{t("quick.scenarioTitle")}</h2>
              <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("quick.scenarioSubtitle")}
              </p>
            </div>
            <span className="rounded-full bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
              {config.mode === "preset" ? t("quick.modePresetBadge") : t("quick.modeCustomBadge")}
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
                    <span className="text-[13px] font-semibold">{t(item.titleKey)}</span>
                    <span className="rounded-full bg-sky-500/15 px-2 py-0.5 text-[10px] font-medium text-sky-600 dark:text-sky-400">
                      {t(item.badgeKey)}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[12px] leading-relaxed" style={{ color: "var(--ink-muted)" }}>
                    {t(item.descKey)}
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
            <h2 className="text-[15px] font-semibold">{t("quick.listenersTitle")}</h2>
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
                    {l.enabled ? t("quick.enabled") : t("quick.disabled")}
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
                <h2 className="text-[15px] font-semibold">{t("quick.upstreamsTitle")}</h2>
                <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                  {t("quick.upstreamsSubtitle")}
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
                <span>{t("quick.addGroupBtn")}</span>
              </button>
              <button
                type="button"
                onClick={addProxy}
                className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1 text-[11px] font-medium"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("quick.addProxyBtn")}</span>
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
                placeholder={t("quick.newGroupPlaceholder")}
                className="min-w-0 flex-1 rounded-xl border px-3 py-1.5 font-mono text-[12px] outline-none"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
              />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCreateGroup}
                  className="cursor-pointer rounded-xl bg-[var(--color-accent)] px-3 py-1.5 text-[12px] font-medium text-white"
                >
                  {t("quick.createGroupBtn")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAddingGroup(false);
                    setNewGroupName("");
                  }}
                  className="glass-pill cursor-pointer rounded-xl px-3 py-1.5 text-[12px]"
                >
                  {t("common.cancel")}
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
                {t("quick.cnBindingLabel")}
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
                {t("quick.overseasBindingLabel")}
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
                        title={t("quick.proxyAuthTitle")}
                        className="inline-flex cursor-pointer items-center gap-0.5 rounded-lg border px-2 py-1 text-[10px] font-medium"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      >
                        <KeyRound className="h-3 w-3" />
                        <span>{t("quick.proxyAuthBtn")}</span>
                        {authOpen ? (
                          <ChevronUp className="h-3 w-3" />
                        ) : (
                          <ChevronDown className="h-3 w-3" />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => removeProxy(name)}
                        title={t("quick.deleteProxyTitle")}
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
                          placeholder={t("quick.proxyUserPlaceholder")}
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
                          placeholder={t("quick.proxyPassPlaceholder")}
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
                          {t("quick.roleCnPrimary")}
                        </span>
                      )}
                      {isOverseasPrimary && (
                        <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] font-medium text-indigo-600 dark:text-indigo-400">
                          {t("quick.roleOverseasPrimary")}
                        </span>
                      )}
                      {!isCnPrimary && !isOverseasPrimary && (
                        <span
                          className="rounded-full bg-slate-500/15 px-2 py-0.5 text-[10px] font-medium"
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          {t("quick.roleCustom")}
                        </span>
                      )}
                      <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                        {t("quick.endpointCount", { count: group.upstreams.length })}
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
                        <option value="">{t("common.direct")}</option>
                        {Object.keys(proxies).map((pk) => (
                          <option key={pk} value={pk}>
                            {t("common.proxyPrefix", { name: pk })}
                          </option>
                        ))}
                      </select>
                      {!referenced && (
                        <button
                          type="button"
                          onClick={() => handleDeleteGroup(gid)}
                          title={t("quick.deleteGroupTitle")}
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
                            placeholder={t("quick.endpointIdPlaceholder")}
                            aria-label={t("quick.endpointIdAria")}
                            className="w-full rounded-xl border px-2.5 py-1.5 font-mono text-[11px] outline-none sm:w-32 sm:shrink-0"
                            style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                          />
                          <div className="flex min-w-0 flex-1 items-center gap-1.5">
                            <input
                              type="text"
                              value={ep.url}
                              onChange={(e) => updateEndpoint(gid, epIdx, { url: e.target.value })}
                              placeholder="udp:// | tcp:// | tcp+pipeline:// | tls:// | https:// | h3:// | quic:// | doq://"
                              aria-label={t("quick.endpointUrlAria")}
                              className="min-w-0 flex-1 rounded-xl border px-2.5 py-1.5 font-mono text-[11px] outline-none"
                              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                            />
                            <button
                              type="button"
                              disabled={!canDelete}
                              onClick={() => removeEndpoint(gid, epIdx)}
                              title={canDelete ? t("quick.deleteEndpointTitle") : t("quick.deleteEndpointMinTitle")}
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
                        <span>{t("quick.addEndpointBtn")}</span>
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
                            {t("quick.tplCnTab")}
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
                            {t("quick.tplOverseasTab")}
                          </button>
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[10px] font-medium" style={{ color: "var(--ink-muted)" }}>
                        {t("quick.tplLabel")}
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
                            title={exists ? t("quick.tplAddedTitle", { url: tpl.url }) : t("quick.tplAddTitle", { url: tpl.url })}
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
                            <span>{t(tpl.labelKey)}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Bootstrap DNS & Timeout */}
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    <label className="flex flex-col gap-1 text-[11px] sm:col-span-2">
                      <span style={{ color: "var(--ink-muted)" }}>{t("quick.bootstrapLabel")}</span>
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
                        placeholder={t("quick.bootstrapPlaceholder")}
                        className="min-w-0 rounded-xl border px-2.5 py-1 font-mono text-[11px] outline-none"
                        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                      />
                    </label>
                    <label className="flex flex-col gap-1 text-[11px]">
                      <span style={{ color: "var(--ink-muted)" }}>{t("quick.timeoutLabel")}</span>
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
              <h2 className="text-[15px] font-semibold">{t("quick.policyTitle")}</h2>
            </div>

            <div
              className="inline-flex rounded-full border p-0.5 text-[11px] font-medium"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              {(
                [
                  { id: "strip_aaaa", labelKey: "quick.ipv6.stripAaaa" },
                  { id: "prefer_ipv4", labelKey: "quick.ipv6.preferIpv4" },
                  { id: "normal", labelKey: "quick.ipv6.normal" },
                ] as { id: Ipv6Policy; labelKey: MessageKey }[]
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
                  {t(opt.labelKey)}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {(
              [
                {
                  labelKey: "quick.sw.type65.label" as const,
                  descKey: "quick.sw.type65.desc" as const,
                  checked: profile.block_type65,
                  toggle: () => updateProfile({ block_type65: !profile.block_type65 }),
                },
                {
                  labelKey: "quick.sw.apple.label" as const,
                  descKey: "quick.sw.apple.desc" as const,
                  checked: profile.apple_optimization,
                  toggle: () => updateProfile({ apple_optimization: !profile.apple_optimization }),
                },
                {
                  labelKey: "quick.sw.leak.label" as const,
                  descKey: "quick.sw.leak.desc" as const,
                  checked: profile.dns_leak_guard,
                  toggle: () => updateProfile({ dns_leak_guard: !profile.dns_leak_guard }),
                },
                {
                  labelKey: "quick.sw.stream.label" as const,
                  descKey: "quick.sw.stream.desc" as const,
                  checked: profile.stream_media_split,
                  toggle: () => updateProfile({ stream_media_split: !profile.stream_media_split }),
                },
                {
                  labelKey: "quick.sw.adblock.label" as const,
                  descKey: "quick.sw.adblock.desc" as const,
                  checked: profile.adblock,
                  toggle: () => updateProfile({ adblock: !profile.adblock }),
                },
                {
                  labelKey: "quick.sw.hostsRedirect.label" as const,
                  descKey: "quick.sw.hostsRedirect.desc" as const,
                  checked: profile.enable_hosts && profile.enable_redirect,
                  toggle: () => {
                    const next = !(profile.enable_hosts && profile.enable_redirect);
                    updateProfile({ enable_hosts: next, enable_redirect: next });
                  },
                },
                {
                  labelKey: "quick.sw.cf.label" as const,
                  descKey: "quick.sw.cf.desc" as const,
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
                  labelKey: "quick.sw.cache.label" as const,
                  descKey: "quick.sw.cache.desc" as const,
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
                key={item.labelKey}
                type="button"
                onClick={item.toggle}
                className="flex cursor-pointer items-center justify-between gap-3 rounded-2xl border p-3.5 text-left transition hover:bg-white/35 dark:hover:bg-white/6"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <div className="min-w-0">
                  <div className="text-[13px] font-medium">{t(item.labelKey)}</div>
                  <div className="mt-0.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    {t(item.descKey)}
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
              <span style={{ color: "var(--ink-muted)" }}>{t("quick.fallbackThresholdLabel")}</span>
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
              <span style={{ color: "var(--ink-muted)" }}>{t("quick.ttlRangeLabel")}</span>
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
              <span style={{ color: "var(--ink-muted)" }}>{t("quick.ecsModeLabel")}</span>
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
              <h2 className="text-[15px] font-semibold">{t("quick.previewTitle")}</h2>
            </div>
            <span className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
              {previewPipeline
                ? t("quick.previewStats", {
                    nodes: previewPipeline.nodes.length,
                    edges: previewPipeline.edges.length,
                  })
                : t("quick.previewCompiling")}
            </span>
          </div>

          {previewReport && !previewReport.valid && (
            <div className="rounded-xl border border-amber-500/35 bg-amber-500/12 p-3 text-[11px] text-amber-700 dark:text-amber-300">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-3.5 w-3.5" />
                <span>{t("quick.previewWarnTitle")}</span>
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
              <span>{saving ? t("quick.applyReloading") : t("quick.applyBtn")}</span>
            </button>

            <button
              type="button"
              disabled={saving}
              onClick={() => void handleApply("custom")}
              className="glass-pill inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-2xl px-4 py-2.5 text-[13px] font-medium transition hover:bg-white/60 dark:hover:bg-white/12 disabled:opacity-60"
              style={{ color: "var(--ink-primary)" }}
            >
              <Sparkles className="h-4 w-4 text-indigo-500" />
              <span>{t("quick.detachToStudioBtn")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div
            className="flex items-center gap-2 rounded-xl border p-2.5 text-[11px]"
            style={{ borderColor: "var(--glass-border-subtle)", color: "var(--ink-muted)" }}
          >
            <Server className="h-4 w-4 shrink-0 text-emerald-500" />
            <span>{t("quick.detachHint")}</span>
          </div>
        </div>
      </aside>
    </div>
  );
}
