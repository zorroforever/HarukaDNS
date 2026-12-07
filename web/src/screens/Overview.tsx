import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Zap,
  ShieldBan,
  Timer,
  ArrowUpRight,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  HelpCircle,
  Globe,
  Cpu,
  Radar,
  RefreshCw,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  MetricsOverview,
  StatsOverviewResponse,
  UpstreamHealthSnapshot,
} from "../types/api";

interface OverviewScreenProps {
  liveMetrics: MetricsOverview | null;
}

function formatHourLabel(hourUnixMs: number): string {
  const d = new Date(hourUnixMs);
  return `${String(d.getHours()).padStart(2, "0")}:00`;
}

export function OverviewScreen({ liveMetrics }: OverviewScreenProps) {
  const { t } = useI18n();
  const [stats, setStats] = useState<StatsOverviewResponse | null>(null);
  const [endpoints, setEndpoints] = useState<UpstreamHealthSnapshot[]>([]);
  const [probingKey, setProbingKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadAll = useCallback(async () => {
    try {
      const [ov, up] = await Promise.all([api.getStatsOverview(), api.getUpstreamsHealth()]);
      setStats(ov);
      setEndpoints(up.endpoints);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : t("overview.errLoad"));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const current: StatsOverviewResponse | null = stats
    ? liveMetrics
      ? { ...stats, ...liveMetrics }
      : stats
    : liveMetrics
    ? { ...liveMetrics, caches: [] }
    : null;

  const handleProbe = async (groupId: string, endpointIdx: number) => {
    const key = `${groupId}:${endpointIdx}`;
    setProbingKey(key);
    try {
      const res = await api.probeUpstream(groupId, endpointIdx);
      setEndpoints((prev) =>
        prev.map((ep) =>
          ep.group_id === groupId && ep.endpoint_idx === endpointIdx ? res.endpoint : ep
        )
      );
      setError(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : t("overview.errProbe"));
    } finally {
      setProbingKey(null);
    }
  };

  const totalQueries = current?.total_queries ?? 0;
  const blockedQueries = current?.blocked_queries ?? 0;
  const blockedPct = totalQueries > 0 ? (blockedQueries / totalQueries) * 100 : 0;

  const freshHits = current?.cache_fresh_hits ?? 0;
  const lazyHits = current?.cache_lazy_hits ?? 0;
  const cacheMisses = current?.cache_misses ?? 0;
  const prefetchTriggers = (current?.caches ?? []).reduce((sum, c) => sum + c.prefetch_triggers, 0);
  const cacheTotal = freshHits + lazyHits + cacheMisses;
  const freshShare = cacheTotal > 0 ? (freshHits / cacheTotal) * 100 : 0;
  const lazyShare = cacheTotal > 0 ? (lazyHits / cacheTotal) * 100 : 0;
  const prefetchShare = cacheTotal > 0 ? Math.min(100 - freshShare - lazyShare, (prefetchTriggers / cacheTotal) * 100) : 0;

  const hourly = current?.hourly_24h ?? [];
  const maxHourly = Math.max(1, ...hourly.map((d) => d.total));
  const chartW = 640;
  const chartH = 180;
  const padX = 16;
  const padY = 16;

  const buildPoints = (key: "total" | "cache_hits" | "blocked") => {
    if (hourly.length === 0) return "";
    if (hourly.length === 1) {
      const y = chartH - padY - (hourly[0][key] / maxHourly) * (chartH - padY * 2);
      return `${padX},${y.toFixed(1)} ${chartW - padX},${y.toFixed(1)}`;
    }
    return hourly
      .map((d, i) => {
        const x = padX + (i / (hourly.length - 1)) * (chartW - padX * 2);
        const y = chartH - padY - (d[key] / maxHourly) * (chartH - padY * 2);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  const totalPts = buildPoints("total");
  const cachedPts = buildPoints("cache_hits");
  const blockedPts = buildPoints("blocked");
  const totalArea = totalPts ? `${padX},${chartH - padY} ${totalPts} ${chartW - padX},${chartH - padY}` : "";
  const cachedArea = cachedPts ? `${padX},${chartH - padY} ${cachedPts} ${chartW - padX},${chartH - padY}` : "";

  const topDomains = current?.top_domains ?? [];
  const topClients = current?.top_clients ?? [];
  const topBlocked = current?.top_blocked ?? [];
  const maxClientCount = Math.max(1, ...topClients.map((c) => c.count));

  return (
    <div className="flex flex-col gap-4">
      {error && (
        <div className="rounded-2xl border border-rose-500/30 bg-rose-500/12 px-4 py-2.5 text-[12px] text-rose-600 dark:text-rose-400">
          {error}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <div className="glass-panel rounded-[22px] p-4">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-muted)" }}>
              {t("overview.kpiQps")}
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-sky-500/15 text-sky-600 dark:text-sky-400">
              <Activity className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="font-mono text-[30px] font-semibold tracking-tight tabular-nums">
              {loading ? "--" : (current?.qps_5s ?? 0).toFixed(1)}
            </span>
            <span className="text-[12px] font-medium text-emerald-600 dark:text-emerald-400">req/s</span>
          </div>
          <p className="mt-1.5 text-[12px]" style={{ color: "var(--ink-muted)" }}>
            {t("overview.kpiQpsSub", {
              total: totalQueries.toLocaleString(),
              uptime: current?.uptime_secs ?? 0,
            })}
          </p>
        </div>

        <div className="glass-panel rounded-[22px] p-4">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-muted)" }}>
              {t("overview.kpiCache")}
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <Zap className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="font-mono text-[30px] font-semibold tracking-tight tabular-nums">
              {loading ? "--" : `${((current?.cache_hit_rate ?? 0) * 100).toFixed(1)}%`}
            </span>
            <span className="font-mono text-[11px] tabular-nums" style={{ color: "var(--ink-muted)" }}>
              {freshHits + lazyHits} / {cacheTotal}
            </span>
          </div>
          <div className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-400/20">
            <div className="bg-emerald-500" style={{ width: `${freshShare}%` }} title={`Fresh ${freshHits}`} />
            <div className="bg-amber-400" style={{ width: `${lazyShare}%` }} title={`Lazy ${lazyHits}`} />
            <div className="bg-sky-500" style={{ width: `${prefetchShare}%` }} title={`Prefetch ${prefetchTriggers}`} />
          </div>
          <p className="mt-1.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
            {t("overview.kpiCacheSub", {
              fresh: freshShare.toFixed(1),
              lazy: lazyShare.toFixed(1),
              prefetch: prefetchTriggers,
            })}
          </p>
        </div>

        <div className="glass-panel rounded-[22px] p-4">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-muted)" }}>
              {t("overview.kpiLatency")}
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-600 dark:text-indigo-400">
              <Timer className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="font-mono text-[30px] font-semibold tracking-tight tabular-nums">
              {loading ? "--" : ((current?.avg_duration_us ?? 0) / 1000).toFixed(2)}
            </span>
            <span className="text-[12px]" style={{ color: "var(--ink-muted)" }}>ms</span>
          </div>
          <p className="mt-1.5 truncate text-[12px]" style={{ color: "var(--ink-muted)" }}>
            {t("overview.kpiProtocols", {
              detail:
                Object.entries(current?.protocols ?? {})
                  .map(([k, v]) => `${k.toUpperCase()} ${v}`)
                  .join(" · ") || t("overview.waitingQueries"),
            })}
          </p>
        </div>

        <div className="glass-panel rounded-[22px] p-4">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-muted)" }}>
              {t("overview.kpiBlocked")}
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-rose-500/15 text-rose-600 dark:text-rose-400">
              <ShieldBan className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="font-mono text-[30px] font-semibold tracking-tight tabular-nums">
              {blockedPct.toFixed(1)}%
            </span>
            <span className="font-mono text-[12px] font-medium text-rose-500 tabular-nums">
              {t("overview.timesUnit", { count: blockedQueries.toLocaleString() })}
            </span>
          </div>
          <p className="mt-1.5 truncate text-[12px]" style={{ color: "var(--ink-muted)" }}>
            {t("overview.kpiRcodes", {
              detail:
                Object.entries(current?.rcodes ?? {})
                  .slice(0, 3)
                  .map(([k, v]) => `${k} ${v}`)
                  .join(" · ") || t("overview.noRecords"),
            })}
          </p>
        </div>
      </div>

      {/* Middle Section: 24h Traffic + Upstream Health Matrix */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section className="glass-dense rounded-[24px] p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-[15px] font-semibold">{t("overview.chartTitle")}</h2>
              <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.chartSubtitle")}
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px]" style={{ color: "var(--ink-secondary)" }}>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-sky-500" />
                {t("overview.legendTotal")}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                {t("overview.legendCached")}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-rose-500" />
                {t("overview.legendBlocked")}
              </span>
            </div>
          </div>

          <div className="mt-4 w-full overflow-hidden">
            {hourly.length === 0 ? (
              <div className="flex h-[190px] items-center justify-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.chartEmpty")}
              </div>
            ) : (
              <>
                <svg viewBox={`0 0 ${chartW} ${chartH}`} className="h-[190px] w-full">
                  <defs>
                    <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#0ea5e9" stopOpacity="0.34" />
                      <stop offset="100%" stopColor="#0ea5e9" stopOpacity="0.02" />
                    </linearGradient>
                    <linearGradient id="gradCached" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#10b981" stopOpacity="0.32" />
                      <stop offset="100%" stopColor="#10b981" stopOpacity="0.02" />
                    </linearGradient>
                  </defs>
                  {[0.25, 0.5, 0.75].map((ratio) => (
                    <line
                      key={ratio}
                      x1={padX}
                      x2={chartW - padX}
                      y1={padY + ratio * (chartH - padY * 2)}
                      y2={padY + ratio * (chartH - padY * 2)}
                      stroke="currentColor"
                      strokeOpacity="0.08"
                      strokeDasharray="4 4"
                    />
                  ))}
                  {totalArea && <polygon points={totalArea} fill="url(#gradTotal)" />}
                  {cachedArea && <polygon points={cachedArea} fill="url(#gradCached)" />}
                  {totalPts && (
                    <polyline
                      fill="none"
                      stroke="#0ea5e9"
                      strokeWidth="2.4"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      points={totalPts}
                    />
                  )}
                  {cachedPts && (
                    <polyline
                      fill="none"
                      stroke="#10b981"
                      strokeWidth="2.2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      points={cachedPts}
                    />
                  )}
                  {blockedPts && (
                    <polyline
                      fill="none"
                      stroke="#f43f5e"
                      strokeWidth="1.8"
                      strokeDasharray="5 4"
                      strokeLinecap="round"
                      points={blockedPts}
                    />
                  )}
                </svg>
                <div
                  className="mt-1 flex justify-between px-3 font-mono text-[10px] tabular-nums"
                  style={{ color: "var(--ink-muted)" }}
                >
                  {hourly
                    .filter((_, idx) => hourly.length <= 8 || idx % 2 === 0)
                    .map((d) => (
                      <span key={d.hour_unix_ms}>{formatHourLabel(d.hour_unix_ms)}</span>
                    ))}
                </div>
              </>
            )}
          </div>
        </section>

        <section className="glass-dense rounded-[24px] p-5 lg:col-span-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-[15px] font-semibold">{t("overview.upstreamTitle")}</h2>
              <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.upstreamSubtitle")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadAll()}
              title={t("overview.refreshUpstreamsTitle")}
              className="glass-pill inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-full"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-3.5 flex max-h-[250px] flex-col gap-2.5 overflow-y-auto pr-0.5">
            {endpoints.length === 0 ? (
              <div className="py-8 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.upstreamEmpty")}
              </div>
            ) : (
              endpoints.map((u) => {
                const key = `${u.group_id}:${u.endpoint_idx}`;
                const probing = probingKey === key;
                const rtt = u.ewma_rtt_ms ?? u.last_rtt_ms;
                return (
                  <div
                    key={key}
                    className="flex items-center justify-between gap-2 rounded-2xl border px-3 py-2.5"
                    style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        {u.status === "healthy" ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                        ) : u.status === "degraded" ? (
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                        ) : u.status === "unhealthy" ? (
                          <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-500" />
                        ) : (
                          <HelpCircle className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        )}
                        <span className="truncate text-[13px] font-medium">{u.endpoint_id}</span>
                        <span className="rounded-md bg-sky-500/12 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-sky-600 dark:text-sky-400">
                          {u.protocol}
                        </span>
                      </div>
                      <p className="mt-0.5 truncate font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {u.group_id} · {u.proxy_ref ? t("overview.proxyLabel", { name: u.proxy_ref }) : t("common.direct")} · {u.url}
                      </p>
                      {u.last_error && (
                        <p className="mt-0.5 truncate text-[10px] text-rose-500">{u.last_error}</p>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <div className="text-right">
                        <div className="font-mono text-[12px] font-semibold tabular-nums">
                          {rtt != null ? `${rtt.toFixed(1)} ms` : t("overview.unmeasured")}
                        </div>
                        <div className="font-mono text-[10px] tabular-nums" style={{ color: "var(--ink-muted)" }}>
                          {(u.success_rate * 100).toFixed(0)}% · {u.approx_qps.toFixed(1)} q/s
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={probing}
                        onClick={() => void handleProbe(u.group_id, u.endpoint_idx)}
                        title={t("overview.probeTitle")}
                        className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-[var(--color-accent)] transition hover:scale-[1.03] disabled:opacity-50"
                      >
                        <Radar className={["h-3 w-3", probing ? "animate-spin" : ""].join(" ")} />
                        <span>{t("overview.probeBtn")}</span>
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>
      </div>

      {/* Bottom Section: Top Domains, Top Clients, Top Blocked */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-[15px] font-semibold">{t("overview.topDomainsTitle")}</h2>
            <ArrowUpRight className="h-4 w-4" style={{ color: "var(--ink-muted)" }} />
          </div>
          <div className="mt-3 flex flex-col divide-y" style={{ borderColor: "var(--glass-border-subtle)" }}>
            {topDomains.length === 0 ? (
              <div className="py-6 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.topDomainsEmpty")}
              </div>
            ) : (
              topDomains.map((item) => (
                <div
                  key={item.name}
                  className="flex items-center justify-between py-2.5 text-[13px]"
                  style={{ borderColor: "var(--glass-border-subtle)" }}
                >
                  <span className="truncate font-mono font-medium">{item.name}</span>
                  <span
                    className="ml-3 shrink-0 font-mono text-[12px] tabular-nums"
                    style={{ color: "var(--ink-secondary)" }}
                  >
                    {item.count.toLocaleString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-[15px] font-semibold">{t("overview.topClientsTitle")}</h2>
            <Cpu className="h-4 w-4" style={{ color: "var(--ink-muted)" }} />
          </div>
          <div className="mt-3.5 flex flex-col gap-3">
            {topClients.length === 0 ? (
              <div className="py-6 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.topClientsEmpty")}
              </div>
            ) : (
              topClients.map((c) => {
                const widthPct = Math.max(4, Math.round((c.count / maxClientCount) * 100));
                const share = totalQueries > 0 ? ((c.count / totalQueries) * 100).toFixed(1) : "0.0";
                return (
                  <div key={c.name} className="flex flex-col gap-1.5">
                    <div className="flex items-center justify-between text-[13px]">
                      <span className="truncate font-mono font-medium">{c.name}</span>
                      <span className="font-mono text-[12px] tabular-nums" style={{ color: "var(--ink-secondary)" }}>
                        {c.count.toLocaleString()} ({share}%)
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-400/15">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${widthPct}%`,
                          background: "linear-gradient(90deg, #0ea5e9, #0071e3)",
                        }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </section>

        <section className="glass-dense rounded-[24px] p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-[15px] font-semibold">{t("overview.topBlockedTitle")}</h2>
            <Globe className="h-4 w-4" style={{ color: "var(--ink-muted)" }} />
          </div>
          <div className="mt-3 flex flex-col divide-y" style={{ borderColor: "var(--glass-border-subtle)" }}>
            {topBlocked.length === 0 ? (
              <div className="py-6 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("overview.topBlockedEmpty")}
              </div>
            ) : (
              topBlocked.map((item) => (
                <div
                  key={item.name}
                  className="flex items-center justify-between py-2.5 text-[13px]"
                  style={{ borderColor: "var(--glass-border-subtle)" }}
                >
                  <span className="truncate font-mono font-medium text-rose-600 dark:text-rose-400">
                    {item.name}
                  </span>
                  <span
                    className="ml-3 shrink-0 font-mono text-[12px] tabular-nums"
                    style={{ color: "var(--ink-secondary)" }}
                  >
                    {item.count.toLocaleString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
