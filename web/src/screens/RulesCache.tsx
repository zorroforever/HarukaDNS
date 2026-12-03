import React, { useCallback, useEffect, useState } from "react";
import {
  Search,
  Trash2,
  RefreshCw,
  DownloadCloud,
  Check,
  Database,
  FileCode2,
  Save,
  ChevronLeft,
  ChevronRight,
  AlertCircle,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import type {
  CacheInspectEntry,
  CacheStats,
  GeoDataTaskView,
  RuleSetOverview,
} from "../types/api";

interface RulesCacheScreenProps {
  liveTaskProgress: GeoDataTaskView | null;
}

export function RulesCacheScreen({ liveTaskProgress }: RulesCacheScreenProps) {
  const [tab, setTab] = useState<"cache" | "rules">("cache");

  // Cache state
  const [cacheId, setCacheId] = useState<string>("");
  const [allCacheStats, setAllCacheStats] = useState<CacheStats[]>([]);
  const [cacheStats, setCacheStats] = useState<CacheStats | null>(null);
  const [entries, setEntries] = useState<CacheInspectEntry[]>([]);
  const [totalEntries, setTotalEntries] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 25;
  const [query, setQuery] = useState("");
  const [qtypeFilter, setQtypeFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | "fresh" | "lazy" | "prefetch">("all");
  const [loadingCache, setLoadingCache] = useState(false);

  // Rules & GeoData state
  const [rules, setRules] = useState<RuleSetOverview[]>([]);
  const [selectedRuleId, setSelectedRuleId] = useState<string>("");
  const [ruleContent, setRuleContent] = useState("");
  const [ruleEditable, setRuleEditable] = useState(false);
  const [loadingRuleContent, setLoadingRuleContent] = useState(false);
  const [savingRule, setSavingRule] = useState(false);

  const [geoUrl, setGeoUrl] = useState(
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
  );
  const [geoTargetPath, setGeoTargetPath] = useState("geosite.dat");
  const [geoSha256, setGeoSha256] = useState("");
  const [geoProxy, setGeoProxy] = useState("");
  const [geoTask, setGeoTask] = useState<GeoDataTaskView | null>(null);

  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const loadCache = useCallback(async () => {
    setLoadingCache(true);
    try {
      const res = await api.inspectCache({
        cache_id: cacheId || undefined,
        q: query,
        qtype: qtypeFilter || undefined,
        status: statusFilter,
        page,
        page_size: pageSize,
      });
      setCacheId(res.cache_id);
      setCacheStats(res.stats);
      setAllCacheStats(res.all_stats);
      setEntries(res.entries);
      setTotalEntries(res.total);
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "加载缓存列表失败",
      });
    } finally {
      setLoadingCache(false);
    }
  }, [cacheId, query, qtypeFilter, statusFilter, page]);

  const loadRules = useCallback(async () => {
    try {
      const res = await api.listRules();
      setRules(res.rules);
      if (!selectedRuleId && res.rules.length > 0) {
        const firstEditable = res.rules.find((r) => r.editable) ?? res.rules[0];
        setSelectedRuleId(firstEditable.id);
      }
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "加载规则集列表失败",
      });
    }
  }, [selectedRuleId]);

  useEffect(() => {
    if (tab === "cache") {
      void loadCache();
    }
  }, [tab, loadCache]);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  const activeRule = rules.find((r) => r.id === selectedRuleId) ?? null;

  useEffect(() => {
    if (!activeRule) return;
    if (!activeRule.editable || activeRule.source?.type === "geodata") {
      setRuleEditable(false);
      setRuleContent("");
      return;
    }
    let cancelled = false;
    setLoadingRuleContent(true);
    api
      .getRuleContent(activeRule.id)
      .then((res) => {
        if (cancelled) return;
        setRuleEditable(res.editable);
        setRuleContent(res.content);
      })
      .catch((err) => {
        if (cancelled) return;
        setRuleEditable(false);
        setRuleContent("");
        setFeedback({
          kind: "err",
          text: err instanceof ApiClientError ? err.message : "读取规则内容失败",
        });
      })
      .finally(() => {
        if (!cancelled) setLoadingRuleContent(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeRule?.id, activeRule?.editable, activeRule?.source?.type]);

  // Sync WS task.progress updates & poll if still active
  useEffect(() => {
    if (liveTaskProgress && (!geoTask || liveTaskProgress.task_id === geoTask.task_id)) {
      setGeoTask(liveTaskProgress);
      if (liveTaskProgress.status === "completed") {
        void loadRules();
      }
    }
  }, [liveTaskProgress, geoTask?.task_id, loadRules]);

  useEffect(() => {
    if (!geoTask || (geoTask.status !== "pending" && geoTask.status !== "running")) return;
    const timer = window.setInterval(() => {
      void api
        .getGeoDataTask(geoTask.task_id)
        .then((latest) => {
          setGeoTask(latest);
          if (latest.status === "completed") {
            void loadRules();
          }
        })
        .catch(() => {
          // Keep polling until task finishes or leaves active status
        });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [geoTask?.task_id, geoTask?.status, loadRules]);

  const handleRefreshEntry = async (displayKey: string) => {
    setFeedback(null);
    try {
      await api.refreshCacheEntry({ cache_id: cacheId || undefined, display_key: displayKey });
      setFeedback({ kind: "ok", text: `已刷新缓存条目 ${displayKey}` });
      await loadCache();
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "刷新缓存失败",
      });
    }
  };

  const handleEvictEntry = async (displayKey: string) => {
    setFeedback(null);
    try {
      await api.deleteCacheEntry({ cache_id: cacheId || undefined, display_key: displayKey });
      setFeedback({ kind: "ok", text: `已驱逐缓存条目 ${displayKey}` });
      await loadCache();
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "驱逐缓存失败",
      });
    }
  };

  const handleFlushCache = async () => {
    setFeedback(null);
    try {
      await api.flushCache(cacheId || undefined);
      setFeedback({ kind: "ok", text: "已清空目标缓存" });
      await loadCache();
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "清空缓存失败",
      });
    }
  };

  const handleSaveRule = async () => {
    if (!activeRule) return;
    setSavingRule(true);
    setFeedback(null);
    try {
      const res = await api.putRuleContent(activeRule.id, ruleContent);
      setFeedback({
        kind: "ok",
        text: `规则集 ${res.id} 已保存并热重载${res.version != null ? ` (v${res.version})` : ""}`,
      });
      await loadRules();
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "保存规则集失败",
      });
    } finally {
      setSavingRule(false);
    }
  };

  const handleGeoUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      const task = await api.startGeoDataUpdate({
        url: geoUrl,
        target_path: geoTargetPath,
        sha256: geoSha256.trim() || undefined,
        github_proxy: geoProxy.trim() || undefined,
      });
      setGeoTask(task);
      setFeedback({ kind: "ok", text: `已提交 GeoData 更新任务 ${task.task_id}` });
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "触发 GeoData 更新失败",
      });
    }
  };

  const totalPages = Math.max(1, Math.ceil(totalEntries / pageSize));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="glass-pill inline-flex rounded-full p-1">
          <button
            type="button"
            onClick={() => setTab("cache")}
            className={[
              "inline-flex cursor-pointer items-center gap-2 rounded-full px-4 py-1.5 text-[13px] font-medium transition",
              tab === "cache" ? "bg-[var(--color-accent)] text-white shadow-sm" : "",
            ].join(" ")}
            style={tab === "cache" ? undefined : { color: "var(--ink-secondary)" }}
          >
            <Database className="h-3.5 w-3.5" />
            <span>缓存检视器 ({cacheStats?.entry_count ?? totalEntries})</span>
          </button>
          <button
            type="button"
            onClick={() => setTab("rules")}
            className={[
              "inline-flex cursor-pointer items-center gap-2 rounded-full px-4 py-1.5 text-[13px] font-medium transition",
              tab === "rules" ? "bg-[var(--color-accent)] text-white shadow-sm" : "",
            ].join(" ")}
            style={tab === "rules" ? undefined : { color: "var(--ink-secondary)" }}
          >
            <FileCode2 className="h-3.5 w-3.5" />
            <span>规则与 GeoData 中心 ({rules.length})</span>
          </button>
        </div>

        {tab === "cache" && (
          <div className="flex items-center gap-2">
            {allCacheStats.length > 1 && (
              <select
                value={cacheId}
                onChange={(e) => {
                  setCacheId(e.target.value);
                  setPage(1);
                }}
                className="glass-pill rounded-full px-3 py-1.5 font-mono text-[12px]"
              >
                {allCacheStats.map((cs) => (
                  <option key={cs.cache_id} value={cs.cache_id}>
                    {cs.cache_id} ({cs.entry_count})
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={() => void loadCache()}
              disabled={loadingCache}
              className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium transition hover:bg-white/60 dark:hover:bg-white/12 disabled:opacity-50"
              style={{ color: "var(--ink-primary)" }}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingCache ? "animate-spin" : ""}`} />
              <span>刷新</span>
            </button>
            <button
              type="button"
              onClick={() => void handleFlushCache()}
              className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium text-rose-600 transition hover:bg-rose-500/15 dark:text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>清空全部缓存</span>
            </button>
          </div>
        )}
      </div>

      {feedback && (
        <div
          className={[
            "flex items-center gap-2 rounded-2xl border px-4 py-2.5 text-[12px]",
            feedback.kind === "ok"
              ? "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
              : "border-rose-500/30 bg-rose-500/12 text-rose-600 dark:text-rose-400",
          ].join(" ")}
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{feedback.text}</span>
        </div>
      )}

      {tab === "cache" ? (
        <section className="glass-dense rounded-[24px] p-5">
          {cacheStats && (
            <div className="mb-4 flex flex-wrap items-center gap-4 rounded-2xl border px-4 py-2.5 font-mono text-[11px]" style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}>
              <span>实例：{cacheStats.cache_id}</span>
              <span>条目：{cacheStats.entry_count} / {cacheStats.max_capacity}</span>
              <span>命中率：{(cacheStats.hit_rate * 100).toFixed(1)}%</span>
              <span>Fresh：{cacheStats.fresh_hits}</span>
              <span>Lazy：{cacheStats.lazy_hits}</span>
              <span>Prefetch：{cacheStats.prefetch_triggers}</span>
              <span>Miss：{cacheStats.misses}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              className="flex min-w-[220px] flex-1 items-center gap-2 rounded-2xl border px-3.5 py-2"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            >
              <Search className="h-4 w-4 shrink-0" style={{ color: "var(--ink-muted)" }} />
              <input
                type="text"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(1);
                }}
                placeholder="按域名检索缓存..."
                className="w-full bg-transparent text-[13px] outline-none"
              />
            </div>

            <select
              value={qtypeFilter}
              onChange={(e) => {
                setQtypeFilter(e.target.value);
                setPage(1);
              }}
              className="glass-pill rounded-full px-3 py-1.5 font-mono text-[12px]"
            >
              <option value="">全部 QType</option>
              {["A", "AAAA", "CNAME", "HTTPS", "TXT", "MX", "PTR"].map((qt) => (
                <option key={qt} value={qt}>
                  {qt}
                </option>
              ))}
            </select>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: "all", label: "全部" },
                  { id: "fresh", label: "Fresh" },
                  { id: "lazy", label: "Lazy" },
                  { id: "prefetch", label: "Prefetch" },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => {
                    setStatusFilter(f.id);
                    setPage(1);
                  }}
                  className={[
                    "cursor-pointer rounded-full px-3 py-1.5 text-[12px] font-medium transition",
                    statusFilter === f.id
                      ? "bg-[var(--color-accent)] text-white"
                      : "hover:bg-white/40 dark:hover:bg-white/10",
                  ].join(" ")}
                  style={
                    statusFilter === f.id
                      ? undefined
                      : { color: "var(--ink-secondary)", background: "var(--glass-pill)" }
                  }
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-4 overflow-x-auto">
            {loadingCache && entries.length === 0 ? (
              <div className="py-12 text-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
                正在检索内存缓存...
              </div>
            ) : entries.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-12 text-center" style={{ color: "var(--ink-muted)" }}>
                <Database className="h-8 w-8 opacity-40" />
                <p className="mt-2 text-[13px]">当前筛选条件下无缓存条目</p>
              </div>
            ) : (
              <table className="w-full min-w-[720px] border-collapse text-left text-[13px]">
                <thead>
                  <tr className="border-b text-[11px] font-medium" style={{ borderColor: "var(--glass-border-subtle)", color: "var(--ink-muted)" }}>
                    <th className="pb-2.5">域名 / 作用域 Key</th>
                    <th className="pb-2.5">类型 / RCode</th>
                    <th className="pb-2.5">状态</th>
                    <th className="pb-2.5">剩余 TTL</th>
                    <th className="pb-2.5">上游</th>
                    <th className="pb-2.5 text-right">命中</th>
                    <th className="pb-2.5 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: "var(--glass-border-subtle)" }}>
                  {entries.map((item) => {
                    const pct =
                      item.original_ttl > 0
                        ? Math.min(100, Math.round((item.remaining_ttl / item.original_ttl) * 100))
                        : 0;
                    return (
                      <tr
                        key={item.display_key}
                        className="hover:bg-white/25 dark:hover:bg-white/4"
                        style={{ borderColor: "var(--glass-border-subtle)" }}
                      >
                        <td className="py-3 pr-3">
                          <div className="font-mono font-medium">{item.qname}</div>
                          <div className="truncate font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                            {item.display_key}
                          </div>
                        </td>
                        <td className="py-3 pr-3 font-mono text-[12px]">
                          {item.qtype} · {item.rcode}
                        </td>
                        <td className="py-3 pr-3">
                          <span
                            className={[
                              "rounded-full px-2 py-0.5 text-[11px] font-medium uppercase",
                              item.status === "fresh"
                                ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                                : item.status === "lazy"
                                ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                                : "bg-sky-500/15 text-sky-600 dark:text-sky-400",
                            ].join(" ")}
                          >
                            {item.status}
                          </span>
                        </td>
                        <td className="py-3 pr-4">
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-400/20">
                              <div className="h-full bg-emerald-500" style={{ width: `${pct}%` }} />
                            </div>
                            <span className="font-mono text-[11px] tabular-nums">
                              {item.remaining_ttl}s
                              {item.status === "lazy" ? ` (lazy ${item.lazy_remaining_secs}s)` : ""}
                            </span>
                          </div>
                        </td>
                        <td className="py-3 pr-3 font-mono text-[11px]" style={{ color: "var(--ink-secondary)" }}>
                          {item.upstream_id ?? "-"}
                        </td>
                        <td className="py-3 pr-3 text-right font-mono text-[12px] tabular-nums">{item.hits}</td>
                        <td className="py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleRefreshEntry(item.display_key)}
                              title="立即向上游刷新此缓存"
                              className="cursor-pointer rounded-lg p-1.5 text-sky-600 transition hover:bg-sky-500/15 dark:text-sky-400"
                            >
                              <RefreshCw className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleEvictEntry(item.display_key)}
                              title="驱逐此缓存条目"
                              className="cursor-pointer rounded-lg p-1.5 text-rose-500 transition hover:bg-rose-500/15"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>

          {totalEntries > pageSize && (
            <div className="mt-4 flex items-center justify-between text-[12px]" style={{ color: "var(--ink-muted)" }}>
              <span>
                共 {totalEntries} 条 · 第 {page} / {totalPages} 页
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1 disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  上一页
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1 disabled:opacity-40"
                >
                  下一页
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </section>
      ) : (
        <div className="flex flex-col gap-4">
          {/* GeoData Updater */}
          <form onSubmit={handleGeoUpdate} className="glass-dense rounded-[24px] p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[15px] font-semibold">GeoData 规则包下载与校验</h2>
                <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                  支持可选 GitHub 代理前缀与 SHA-256 校验，通过 WebSocket 实时汇报进度
                </p>
              </div>
              {geoTask && (
                <span className="rounded-full bg-sky-500/15 px-3 py-1 font-mono text-[11px] font-medium text-sky-600 dark:text-sky-400">
                  {geoTask.task_id} · {geoTask.status} · {(geoTask.downloaded_bytes / 1024).toFixed(1)} KiB
                  {geoTask.error ? ` · ${geoTask.error}` : ""}
                </span>
              )}
            </div>

            <div className="mt-3 grid grid-cols-1 gap-2.5 md:grid-cols-12">
              <input
                type="url"
                value={geoUrl}
                onChange={(e) => setGeoUrl(e.target.value)}
                placeholder="GeoSite / GeoIP 下载 URL"
                className="rounded-xl border px-3 py-2 font-mono text-[12px] md:col-span-5"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <input
                type="text"
                value={geoTargetPath}
                onChange={(e) => setGeoTargetPath(e.target.value)}
                placeholder="目标文件名 (如 geosite.dat)"
                className="rounded-xl border px-3 py-2 font-mono text-[12px] md:col-span-2"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <input
                type="text"
                value={geoSha256}
                onChange={(e) => setGeoSha256(e.target.value)}
                placeholder="可选 SHA-256 (64位Hex)"
                className="rounded-xl border px-3 py-2 font-mono text-[12px] md:col-span-2"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <input
                type="text"
                value={geoProxy}
                onChange={(e) => setGeoProxy(e.target.value)}
                placeholder="可选 github_proxy"
                className="rounded-xl border px-3 py-2 font-mono text-[12px] md:col-span-2"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <button
                type="submit"
                className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-[var(--color-accent)] px-3 py-2 text-[12px] font-medium text-white md:col-span-1"
              >
                <DownloadCloud className="h-3.5 w-3.5" />
                <span>更新</span>
              </button>
            </div>
          </form>

          {/* Rule Sets List + Editor */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="flex max-h-[460px] flex-col gap-2.5 overflow-y-auto lg:col-span-4">
              {rules.map((rule) => {
                const active = rule.id === selectedRuleId;
                return (
                  <button
                    key={rule.id}
                    type="button"
                    onClick={() => setSelectedRuleId(rule.id)}
                    className={[
                      "glass-panel cursor-pointer rounded-2xl p-4 text-left transition",
                      active ? "ring-2 ring-[var(--color-accent)]" : "",
                    ].join(" ")}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[13px] font-semibold">{rule.id}</span>
                      <span className="font-mono text-[11px] tabular-nums" style={{ color: "var(--ink-muted)" }}>
                        {rule.entry_count.toLocaleString()} 条
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                      <span className="rounded bg-sky-500/12 px-1.5 py-0.5 font-mono text-sky-600 dark:text-sky-400">
                        {rule.kind}
                      </span>
                      <span>{rule.editable ? "可文本编辑" : "只读二进制"}</span>
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[10px]" style={{ color: "var(--ink-secondary)" }}>
                      {rule.source_desc}
                    </div>
                    {rule.last_error && (
                      <div className="mt-1 truncate text-[10px] text-rose-500">{rule.last_error}</div>
                    )}
                  </button>
                );
              })}
            </div>

            <section className="glass-dense flex flex-col gap-3 rounded-[24px] p-5 lg:col-span-8">
              {activeRule ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="font-mono text-[15px] font-semibold">{activeRule.id}</h2>
                      <p className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        {activeRule.source_desc} · {activeRule.entry_count} 条规则
                      </p>
                    </div>
                    {ruleEditable && (
                      <button
                        type="button"
                        disabled={savingRule || loadingRuleContent}
                        onClick={() => void handleSaveRule()}
                        className="inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[var(--color-accent)] px-4 py-1.5 text-[12px] font-medium text-white shadow-sm disabled:opacity-50"
                      >
                        {savingRule ? <Check className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                        <span>{savingRule ? "保存中..." : "保存并热重载"}</span>
                      </button>
                    )}
                  </div>

                  {!ruleEditable ? (
                    <div
                      className="flex min-h-[260px] flex-col items-center justify-center rounded-2xl border p-6 text-center"
                      style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)", color: "var(--ink-muted)" }}
                    >
                      <FileCode2 className="h-8 w-8 opacity-40" />
                      <p className="mt-2 text-[13px]">
                        当前规则集为二进制 GeoData 或未缓存外部订阅，不支持直接文本编辑；可通过上方 GeoData 更新器刷新。
                      </p>
                    </div>
                  ) : (
                    <textarea
                      value={loadingRuleContent ? "正在读取规则文件..." : ruleContent}
                      onChange={(e) => setRuleContent(e.target.value)}
                      disabled={loadingRuleContent}
                      rows={13}
                      spellCheck={false}
                      className="w-full rounded-2xl border p-3.5 font-mono text-[12px] leading-relaxed outline-none focus:ring-2 focus:ring-[var(--color-accent)]"
                      style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                    />
                  )}
                </>
              ) : (
                <div className="py-12 text-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
                  请选择左侧规则集
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
