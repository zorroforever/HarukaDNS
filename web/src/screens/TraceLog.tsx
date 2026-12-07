import React, { useCallback, useEffect, useState } from "react";
import {
  Search,
  ShieldCheck,
  ShieldBan,
  Play,
  Clock,
  CheckCircle2,
  XCircle,
  GitBranch,
  Globe,
  Zap,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import { useI18n } from "../lib/i18n";
import type {
  QueryLogRecord,
  QueryLogSummary,
  QuickRuleAction,
  RuleSetOverview,
  TraceSpan,
} from "../types/api";

interface TraceLogScreenProps {
  liveLogEntry: QueryLogSummary | null;
}

function spanOutcomeColor(status: TraceSpan["status"]): string {
  switch (status) {
    case "ok":
    case "matched":
    case "hit":
      return "#10b981";
    case "hit_lazy":
    case "timeout":
      return "#f59e0b";
    case "rejected":
    case "invalid_response":
    case "error":
    case "cancelled":
      return "#ef4444";
    default:
      return "#0ea5e9";
  }
}

function parseAnswerRecord(raw: string): { rtype?: string; value: string; ttl?: string } {
  const parts = raw.trim().split(/\s+/);
  if (parts.length >= 4 && /^\d+$/.test(parts[1])) {
    return {
      ttl: parts[1],
      rtype: parts[2],
      value: parts.slice(3).join(" "),
    };
  }
  return { value: raw.trim() };
}

function SpanRow({
  span,
  totalUs,
  depth = 0,
}: {
  span: TraceSpan;
  totalUs: number;
  depth?: number;
}) {
  const safeTotal = Math.max(totalUs, 1);
  const leftPct = Math.min(92, (span.start_offset_us / safeTotal) * 100);
  const widthPct = Math.max(4, Math.min(100 - leftPct, (span.duration_us / safeTotal) * 100));
  const color = spanOutcomeColor(span.status);
  const isNegative =
    span.status === "rejected" ||
    span.status === "error" ||
    span.status === "invalid_response" ||
    span.status === "timeout" ||
    span.status === "cancelled";

  return (
    <div
      className="rounded-2xl border p-3"
      style={{
        borderColor: "var(--glass-border-subtle)",
        background: depth > 0 ? "var(--glass-dense)" : "var(--glass-pill)",
        marginLeft: depth > 0 ? depth * 14 : 0,
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
        <div className="flex min-w-0 items-center gap-1.5 font-medium">
          {isNegative ? (
            <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-500" />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
          )}
          <span className="truncate">{span.label || span.node_id}</span>
          <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
            ({span.node_type}
            {span.branch ? ` -> ${span.branch}` : ""})
          </span>
          <span
            className="rounded-full px-1.5 py-0.5 font-mono text-[10px]"
            style={{ background: `${color}20`, color }}
          >
            {span.status}
          </span>
        </div>
        <span className="font-mono text-[11px] font-semibold tabular-nums">
          {(span.duration_us / 1000).toFixed(2)} ms
        </span>
      </div>

      <div className="relative mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-400/15">
        <div
          className="absolute bottom-0 top-0 rounded-full"
          style={{ left: `${leftPct}%`, width: `${widthPct}%`, background: color }}
        />
      </div>

      {span.detail && (
        <p className="mt-1.5 text-[11px]" style={{ color: "var(--ink-secondary)" }}>
          {span.detail}
        </p>
      )}

      {span.children && span.children.length > 0 && (
        <div className="mt-2.5 flex flex-col gap-2">
          {span.children.map((child) => (
            <SpanRow key={child.span_id} span={child} totalUs={safeTotal} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

export function TraceLogScreen({ liveLogEntry }: TraceLogScreenProps) {
  const { t } = useI18n();
  const [logs, setLogs] = useState<QueryLogSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedTrace, setSelectedTrace] = useState<QueryLogRecord | null>(null);
  const [loadingTrace, setLoadingTrace] = useState(false);

  const [filterText, setFilterText] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [liveStream, setLiveStream] = useState(true);

  // Interactive probe bar
  const [probeDomain, setProbeDomain] = useState("claude.ai");
  const [probeQtype, setProbeQtype] = useState("A");
  const [probeEcs, setProbeEcs] = useState("");
  const [probeDnssec, setProbeDnssec] = useState(false);
  const [dryRun, setDryRun] = useState(true);
  const [probing, setProbing] = useState(false);

  const [rules, setRules] = useState<RuleSetOverview[]>([]);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const fetchLogs = useCallback(async () => {
    try {
      const res = await api.getLogs({
        q: filterText,
        protocol: protocolFilter,
        status: statusFilter,
        limit: 100,
        offset: 0,
      });
      setLogs(res.items);
      if (!selectedId && res.items.length > 0) {
        setSelectedId(res.items[0].trace_id);
      }
    } catch (err) {
      setToast({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("trace.errLoadLogs"),
      });
    }
  }, [filterText, protocolFilter, statusFilter, selectedId, t]);

  useEffect(() => {
    void fetchLogs();
  }, [fetchLogs]);

  useEffect(() => {
    void api.listRules().then((r) => setRules(r.rules)).catch(() => {});
  }, []);

  // Append incoming WS log.entry when liveStream is enabled
  useEffect(() => {
    if (!liveStream || !liveLogEntry) return;
    setLogs((prev) => {
      if (prev.some((x) => x.trace_id === liveLogEntry.trace_id)) return prev;
      return [liveLogEntry, ...prev].slice(0, 150);
    });
  }, [liveLogEntry, liveStream]);

  // Load full trace on log selection (unless it's a dry-run local trace already loaded)
  useEffect(() => {
    if (!selectedId) return;
    if (selectedTrace?.trace_id === selectedId) return;
    let cancelled = false;
    setLoadingTrace(true);
    api
      .getLogTrace(selectedId)
      .then((rec) => {
        if (!cancelled) setSelectedTrace(rec);
      })
      .catch(() => {
        // Keep current trace if synthetic dry-run entry
      })
      .finally(() => {
        if (!cancelled) setLoadingTrace(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, selectedTrace?.trace_id]);

  const handleProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    const qname = probeDomain.trim();
    if (!qname) return;
    setProbing(true);
    setToast(null);
    try {
      const res = await api.runTraceTest({
        qname,
        qtype: probeQtype,
        ecs: probeEcs.trim() || undefined,
        dnssec_ok: probeDnssec,
      });
      const synthetic: QueryLogRecord = {
        trace_id: res.trace_id,
        timestamp_unix_ms: res.trace.started_at_unix_ms || Date.now(),
        client_ip: res.trace.client_ip || "127.0.0.1",
        protocol: res.trace.protocol || "internal_test",
        listener_id: dryRun ? "dry-run-probe" : "console-probe",
        qname: res.qname,
        qtype: res.qtype,
        rcode: res.rcode,
        answers: res.answers,
        total_duration_us: res.total_duration_us,
        upstream_group: res.tags.upstream_group,
        upstream_id: res.tags.upstream_id,
        cache_status: res.tags.cache_status,
        dropped: res.dropped,
        rejected: res.rejected,
        trace: res.trace,
      };
      setSelectedId(synthetic.trace_id);
      setSelectedTrace(synthetic);
      setLogs((prev) => [synthetic, ...prev.filter((x) => x.trace_id !== synthetic.trace_id)].slice(0, 150));
      setToast({
        kind: "ok",
        text: t("trace.probeDone", {
          kind: dryRun ? t("trace.probeDryRunLabel") : t("trace.probeLiveLabel"),
          qname: res.qname,
          rcode: res.rcode ?? "OK",
        }),
      });
    } catch (err) {
      setToast({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("trace.errProbe"),
      });
    } finally {
      setProbing(false);
    }
  };

  const runQuickAction = async (
    label: string,
    action: QuickRuleAction,
    domain: string,
    preferRuleSetIds?: string[],
    fallbackRuleSetId?: string
  ) => {
    setToast(null);
    let targetRuleSetId: string | undefined = fallbackRuleSetId;
    if (preferRuleSetIds?.length) {
      const exact = preferRuleSetIds
        .map((kw) => rules.find((r) => r.editable && r.id.toLowerCase() === kw))
        .find(Boolean);
      const matched =
        exact ??
        rules.find(
          (r) =>
            r.editable &&
            preferRuleSetIds.some((kw) => r.id.toLowerCase().includes(kw))
        );
      if (matched) {
        targetRuleSetId = matched.id;
      }
    }

    try {
      const res = await api.quickRuleAction({
        rule_set_id: targetRuleSetId,
        action,
        domain,
      });
      setToast({
        kind: "ok",
        text: t("trace.quickResult", {
          label,
          domain: res.domain,
          ruleSet: res.rule_set_id,
          suffix: res.changed ? t("trace.quickDoneChanged") : t("trace.quickDoneUnchanged"),
        }),
      });
    } catch (err) {
      setToast({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("trace.quickFailed", { label }),
      });
    }
  };

  const activeSummary = logs.find((l) => l.trace_id === selectedId) ?? selectedTrace;
  const activeDomain = selectedTrace?.qname ?? activeSummary?.qname ?? "";
  const selectedCacheStatus = selectedTrace?.cache_status;
  const selectedIsCacheHit = selectedCacheStatus === "hit" || selectedCacheStatus === "lazy_hit";
  const selectedSourceLabel = selectedTrace
    ? selectedIsCacheHit
      ? selectedCacheStatus === "lazy_hit"
        ? t("trace.sourceCacheLazyHit")
        : t("trace.sourceCacheHit")
      : selectedTrace.upstream_id
      ? t("trace.sourceUpstream", { id: selectedTrace.upstream_id })
      : selectedTrace.dropped
      ? t("trace.silentDrop")
      : selectedTrace.rejected
      ? t("trace.sourceRejected")
      : null
    : null;

  return (
    <div className="flex flex-col gap-4">
      {/* Interactive Probe Bar */}
      <form onSubmit={handleProbe} className="glass-dense flex flex-wrap items-center gap-2.5 rounded-[20px] p-3">
        <div
          className="flex min-w-[200px] flex-1 items-center gap-2 rounded-xl border px-3 py-2"
          style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
        >
          <GitBranch className="h-4 w-4 shrink-0 text-sky-500" />
          <input
            type="text"
            value={probeDomain}
            onChange={(e) => setProbeDomain(e.target.value)}
            placeholder={t("trace.probeInputPlaceholder")}
            className="w-full bg-transparent font-mono text-[13px] outline-none"
          />
        </div>

        <select
          value={probeQtype}
          onChange={(e) => setProbeQtype(e.target.value)}
          className="glass-pill rounded-xl px-3 py-2 font-mono text-[12px]"
        >
          {["A", "AAAA", "HTTPS", "CNAME", "TXT", "MX", "SRV", "PTR"].map((qt) => (
            <option key={qt} value={qt}>
              {qt}
            </option>
          ))}
        </select>

        <input
          type="text"
          value={probeEcs}
          onChange={(e) => setProbeEcs(e.target.value)}
          placeholder={t("trace.ecsPlaceholder")}
          className="w-40 rounded-xl border px-3 py-2 font-mono text-[12px] outline-none"
          style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
        />

        <label className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3 py-2 text-[12px]">
          <input
            type="checkbox"
            checked={probeDnssec}
            onChange={(e) => setProbeDnssec(e.target.checked)}
          />
          <span>DNSSEC</span>
        </label>

        <label
          className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3 py-2 text-[12px]"
          title={t("trace.dryRunTitle")}
        >
          <input
            type="checkbox"
            checked={dryRun}
            onChange={(e) => setDryRun(e.target.checked)}
          />
          <span>dry_run</span>
        </label>

        <button
          type="submit"
          disabled={probing}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-[var(--color-accent)] px-4 py-2 text-[13px] font-medium text-white shadow-sm transition hover:brightness-110 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5 fill-current" />
          <span>{probing ? t("trace.probing") : t("trace.probeSubmit")}</span>
        </button>
      </form>

      {toast && (
        <div
          className={[
            "rounded-2xl border px-4 py-2 text-[12px]",
            toast.kind === "ok"
              ? "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
              : "border-rose-500/30 bg-rose-500/12 text-rose-600 dark:text-rose-400",
          ].join(" ")}
        >
          {toast.text}
        </div>
      )}

      {/* Split Pane */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <section className="glass-dense rounded-[24px] p-4 xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
            <div className="flex items-center gap-2">
              <h2 className="text-[14px] font-semibold">{t("trace.streamTitle")}</h2>
              <button
                type="button"
                onClick={() => setLiveStream((v) => !v)}
                className={[
                  "cursor-pointer rounded-full px-2 py-0.5 font-mono text-[10px] font-medium",
                  liveStream
                    ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                    : "bg-slate-400/20 text-slate-500",
                ].join(" ")}
              >
                {liveStream ? t("trace.streamLive") : t("trace.streamPaused")}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <div
                className="flex items-center gap-1.5 rounded-full border px-2.5 py-1"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <Search className="h-3.5 w-3.5" style={{ color: "var(--ink-muted)" }} />
                <input
                  type="text"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder={t("trace.filterPlaceholder")}
                  className="w-28 bg-transparent text-[12px] outline-none"
                />
              </div>
              <select
                value={protocolFilter}
                onChange={(e) => setProtocolFilter(e.target.value)}
                className="glass-pill rounded-full px-2.5 py-1 text-[11px]"
              >
                <option value="">{t("trace.allProtocols")}</option>
                {["udp", "tcp", "dot", "doh", "doq"].map((p) => (
                  <option key={p} value={p}>
                    {p.toUpperCase()}
                  </option>
                ))}
              </select>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="glass-pill rounded-full px-2.5 py-1 text-[11px]"
              >
                <option value="">{t("trace.allStatus")}</option>
                <option value="ok">{t("trace.statusOk")}</option>
                <option value="cached">{t("trace.statusCached")}</option>
                <option value="blocked">{t("trace.statusBlocked")}</option>
              </select>
            </div>
          </div>

          <div className="flex max-h-[540px] flex-col gap-1.5 overflow-y-auto pr-0.5">
            {logs.length === 0 ? (
              <div className="py-12 text-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
                {t("trace.emptyLogs")}
              </div>
            ) : (
              logs.map((item) => {
                const active = item.trace_id === selectedId;
                return (
                  <button
                    key={item.trace_id}
                    type="button"
                    onClick={() => setSelectedId(item.trace_id)}
                    className={[
                      "flex w-full cursor-pointer items-center justify-between gap-2 rounded-2xl border px-3.5 py-2.5 text-left transition",
                      active ? "border-[var(--color-accent)] bg-sky-500/12" : "hover:bg-white/30 dark:hover:bg-white/6",
                    ].join(" ")}
                    style={
                      active
                        ? undefined
                        : { borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }
                    }
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-slate-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                          {item.qtype}
                        </span>
                        <span className="truncate font-mono text-[13px] font-medium">{item.qname}</span>
                        {item.rejected || item.dropped ? (
                          <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] text-rose-500">
                            {item.dropped ? "DROP" : "BLOCK"}
                          </span>
                        ) : item.cache_status ? (
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                            {item.cache_status}
                          </span>
                        ) : null}
                      </div>
                      <div className="mt-1 flex items-center gap-2 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                        <span className="font-mono">{item.client_ip}</span>
                        <span>·</span>
                        <span className="font-mono uppercase">{item.protocol}</span>
                        {item.upstream_id && (
                          <>
                            <span>·</span>
                            <span className="font-mono">{item.upstream_id}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="shrink-0 text-right font-mono">
                      <div className="text-[12px] font-semibold tabular-nums">
                        {(item.total_duration_us / 1000).toFixed(2)} ms
                      </div>
                      <div className="text-[10px]" style={{ color: "var(--ink-muted)" }}>
                        {new Date(item.timestamp_unix_ms).toTimeString().slice(0, 8)}
                      </div>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Right: Waterfall Trace Detail */}
        <section className="glass-dense flex flex-col gap-4 rounded-[24px] p-5 xl:col-span-6">
          {!selectedTrace ? (
            <div className="flex flex-1 flex-col items-center justify-center py-16 text-center" style={{ color: "var(--ink-muted)" }}>
              <Clock className="h-8 w-8 opacity-40" />
              <p className="mt-2 text-[13px]">
                {loadingTrace ? t("trace.loadingTrace") : t("trace.selectTracePrompt")}
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="rounded-md bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-400">
                      {selectedTrace.qtype}
                    </span>
                    <h2 className="truncate font-mono text-[16px] font-semibold">{selectedTrace.qname}</h2>
                    {selectedTrace.rcode && (
                      <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
                        {selectedTrace.rcode}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
                    {selectedTrace.client_ip} · {selectedTrace.protocol} · {t("trace.responsePrefix")}
                    {(selectedTrace.answers ?? []).join(", ") ||
                      (selectedTrace.dropped ? t("trace.silentDrop") : t("trace.emptyAnswer"))}
                  </p>
                </div>

                {activeDomain && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() =>
                        void runQuickAction(t("trace.actionAllow"), "allow", activeDomain, ["adblock"], "adblock")
                      }
                      className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {t("trace.actionAllow")}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void runQuickAction(t("trace.actionBlock"), "block", activeDomain, ["adblock"], "adblock")
                      }
                      className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-rose-600 dark:text-rose-400"
                    >
                      <ShieldBan className="h-3.5 w-3.5" />
                      {t("trace.actionBlock")}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void runQuickAction(
                          t("trace.actionProxy"),
                          "gray",
                          activeDomain,
                          ["custom_proxy", "proxy", "gfw", "overseas"],
                          "custom_proxy"
                        )
                      }
                      className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-indigo-600 dark:text-indigo-400"
                    >
                      <Globe className="h-3.5 w-3.5" />
                      {t("trace.actionProxy")}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void runQuickAction(
                          t("trace.actionDirect"),
                          "gray",
                          activeDomain,
                          ["custom_direct", "direct", "cn"],
                          "custom_direct"
                        )
                      }
                      className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium text-sky-600 dark:text-sky-400"
                    >
                      <Zap className="h-3.5 w-3.5" />
                      {t("trace.actionDirect")}
                    </button>
                  </div>
                )}
              </div>

              {/* Resolved Answers Badge Strip */}
              <div
                className="flex flex-col gap-2 rounded-2xl border p-3.5"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] font-semibold tracking-wide" style={{ color: "var(--ink-secondary)" }}>
                    {t("trace.resolvedAnswersTitle")}
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {selectedSourceLabel && (
                      <span
                        className={[
                          "rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium",
                          selectedIsCacheHit
                            ? "border-amber-500/35 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : selectedTrace.dropped || selectedTrace.rejected
                            ? "border-rose-500/35 bg-rose-500/15 text-rose-600 dark:text-rose-400"
                            : "border-sky-500/35 bg-sky-500/15 text-sky-700 dark:text-sky-300",
                        ].join(" ")}
                      >
                        {selectedSourceLabel}
                      </span>
                    )}
                    {selectedIsCacheHit && selectedTrace.upstream_id && (
                      <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 font-mono text-[10px] text-sky-600 dark:text-sky-300">
                        {t("trace.sourceUpstream", { id: selectedTrace.upstream_id })}
                      </span>
                    )}
                  </div>
                </div>

                {(selectedTrace.answers ?? []).length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {(selectedTrace.answers ?? []).map((rawAns, idx) => {
                      const parsed = parseAnswerRecord(rawAns);
                      const isAddr = parsed.rtype === "A" || parsed.rtype === "AAAA" || !parsed.rtype;
                      return (
                        <div
                          key={`${rawAns}-${idx}`}
                          title={rawAns}
                          className={[
                            "inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1.5 font-mono text-[12px]",
                            isAddr
                              ? "border-emerald-500/35 bg-emerald-500/14 text-emerald-700 dark:text-emerald-300"
                              : "border-cyan-500/35 bg-cyan-500/14 text-cyan-700 dark:text-cyan-300",
                          ].join(" ")}
                        >
                          {parsed.rtype && (
                            <span className="rounded bg-black/10 px-1.5 py-0.5 text-[10px] font-bold dark:bg-white/15">
                              {parsed.rtype}
                            </span>
                          )}
                          <span className="font-semibold select-all">{parsed.value}</span>
                          {parsed.ttl && (
                            <span className="text-[10px] opacity-80">
                              {t("trace.ttlLabel", { ttl: parsed.ttl })}
                            </span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/35 bg-rose-500/12 px-2.5 py-1 font-mono text-[12px] font-semibold text-rose-600 dark:text-rose-400">
                      {selectedTrace.dropped ? t("trace.silentDrop") : selectedTrace.rcode ?? t("trace.emptyAnswer")}
                      {selectedSourceLabel ? ` · ${selectedSourceLabel}` : ""}
                    </span>
                  </div>
                )}
              </div>

              <div className="flex flex-col gap-2.5">
                <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--ink-muted)" }}>
                  <span className="inline-flex items-center gap-1 font-medium">
                    <Clock className="h-3.5 w-3.5" />
                    {t("trace.waterfallTitle")}
                  </span>
                  <span className="font-mono tabular-nums">
                    {t("trace.totalDuration", { ms: (selectedTrace.total_duration_us / 1000).toFixed(2) })}
                  </span>
                </div>

                {selectedTrace.trace.spans.map((span) => (
                  <SpanRow
                    key={span.span_id}
                    span={span}
                    totalUs={selectedTrace.total_duration_us || selectedTrace.trace.total_duration_us}
                  />
                ))}
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
