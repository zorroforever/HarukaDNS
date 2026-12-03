import { Sliders, Trash2 } from "lucide-react";
import { NODE_TYPE_META } from "../lib/dagMeta";
import type {
  HarukaConfig,
  InboundProtocol,
  Ipv6Policy,
  PipelineNode,
  RejectAction,
  RuleMatchMode,
} from "../types/api";

interface NodeInspectorProps {
  node: PipelineNode | null;
  config: HarukaConfig;
  onChange: (updated: PipelineNode) => void;
  onDelete: (id: string) => void;
}

const INBOUND_PROTOCOLS: InboundProtocol[] = ["udp", "tcp", "dot", "doh", "doq", "internal_test"];

function splitCsv(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function NodeInspector({ node, config, onChange, onDelete }: NodeInspectorProps) {
  if (!node) {
    return (
      <aside className="glass-dense flex flex-col justify-center gap-2 rounded-[24px] p-5 text-center xl:col-span-3">
        <Sliders className="mx-auto h-6 w-6 opacity-40" />
        <div className="text-[13px] font-medium">未选中节点</div>
        <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
          点击画布中的任意节点以检视并编辑其真实 IR 参数与 UI 标签
        </p>
      </aside>
    );
  }

  const meta = NODE_TYPE_META[node.type];
  const ruleSetIds = Object.keys(config.rule_sets);
  const cacheIds = Object.keys(config.caches);
  const groupIds = Object.keys(config.upstream_groups);

  const updateUi = (patch: { label?: string; collapsed?: boolean }) => {
    onChange({
      ...node,
      ui: {
        x: node.ui?.x ?? 0,
        y: node.ui?.y ?? 0,
        ...(node.ui ?? {}),
        ...patch,
      },
    });
  };

  return (
    <aside className="glass-dense flex max-h-[640px] flex-col gap-3.5 overflow-y-auto rounded-[24px] p-4 xl:col-span-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Sliders className="h-4 w-4 text-sky-500" />
          <h2 className="text-[14px] font-semibold">节点检视器</h2>
        </div>
        <span
          className="rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold"
          style={{ background: `${meta.accent}22`, color: meta.accent }}
        >
          {node.type}
        </span>
      </div>

      {/* Common UI Metadata */}
      <div
        className="flex flex-col gap-2 rounded-2xl border p-3"
        style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
      >
        <div className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
          ID: <span style={{ color: "var(--ink-primary)" }}>{node.id}</span>
        </div>
        <label className="flex flex-col gap-1 text-[11px]">
          <span style={{ color: "var(--ink-muted)" }}>节点标签 (ui.label)</span>
          <input
            type="text"
            value={node.ui?.label ?? ""}
            onChange={(e) => updateUi({ label: e.target.value || undefined })}
            placeholder={meta.title}
            className="rounded-xl border px-2.5 py-1.5 text-[12px] outline-none"
            style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
          />
        </label>
        <label className="flex cursor-pointer items-center justify-between pt-0.5 text-[12px]">
          <span style={{ color: "var(--ink-secondary)" }}>折叠节点摘要 (ui.collapsed)</span>
          <input
            type="checkbox"
            checked={Boolean(node.ui?.collapsed)}
            onChange={(e) => updateUi({ collapsed: e.target.checked })}
          />
        </label>
      </div>

      {/* Node-Type-Specific IR Fields */}
      <div className="flex flex-col gap-2.5 text-[12px]">
        {node.type === "hosts" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>规则集 ID (rule_set_id)</span>
              <input
                list="haruka-rule-sets"
                value={node.rule_set_id}
                onChange={(e) => onChange({ ...node, rule_set_id: e.target.value })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>TTL (s)</span>
              <input
                type="number"
                min={0}
                value={node.ttl}
                onChange={(e) => onChange({ ...node, ttl: Number(e.target.value) || 0 })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          </>
        )}

        {node.type === "redirect" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>规则集 ID (rule_set_id)</span>
              <input
                list="haruka-rule-sets"
                value={node.rule_set_id}
                onChange={(e) => onChange({ ...node, rule_set_id: e.target.value })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>CNAME TTL (s)</span>
              <input
                type="number"
                min={0}
                value={node.cname_ttl}
                onChange={(e) => onChange({ ...node, cname_ttl: Number(e.target.value) || 0 })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          </>
        )}

        {node.type === "cache" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>缓存实例 (cache_id)</span>
              <select
                value={node.cache_id}
                onChange={(e) => onChange({ ...node, cache_id: e.target.value })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                {!cacheIds.includes(node.cache_id) && (
                  <option value={node.cache_id}>{node.cache_id}</option>
                )}
                {cacheIds.map((cid) => (
                  <option key={cid} value={cid}>
                    {cid}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex cursor-pointer items-center justify-between">
              <span style={{ color: "var(--ink-secondary)" }}>回写响应到缓存 (write_back)</span>
              <input
                type="checkbox"
                checked={node.write_back}
                onChange={(e) => onChange({ ...node, write_back: e.target.checked })}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>跳过缓存规则集 (逗号分隔)</span>
              <input
                type="text"
                value={(node.skip_rule_sets ?? []).join(", ")}
                onChange={(e) => onChange({ ...node, skip_rule_sets: splitCsv(e.target.value) })}
                placeholder="例如: ddns_domains"
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          </>
        )}

        {node.type === "rule_router" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>匹配模式 (match_mode)</span>
              <select
                value={node.match_mode}
                onChange={(e) =>
                  onChange({ ...node, match_mode: e.target.value as RuleMatchMode })
                }
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <option value="any">any (任意条件命中)</option>
                <option value="all">all (全部条件命中)</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>域名规则集 (domain_rule_sets)</span>
              <input
                type="text"
                value={(node.domain_rule_sets ?? []).join(", ")}
                onChange={(e) =>
                  onChange({ ...node, domain_rule_sets: splitCsv(e.target.value) })
                }
                placeholder={ruleSetIds.slice(0, 3).join(", ")}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>客户端 IP 规则集 (client_ip_rule_sets)</span>
              <input
                type="text"
                value={(node.client_ip_rule_sets ?? []).join(", ")}
                onChange={(e) =>
                  onChange({ ...node, client_ip_rule_sets: splitCsv(e.target.value) })
                }
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>QTypes (逗号分隔如 A, AAAA, HTTPS)</span>
              <input
                type="text"
                value={(node.qtypes ?? []).join(", ")}
                onChange={(e) => onChange({ ...node, qtypes: splitCsv(e.target.value) })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <div className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>入站协议过滤 (protocols)</span>
              <div className="flex flex-wrap gap-1.5">
                {INBOUND_PROTOCOLS.map((p) => {
                  const active = (node.protocols ?? []).includes(p);
                  return (
                    <button
                      key={p}
                      type="button"
                      onClick={() => {
                        const cur = node.protocols ?? [];
                        const next = active ? cur.filter((x) => x !== p) : [...cur, p];
                        onChange({ ...node, protocols: next });
                      }}
                      className={[
                        "cursor-pointer rounded-full px-2 py-0.5 font-mono text-[10px]",
                        active
                          ? "bg-[var(--color-accent)] text-white"
                          : "bg-slate-400/20 text-[var(--ink-secondary)]",
                      ].join(" ")}
                    >
                      {p}
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {node.type === "reject" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>拒绝动作 (action)</span>
              <select
                value={node.action}
                onChange={(e) => onChange({ ...node, action: e.target.value as RejectAction })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <option value="null_ip">null_ip (0.0.0.0 / ::)</option>
                <option value="nxdomain">nxdomain</option>
                <option value="refused">refused</option>
                <option value="drop">drop (静默丢弃)</option>
              </select>
            </label>
            <label className="flex cursor-pointer items-center justify-between">
              <span style={{ color: "var(--ink-secondary)" }}>仅拦截 Type 64/65</span>
              <input
                type="checkbox"
                checked={node.block_type65_only}
                onChange={(e) => onChange({ ...node, block_type65_only: e.target.checked })}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>TTL (s)</span>
              <input
                type="number"
                min={0}
                value={node.ttl}
                onChange={(e) => onChange({ ...node, ttl: Number(e.target.value) || 0 })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          </>
        )}

        {node.type === "upstream_pool" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>上游组 ID (group_id)</span>
              <select
                value={node.group_id}
                onChange={(e) => onChange({ ...node, group_id: e.target.value })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                {!groupIds.includes(node.group_id) && (
                  <option value={node.group_id}>{node.group_id}</option>
                )}
                {groupIds.map((gid) => (
                  <option key={gid} value={gid}>
                    {gid}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>校验响应 IP 属于 (verify_resp_ip_in)</span>
              <input
                list="haruka-rule-sets"
                value={node.verify_resp_ip_in ?? ""}
                onChange={(e) =>
                  onChange({ ...node, verify_resp_ip_in: e.target.value || undefined })
                }
                placeholder="可选 (如 cn_ip)"
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>校验响应 IP 不属于 (verify_resp_ip_not_in)</span>
              <input
                list="haruka-rule-sets"
                value={node.verify_resp_ip_not_in ?? ""}
                onChange={(e) =>
                  onChange({ ...node, verify_resp_ip_not_in: e.target.value || undefined })
                }
                placeholder="可选"
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex cursor-pointer items-center justify-between">
              <span style={{ color: "var(--ink-secondary)" }}>要求非空应答 (require_non_empty)</span>
              <input
                type="checkbox"
                checked={node.require_non_empty}
                onChange={(e) => onChange({ ...node, require_non_empty: e.target.checked })}
              />
            </label>
          </>
        )}

        {node.type === "fallback_race" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>触发回退阈值 (threshold_ms)</span>
              <input
                type="number"
                min={1}
                value={node.threshold_ms}
                onChange={(e) =>
                  onChange({ ...node, threshold_ms: Math.max(1, Number(e.target.value) || 250) })
                }
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex cursor-pointer items-center justify-between">
              <span style={{ color: "var(--ink-secondary)" }}>双路同时并发 (always_standby)</span>
              <input
                type="checkbox"
                checked={node.always_standby}
                onChange={(e) => onChange({ ...node, always_standby: e.target.checked })}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>备路超时 (secondary_timeout_ms)</span>
              <input
                type="number"
                min={0}
                value={node.secondary_timeout_ms ?? ""}
                onChange={(e) =>
                  onChange({
                    ...node,
                    secondary_timeout_ms: e.target.value ? Number(e.target.value) : undefined,
                  })
                }
                placeholder="默认不限制"
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          </>
        )}

        {node.type === "response_modifier" && (
          <>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>IPv6 策略 (ipv6_policy)</span>
              <select
                value={node.ipv6_policy}
                onChange={(e) => onChange({ ...node, ipv6_policy: e.target.value as Ipv6Policy })}
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <option value="normal">normal</option>
                <option value="prefer_ipv4">prefer_ipv4</option>
                <option value="strip_aaaa">strip_aaaa</option>
              </select>
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="flex flex-col gap-1">
                <span style={{ color: "var(--ink-muted)" }}>ttl_min</span>
                <input
                  type="number"
                  value={node.ttl_min ?? ""}
                  onChange={(e) =>
                    onChange({
                      ...node,
                      ttl_min: e.target.value === "" ? undefined : Number(e.target.value),
                    })
                  }
                  className="rounded-xl border px-2 py-1 font-mono text-[12px]"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                />
              </label>
              <label className="flex flex-col gap-1">
                <span style={{ color: "var(--ink-muted)" }}>ttl_max</span>
                <input
                  type="number"
                  value={node.ttl_max ?? ""}
                  onChange={(e) =>
                    onChange({
                      ...node,
                      ttl_max: e.target.value === "" ? undefined : Number(e.target.value),
                    })
                  }
                  className="rounded-xl border px-2 py-1 font-mono text-[12px]"
                  style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                />
              </label>
            </div>
            <label className="flex flex-col gap-1">
              <span style={{ color: "var(--ink-muted)" }}>DDNS 规则集 ID (ddns_rule_set_id)</span>
              <input
                list="haruka-rule-sets"
                value={node.ddns_rule_set_id ?? ""}
                onChange={(e) =>
                  onChange({ ...node, ddns_rule_set_id: e.target.value || undefined })
                }
                placeholder="可选"
                className="rounded-xl border px-2.5 py-1.5 font-mono text-[12px]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
            <label className="flex cursor-pointer items-center justify-between">
              <span style={{ color: "var(--ink-secondary)" }}>Cloudflare IP 优选</span>
              <input
                type="checkbox"
                checked={Boolean(node.cloudflare_opt?.enabled)}
                onChange={(e) =>
                  onChange({
                    ...node,
                    cloudflare_opt: {
                      ...(node.cloudflare_opt ?? {}),
                      enabled: e.target.checked,
                    },
                  })
                }
              />
            </label>
          </>
        )}

        {(node.type === "entry" || node.type === "accept") && (
          <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
            此节点无额外业务参数，仅作为 DAG 拓扑起点或终结出站端口。
          </p>
        )}
      </div>

      <datalist id="haruka-rule-sets">
        {ruleSetIds.map((id) => (
          <option key={id} value={id} />
        ))}
      </datalist>

      {node.type !== "entry" && (
        <button
          type="button"
          onClick={() => onDelete(node.id)}
          className="mt-auto inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[12px] font-medium text-rose-600 transition hover:bg-rose-500/20 dark:text-rose-400"
        >
          <Trash2 className="h-3.5 w-3.5" />
          <span>删除节点</span>
        </button>
      )}
    </aside>
  );
}
