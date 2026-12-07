import type { NodeConfig, PipelineNode } from "../types/api";
import type { MessageKey } from "../locales/zh";

export type NodeTypeName = NodeConfig["type"];

export type TranslateFn = (key: MessageKey, vars?: Record<string, string | number>) => string;

export interface NodeTypeMeta {
  type: NodeTypeName;
  title: string;
  titleKey: MessageKey;
  badge: string;
  accent: string;
  handles: string[];
  hasInput: boolean;
}

export const NODE_TYPE_META: Record<NodeTypeName, NodeTypeMeta> = {
  entry: {
    type: "entry",
    title: "全协议入站",
    titleKey: "dag.type.entry",
    badge: "Entry",
    accent: "#0ea5e9",
    handles: ["next"],
    hasInput: false,
  },
  hosts: {
    type: "hosts",
    title: "静态 Hosts",
    titleKey: "dag.type.hosts",
    badge: "Hosts",
    accent: "#14b8a6",
    handles: ["hit", "miss"],
    hasInput: true,
  },
  redirect: {
    type: "redirect",
    title: "域名重定向",
    titleKey: "dag.type.redirect",
    badge: "Redirect",
    accent: "#06b6d4",
    handles: ["rewritten", "miss"],
    hasInput: true,
  },
  cache: {
    type: "cache",
    title: "策略隔离缓存",
    titleKey: "dag.type.cache",
    badge: "Cache",
    accent: "#10b981",
    handles: ["hit", "miss"],
    hasInput: true,
  },
  rule_router: {
    type: "rule_router",
    title: "规则分流路由",
    titleKey: "dag.type.rule_router",
    badge: "Router",
    accent: "#6366f1",
    handles: ["match", "miss"],
    hasInput: true,
  },
  reject: {
    type: "reject",
    title: "拦截 / 丢弃",
    titleKey: "dag.type.reject",
    badge: "Reject",
    accent: "#ef4444",
    handles: ["done"],
    hasInput: true,
  },
  upstream_pool: {
    type: "upstream_pool",
    title: "上游解析池",
    titleKey: "dag.type.upstream_pool",
    badge: "Upstream",
    accent: "#0071e3",
    handles: ["ok", "invalid_resp", "error"],
    hasInput: true,
  },
  fallback_race: {
    type: "fallback_race",
    title: "多级 Fallback 竞速",
    titleKey: "dag.type.fallback_race",
    badge: "Race",
    accent: "#f59e0b",
    handles: ["primary", "secondary", "done"],
    hasInput: true,
  },
  response_modifier: {
    type: "response_modifier",
    title: "响应改写 / CF优选",
    titleKey: "dag.type.response_modifier",
    badge: "Modify",
    accent: "#8b5cf6",
    handles: ["next"],
    hasInput: true,
  },
  accept: {
    type: "accept",
    title: "出站响应",
    titleKey: "dag.type.accept",
    badge: "Accept",
    accent: "#10b981",
    handles: [],
    hasInput: true,
  },
};

export function getNodeTypeTitle(type: NodeTypeName, t?: TranslateFn): string {
  const meta = NODE_TYPE_META[type];
  return t ? t(meta.titleKey) : meta.title;
}

export const ALL_NODE_TYPES: NodeTypeName[] = [
  "entry",
  "hosts",
  "redirect",
  "cache",
  "rule_router",
  "reject",
  "upstream_pool",
  "fallback_race",
  "response_modifier",
  "accept",
];

export function createDefaultNodeConfig(type: NodeTypeName): NodeConfig {
  switch (type) {
    case "entry":
      return { type: "entry" };
    case "hosts":
      return { type: "hosts", rule_set_id: "hosts", ttl: 300 };
    case "redirect":
      return { type: "redirect", rule_set_id: "redirect", cname_ttl: 300 };
    case "cache":
      return { type: "cache", cache_id: "main_cache", write_back: true, skip_rule_sets: [] };
    case "rule_router":
      return {
        type: "rule_router",
        domain_rule_sets: [],
        qtypes: [],
        client_ip_rule_sets: [],
        protocols: [],
        match_mode: "any",
      };
    case "reject":
      return { type: "reject", action: "null_ip", block_type65_only: false, ttl: 60 };
    case "upstream_pool":
      return { type: "upstream_pool", group_id: "cn", require_non_empty: false };
    case "fallback_race":
      return { type: "fallback_race", threshold_ms: 250, always_standby: false };
    case "response_modifier":
      return { type: "response_modifier", ipv6_policy: "normal" };
    case "accept":
      return { type: "accept" };
  }
}

export function summarizeNodeConfig(node: PipelineNode, t?: TranslateFn): string {
  switch (node.type) {
    case "entry":
      return t ? t("dag.summary.entry") : "Inbound Query Entry";
    case "hosts":
      return `${node.rule_set_id} · TTL ${node.ttl}s`;
    case "redirect":
      return `${node.rule_set_id} · CNAME ${node.cname_ttl}s`;
    case "cache":
      return `${node.cache_id}${node.write_back ? ` · ${t ? t("dag.summary.writeBack") : "write-back"}` : ""}`;
    case "rule_router": {
      const parts: string[] = [];
      if (node.domain_rule_sets?.length) parts.push(`domain:${node.domain_rule_sets.join(",")}`);
      if (node.qtypes?.length) parts.push(`qtype:${node.qtypes.join(",")}`);
      if (node.client_ip_rule_sets?.length) parts.push(`ip:${node.client_ip_rule_sets.join(",")}`);
      if (node.protocols?.length) parts.push(`proto:${node.protocols.join(",")}`);
      return parts.length > 0 ? `${node.match_mode}: ${parts.join(" · ")}` : `${node.match_mode} router`;
    }
    case "reject":
      return `${node.action}${node.block_type65_only ? " (Type64/65)" : ""} · TTL ${node.ttl}s`;
    case "upstream_pool":
      return `group: ${node.group_id}${node.verify_resp_ip_in ? ` · in:${node.verify_resp_ip_in}` : ""}`;
    case "fallback_race":
      return `${node.threshold_ms}ms${node.always_standby ? " · standby" : ""}`;
    case "response_modifier":
      return `${node.ipv6_policy}${node.cloudflare_opt?.enabled ? ` + ${t ? t("dag.summary.cfOpt") : "CF优选"}` : ""}`;
    case "accept":
      return t ? t("dag.summary.accept") : "Finalize & Respond";
  }
}

export function handleColor(handle: string): string {
  switch (handle) {
    case "hit":
    case "ok":
    case "match":
    case "rewritten":
      return "#10b981";
    case "miss":
    case "next":
    case "done":
      return "#0ea5e9";
    case "primary":
      return "#3b82f6";
    case "secondary":
      return "#f59e0b";
    case "invalid_resp":
    case "error":
      return "#ef4444";
    default:
      return "#64748b";
  }
}
