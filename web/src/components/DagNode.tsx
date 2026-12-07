import React from "react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import {
  Radio,
  Zap,
  GitBranch,
  ShieldBan,
  Globe,
  Sparkles,
  CheckCircle2,
  Shuffle,
  Server,
} from "lucide-react";
import { handleColor, NODE_TYPE_META, summarizeNodeConfig, type NodeTypeName } from "../lib/dagMeta";
import { useI18n } from "../lib/i18n";
import type { PipelineNode } from "../types/api";

export interface HarukaFlowNodeData extends Record<string, unknown> {
  ir: PipelineNode;
  hits: number;
  errors: number;
  isCycle: boolean;
  isIssue: boolean;
  isTraced: boolean;
}

export type HarukaFlowNode = Node<HarukaFlowNodeData, "harukaNode">;

const TYPE_ICONS: Record<NodeTypeName, React.ComponentType<{ className?: string }>> = {
  entry: Radio,
  hosts: Server,
  redirect: Shuffle,
  cache: Zap,
  rule_router: GitBranch,
  reject: ShieldBan,
  upstream_pool: Globe,
  fallback_race: GitBranch,
  response_modifier: Sparkles,
  accept: CheckCircle2,
};

export function DagNode({ data, selected }: NodeProps<HarukaFlowNode>) {
  const { t } = useI18n();
  const { ir, hits, errors, isCycle, isIssue, isTraced } = data;
  const meta = NODE_TYPE_META[ir.type];
  const Icon = TYPE_ICONS[ir.type];
  const collapsed = Boolean(ir.ui?.collapsed);
  const handles = meta.handles;

  return (
    <div
      className={[
        "glass-node relative min-w-[216px] max-w-[244px] rounded-2xl px-3.5 py-2.5 select-none",
        isCycle || isIssue ? "ring-2 ring-rose-500 border-rose-500" : "",
        isTraced && !isCycle ? "ring-2 ring-sky-400 border-sky-400" : "",
        selected && !isCycle && !isTraced ? "ring-2 ring-[var(--color-accent)]" : "",
      ].join(" ")}
      style={{
        borderColor: isCycle || isIssue ? "#ef4444" : isTraced || selected ? meta.accent : undefined,
      }}
    >
      {meta.hasInput && (
        <Handle
          id="in"
          type="target"
          position={Position.Left}
          style={{
            width: 10,
            height: 10,
            background: "var(--bg-canvas)",
            border: `2px solid ${meta.accent}`,
          }}
        />
      )}

      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg text-white"
            style={{ background: meta.accent }}
          >
            <Icon className="h-3.5 w-3.5" />
          </span>
          <span className="truncate text-[13px] font-semibold">{ir.ui?.label || ir.id}</span>
        </div>
        <span
          className="shrink-0 rounded-full px-1.5 py-0.5 font-mono text-[9px] font-semibold"
          style={{ background: `${meta.accent}22`, color: meta.accent }}
        >
          {meta.badge}
        </span>
      </div>

      {!collapsed && (
        <p className="mt-1.5 truncate font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
          {summarizeNodeConfig(ir, t)}
        </p>
      )}

      <div
        className="mt-2 flex items-center justify-between font-mono text-[10px] tabular-nums"
        style={{ color: "var(--ink-secondary)" }}
      >
        <span>id: {ir.id}</span>
        <div className="flex items-center gap-2">
          <span className="text-emerald-600 dark:text-emerald-400">hits {hits}</span>
          {errors > 0 && <span className="text-rose-500">err {errors}</span>}
        </div>
      </div>

      {handles.map((h, idx) => {
        const topPct = handles.length === 1 ? 50 : 22 + (idx * 56) / (handles.length - 1);
        const color = handleColor(h);
        return (
          <React.Fragment key={h}>
            <Handle
              id={h}
              type="source"
              position={Position.Right}
              title={t("dag.handleTitle", { handle: h })}
              style={{
                top: `${topPct}%`,
                width: 10,
                height: 10,
                background: color,
                border: "2px solid var(--bg-canvas)",
              }}
            />
            <span
              className="pointer-events-none absolute right-2.5 -translate-y-1/2 font-mono text-[8px] font-semibold"
              style={{ top: `${topPct}%`, color }}
            >
              {h}
            </span>
          </React.Fragment>
        );
      })}
    </div>
  );
}
