import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  Controls,
  MiniMap,
  MarkerType,
  addEdge,
  applyEdgeChanges,
  applyNodeChanges,
  type Connection,
  type Edge,
  type EdgeChange,
  type NodeChange,
} from "@xyflow/react";
import {
  Play,
  Plus,
  CheckCircle2,
  ShieldAlert,
  Save,
  Trash2,
  GitBranch,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import {
  ALL_NODE_TYPES,
  createDefaultNodeConfig,
  getNodeTypeTitle,
  handleColor,
  type NodeTypeName,
} from "../lib/dagMeta";
import { useI18n } from "../lib/i18n";
import { DagNode, type HarukaFlowNode } from "../components/DagNode";
import { NodeInspector } from "../components/NodeInspector";
import type {
  HarukaConfig,
  PipelineEdge,
  PipelineGraph,
  PipelineNode,
  PipelinePulseStats,
  TraceSpan,
  ValidationIssue,
} from "../types/api";

interface PipelineStudioProps {
  pulseStats: PipelinePulseStats | null;
  onConfigSynced: (cfg: HarukaConfig) => void;
}

const NODE_TYPES = {
  harukaNode: DagNode,
};

function collectTracedNodesAndEdges(spans: TraceSpan[]): {
  nodes: Set<string>;
  edgeKeys: Set<string>;
} {
  const nodes = new Set<string>();
  const edgeKeys = new Set<string>();

  const walk = (list: TraceSpan[]) => {
    for (const sp of list) {
      nodes.add(sp.node_id);
      if (sp.branch) {
        edgeKeys.add(`${sp.node_id}:${sp.branch}`);
      }
      if (sp.children?.length) {
        walk(sp.children);
      }
    }
  };
  walk(spans);
  return { nodes, edgeKeys };
}

function StudioInner({ pulseStats, onConfigSynced }: PipelineStudioProps) {
  const { t } = useI18n();
  const [config, setConfig] = useState<HarukaConfig | null>(null);
  const [pipelineName, setPipelineName] = useState("main");
  const [rfNodes, setRfNodes] = useState<HarukaFlowNode[]>([]);
  const [rfEdges, setRfEdges] = useState<Edge[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [newNodeType, setNewNodeType] = useState<NodeTypeName>("rule_router");

  const [cycleNodes, setCycleNodes] = useState<Set<string>>(new Set());
  const [issueNodes, setIssueNodes] = useState<Set<string>>(new Set());
  const [issues, setIssues] = useState<ValidationIssue[]>([]);

  const [probeDomain, setProbeDomain] = useState("api.github.com");
  const [tracedNodes, setTracedNodes] = useState<Set<string>>(new Set());
  const [tracedEdgeKeys, setTracedEdgeKeys] = useState<Set<string>>(new Set());
  const [traceSummary, setTraceSummary] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const loadConfig = useCallback(async () => {
    try {
      const cfg = await api.getConfig();
      setConfig(cfg);
      onConfigSynced(cfg);
      const firstPipe = cfg.pipelines.main ? "main" : Object.keys(cfg.pipelines)[0] ?? "main";
      setPipelineName(firstPipe);
    } catch (err) {
      setBanner({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("studio.errLoad"),
      });
    }
  }, [onConfigSynced, t]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const activeGraph: PipelineGraph | undefined = config?.pipelines[pipelineName];

  // Hydrate React Flow nodes & edges whenever pipeline selection or config reloads from server
  useEffect(() => {
    if (!activeGraph) return;
    setRfNodes(
      activeGraph.nodes.map((n, idx) => ({
        id: n.id,
        type: "harukaNode",
        position: {
          x: n.ui?.x ?? (idx % 5) * 270,
          y: n.ui?.y ?? Math.floor(idx / 5) * 160,
        },
        data: {
          ir: n,
          hits: pulseStats?.node_hits[n.id] ?? 0,
          errors: pulseStats?.node_errors[n.id] ?? 0,
          isCycle: cycleNodes.has(n.id),
          isIssue: issueNodes.has(n.id),
          isTraced: tracedNodes.has(n.id),
        },
      }))
    );
    setRfEdges(
      activeGraph.edges.map((e) => ({
        id: e.id,
        source: e.source,
        sourceHandle: e.source_handle,
        target: e.target,
        targetHandle: e.target_handle ?? "in",
        label: e.source_handle,
        markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16 },
        style: {
          stroke: handleColor(e.source_handle),
          strokeWidth: 2,
        },
      }))
    );
    if (activeGraph.nodes.length > 0 && !activeGraph.nodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(activeGraph.nodes[0].id);
    }
  }, [activeGraph, pipelineName]);

  // Update visual overlays (pulse stats, validation highlights, trace highlights) without resetting positions
  useEffect(() => {
    setRfNodes((prev) =>
      prev.map((node) => ({
        ...node,
        data: {
          ...node.data,
          hits: pulseStats?.node_hits[node.id] ?? 0,
          errors: pulseStats?.node_errors[node.id] ?? 0,
          isCycle: cycleNodes.has(node.id),
          isIssue: issueNodes.has(node.id),
          isTraced: tracedNodes.has(node.id),
        },
      }))
    );
    setRfEdges((prev) =>
      prev.map((edge) => {
        const edgeHit = pulseStats?.edges.find(
          (c) => c.source === edge.source && c.source_handle === edge.sourceHandle
        )?.count;
        const lit =
          tracedNodes.has(edge.source) &&
          tracedNodes.has(edge.target) &&
          (tracedEdgeKeys.size === 0 ||
            tracedEdgeKeys.has(`${edge.source}:${edge.sourceHandle ?? ""}`) ||
            !Array.from(tracedEdgeKeys).some((k) => k.startsWith(`${edge.source}:`)));
        const baseColor = handleColor(edge.sourceHandle ?? "next");
        return {
          ...edge,
          animated: lit,
          label: edgeHit ? `${edge.sourceHandle} (${edgeHit})` : edge.sourceHandle ?? "",
          style: {
            stroke: lit ? "#0ea5e9" : baseColor,
            strokeWidth: lit ? 3.2 : 2,
            opacity: tracedNodes.size > 0 && !lit ? 0.32 : 0.9,
          },
        };
      })
    );
  }, [pulseStats, cycleNodes, issueNodes, tracedNodes, tracedEdgeKeys]);

  // Build lossless HarukaConfig snapshot from current React Flow graph
  const buildCandidateConfig = useCallback((): HarukaConfig | null => {
    if (!config) return null;
    const nodes: PipelineNode[] = rfNodes.map((n) => ({
      ...n.data.ir,
      ui: {
        ...(n.data.ir.ui ?? {}),
        x: Math.round(n.position.x),
        y: Math.round(n.position.y),
      },
    }));
    const edges: PipelineEdge[] = rfEdges.map((e) => ({
      id: e.id,
      source: e.source,
      source_handle: e.sourceHandle ?? "next",
      target: e.target,
      target_handle: e.targetHandle ?? "in",
    }));
    return {
      ...config,
      mode: "custom",
      pipelines: {
        ...config.pipelines,
        [pipelineName]: { nodes, edges },
      },
    };
  }, [config, pipelineName, rfNodes, rfEdges]);

  const onNodesChange = useCallback((changes: NodeChange<HarukaFlowNode>[]) => {
    setRfNodes((nds) => applyNodeChanges(changes, nds));
  }, []);

  const onEdgesChange = useCallback((changes: EdgeChange<Edge>[]) => {
    setRfEdges((eds) => applyEdgeChanges(changes, eds));
  }, []);

  const onConnect = useCallback((conn: Connection) => {
    if (!conn.source || !conn.target) return;
    const sh = conn.sourceHandle ?? "next";
    const id = `e_${conn.source}_${sh}__${conn.target}_${Date.now()}`;
    setRfEdges((eds) =>
      addEdge(
        {
          ...conn,
          id,
          sourceHandle: sh,
          targetHandle: conn.targetHandle ?? "in",
          label: sh,
          markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16 },
          style: { stroke: handleColor(sh), strokeWidth: 2 },
        },
        eds
      )
    );
  }, []);

  const selectedIrNode = useMemo(
    () => rfNodes.find((n) => n.id === selectedNodeId)?.data.ir ?? null,
    [rfNodes, selectedNodeId]
  );

  const handleInspectorChange = (updated: PipelineNode) => {
    setRfNodes((prev) =>
      prev.map((n) => (n.id === updated.id ? { ...n, data: { ...n.data, ir: updated } } : n))
    );
  };

  const handleDeleteNode = (id: string) => {
    setRfNodes((prev) => prev.filter((n) => n.id !== id));
    setRfEdges((prev) => prev.filter((e) => e.source !== id && e.target !== id));
    if (selectedNodeId === id) setSelectedNodeId(null);
  };

  const handleAddNode = () => {
    const base = newNodeType;
    let idx = rfNodes.length + 1;
    let id = `${base}_${idx}`;
    const existingIds = new Set(rfNodes.map((n) => n.id));
    while (existingIds.has(id)) {
      idx += 1;
      id = `${base}_${idx}`;
    }
    const ir: PipelineNode = {
      id,
      ...createDefaultNodeConfig(base),
      ui: {
        x: 160 + (idx % 4) * 60,
        y: 120 + (idx % 3) * 60,
        label: getNodeTypeTitle(base, t),
      },
    };
    const newNode: HarukaFlowNode = {
      id,
      type: "harukaNode",
      position: { x: ir.ui!.x, y: ir.ui!.y },
      data: {
        ir,
        hits: 0,
        errors: 0,
        isCycle: false,
        isIssue: false,
        isTraced: false,
      },
    };
    setRfNodes((prev) => [...prev, newNode]);
    setSelectedNodeId(id);
  };

  const applyValidationReport = (errs: ValidationIssue[], warns: ValidationIssue[]) => {
    const cyc = new Set<string>();
    const iss = new Set<string>();
    for (const item of errs) {
      for (const id of item.cycle_nodes ?? []) cyc.add(id);
      for (const id of item.node_ids ?? []) iss.add(id);
    }
    setCycleNodes(cyc);
    setIssueNodes(iss);
    setIssues([...errs, ...warns]);
  };

  const handleValidate = async () => {
    const candidate = buildCandidateConfig();
    if (!candidate) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.validateConfig(candidate);
      const errs = res.report.errors ?? [];
      const warns = res.report.warnings ?? [];
      applyValidationReport(errs, warns);
      if (res.valid) {
        setBanner({
          kind: "ok",
          text: warns.length > 0 ? t("studio.validateOkWarn", { count: warns.length }) : t("studio.validateOk"),
        });
      } else {
        setBanner({ kind: "err", text: t("studio.validateErr", { count: errs.length }) });
      }
    } catch (err) {
      setBanner({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("studio.errValidate"),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveAndReload = async () => {
    const candidate = buildCandidateConfig();
    if (!candidate) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.applyConfig(candidate);
      setConfig(res.config);
      onConfigSynced(res.config);
      applyValidationReport([], []);
      setBanner({ kind: "ok", text: t("studio.saveOk") });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setBanner({ kind: "err", text: err.message });
        if (err.report) {
          applyValidationReport(err.report.errors ?? [], err.report.warnings ?? []);
        }
      } else {
        setBanner({ kind: "err", text: t("studio.errSave") });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleTraceHighlight = async () => {
    const qname = probeDomain.trim();
    if (!qname) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await api.runTraceTest({ qname, qtype: "A", pipeline: pipelineName });
      const { nodes, edgeKeys } = collectTracedNodesAndEdges(res.trace.spans);
      setTracedNodes(nodes);
      setTracedEdgeKeys(edgeKeys);
      setTraceSummary(
        t("studio.traceSummary", {
          qname: res.qname,
          qtype: res.qtype,
          rcode: res.rcode ?? (res.dropped ? "DROP" : "OK"),
          ms: (res.total_duration_us / 1000).toFixed(2),
          count: nodes.size,
        })
      );
    } catch (err) {
      setBanner({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("studio.errTrace"),
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Studio Toolbar */}
      <div className="glass-dense flex flex-wrap items-center justify-between gap-2.5 rounded-[20px] px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          {config && Object.keys(config.pipelines).length > 1 && (
            <select
              value={pipelineName}
              onChange={(e) => setPipelineName(e.target.value)}
              className="glass-pill rounded-full px-3 py-1.5 font-mono text-[12px]"
            >
              {Object.keys(config.pipelines).map((name) => (
                <option key={name} value={name}>
                  pipeline: {name}
                </option>
              ))}
            </select>
          )}

          <div className="flex items-center gap-1.5">
            <select
              value={newNodeType}
              onChange={(e) => setNewNodeType(e.target.value as NodeTypeName)}
              className="glass-pill rounded-full px-3 py-1.5 text-[12px]"
            >
              {ALL_NODE_TYPES.map((nodeType) => (
                <option key={nodeType} value={nodeType}>
                  {getNodeTypeTitle(nodeType, t)} ({nodeType})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleAddNode}
              className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1.5 text-[12px] font-medium text-[var(--color-accent)]"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{t("studio.addNode")}</span>
            </button>
          </div>

          {selectedEdgeId && (
            <button
              type="button"
              onClick={() => {
                setRfEdges((eds) => eds.filter((e) => e.id !== selectedEdgeId));
                setSelectedEdgeId(null);
              }}
              className="glass-pill inline-flex cursor-pointer items-center gap-1 rounded-full px-3 py-1.5 text-[12px] font-medium text-rose-500"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t("studio.deleteEdge")}</span>
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className="flex items-center gap-1.5 rounded-full border px-3 py-1"
            style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
          >
            <GitBranch className="h-3.5 w-3.5 text-sky-500" />
            <input
              type="text"
              value={probeDomain}
              onChange={(e) => setProbeDomain(e.target.value)}
              placeholder={t("studio.probePlaceholder")}
              className="w-36 bg-transparent font-mono text-[12px] outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleTraceHighlight()}
              className="cursor-pointer rounded-full bg-sky-500/15 px-2.5 py-0.5 text-[11px] font-medium text-sky-600 dark:text-sky-400"
            >
              <Play className="mr-1 inline h-3 w-3" />
              {t("studio.probeHighlight")}
            </button>
          </div>

          <button
            type="button"
            disabled={busy}
            onClick={() => void handleValidate()}
            className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium"
          >
            <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
            <span>{t("studio.validateBtn")}</span>
          </button>

          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSaveAndReload()}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[var(--color-accent)] px-4 py-1.5 text-[12px] font-semibold text-white shadow-sm hover:brightness-110 disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" />
            <span>{t("studio.saveReloadBtn")}</span>
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={[
            "flex items-center gap-2 rounded-2xl border px-4 py-2.5 text-[12px]",
            banner.kind === "ok"
              ? "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
              : "border-rose-500/30 bg-rose-500/12 text-rose-600 dark:text-rose-400",
          ].join(" ")}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{banner.text}</span>
        </div>
      )}

      {issues.length > 0 && (
        <div className="rounded-2xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-[12px] text-rose-600 dark:text-rose-400">
          <div className="font-semibold">{t("studio.issuesTitle")}</div>
          <ul className="mt-1 list-disc pl-5">
            {issues.map((iss, i) => (
              <li key={i}>
                <span className="font-mono">[{iss.code}]</span> {iss.message}
                {iss.cycle_nodes?.length
                  ? t("studio.cycleNodes", { nodes: iss.cycle_nodes.join(" → ") })
                  : ""}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Canvas + Right Property Inspector */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="glass-panel relative overflow-hidden rounded-[26px] xl:col-span-9">
          <div className="dag-grid-bg h-[560px] w-full">
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              nodeTypes={NODE_TYPES}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onConnect={onConnect}
              onNodeClick={(_, n) => {
                setSelectedNodeId(n.id);
                setSelectedEdgeId(null);
              }}
              onEdgeClick={(_, e) => setSelectedEdgeId(e.id)}
              fitView
              minZoom={0.15}
              maxZoom={2}
              deleteKeyCode={["Backspace", "Delete"]}
            >
              <Background gap={20} size={1.2} />
              <Controls />
              <MiniMap pannable zoomable />
            </ReactFlow>
          </div>

          <div
            className="flex flex-wrap items-center justify-between gap-2 border-t px-4 py-2.5 text-[12px]"
            style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
          >
            <span className="truncate font-medium">
              {traceSummary ?? t("studio.footerDefault")}
            </span>
            <span className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
              {t("studio.footerStats", { nodes: rfNodes.length, edges: rfEdges.length })}
            </span>
          </div>
        </div>

        <NodeInspector
          node={selectedIrNode}
          config={
            config ?? {
              version: 1,
              mode: "custom",
              listeners: [],
              rule_sets: {},
              upstream_groups: {},
              caches: {},
              preset_profile: {} as HarukaConfig["preset_profile"],
              pipelines: {},
              auth: { admin_username: "admin", jwt_ttl_secs: 86400 },
            }
          }
          onChange={handleInspectorChange}
          onDelete={handleDeleteNode}
        />
      </div>
    </div>
  );
}

export function PipelineStudioScreen(props: PipelineStudioProps) {
  return (
    <ReactFlowProvider>
      <StudioInner {...props} />
    </ReactFlowProvider>
  );
}
