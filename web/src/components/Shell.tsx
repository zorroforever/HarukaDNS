import React from "react";
import { NavLink, useLocation } from "react-router";
import {
  Activity,
  SlidersHorizontal,
  Workflow,
  Database,
  ScrollText,
  Sun,
  Moon,
  ShieldCheck,
  Sparkles,
  Terminal,
  Lock,
} from "lucide-react";
import type { ConfigMode } from "../types/api";
import type { WsConnectionState } from "../lib/ws";
import { AmbientBackdrop } from "./AmbientBackdrop";

interface ShellProps {
  dark: boolean;
  onToggleDark: () => void;
  mode: ConfigMode;
  username: string;
  version?: string;
  activeProtocols: string[];
  wsStatus: WsConnectionState;
  onOpenProbe: () => void;
  onOpenSecurity: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS = [
  { to: "/", label: "态势总览", shortLabel: "总览", icon: Activity },
  { to: "/quick", label: "快捷场景", shortLabel: "场景", icon: SlidersHorizontal },
  { to: "/studio", label: "分流画布", shortLabel: "画布", icon: Workflow },
  { to: "/rules-cache", label: "规则与缓存", shortLabel: "缓存", icon: Database },
  { to: "/trace", label: "日志与追踪", shortLabel: "追踪", icon: ScrollText },
];

const PAGE_META: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "态势总览", subtitle: "Rust 单二进制全协议 DNS · 实时遥测与上游健康" },
  "/quick": { title: "快捷场景配置", subtitle: "覆盖全量高频分流开关，实时预览并编译为标准 DAG" },
  "/studio": { title: "多级分流画布", subtitle: "React Flow 节点编排、实时脉冲计数、成环校验与路径拨测高亮" },
  "/rules-cache": { title: "规则中心与缓存检视", subtitle: "GeoData 异步热更新、策略隔离缓存检索与单条刷新/驱逐" },
  "/trace": { title: "实时日志与 Query Trace", subtitle: "逐节点嵌套 Waterfall 耗时剖析、Fallback 胜负追踪与一键规则操作" },
};

export function Shell({
  dark,
  onToggleDark,
  mode,
  username,
  version,
  activeProtocols,
  wsStatus,
  onOpenProbe,
  onOpenSecurity,
  children,
}: ShellProps) {
  const location = useLocation();
  const meta = PAGE_META[location.pathname] ?? PAGE_META["/"];

  const wsBadgeText =
    wsStatus === "connected"
      ? "WS 实时同步"
      : wsStatus === "reconnecting"
      ? "WS 重连中"
      : wsStatus === "connecting"
      ? "WS 连接中"
      : "WS 已断开";

  return (
    <div className="relative min-h-screen w-full overflow-x-clip">
      <AmbientBackdrop />

      <div className="relative z-10 mx-auto flex min-h-screen max-w-[1440px] flex-col gap-4 px-3 pb-24 pt-3 md:flex-row md:gap-5 md:px-5 md:pb-6 md:pt-5">
        {/* Desktop Floating Liquid Glass Sidebar */}
        <aside className="glass-chrome hidden w-[236px] shrink-0 flex-col justify-between rounded-[26px] p-4 md:sticky md:top-5 md:flex md:h-[calc(100vh-40px)]">
          <div className="flex flex-col gap-6">
            <div className="flex items-center gap-3 px-1.5 pt-1">
              <div
                className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl text-white shadow-md"
                style={{ background: "linear-gradient(145deg, #0ea5e9 0%, #0071e3 55%, #4f46e5 100%)" }}
              >
                <Sparkles className="h-5 w-5" strokeWidth={2} />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-[16px] font-semibold tracking-tight">HarukaDNS</span>
                  <span className="rounded-full bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
                    {version ? `v${version}` : "Rust"}
                  </span>
                </div>
                <p className="truncate text-[11px]" style={{ color: "var(--ink-muted)" }}>
                  全协议智能分流引擎
                </p>
              </div>
            </div>

            <nav className="flex flex-col gap-1.5" aria-label="主导航">
              {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={to === "/"}
                  className={({ isActive }) =>
                    [
                      "group flex items-center gap-3 rounded-2xl px-3.5 py-2.5 text-[14px] font-medium transition-all duration-150",
                      isActive
                        ? "bg-[var(--color-accent)] text-white shadow-[0_6px_18px_-4px_rgba(0,113,227,0.5)]"
                        : "hover:bg-white/40 dark:hover:bg-white/8",
                    ].join(" ")
                  }
                  style={({ isActive }) => (isActive ? undefined : { color: "var(--ink-secondary)" })}
                >
                  <Icon className="h-[18px] w-[18px] shrink-0" strokeWidth={1.9} />
                  <span>{label}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="glass-pill flex flex-col gap-2.5 rounded-2xl p-3.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-emerald-600 dark:text-emerald-400">
                <span className="h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]" />
                引擎运行中
              </span>
              <span
                className={[
                  "font-mono text-[10px]",
                  wsStatus === "connected"
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-amber-600 dark:text-amber-400",
                ].join(" ")}
              >
                {wsBadgeText}
              </span>
            </div>
            <div className="flex flex-wrap gap-1">
              {(activeProtocols.length > 0 ? activeProtocols : ["UDP", "TCP"]).map((proto) => (
                <span
                  key={proto}
                  className="rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase"
                  style={{
                    borderColor: "var(--glass-border-subtle)",
                    color: "var(--ink-secondary)",
                    background: "var(--glass-dense)",
                  }}
                >
                  {proto}
                </span>
              ))}
            </div>
            <div className="flex items-center justify-between pt-0.5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
              <span className="inline-flex items-center gap-1">
                <ShieldCheck className="h-3.5 w-3.5 text-sky-500" />
                热重载就绪
              </span>
              <span className="font-mono">ArcSwap</span>
            </div>
          </div>
        </aside>

        {/* Main Content Column */}
        <div className="flex min-w-0 flex-1 flex-col gap-4">
          <header className="glass-chrome glass-refract flex flex-wrap items-center justify-between gap-3 rounded-[22px] px-4 py-3 md:px-5">
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <h1 className="truncate text-[18px] font-semibold tracking-tight md:text-[20px]">
                  {meta.title}
                </h1>
                <span
                  className={[
                    "hidden items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium sm:inline-flex",
                    mode === "preset"
                      ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                      : "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
                  ].join(" ")}
                >
                  {mode === "preset" ? "快捷预设编译模式" : "自定义 DAG 画布模式"}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {meta.subtitle}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onOpenProbe}
                className="glass-pill inline-flex cursor-pointer items-center gap-2 rounded-full px-3.5 py-2 text-[12px] font-medium transition hover:scale-[1.02] active:scale-[0.98]"
                style={{ color: "var(--ink-primary)" }}
              >
                <Terminal className="h-3.5 w-3.5 text-[var(--color-accent)]" />
                <span>DNS 拨测</span>
              </button>

              <button
                type="button"
                onClick={onToggleDark}
                aria-label="切换深浅色液态玻璃主题"
                className="glass-pill inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-full transition hover:scale-[1.04] active:scale-[0.96]"
                style={{ color: "var(--ink-primary)" }}
              >
                {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
              </button>

              <button
                type="button"
                onClick={onOpenSecurity}
                aria-label="打开账户安全与 API Token 弹窗"
                className="glass-pill inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3 py-1.5 text-[12px] font-medium transition hover:scale-[1.02]"
                style={{ color: "var(--ink-primary)" }}
              >
                <Lock className="h-3.5 w-3.5 text-emerald-500" />
                <span>{username}</span>
              </button>
            </div>
          </header>

          <main className="flex-1">{children}</main>
        </div>
      </div>

      {/* Mobile Floating Liquid Glass Bottom Dock */}
      <nav
        aria-label="移动导航"
        className="glass-chrome glass-refract fixed bottom-3 left-3 right-3 z-40 flex items-center justify-around rounded-full px-2 py-1.5 md:hidden"
      >
        {NAV_ITEMS.map(({ to, shortLabel, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            className={({ isActive }) =>
              [
                "flex flex-col items-center gap-0.5 rounded-full px-3 py-1.5 text-[10px] font-medium transition",
                isActive ? "bg-[var(--color-accent)] text-white" : "",
              ].join(" ")
            }
            style={({ isActive }) => (isActive ? undefined : { color: "var(--ink-secondary)" })}
          >
            <Icon className="h-4 w-4" strokeWidth={2} />
            <span>{shortLabel}</span>
          </NavLink>
        ))}
      </nav>
    </div>
  );
}
