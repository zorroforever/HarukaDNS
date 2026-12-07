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
import { useI18n } from "../lib/i18n";
import { AmbientBackdrop } from "./AmbientBackdrop";
import { LanguageSelector } from "./LanguageSelector";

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
  { to: "/", labelKey: "nav.overview" as const, shortKey: "nav.overviewShort" as const, icon: Activity },
  { to: "/quick", labelKey: "nav.quick" as const, shortKey: "nav.quickShort" as const, icon: SlidersHorizontal },
  { to: "/studio", labelKey: "nav.studio" as const, shortKey: "nav.studioShort" as const, icon: Workflow },
  { to: "/rules-cache", labelKey: "nav.rulesCache" as const, shortKey: "nav.rulesCacheShort" as const, icon: Database },
  { to: "/trace", labelKey: "nav.trace" as const, shortKey: "nav.traceShort" as const, icon: ScrollText },
];

const PAGE_META = {
  "/": { titleKey: "page.overview.title" as const, subtitleKey: "page.overview.subtitle" as const },
  "/quick": { titleKey: "page.quick.title" as const, subtitleKey: "page.quick.subtitle" as const },
  "/studio": { titleKey: "page.studio.title" as const, subtitleKey: "page.studio.subtitle" as const },
  "/rules-cache": { titleKey: "page.rulesCache.title" as const, subtitleKey: "page.rulesCache.subtitle" as const },
  "/trace": { titleKey: "page.trace.title" as const, subtitleKey: "page.trace.subtitle" as const },
} as const;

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
  const { t } = useI18n();
  const location = useLocation();
  const meta = PAGE_META[location.pathname as keyof typeof PAGE_META] ?? PAGE_META["/"];

  const wsBadgeText =
    wsStatus === "connected"
      ? t("shell.ws.connected")
      : wsStatus === "reconnecting"
      ? t("shell.ws.reconnecting")
      : wsStatus === "connecting"
      ? t("shell.ws.connecting")
      : t("shell.ws.closed");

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
                  {t("shell.brandSubtitle")}
                </p>
              </div>
            </div>

            <nav className="flex flex-col gap-1.5" aria-label={t("nav.mainAria")}>
              {NAV_ITEMS.map(({ to, labelKey, icon: Icon }) => (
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
                  <span>{t(labelKey)}</span>
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="glass-pill flex flex-col gap-2.5 rounded-2xl p-3.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-emerald-600 dark:text-emerald-400">
                <span className="h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981]" />
                {t("shell.engineRunning")}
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
                {t("shell.hotReloadReady")}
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
                  {t(meta.titleKey)}
                </h1>
                <span
                  className={[
                    "hidden items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium sm:inline-flex",
                    mode === "preset"
                      ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                      : "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
                  ].join(" ")}
                >
                  {mode === "preset" ? t("shell.modePreset") : t("shell.modeCustom")}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t(meta.subtitleKey)}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onOpenProbe}
                className="glass-pill inline-flex cursor-pointer items-center gap-2 rounded-full px-3.5 py-2 text-[12px] font-medium transition hover:scale-[1.02] active:scale-[0.98]"
                style={{ color: "var(--ink-primary)" }}
              >
                <Terminal className="h-3.5 w-3.5 text-[var(--color-accent)]" />
                <span>{t("shell.dnsProbe")}</span>
              </button>

              <LanguageSelector compact />

              <button
                type="button"
                onClick={onToggleDark}
                aria-label={t("common.toggleThemeAria")}
                className="glass-pill inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-full transition hover:scale-[1.04] active:scale-[0.96]"
                style={{ color: "var(--ink-primary)" }}
              >
                {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
              </button>

              <button
                type="button"
                onClick={onOpenSecurity}
                aria-label={t("shell.securityAria")}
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
        aria-label={t("nav.mobileAria")}
        className="glass-chrome glass-refract fixed bottom-3 left-3 right-3 z-40 flex items-center justify-around rounded-full px-2 py-1.5 md:hidden"
      >
        {NAV_ITEMS.map(({ to, shortKey, icon: Icon }) => (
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
            <span>{t(shortKey)}</span>
          </NavLink>
        ))}
      </nav>
    </div>
  );
}
