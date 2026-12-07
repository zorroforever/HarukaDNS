import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Routes, Route, useNavigate } from "react-router";
import "./app.css";
import { api, ApiClientError, setOnUnauthorized } from "./lib/api";
import { useLiveSocket } from "./lib/ws";
import { AuthGate } from "./components/AuthGate";
import { I18nProvider, useI18n } from "./lib/i18n";
import { SecurityModal } from "./components/SecurityModal";
import { Shell } from "./components/Shell";
import { OverviewScreen } from "./screens/Overview";
import { QuickSetupScreen } from "./screens/QuickSetup";
import { PipelineStudioScreen } from "./screens/PipelineStudio";
import { RulesCacheScreen } from "./screens/RulesCache";
import { TraceLogScreen } from "./screens/TraceLog";
import type {
  ConfigMode,
  GeoDataTaskView,
  HarukaConfig,
  MetricsOverview,
  PipelinePulseStats,
  QueryLogSummary,
  WsEnvelope,
} from "./types/api";

function AppRoot() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [dark, setDark] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem("haruka_theme");
      if (saved === "dark") return true;
      if (saved === "light") return false;
    } catch {
      // Ignore storage failures
    }
    return typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches;
  });

  const [checkingAuth, setCheckingAuth] = useState(true);
  const [initialized, setInitialized] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [username, setUsername] = useState("admin");
  const [version, setVersion] = useState<string | undefined>(undefined);
  const [securityOpen, setSecurityOpen] = useState(false);

  const [mode, setMode] = useState<ConfigMode>("preset");
  const [activeProtocols, setActiveProtocols] = useState<string[]>([]);

  const [liveMetrics, setLiveMetrics] = useState<MetricsOverview | null>(null);
  const [liveLogEntry, setLiveLogEntry] = useState<QueryLogSummary | null>(null);
  const [pulseStats, setPulseStats] = useState<PipelinePulseStats | null>(null);
  const [liveTaskProgress, setLiveTaskProgress] = useState<GeoDataTaskView | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (dark) root.classList.add("dark");
    else root.classList.remove("dark");
    try {
      localStorage.setItem("haruka_theme", dark ? "dark" : "light");
    } catch {
      // Ignore storage errors
    }
  }, [dark]);

  useEffect(() => {
    const ua = navigator.userAgent;
    const isChromium = /Chrome|Chromium|Edg/i.test(ua) && !/Firefox/i.test(ua);
    if (isChromium) {
      document.documentElement.classList.add("supports-refraction");
    }
  }, []);

  const syncConfigMetadata = useCallback((cfg: HarukaConfig) => {
    setMode(cfg.mode);
    const protos = Array.from(
      new Set(cfg.listeners.filter((l) => l.enabled).map((l) => l.protocol))
    );
    setActiveProtocols(protos);
  }, []);

  const bootstrapSession = useCallback(async () => {
    setCheckingAuth(true);
    try {
      const [status, health] = await Promise.all([
        api.getAuthStatus(),
        api.getHealth().catch(() => null),
      ]);
      if (health?.version) setVersion(health.version);
      setInitialized(status.initialized);
      setUsername(status.username || "admin");

      if (!status.initialized) {
        setAuthenticated(false);
        return;
      }

      try {
        const cfg = await api.getConfig();
        syncConfigMetadata(cfg);
        setAuthenticated(true);
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 401) {
          setAuthenticated(false);
        } else {
          setAuthenticated(true);
        }
      }
    } finally {
      setCheckingAuth(false);
    }
  }, [syncConfigMetadata]);

  useEffect(() => {
    void bootstrapSession();
  }, [bootstrapSession]);

  useEffect(() => {
    setOnUnauthorized(() => {
      setAuthenticated(false);
      setSecurityOpen(false);
    });
    return () => setOnUnauthorized(null);
  }, []);

  const handleWsEvent = useCallback((ev: WsEnvelope) => {
    if (ev.type === "metrics.tick") {
      setLiveMetrics(ev.data);
    } else if (ev.type === "log.entry") {
      setLiveLogEntry(ev.data);
    } else if (ev.type === "pipeline.edge_stats") {
      setPulseStats(ev.data);
    } else if (ev.type === "task.progress") {
      setLiveTaskProgress(ev.data);
    }
  }, []);

  const wsStatus = useLiveSocket(authenticated, handleWsEvent);

  if (checkingAuth) {
    return (
      <div className="flex min-h-screen items-center justify-center text-[13px]" style={{ color: "var(--ink-muted)" }}>
        {t("common.connecting")}
      </div>
    );
  }

  if (!authenticated) {
    return (
      <AuthGate
        initialized={initialized}
        defaultUsername={username}
        dark={dark}
        onToggleDark={() => setDark((d) => !d)}
        onAuthenticated={(user) => {
          setInitialized(true);
          setUsername(user);
          setAuthenticated(true);
          void api.getConfig().then(syncConfigMetadata).catch(() => {});
        }}
      />
    );
  }

  return (
    <>
      <Shell
        dark={dark}
        onToggleDark={() => setDark((d) => !d)}
        mode={mode}
        username={username}
        version={version}
        activeProtocols={activeProtocols}
        wsStatus={wsStatus}
        onOpenProbe={() => navigate("/trace")}
        onOpenSecurity={() => setSecurityOpen(true)}
      >
        <Routes>
          <Route path="/" element={<OverviewScreen liveMetrics={liveMetrics} />} />
          <Route
            path="/quick"
            element={<QuickSetupScreen onConfigSynced={syncConfigMetadata} />}
          />
          <Route
            path="/studio"
            element={
              <PipelineStudioScreen
                pulseStats={pulseStats}
                onConfigSynced={syncConfigMetadata}
              />
            }
          />
          <Route
            path="/rules-cache"
            element={<RulesCacheScreen liveTaskProgress={liveTaskProgress} />}
          />
          <Route path="/trace" element={<TraceLogScreen liveLogEntry={liveLogEntry} />} />
          <Route path="*" element={<OverviewScreen liveMetrics={liveMetrics} />} />
        </Routes>
      </Shell>

      <SecurityModal
        open={securityOpen}
        username={username}
        onClose={() => setSecurityOpen(false)}
        onLoggedOut={() => {
          setAuthenticated(false);
        }}
      />
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <I18nProvider>
      <BrowserRouter>
        <AppRoot />
      </BrowserRouter>
    </I18nProvider>
  </React.StrictMode>
);
