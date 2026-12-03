import type {
  ApiTokenView,
  AuthSessionResponse,
  AuthStatusResponse,
  CacheInspectResponse,
  CreateTokenResponse,
  GeoDataTaskView,
  HarukaConfig,
  LogsPage,
  PipelineGraph,
  PresetProfile,
  QueryLogRecord,
  QuickRuleAction,
  RuleContentResponse,
  RuleSetOverview,
  StatsOverviewResponse,
  TraceTestRequest,
  TraceTestResponse,
  UpstreamHealthSnapshot,
  ValidationReport,
} from "../types/api";

const TOKEN_STORAGE_KEY = "haruka_jwt";

export class ApiClientError extends Error {
  status: number;
  code: string;
  report?: ValidationReport;

  constructor(status: number, code: string, message: string, report?: ValidationReport) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.report = report;
  }
}

let onUnauthorizedHandler: (() => void) | null = null;

export function setOnUnauthorized(handler: (() => void) | null) {
  onUnauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
}

interface RequestOptions extends RequestInit {
  skipUnauthorizedRedirect?: boolean;
}

async function apiRequest<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const { skipUnauthorizedRedirect, headers: initHeaders, ...rest } = opts;
  const headers = new Headers(initHeaders);
  const token = getStoredToken();
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (rest.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, {
    credentials: "same-origin",
    headers,
    ...rest,
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === "object" && "error" in parsed
        ? (parsed as { error: { code?: string; message?: string; report?: ValidationReport } }).error
        : undefined;
    const code = errObj?.code ?? `http_${res.status}`;
    const message =
      errObj?.message ?? (typeof parsed === "string" && parsed ? parsed : `请求失败 (${res.status})`);

    if (res.status === 401 && !skipUnauthorizedRedirect) {
      setStoredToken(null);
      onUnauthorizedHandler?.();
    }
    throw new ApiClientError(res.status, code, message, errObj?.report);
  }

  return parsed as T;
}

export const api = {
  getHealth: () =>
    apiRequest<{ status: string; version: string }>("/api/v1/health", {
      skipUnauthorizedRedirect: true,
    }),

  getAuthStatus: () =>
    apiRequest<AuthStatusResponse>("/api/v1/auth/status", {
      skipUnauthorizedRedirect: true,
    }),

  setupAuth: async (username: string | undefined, password: string) => {
    const res = await apiRequest<AuthSessionResponse>("/api/v1/auth/setup", {
      method: "POST",
      body: JSON.stringify({ username: username?.trim() || undefined, password }),
      skipUnauthorizedRedirect: true,
    });
    setStoredToken(res.token);
    return res;
  },

  login: async (username: string | undefined, password: string) => {
    const res = await apiRequest<AuthSessionResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: username?.trim() || undefined, password }),
      skipUnauthorizedRedirect: true,
    });
    setStoredToken(res.token);
    return res;
  },

  logout: async () => {
    try {
      await apiRequest<{ ok: boolean }>("/api/v1/auth/logout", {
        method: "POST",
        skipUnauthorizedRedirect: true,
      });
    } finally {
      setStoredToken(null);
    }
  },

  changePassword: async (old_password: string, new_password: string) => {
    const res = await apiRequest<{ ok: boolean; sessions_invalidated: boolean }>(
      "/api/v1/auth/password",
      {
        method: "POST",
        body: JSON.stringify({ old_password, new_password }),
      }
    );
    setStoredToken(null);
    return res;
  },

  listTokens: () => apiRequest<{ tokens: ApiTokenView[] }>("/api/v1/tokens"),

  createToken: (req: { name: string; scopes: string[]; ttl_secs?: number }) =>
    apiRequest<CreateTokenResponse>("/api/v1/tokens", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  deleteToken: (id: string) =>
    apiRequest<{ deleted: boolean; id: string }>(`/api/v1/tokens/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),

  getConfig: () => apiRequest<HarukaConfig>("/api/v1/config"),

  validateConfig: (cfg: HarukaConfig) =>
    apiRequest<{ valid: boolean; strictly_valid: boolean; report: ValidationReport }>(
      "/api/v1/config/validate",
      {
        method: "POST",
        body: JSON.stringify(cfg),
      }
    ),

  applyConfig: (cfg: HarukaConfig) =>
    apiRequest<{ applied: boolean; config: HarukaConfig }>("/api/v1/config/apply", {
      method: "POST",
      body: JSON.stringify(cfg),
    }),

  previewPreset: (profile: PresetProfile) =>
    apiRequest<{
      valid: boolean;
      report: ValidationReport;
      pipeline: PipelineGraph;
      config: HarukaConfig;
    }>("/api/v1/config/preset/preview", {
      method: "POST",
      body: JSON.stringify(profile),
    }),

  getStatsOverview: () => apiRequest<StatsOverviewResponse>("/api/v1/stats/overview"),

  getUpstreamsHealth: () =>
    apiRequest<{ endpoints: UpstreamHealthSnapshot[] }>("/api/v1/upstreams/health"),

  probeUpstream: (groupId: string, endpointIdx: number) =>
    apiRequest<{ endpoint: UpstreamHealthSnapshot }>(
      `/api/v1/upstreams/${encodeURIComponent(groupId)}/${endpointIdx}/probe`,
      { method: "POST" }
    ),

  getLogs: (params: {
    q?: string;
    protocol?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.q?.trim()) qs.set("q", params.q.trim());
    if (params.protocol?.trim()) qs.set("protocol", params.protocol.trim());
    if (params.status?.trim()) qs.set("status", params.status.trim());
    if (params.limit != null) qs.set("limit", String(params.limit));
    if (params.offset != null) qs.set("offset", String(params.offset));
    const qStr = qs.toString();
    return apiRequest<LogsPage>(`/api/v1/logs${qStr ? `?${qStr}` : ""}`);
  },

  getLogTrace: (traceId: string) =>
    apiRequest<QueryLogRecord>(`/api/v1/logs/${encodeURIComponent(traceId)}/trace`),

  runTraceTest: (req: TraceTestRequest) =>
    apiRequest<TraceTestResponse>("/api/v1/trace/test", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  listRules: () => apiRequest<{ rules: RuleSetOverview[] }>("/api/v1/rules"),

  getRuleContent: (id: string) =>
    apiRequest<RuleContentResponse>(`/api/v1/rules/${encodeURIComponent(id)}/content`),

  putRuleContent: (id: string, content: string) =>
    apiRequest<{ id: string; reloaded: boolean; version?: number; loaded?: number; failed?: [string, string][] }>(
      `/api/v1/rules/${encodeURIComponent(id)}/content`,
      {
        method: "PUT",
        body: JSON.stringify({ content }),
      }
    ),

  quickRuleAction: (req: { rule_set_id?: string; action: QuickRuleAction; domain: string }) =>
    apiRequest<{
      rule_set_id: string;
      action: QuickRuleAction;
      domain: string;
      changed: boolean;
      version?: number;
    }>("/api/v1/rules/quick-action", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  startGeoDataUpdate: (req: {
    url: string;
    target_path?: string;
    sha256?: string;
    github_proxy?: string;
  }) =>
    apiRequest<GeoDataTaskView>("/api/v1/geodata/update", {
      method: "POST",
      body: JSON.stringify(req),
    }),

  getGeoDataTask: (id: string) =>
    apiRequest<GeoDataTaskView>(`/api/v1/geodata/tasks/${encodeURIComponent(id)}`),

  inspectCache: (params: {
    cache_id?: string;
    q?: string;
    qtype?: string;
    status?: string;
    page?: number;
    page_size?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.cache_id) qs.set("cache_id", params.cache_id);
    if (params.q?.trim()) qs.set("q", params.q.trim());
    if (params.qtype?.trim()) qs.set("qtype", params.qtype.trim());
    if (params.status && params.status !== "all") qs.set("status", params.status);
    if (params.page != null) qs.set("page", String(params.page));
    if (params.page_size != null) qs.set("page_size", String(params.page_size));
    const qStr = qs.toString();
    return apiRequest<CacheInspectResponse>(`/api/v1/cache${qStr ? `?${qStr}` : ""}`);
  },

  refreshCacheEntry: (req: { cache_id?: string; display_key: string }) =>
    apiRequest<{ cache_id: string; display_key: string; refreshed: boolean }>(
      "/api/v1/cache/refresh",
      {
        method: "POST",
        body: JSON.stringify(req),
      }
    ),

  deleteCacheEntry: (req: { cache_id?: string; display_key: string }) => {
    const qs = new URLSearchParams();
    if (req.cache_id) qs.set("cache_id", req.cache_id);
    qs.set("display_key", req.display_key);
    return apiRequest<{ cache_id: string; display_key: string; evicted: boolean }>(
      `/api/v1/cache/entry?${qs.toString()}`,
      { method: "DELETE" }
    );
  },

  flushCache: (cache_id?: string) =>
    apiRequest<{ flushed: boolean; cache_id: string | null }>("/api/v1/cache/flush", {
      method: "POST",
      body: JSON.stringify(cache_id ? { cache_id } : {}),
    }),
};
