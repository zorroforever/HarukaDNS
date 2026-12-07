import React, { useEffect, useState } from "react";
import {
  X,
  KeyRound,
  Shield,
  LogOut,
  Plus,
  Trash2,
  Copy,
  Check,
  AlertCircle,
} from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import { useI18n } from "../lib/i18n";
import type { ApiTokenView } from "../types/api";

interface SecurityModalProps {
  open: boolean;
  username: string;
  onClose: () => void;
  onLoggedOut: () => void;
}

const ALL_SCOPES = [
  { id: "read", labelKey: "security.scopeRead" as const },
  { id: "write", labelKey: "security.scopeWrite" as const },
  { id: "cache", labelKey: "security.scopeCache" as const },
];

export function SecurityModal({ open, username, onClose, onLoggedOut }: SecurityModalProps) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"tokens" | "password">("tokens");
  const [tokens, setTokens] = useState<ApiTokenView[]>([]);
  const [loadingTokens, setLoadingTokens] = useState(false);

  const [tokenName, setTokenName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read", "cache"]);
  const [ttlDays, setTtlDays] = useState<string>("30");
  const [createdPlaintext, setCreatedPlaintext] = useState<string | null>(null);
  const [createdTokenId, setCreatedTokenId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");

  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const refreshTokens = async () => {
    setLoadingTokens(true);
    try {
      const res = await api.listTokens();
      setTokens(res.tokens);
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("security.errLoadTokens"),
      });
    } finally {
      setLoadingTokens(false);
    }
  };

  useEffect(() => {
    if (open) {
      setFeedback(null);
      setCreatedPlaintext(null);
      setCreatedTokenId(null);
      void refreshTokens();
    }
  }, [open]);

  if (!open) return null;

  const toggleScope = (s: string) => {
    setScopes((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]));
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (!tokenName.trim()) {
      setFeedback({ kind: "err", text: t("security.errEmptyTokenName") });
      return;
    }
    if (scopes.length === 0) {
      setFeedback({ kind: "err", text: t("security.errEmptyScope") });
      return;
    }

    setBusy(true);
    try {
      const days = Number(ttlDays);
      const ttl_secs = Number.isFinite(days) && days > 0 ? Math.round(days * 86400) : undefined;
      const res = await api.createToken({ name: tokenName.trim(), scopes, ttl_secs });
      setCreatedPlaintext(res.token);
      setCreatedTokenId(res.id);
      setCopied(false);
      setTokenName("");
      await refreshTokens();
      setFeedback({ kind: "ok", text: t("security.okTokenCreated") });
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("security.errCreateToken"),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (id: string) => {
    setFeedback(null);
    try {
      await api.deleteToken(id);
      setTokens((prev) => prev.filter((tok) => tok.id !== id));
      if (createdTokenId === id) {
        setCreatedPlaintext(null);
        setCreatedTokenId(null);
      }
      setFeedback({ kind: "ok", text: t("security.okTokenRevoked", { id }) });
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("security.errRevokeToken"),
      });
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (!oldPassword || !newPassword) {
      setFeedback({ kind: "err", text: t("security.errEmptyPasswords") });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setFeedback({ kind: "err", text: t("security.errPasswordMismatch") });
      return;
    }

    setBusy(true);
    try {
      await api.changePassword(oldPassword, newPassword);
      setOldPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      onClose();
      onLoggedOut();
    } catch (err) {
      setFeedback({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : t("security.errPasswordChange"),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    if (!createdPlaintext) return;
    try {
      await navigator.clipboard.writeText(createdPlaintext);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setFeedback({ kind: "err", text: t("security.errCopyClipboard") });
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={t("security.dialogAria")}
    >
      <div className="glass-dense flex max-h-[90vh] w-full max-w-[600px] flex-col overflow-hidden rounded-[26px]">
        <div
          className="flex items-center justify-between border-b px-5 py-4"
          style={{ borderColor: "var(--glass-border-subtle)" }}
        >
          <div>
            <h2 className="text-[16px] font-semibold">{t("security.title")}</h2>
            <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
              {t("security.currentAdmin")}
              <span className="font-mono font-medium">{username}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("security.closeAria")}
            className="glass-pill inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-full"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex items-center gap-2 border-b px-5 py-2.5" style={{ borderColor: "var(--glass-border-subtle)" }}>
          <button
            type="button"
            onClick={() => {
              setTab("tokens");
              setFeedback(null);
            }}
            className={[
              "inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium transition",
              tab === "tokens" ? "bg-[var(--color-accent)] text-white" : "",
            ].join(" ")}
            style={tab === "tokens" ? undefined : { color: "var(--ink-secondary)" }}
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>{t("security.tabTokens", { count: tokens.length })}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setTab("password");
              setFeedback(null);
            }}
            className={[
              "inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[12px] font-medium transition",
              tab === "password" ? "bg-[var(--color-accent)] text-white" : "",
            ].join(" ")}
            style={tab === "password" ? undefined : { color: "var(--ink-secondary)" }}
          >
            <Shield className="h-3.5 w-3.5" />
            <span>{t("security.tabPassword")}</span>
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {feedback && (
            <div
              className={[
                "mb-4 flex items-start gap-2 rounded-2xl border px-3.5 py-2.5 text-[12px]",
                feedback.kind === "ok"
                  ? "border-emerald-500/30 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                  : "border-rose-500/30 bg-rose-500/12 text-rose-600 dark:text-rose-400",
              ].join(" ")}
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{feedback.text}</span>
            </div>
          )}

          {tab === "tokens" ? (
            <div className="flex flex-col gap-4">
              {createdPlaintext && (
                <div className="rounded-2xl border border-emerald-500/35 bg-emerald-500/10 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12px] font-semibold text-emerald-700 dark:text-emerald-300">
                      {t("security.plaintextTitle")}
                    </span>
                    <button
                      type="button"
                      onClick={handleCopy}
                      className="inline-flex cursor-pointer items-center gap-1 rounded-full bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white"
                    >
                      {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      <span>{copied ? t("security.copied") : t("security.copy")}</span>
                    </button>
                  </div>
                  <code className="mt-2 block break-all rounded-xl bg-black/10 p-2 font-mono text-[11px] select-all dark:bg-black/30">
                    {createdPlaintext}
                  </code>
                </div>
              )}

              <form
                onSubmit={handleCreateToken}
                className="rounded-2xl border p-3.5"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              >
                <div className="text-[13px] font-semibold">{t("security.createTitle")}</div>
                <div className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <input
                    type="text"
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    placeholder={t("security.tokenNamePlaceholder")}
                    className="rounded-xl border px-3 py-2 text-[12px] outline-none sm:col-span-2"
                    style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                  />
                  <select
                    value={ttlDays}
                    onChange={(e) => setTtlDays(e.target.value)}
                    className="rounded-xl border px-3 py-2 text-[12px] outline-none"
                    style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-dense)" }}
                  >
                    <option value="7">{t("security.ttl7d")}</option>
                    <option value="30">{t("security.ttl30d")}</option>
                    <option value="90">{t("security.ttl90d")}</option>
                    <option value="0">{t("security.ttlForever")}</option>
                  </select>
                </div>

                <div className="mt-2.5 flex flex-wrap gap-2">
                  {ALL_SCOPES.map((sc) => {
                    const active = scopes.includes(sc.id);
                    return (
                      <button
                        key={sc.id}
                        type="button"
                        onClick={() => toggleScope(sc.id)}
                        className={[
                          "cursor-pointer rounded-full border px-2.5 py-1 text-[11px] font-medium transition",
                          active
                            ? "border-[var(--color-accent)] bg-sky-500/15 text-[var(--color-accent)]"
                            : "",
                        ].join(" ")}
                        style={
                          active
                            ? undefined
                            : { borderColor: "var(--glass-border-subtle)", color: "var(--ink-secondary)" }
                        }
                      >
                        {t(sc.labelKey)}
                      </button>
                    );
                  })}
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="mt-3 inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-[var(--color-accent)] px-3.5 py-1.5 text-[12px] font-medium text-white"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{t("security.generateToken")}</span>
                </button>
              </form>

              <div className="flex flex-col gap-2">
                {loadingTokens ? (
                  <div className="py-4 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                    {t("security.loadingTokens")}
                  </div>
                ) : tokens.length === 0 ? (
                  <div className="py-4 text-center text-[12px]" style={{ color: "var(--ink-muted)" }}>
                    {t("security.emptyTokens")}
                  </div>
                ) : (
                  tokens.map((tok) => (
                    <div
                      key={tok.id}
                      className="flex items-center justify-between gap-3 rounded-2xl border px-3.5 py-2.5"
                      style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-[13px] font-medium">{tok.name}</span>
                          <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                            {tok.id}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5">
                          {tok.scopes.map((s) => (
                            <span
                              key={s}
                              className="rounded-md bg-sky-500/12 px-1.5 py-0.5 font-mono text-[10px] text-sky-600 dark:text-sky-400"
                            >
                              {s}
                            </span>
                          ))}
                          {tok.expires_at_unix && (
                            <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                              {t("security.expiresAt", {
                                date: new Date(tok.expires_at_unix * 1000).toLocaleDateString(),
                              })}
                            </span>
                          )}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRevoke(tok.id)}
                        title={t("security.revokeAria")}
                        className="cursor-pointer rounded-xl p-2 text-rose-500 transition hover:bg-rose-500/15"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          ) : (
            <form onSubmit={handlePasswordChange} className="flex flex-col gap-3">
              <p className="text-[12px]" style={{ color: "var(--ink-muted)" }}>
                {t("security.passwordTip")}
              </p>
              <input
                type="password"
                value={oldPassword}
                onChange={(e) => setOldPassword(e.target.value)}
                placeholder={t("security.oldPasswordPlaceholder")}
                autoComplete="current-password"
                className="rounded-xl border px-3.5 py-2 text-[13px] outline-none"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={t("security.newPasswordPlaceholder")}
                autoComplete="new-password"
                className="rounded-xl border px-3.5 py-2 text-[13px] outline-none"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <input
                type="password"
                value={confirmNewPassword}
                onChange={(e) => setConfirmNewPassword(e.target.value)}
                placeholder={t("security.confirmNewPasswordPlaceholder")}
                autoComplete="new-password"
                className="rounded-xl border px-3.5 py-2 text-[13px] outline-none"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
              <button
                type="submit"
                disabled={busy}
                className="mt-1 inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-[var(--color-accent)] px-4 py-2 text-[13px] font-semibold text-white"
              >
                <Shield className="h-4 w-4" />
                <span>{busy ? t("security.submitting") : t("security.rotatePassword")}</span>
              </button>
            </form>
          )}
        </div>

        <div
          className="flex items-center justify-between border-t px-5 py-3"
          style={{ borderColor: "var(--glass-border-subtle)" }}
        >
          <button
            type="button"
            onClick={async () => {
              await api.logout();
              onClose();
              onLoggedOut();
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3 py-1.5 text-[12px] font-medium text-rose-600 transition hover:bg-rose-500/12 dark:text-rose-400"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>{t("security.logout")}</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            className="glass-pill cursor-pointer rounded-full px-4 py-1.5 text-[12px] font-medium"
          >
            {t("common.done")}
          </button>
        </div>
      </div>
    </div>
  );
}
