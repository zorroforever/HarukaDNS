import React, { useState } from "react";
import { Lock, ShieldCheck, Sparkles, Sun, Moon, ArrowRight, AlertCircle } from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { AmbientBackdrop } from "./AmbientBackdrop";
import { LanguageSelector } from "./LanguageSelector";

interface AuthGateProps {
  initialized: boolean;
  defaultUsername: string;
  dark: boolean;
  onToggleDark: () => void;
  onAuthenticated: (username: string) => void;
}

export function AuthGate({
  initialized,
  defaultUsername,
  dark,
  onToggleDark,
  onAuthenticated,
}: AuthGateProps) {
  const { t } = useI18n();
  const [username, setUsername] = useState(defaultUsername || "admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!password) {
      setError(t("auth.errEmptyPassword"));
      return;
    }
    if (!initialized && password !== confirmPassword) {
      setError(t("auth.errPasswordMismatch"));
      return;
    }

    setSubmitting(true);
    try {
      const res = initialized
        ? await api.login(username, password)
        : await api.setupAuth(username, password);
      onAuthenticated(res.username);
    } catch (err) {
      if (err instanceof ApiClientError) {
        const msg = err.message.toLowerCase();
        if (err.status === 401 || msg.includes("invalid credentials")) {
          setError(t("auth.errInvalidCredentials"));
        } else {
          setError(err.message);
        }
      } else {
        setError(t("auth.errConnect"));
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen w-full items-center justify-center p-4">
      <AmbientBackdrop />

      <div className="fixed right-5 top-5 z-20 flex items-center gap-2">
        <LanguageSelector />
        <button
          type="button"
          onClick={onToggleDark}
          aria-label={t("common.toggleThemeAria")}
          className="glass-pill inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full transition hover:scale-105"
          style={{ color: "var(--ink-primary)" }}
        >
          {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
        </button>
      </div>

      <div className="glass-dense relative z-10 w-full max-w-[430px] rounded-[28px] p-7">
        <div className="flex items-center gap-3.5">
          <div
            className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl text-white shadow-md"
            style={{ background: "linear-gradient(145deg, #0ea5e9 0%, #0071e3 55%, #4f46e5 100%)" }}
          >
            <Sparkles className="h-6 w-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-[20px] font-semibold tracking-tight">HarukaDNS</h1>
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
                {initialized ? t("auth.badgeAuth") : t("auth.badgeSetup")}
              </span>
            </div>
            <p className="mt-0.5 text-[12px]" style={{ color: "var(--ink-muted)" }}>
              {initialized ? t("auth.subtitleLogin") : t("auth.subtitleSetup")}
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-3.5">
          <label className="flex flex-col gap-1.5">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-secondary)" }}>
              {t("auth.usernameLabel")}
            </span>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              placeholder="admin"
              className="rounded-2xl border px-3.5 py-2.5 text-[14px] outline-none focus:ring-2 focus:ring-[var(--color-accent)]"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            />
          </label>

          <label className="flex flex-col gap-1.5">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-secondary)" }}>
              {initialized ? t("auth.passwordLabelLogin") : t("auth.passwordLabelSetup")}
            </span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={initialized ? "current-password" : "new-password"}
              placeholder={initialized ? t("auth.passwordPlaceholderLogin") : t("auth.passwordPlaceholderSetup")}
              className="rounded-2xl border px-3.5 py-2.5 text-[14px] outline-none focus:ring-2 focus:ring-[var(--color-accent)]"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            />
          </label>

          {!initialized && (
            <label className="flex flex-col gap-1.5">
              <span className="text-[12px] font-medium" style={{ color: "var(--ink-secondary)" }}>
                {t("auth.confirmPasswordLabel")}
              </span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                placeholder={t("auth.confirmPasswordPlaceholder")}
                className="rounded-2xl border px-3.5 py-2.5 text-[14px] outline-none focus:ring-2 focus:ring-[var(--color-accent)]"
                style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
              />
            </label>
          )}

          {error && (
            <div className="flex items-start gap-2 rounded-2xl border border-rose-500/30 bg-rose-500/12 px-3.5 py-2.5 text-[12px] text-rose-600 dark:text-rose-400">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="mt-1 inline-flex cursor-pointer items-center justify-center gap-2 rounded-2xl bg-[var(--color-accent)] px-4 py-2.5 text-[14px] font-semibold text-white shadow-[0_10px_24px_-6px_rgba(0,113,227,0.5)] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {initialized ? <Lock className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
            <span>
              {submitting
                ? t("auth.submitVerifying")
                : initialized
                  ? t("auth.submitLogin")
                  : t("auth.submitSetup")}
            </span>
            <ArrowRight className="h-4 w-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
