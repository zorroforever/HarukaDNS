import React, { useState } from "react";
import { Lock, ShieldCheck, Sparkles, Sun, Moon, ArrowRight, AlertCircle } from "lucide-react";
import { api, ApiClientError } from "../lib/api";
import { AmbientBackdrop } from "./AmbientBackdrop";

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
  const [username, setUsername] = useState(defaultUsername || "admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!password) {
      setError("请输入密码");
      return;
    }
    if (!initialized && password !== confirmPassword) {
      setError("两次输入的密码不一致");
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
          setError("用户名或密码错误，请重试");
        } else {
          setError(err.message);
        }
      } else {
        setError("无法连接控制面服务，请稍后重试");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen w-full items-center justify-center p-4">
      <AmbientBackdrop />

      <button
        type="button"
        onClick={onToggleDark}
        aria-label="切换深浅色液态玻璃主题"
        className="glass-pill fixed right-5 top-5 z-20 inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-full transition hover:scale-105"
        style={{ color: "var(--ink-primary)" }}
      >
        {dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
      </button>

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
                {initialized ? "控制台鉴权" : "首次引导"}
              </span>
            </div>
            <p className="mt-0.5 text-[12px]" style={{ color: "var(--ink-muted)" }}>
              {initialized
                ? "请登录管理员账号以接入实时遥测与分流编排"
                : "尚未设置管理员凭据，请先完成初始化向导"}
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-3.5">
          <label className="flex flex-col gap-1.5">
            <span className="text-[12px] font-medium" style={{ color: "var(--ink-secondary)" }}>
              管理员用户名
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
              {initialized ? "管理员密码" : "设置管理员密码"}
            </span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={initialized ? "current-password" : "new-password"}
              placeholder={initialized ? "输入管理员密码" : "请输入高强度密码（Argon2id 存储）"}
              className="rounded-2xl border px-3.5 py-2.5 text-[14px] outline-none focus:ring-2 focus:ring-[var(--color-accent)]"
              style={{ borderColor: "var(--glass-border-subtle)", background: "var(--glass-pill)" }}
            />
          </label>

          {!initialized && (
            <label className="flex flex-col gap-1.5">
              <span className="text-[12px] font-medium" style={{ color: "var(--ink-secondary)" }}>
                确认密码
              </span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                placeholder="再次输入管理员密码"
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
            <span>{submitting ? "正在验证..." : initialized ? "登录控制台" : "完成初始化并进入控制台"}</span>
            <ArrowRight className="h-4 w-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
