import { Check, ChevronDown, Languages } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { type LangPreference, useI18n } from "../lib/i18n";

const OPTIONS: Array<{ value: LangPreference; labelKey: "lang.auto" | "lang.zhCN" | "lang.en" | "lang.ja" }> = [
  { value: "auto", labelKey: "lang.auto" },
  { value: "zh-CN", labelKey: "lang.zhCN" },
  { value: "en", labelKey: "lang.en" },
  { value: "ja", labelKey: "lang.ja" },
];

export function LanguageSelector({ compact = false }: { compact?: boolean }) {
  const { preference, systemLocale, setPreference, t } = useI18n();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (ev: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(ev.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const activeShortKey =
    preference === "auto"
      ? ("lang.short.auto" as const)
      : preference === "zh-CN"
        ? ("lang.short.zh-CN" as const)
        : preference === "en"
          ? ("lang.short.en" as const)
          : ("lang.short.ja" as const);

  const systemShortKey =
    systemLocale === "zh-CN"
      ? ("lang.short.zh-CN" as const)
      : systemLocale === "ja"
        ? ("lang.short.ja" as const)
        : ("lang.short.en" as const);

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-label={t("lang.switchAria")}
        aria-expanded={open}
        aria-haspopup="listbox"
        className="glass-pill inline-flex h-10 cursor-pointer items-center gap-1.5 rounded-full px-3 text-[12px] font-medium transition hover:scale-[1.02] active:scale-[0.98]"
        style={{ color: "var(--ink-primary)" }}
      >
        <Languages className="h-3.5 w-3.5 shrink-0 text-[var(--color-accent)]" />
        <span className={compact ? "hidden sm:inline" : "inline"}>{t(activeShortKey)}</span>
        <ChevronDown className="h-3 w-3 shrink-0 opacity-70" />
      </button>

      {open ? (
        <div
          role="listbox"
          aria-label={t("lang.switchAria")}
          className="glass-dense absolute right-0 top-12 z-50 w-52 rounded-2xl p-1.5 shadow-xl"
        >
          {OPTIONS.map((opt) => {
            const selected = preference === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={selected}
                onClick={() => {
                  setPreference(opt.value);
                  setOpen(false);
                }}
                className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-[12.5px] transition hover:bg-white/15"
                style={{
                  color: selected ? "var(--color-accent)" : "var(--ink-primary)",
                  fontWeight: selected ? 600 : 500,
                }}
              >
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate">{t(opt.labelKey)}</span>
                  {opt.value === "auto" ? (
                    <span
                      className="rounded-md px-1.5 py-0.5 text-[10px] font-normal"
                      style={{
                        backgroundColor: "var(--glass-pill)",
                        color: "var(--ink-muted)",
                      }}
                    >
                      {t(systemShortKey)}
                    </span>
                  ) : null}
                </span>
                {selected ? <Check className="h-3.5 w-3.5 shrink-0" /> : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
