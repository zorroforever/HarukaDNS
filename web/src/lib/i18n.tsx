import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { zh, type MessageKey } from "../locales/zh";
import { en } from "../locales/en";
import { ja } from "../locales/ja";

export type Locale = "zh-CN" | "en" | "ja";
export type LangPreference = "auto" | Locale;

export const LANG_STORAGE_KEY = "harukadns_lang";

const DICTS: Record<Locale, Record<MessageKey, string>> = {
  "zh-CN": zh,
  en,
  ja,
};

export function detectBrowserLocale(): Locale {
  if (typeof navigator === "undefined") return "en";
  const list =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : navigator.language
      ? [navigator.language]
      : [];

  for (const raw of list) {
    const lower = raw.trim().toLowerCase();
    if (lower.startsWith("ja")) return "ja";
    if (lower.startsWith("zh")) return "zh-CN";
    if (lower.startsWith("en")) return "en";
  }
  return "en";
}

function readStoredPreference(): LangPreference {
  try {
    const val = localStorage.getItem(LANG_STORAGE_KEY);
    if (val === "auto" || val === "zh-CN" || val === "en" || val === "ja") {
      return val;
    }
  } catch {
    // Ignore storage errors
  }
  return "auto";
}

interface I18nContextValue {
  locale: Locale;
  systemLocale: Locale;
  preference: LangPreference;
  setPreference: (pref: LangPreference) => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [preference, setPreferenceState] = useState<LangPreference>(readStoredPreference);
  const [systemLocale, setSystemLocale] = useState<Locale>(detectBrowserLocale);

  useEffect(() => {
    const onLanguageChange = () => {
      setSystemLocale(detectBrowserLocale());
    };
    window.addEventListener("languagechange", onLanguageChange);
    return () => window.removeEventListener("languagechange", onLanguageChange);
  }, []);

  const locale: Locale = preference === "auto" ? systemLocale : preference;

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setPreference = useCallback((next: LangPreference) => {
    setPreferenceState(next);
    try {
      localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const t = useCallback(
    (key: MessageKey, vars?: Record<string, string | number>): string => {
      const dict = DICTS[locale] ?? DICTS.en;
      const template = dict[key] ?? DICTS["zh-CN"][key] ?? key;
      if (!vars) return template;
      return template.replace(/\{(\w+)\}/g, (_, k: string) =>
        k in vars ? String(vars[k]) : `{${k}}`
      );
    },
    [locale]
  );

  const value = useMemo<I18nContextValue>(
    () => ({ locale, systemLocale, preference, setPreference, t }),
    [locale, systemLocale, preference, setPreference, t]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return ctx;
}
