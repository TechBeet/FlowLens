/** localStorage preference helpers (keys prefixed `flowlens.`). */

export const PREF_KEYS = {
  theme: "flowlens.theme",
  layout: "flowlens.layout",
  autoScroll: "flowlens.autoScroll",
  showRaw: "flowlens.showRaw",
  railExpanded: "flowlens.railExpanded",
  bookmarks: "flowlens.bookmarks",
  lastStats: "flowlens.lastStats",
} as const;

export type ThemePref = "light" | "dark";
export type LayoutPref = "bottom" | "right";

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export function getStorage(): KeyValueStorage | null {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null;
  }
}

export function readPref(storage: KeyValueStorage | null, key: string): string | null {
  try {
    return storage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function writePref(storage: KeyValueStorage | null, key: string, value: string): void {
  try {
    storage?.setItem(key, value);
  } catch {
    // Storage unavailable: preference lives for this session only.
  }
}

export function removePref(storage: KeyValueStorage | null, key: string): void {
  try {
    storage?.removeItem(key);
  } catch {
    // Storage unavailable: nothing to clear.
  }
}

export function loadTheme(storage: KeyValueStorage | null): ThemePref {
  return readPref(storage, PREF_KEYS.theme) === "dark" ? "dark" : "light";
}

export function loadLayout(storage: KeyValueStorage | null): LayoutPref {
  return readPref(storage, PREF_KEYS.layout) === "right" ? "right" : "bottom";
}

export function loadFlag(
  storage: KeyValueStorage | null,
  key: string,
  fallback: boolean,
): boolean {
  const raw = readPref(storage, key);
  if (raw === "1") return true;
  if (raw === "0") return false;
  return fallback;
}

export function saveFlag(storage: KeyValueStorage | null, key: string, on: boolean): void {
  writePref(storage, key, on ? "1" : "0");
}

export function loadBookmarkKeys(storage: KeyValueStorage | null): string[] {
  const raw = readPref(storage, PREF_KEYS.bookmarks);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [];
  } catch {
    return [];
  }
}

export function saveBookmarkKeys(storage: KeyValueStorage | null, keys: readonly string[]): void {
  writePref(storage, PREF_KEYS.bookmarks, JSON.stringify(keys));
}

export const STATS_PANE_IDS = [
  "stats-domain",
  "stats-content",
  "stats-duration",
  "stats-size",
] as const;

export function loadLastStats(storage: KeyValueStorage | null): string {
  const raw = readPref(storage, PREF_KEYS.lastStats);
  return raw && (STATS_PANE_IDS as readonly string[]).includes(raw) ? raw : "stats-domain";
}
