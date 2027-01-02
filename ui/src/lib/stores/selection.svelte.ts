/**
 * Traffic selection, facets, filter/sort state and bookmarks.
 *
 * Derived views (rowFilter / filtered / rowCtx / facets / sorted) are class
 * `$derived` fields so components and actions share one reactive pipeline.
 */
import { ROW_KINDS, filterEvents, type RowFilter, type RowKind } from "../filter";
import {
  buildRowContext,
  deriveFacets,
  sortEvents,
  type ColumnKey,
  type SortDir,
} from "../columns";
import { createEventStore, type TrafficEvent } from "../eventStore.svelte";
import { eventKey } from "../bookmarks";
import { getStorage, loadBookmarkKeys, saveBookmarkKeys } from "../prefs";
import { ui } from "./ui.svelte";
import { feedback } from "./feedback.svelte";

const storage = getStorage();

/** Singleton event store (capture rows). */
export const store = createEventStore();

const LOW_LEVEL_KINDS: readonly RowKind[] = ["packet", "closed"];
const STATIC_TYPE_FACETS = ["json", "xml", "form", "html", "text", "binary", "none", "image", "css", "js"];

export interface SummaryState {
  requests: number;
  bytes: number;
  micros: number;
}

class SelectionStore {
  selected = $state<TrafficEvent | undefined>();
  query = $state("");
  kind = $state(""); // "" = 所有类型
  app = $state("");
  domain = $state("");
  typeFilter = $state("");
  statusFilter = $state("");
  method = $state("");
  // Column-header sorting (P6.1); null = capture order (probe-stable).
  sortKey = $state<ColumnKey | null>(null);
  sortDir = $state<SortDir | null>(null);
  // Bookmarks persist as row keys (flowlens.bookmarks) and resolve against
  // the events currently in the store, so reloads/imports restore them.
  bookmarkKeys = $state<string[]>(loadBookmarkKeys(storage));
  /** Status bar summary, refreshed on a 1s throttle (10k-row store safe). */
  summary = $state<SummaryState>({ requests: 0, bytes: 0, micros: 0 });
  /** Ctrl+Z undo stack: rows removed by Delete / Ctrl+L are restored here. */
  undoStack: TrafficEvent[][] = [];

  rowFilter = $derived<RowFilter>({
    kinds:
      this.kind !== ""
        ? [this.kind as RowKind]
        : ui.showRaw
          ? null
          : ROW_KINDS.filter((k) => !LOW_LEVEL_KINDS.includes(k)),
    // Decrypted TLS rows only exist to drive the https scheme lookup; the
    // undecrypted ones stay visible unless the raw-rows toggle is on.
    hideDecryptedTls: !ui.showRaw,
    query: this.query,
    app: this.app,
    domain: this.domain,
    type: this.typeFilter,
    status: this.statusFilter,
    method: this.method,
  });
  filtered = $derived(filterEvents(store.events, this.rowFilter));
  // Precomputed lookups for the 14-column table (P6.1) and the facets.
  rowCtx = $derived(buildRowContext(store.events));
  facets = $derived(deriveFacets(store.events));
  sorted = $derived(sortEvents(this.filtered, this.sortKey, this.sortDir, this.rowCtx));
  // Facet values applied from the aux panes may not be in the derived lists
  // yet (e.g. a content type just scrolled out); keep the toolbar dropdown
  // showing the active value.
  extraTypeFacet = $derived(
    this.typeFilter !== "" &&
      !STATIC_TYPE_FACETS.includes(this.typeFilter) &&
      !this.facets.types.includes(this.typeFilter)
      ? this.typeFilter
      : "",
  );
  extraDomainFacet = $derived(
    this.domain !== "" && !this.facets.domains.includes(this.domain) ? this.domain : "",
  );
  bookmarks = $derived(store.events.filter((ev) => this.bookmarkKeys.includes(eventKey(ev))));

  persistBookmarks(): void {
    saveBookmarkKeys(storage, this.bookmarkKeys);
  }

  clearBookmarks(): void {
    if (this.bookmarkKeys.length === 0) return;
    this.bookmarkKeys = [];
    this.persistBookmarks();
  }

  toggleBookmark(ev: TrafficEvent): void {
    const key = eventKey(ev);
    const exists = this.bookmarkKeys.includes(key);
    this.bookmarkKeys = exists
      ? this.bookmarkKeys.filter((k) => k !== key)
      : [...this.bookmarkKeys, key];
    this.persistBookmarks();
    feedback.notify("ok", exists ? "已移除书签" : "已添加书签");
  }
}

export const selection = new SelectionStore();
