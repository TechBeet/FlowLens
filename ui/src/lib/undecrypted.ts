/**
 * Detect undecrypted HTTPS evidence for the "HTTPS ... was not
 * decrypted" banner. Pure so it can be tested without a DOM.
 *
 * The newest evidence per host wins: a later successful (decrypted) TLS
 * handshake or HTTP transaction clears the banner; a later undecrypted TLS
 * handshake (or TLS-related error row) for a host raises it. CONNECT tunnel
 * rows are informational only and never clear or raise the banner.
 */
import type { TrafficEvent } from "./eventStore.svelte";

export interface UndecryptedHttps {
  process: string;
  host: string;
}

const TLS_ERROR = /tls|ssl|cert|handshake|https|decrypt/i;

export function findUndecryptedHttps(events: readonly TrafficEvent[]): UndecryptedHttps | null {
  const decided = new Set<string>();
  for (let i = events.length - 1; i >= 0; i--) {
    const ev = events[i];
    if (ev.type === "tls") {
      if (!ev.sni) continue;
      const key = ev.sni.toLowerCase();
      if (decided.has(key)) continue;
      decided.add(key);
      if (ev.decrypted === false) {
        return {
          process: ev.meta.process?.name || "an application",
          host: ev.sni,
        };
      }
      continue;
    }
    if (ev.type === "http") {
      // A CONNECT row only opens the tunnel (status 200 even for passthrough);
      // inner rows decide whether the host was actually decrypted.
      if (ev.method === "CONNECT") continue;
      const hdp = ev.detail?.hdp;
      const host = ev.host || hdp?.server_name || "";
      if (!host) continue;
      const key = host.toLowerCase();
      if (decided.has(key)) continue;
      const isError = hdp?.is_error === true;
      const error = isError ? (hdp?.error ?? "") : "";
      if (isError && !TLS_ERROR.test(error)) continue;
      decided.add(key);
      if (isError) {
        return {
          process: ev.meta.process?.name || hdp?.application || "an application",
          host,
        };
      }
    }
  }
  return null;
}
