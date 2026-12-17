/** Synthetic traffic used by the W0 probe (no capture backend needed). */
import type { TrafficEvent } from "./eventStore.svelte";

const PREVIEWS = [
  "4500003c000000004006b1bd0a0000010a00000201bb0050",
  "4500002c000000004006b1cd0a0000020a000001005001bb",
  "450005d4c0834000310670e22f6a21a7c0a8010501bb55f0",
  "4500002818e1400040069a17c6120018c0a8010501bb1cd3",
];

export function makeSyntheticEvents(count: number): TrafficEvent[] {
  const out = new Array<TrafficEvent>(count);
  const base = 1_797_400_000_000_000;
  for (let i = 0; i < count; i++) {
    out[i] = {
      type: "packet",
      meta: {
        schema_version: 1,
        session_id: i % 97,
        timestamp_micros: base + i * 137,
        direction: i % 3 === 0 ? "inbound" : "outbound",
      },
      engine: "mock",
      len: 64 + (i % 1400),
      preview_hex: PREVIEWS[i % PREVIEWS.length],
    };
  }
  return out;
}
