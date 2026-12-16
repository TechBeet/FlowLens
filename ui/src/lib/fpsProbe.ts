/** Frame-rate probe: scrolls the table for N ms and measures per-frame fps. */

export interface ScrollDriver {
  scrollTo(y: number): void;
  maxScroll(): number;
}

export interface FpsReport {
  durationMs: number;
  frames: number;
  /** 5th percentile of instantaneous per-frame fps (the DoD metric). */
  fpsP5: number;
  fpsP50: number;
  frameMsP50: number;
  frameMsP95: number;
  worstFrameMs: number;
  scrollPxPerFrame: number;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const rank = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.min(sorted.length - 1, Math.max(0, rank))];
}

export function runFpsProbe(
  driver: ScrollDriver,
  options: { durationMs?: number; speedPxPerFrame?: number } = {},
): Promise<FpsReport> {
  const durationMs = options.durationMs ?? 10_000;
  const speed = options.speedPxPerFrame ?? 40;
  const intervals: number[] = [];
  let last = 0;
  let y = 0;
  const start = performance.now();

  return new Promise((resolve) => {
    const step = (now: number) => {
      if (last !== 0) intervals.push(now - last);
      last = now;

      const max = driver.maxScroll();
      y += speed;
      if (max <= 0 || y > max) y = 0;
      driver.scrollTo(y);

      if (now - start >= durationMs) {
        const fps = intervals.map((dt) => (dt > 0 ? 1000 / dt : 0)).sort((a, b) => a - b);
        const ms = [...intervals].sort((a, b) => a - b);
        resolve({
          durationMs: Math.round(now - start),
          frames: intervals.length,
          fpsP5: Number(percentile(fps, 5).toFixed(2)),
          fpsP50: Number(percentile(fps, 50).toFixed(2)),
          frameMsP50: Number(percentile(ms, 50).toFixed(2)),
          frameMsP95: Number(percentile(ms, 95).toFixed(2)),
          worstFrameMs: Number((ms[ms.length - 1] ?? 0).toFixed(2)),
          scrollPxPerFrame: speed,
        });
        return;
      }
      requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  });
}
