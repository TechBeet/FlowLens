/**
 * Unified operation feedback channel: status bar message + 5s auto-clear.
 *
 * `notify` is an arrow field so it can be handed to child components as a
 * plain callback (`onnotify={feedback.notify}`) without losing `this`.
 */

export type FeedbackKind = "info" | "ok" | "error";

export interface FeedbackMessage {
  kind: FeedbackKind;
  text: string;
}

class FeedbackStore {
  status = $state("init");
  feedback = $state<FeedbackMessage | null>(null);
  private timer: ReturnType<typeof setTimeout> | null = null;

  /** Unified operation feedback: status bar message + 5s auto-clear. */
  notify = (kind: FeedbackKind, text: string): void => {
    this.feedback = { kind, text };
    this.status = text;
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.feedback = null;
      this.timer = null;
    }, 5000);
  };

  /** Capture state transitions also feed the frontend_log effect. */
  setStatus(next: string): void {
    this.status = next;
  }
}

export const feedback = new FeedbackStore();
