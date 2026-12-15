/**
 * In-memory submission hold (one process, so no shared state is needed).
 *
 * After a QUOTA refusal, submissions are refused locally until VMRay's reset time (when plausible: in the future
 * and within VMRAY_MCP_QUOTA_MAX_HOLD_MS, plus a 60 s clock pad), else for base × 2^(n-1) capped at the max hold.
 * After a RATE LIMIT (429 without quota wording), for Retry-After or VMRAY_MCP_RATE_LIMIT_HOLD_MS, never escalating.
 * When a hold lapses the quota is NOT assumed back: exactly one submission is let through as the re-test (others
 * are refused while it runs); accepted clears the backoff, refused moves to the next step.
 *
 * Every submit path MUST go through admit() and settle the admission exactly once (try/finally).
 */

export type HoldReason = 'quota' | 'rate_limited';

export type SettleOutcome =
  | { kind: 'accepted' }
  | { kind: 'quota'; pool?: string; resetAtMs?: number | null }
  | { kind: 'rate_limited'; retryAfterSec?: number }
  /** Any other end (rejected, network, timeout): no new information about quota. */
  | { kind: 'other' };

export type Admission =
  | { ok: true; settle: (outcome: SettleOutcome) => void }
  | { ok: false; reason: HoldReason; retryAfterSec: number; pool: string | null; trialRunning: boolean };

export interface HoldState {
  held: boolean;
  reason: HoldReason | null;
  pool: string | null;
  until: string | null;
  step: number;
  trial_running: boolean;
}

const CLOCK_PAD_MS = 60_000;

export class SubmitHold {
  private until = 0;
  private reason: HoldReason | null = null;
  private pool: string | null = null;
  private step = 0;
  private trial = false;

  constructor(private readonly opts: { baseMs: number; maxMs: number; rateLimitMs: number; now?: () => number }) {}

  private now(): number {
    return this.opts.now ? this.opts.now() : Date.now();
  }

  admit(): Admission {
    const t = this.now();
    if (this.reason && t < this.until) {
      return { ok: false, reason: this.reason, retryAfterSec: Math.max(1, Math.ceil((this.until - t) / 1000)), pool: this.pool, trialRunning: false };
    }
    if (this.reason) {
      // Lapsed: one re-test at a time
      if (this.trial) return { ok: false, reason: this.reason, retryAfterSec: 30, pool: this.pool, trialRunning: true };
      this.trial = true;
    }
    const isTrial = this.trial;
    let settled = false;
    return {
      ok: true,
      settle: outcome => {
        if (settled) return;
        settled = true;
        if (isTrial) this.trial = false;
        this.apply(outcome);
      },
    };
  }

  private apply(outcome: SettleOutcome): void {
    const t = this.now();
    if (outcome.kind === 'accepted') {
      this.reason = null; this.pool = null; this.until = 0; this.step = 0;
      return;
    }
    if (outcome.kind === 'quota') {
      this.step += 1;
      const backoff = Math.min(this.opts.maxMs, this.opts.baseMs * 2 ** (this.step - 1));
      const reset = outcome.resetAtMs ?? null;
      const plausible = reset !== null && reset > t && reset - t <= this.opts.maxMs;
      this.until = t + (plausible ? reset - t + CLOCK_PAD_MS : backoff);
      this.reason = 'quota';
      this.pool = outcome.pool ?? 'unknown';
      return;
    }
    if (outcome.kind === 'rate_limited') {
      const ms = outcome.retryAfterSec !== undefined ? outcome.retryAfterSec * 1000 : this.opts.rateLimitMs;
      // A rate limit never shortens a running quota hold
      if (this.reason === 'quota' && this.until > t + ms) return;
      this.until = t + ms;
      this.reason = 'rate_limited';
      this.pool = null;
    }
    // 'other': nothing learnt; a lapsed hold stays lapsed (the next submit is the next re-test)
  }

  state(): HoldState {
    const t = this.now();
    const held = !!this.reason && t < this.until;
    return { held, reason: this.reason, pool: this.pool, until: this.reason ? new Date(this.until).toISOString() : null, step: this.step, trial_running: this.trial };
  }
}
