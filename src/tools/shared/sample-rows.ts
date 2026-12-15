/**
 * Compact sample rows for list-shaped replies (list_samples, get_sample_tree) and the budget trim they share.
 *
 *   sampleRow(sample)                    → the fields a list needs (null fields dropped); get_sample has the rest
 *   trimToBudget(items, build, budget)   → the longest prefix of `items` whose built reply fits `budget` bytes
 *
 * A trim keeps a PREFIX, so a keyset cursor taken from the last kept item stays correct (nothing is skipped).
 */
import { bytesOf } from '../../mcp/reply.js';
import type { Sample } from '../../vmray/types.js';

export interface SampleRow {
  sample_id: number;
  verdict: Sample['verdict'];
  score?: number;
  vti_score?: number;
  type?: string;
  /** The URL of a URL sample, else the file name. */
  name?: string;
  sha256?: string;
  created?: string;
  child_count?: number;
  threat_names?: string[];
  web_url: string;
}

export function sampleRow(s: Sample, opts: { threatNames?: number } = {}): SampleRow {
  const name = s.url ?? (s.filename && s.filename !== 'sample.url' ? s.filename : null);
  const row: SampleRow = { sample_id: s.sample_id, verdict: s.verdict, web_url: s.web_url };
  if (s.score !== null) row.score = s.score;
  if (s.vti_score !== null) row.vti_score = s.vti_score;
  if (s.type) row.type = s.type;
  if (name) row.name = name.length > 300 ? `${name.slice(0, 299)}…` : name;
  if (s.sha256) row.sha256 = s.sha256;
  if (s.created) row.created = s.created;
  if (s.child_sample_ids.length) row.child_count = s.child_sample_ids.length;
  if (opts.threatNames && s.threat_names.length) row.threat_names = s.threat_names.slice(0, opts.threatNames);
  return row;
}

/** The longest prefix of `items` (at least `min`) for which `build(prefix)` fits `budget`; binary search. */
export function trimToBudget<T>(items: readonly T[], build: (kept: T[]) => Record<string, unknown>, budget: number, min = 1): { kept: T[]; trimmed: boolean } {
  if (bytesOf(build([...items])) <= budget) return { kept: [...items], trimmed: false };
  let lo = Math.min(min, items.length);
  let hi = items.length - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (bytesOf(build(items.slice(0, mid))) <= budget) lo = mid; else hi = mid - 1;
  }
  return { kept: items.slice(0, lo), trimmed: true };
}
