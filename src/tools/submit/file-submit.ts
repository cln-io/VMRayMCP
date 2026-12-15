/**
 * The file half of the submit group (submit_file, submit_email): bytes arrive as base64 IN THE ARGUMENT, with a
 * hard decoded-size cap; the server never fetches a file from a URL (SSRF). The sha256 is computed locally and
 * looked up first (free): a sample VMRay already has is returned instead of spending quota, unless the caller
 * asks for re-analysis explicitly (`reanalyze: true`).
 */
import { createHash } from 'node:crypto';
import { fileBytesFor } from '../../config.js';
import { ToolError } from '../../mcp/errors.js';
import type { ToolContext } from '../../mcp/registry.js';
import { EMPTY_DIGESTS } from '../../vmray/hashes.js';
import { lookupSampleByHash } from '../../vmray/api/samples.js';
import { normalizeSample } from '../../vmray/types.js';
import { sampleFinal } from '../shared/sample-state.js';
import { resolveOptions, runSubmission, type CommonArgs } from './shared.js';

export const MAX_FILENAME = 255;
/** Absolute schema ceiling of the base64 text (the config cap is ≤ 64 MiB decoded; the handler applies the real cap). */
export const MAX_BASE64_CHARS = 4 * Math.ceil((64 * 1024 * 1024) / 3) + 1024 * 1024;
/* eslint-disable no-control-regex */
const BAD_NAME_RE = /[\u0000-\u001f\u007f/\\]/;
/* eslint-enable no-control-regex */
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * The largest file a caller can submit: VMRAY_MCP_MAX_SUBMIT_FILE_BYTES, but never more than what fits the request
 * body (MCP_BODY_LIMIT) as base64, so the limit the model is told is the one that actually applies.
 */
export function effectiveFileCap(ctx: ToolContext): number {
  return Math.max(1, Math.min(ctx.config.features.maxSubmitFileBytes, fileBytesFor(ctx.config.mcp.bodyLimitBytes)));
}

/** Strict standard base64 (whitespace/line breaks allowed) → bytes, with the size checked BEFORE decoding. */
export function decodeBase64(raw: string, cap: number, field: string): Buffer {
  if (raw.length > 2 * (4 * Math.ceil(cap / 3)) + 1024) throw new ToolError('invalid_argument', `${field} is larger than the ${cap} byte limit of this server`);
  const text = raw.replace(/\s+/g, '');
  if (!text.length) throw new ToolError('invalid_argument', `${field} is empty`);
  if (text.length % 4 !== 0 || !BASE64_RE.test(text)) {
    throw new ToolError('invalid_argument', `${field} is not valid standard base64 (A-Z a-z 0-9 + /, padded with =; base64url is not accepted)`);
  }
  const decodedLen = (text.length / 4) * 3 - (text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0);
  if (decodedLen > cap) throw new ToolError('invalid_argument', `${field} decodes to ${decodedLen} bytes, over the ${cap} byte limit of this server`);
  const bytes = Buffer.from(text, 'base64');
  if (!bytes.length) throw new ToolError('invalid_argument', `${field} decodes to an empty file`);
  return bytes;
}

/** A plain file name: no path, no control characters, ≤ 255 characters. */
export function checkFilename(raw: string): string {
  const v = raw.trim();
  if (!v || v === '.' || v === '..') throw new ToolError('invalid_argument', 'filename is empty');
  if (v.length > MAX_FILENAME) throw new ToolError('invalid_argument', `filename is longer than ${MAX_FILENAME} characters`);
  if (BAD_NAME_RE.test(v)) throw new ToolError('invalid_argument', 'filename must be a plain name: no / or \\ and no control characters');
  return v;
}

/**
 * Does the start of the bytes parse as RFC 5322 headers? Every line up to the first empty line is a header field
 * (`name: value`) or a folded continuation, and at least one of the usual mail headers is present.
 */
export function looksLikeEml(bytes: Buffer): boolean {
  const head = bytes.subarray(0, 64 * 1024).toString('latin1');
  const end = head.search(/\r?\n\r?\n/);
  const block = end >= 0 ? head.slice(0, end) : head;
  const lines = block.split(/\r?\n/);
  let fields = 0;
  let mailish = false;
  for (const [i, line] of lines.entries()) {
    if (/^[ \t]/.test(line) && i > 0) continue;
    // Some exports start with an mbox "From " separator line
    if (i === 0 && /^From \S/.test(line)) continue;
    const m = /^([!-9;-~]+):/.exec(line);
    if (!m) return false;
    fields += 1;
    if (/^(from|to|subject|date|message-id|received|return-path|mime-version|reply-to|cc)$/i.test(m[1])) mailish = true;
  }
  return fields >= 2 && mailish;
}

export interface FileSubmitArgs extends CommonArgs {
  filename: string;
}

/** Shared body of submit_file / submit_email once the bytes are decoded and checked. */
export async function submitFileBytes(ctx: ToolContext, args: FileSubmitArgs, bytes: Buffer, what: 'file' | 'email'): Promise<Record<string, unknown>> {
  const filename = checkFilename(args.filename);
  const opts = resolveOptions(ctx, args);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (EMPTY_DIGESTS.has(sha256)) throw new ToolError('invalid_argument', 'the file is empty');
  const facts = { sha256, size_bytes: bytes.length };

  // 1. Free pre-lookup by the locally computed sha256
  let lookup: 'not_found' | 'skipped' = 'skipped';
  if (!opts.reanalyze) {
    const found = await lookupSampleByHash(ctx.vmray, { type: 'sha256', hash: sha256 });
    const first = found.data.map(r => normalizeSample(r, ctx.vmray.baseUrl)).find(s => s !== null) ?? null;
    if (first) {
      const st = await sampleFinal(ctx, first.sample_id);
      ctx.history.record({ action: 'fetch', objectType: 'sample', objectId: first.sample_id, sampleId: first.sample_id, sha256, verdict: first.verdict, source: 'live', summary: { via: `submit_${what} pre-lookup`, finished: st.finished } });
      const state = st.finished === true ? 'finished' : st.finished === false ? 'in_progress' : 'unknown';
      return {
        submitted: false,
        existing_sample_id: first.sample_id,
        ...facts,
        analysis_state: state,
        ...(st.pending_submission_id !== null ? { pending_submission_id: st.pending_submission_id } : {}),
        sample: first,
        message: state === 'in_progress'
          ? 'VMRay already has this file and is analysing it now: nothing was submitted and no quota was spent. Poll the pending submission.'
          : 'VMRay already has this file: nothing was submitted and no quota was spent. Pass reanalyze: true (spends quota) only if the user wants a fresh analysis.',
        follow_up: st.pending_submission_id !== null
          ? [`get_submission { submission_id: ${st.pending_submission_id} } until finished`, `get_sample { sample_id: ${first.sample_id} }`]
          : [`get_sample { sample_id: ${first.sample_id} }`],
      };
    }
    lookup = 'not_found';
  }

  // 2. The submission (filename travels base64-encoded; never logged, never in history)
  return runSubmission(ctx, { kind: 'file', bytes, filename }, opts, { what, history: { sha256 }, extra: { ...facts, lookup } });
}
