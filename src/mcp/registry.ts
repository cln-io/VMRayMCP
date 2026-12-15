/**
 * The tool registry: the ONE place that turns tool definitions into McpServer tools.
 *
 * Per server (= per request, per caller): a tool is registered only when the caller may use its GROUP
 * (callerMay: the group's VMRAY_MCP_ENABLE_<GROUP> switch, plus its scope / user group when configured;
 * src/groups.ts). A tool that is not registered is absent from tools/list.
 *
 * Per call it: refuses a non-read call without `confirm: true` (`confirmation_required`; the registry adds the
 * `confirm` argument itself), clamps `limit`, bounds the wall-clock time with an AbortSignal that reaches every
 * VMRay request (ctx.vmray is bound to it), maps every failure to the closed error vocabulary (errors.ts), keeps
 * the reply within the byte budget (reply.ts fitBudget, last resort), writes one `audit` log line for EVERY call
 * and one audit-table row for every NON-read call (and every call of an audited group) (arguments only as a digest), and fills the request trace for
 * the access line.
 */
import type { CallToolResult, McpServer, ContentBlock, StandardSchemaWithJSON } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { AuditOutcome } from '../cache/audit.js';
import { GROUP_NAMES, isToolGroup, TOOL_GROUPS, type GroupSpec, type ToolGroup, type ToolKind } from '../groups.js';
import type { ObjectCache } from '../cache/cache.js';
import type { HistoryEntryInput } from '../cache/history.js';
import type { Store } from '../cache/index.js';
import type { Config } from '../config.js';
import { argsDigest, log, safe, type Logger } from '../log.js';
import type { Vmray, VmrayClient } from '../vmray/client.js';
import { isVmrayError } from '../vmray/errors.js';
import type { SubmitHold } from '../vmray/quota-hold.js';
import { callerMay, type Caller, type McpTrace } from './auth.js';
import { ARGUMENT_CODES, ERROR_CODES, fromVmrayError, isToolError, ToolError, type ErrorCode } from './errors.js';
import { bytesOf, fitBudget, isContentReply, type ContentReply } from './reply.js';

export type { ToolKind, ToolGroup } from '../groups.js';

/** Allowed leading verbs of tool names (docs/CONTRACT.md §4). */
export const TOOL_VERBS = ['get', 'list', 'search', 'submit', 'reanalyze', 'delete', 'add', 'remove', 'set', 'cancel', 'download'] as const;
const NAME_RE = new RegExp(`^(${TOOL_VERBS.join('|')})_[a-z0-9]+(?:_[a-z0-9]+)*$`);

/** The process-wide things a tool may use (one instance each, built at startup). */
export interface ServerDeps {
  config: Config;
  client: VmrayClient;
  store: Store;
  submitHold: SubmitHold;
}

export interface ToolContext {
  /** VMRay with this call's abort signal bound in: pass it to the functions of src/vmray/api/*. */
  vmray: Vmray;
  cache: ObjectCache;
  /** The whole local store (DB, cache, history, audit tables): for the `local` / `briefing` tools that read this
   * server's own records. Other tools use `cache` and `history.record`. */
  store: Store;
  /** Records one local-history row for this caller and tool. */
  history: { record: (e: HistoryEntryInput) => void };
  /** `tool` channel, tagged with the tool name. Fixed messages + ids/counts only; never arguments. */
  log: Logger;
  /** Aborted when the call runs past its time limit (or the client went away). */
  signal: AbortSignal;
  /** Epoch ms at which the call is aborted (for tools that split their time between parts). */
  deadline: number;
  caller: Caller;
  config: Config;
  /** The submission hold (submit tools only must use it: admit + settle). */
  submitHold: SubmitHold;
  /** Byte budget of the JSON reply (MCP_REPLY_BUDGET_BYTES). */
  budgetBytes: number;
}

export interface LimitSpec { min: number; max: number; default: number }

export interface ToolDefinition<I extends z.ZodObject = z.ZodObject> {
  /** snake_case, starting with one of TOOL_VERBS. */
  name: string;
  title: string;
  /** What the model reads to pick and call the tool: what it returns, the key facts, how to chain it. */
  description: string;
  /** zod object of the arguments. Never declare `confirm` (the registry adds it to non-read tools). */
  input: I;
  /** The tool group (src/groups.ts): decides whether the tool is registered for this deployment and caller. */
  group: ToolGroup;
  /** Must equal the group's kind (validateTools). */
  kind: ToolKind;
  /** Deletes or irreversibly changes something (required, and only allowed, in a destructive group). */
  destructive?: boolean;
  /** Calling twice with the same arguments has no further effect (default: true for read tools). */
  idempotent?: boolean;
  /** Clamp of the `limit` argument (when the tool has one). */
  limit?: LimitSpec;
  /** Own time limit (default MCP_TOOL_TIMEOUT_MS). */
  timeoutMs?: number;
  handler: (ctx: ToolContext, args: z.infer<I>) => Promise<Record<string, unknown> | ContentReply>;
}

export function defineTool<I extends z.ZodObject>(def: ToolDefinition<I>): ToolDefinition<I> {
  return def;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyTool = ToolDefinition<any>;

/** Top-level reply keys copied into the audit row of a non-read call (ids only). */
export const AUDIT_ID_KEYS = ['sample_id', 'submission_id', 'analysis_id', 'job_id', 'sample_ids', 'submission_ids', 'analysis_ids', 'submitted', 'existing_sample_id'] as const;

/**
 * Identity strings also copied into the audit row (a manage tool's target as read before acting), each only when
 * it matches its strict pattern: a hex digest and an ISO time can never carry a filename, URL or other argument.
 */
export const AUDIT_IDENTITY_KEYS: Readonly<Record<string, RegExp>> = {
  sample_sha256: /^[0-9a-f]{64}$/,
  submission_created: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/,
};

export function clampLimit(value: unknown, l: LimitSpec): number {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : l.default;
  return Math.min(l.max, Math.max(l.min, n));
}

const CONFIRM_DESCRIPTION = 'Must be true. Ask the user first: this call changes VMRay state or spends quota.';

/** Structural checks of a tool list (also run by the contract test). Throws on the first problem. */
export function validateTools(tools: readonly AnyTool[]): void {
  const seen = new Set<string>();
  for (const t of tools) {
    if (!NAME_RE.test(t.name)) throw new Error(`tool name "${t.name}" must be snake_case starting with one of ${TOOL_VERBS.join(', ')}`);
    if (seen.has(t.name)) throw new Error(`tool name "${t.name}" is registered twice`);
    seen.add(t.name);
    if (typeof t.group !== 'string' || !isToolGroup(t.group)) throw new Error(`tool ${t.name} names group "${String(t.group)}", which is not in TOOL_GROUPS (${GROUP_NAMES.join(', ')})`);
    const spec: GroupSpec = TOOL_GROUPS[t.group];
    if (t.kind !== spec.kind) throw new Error(`tool ${t.name} is kind ${t.kind} but group ${t.group} is kind ${spec.kind}`);
    if (spec.destructive && !t.destructive) throw new Error(`tool ${t.name} is in destructive group ${t.group}: declare destructive: true`);
    const shape = (t.input as z.ZodObject).shape as Record<string, unknown>;
    if ('confirm' in shape) throw new Error(`tool ${t.name} declares "confirm": the registry adds it to non-read tools`);
    if (t.kind === 'read' && t.destructive) throw new Error(`read tool ${t.name} cannot be destructive`);
    if (t.kind !== 'manage' && t.destructive) throw new Error(`only manage tools may be destructive (${t.name})`);
    if (t.limit && !('limit' in shape)) throw new Error(`tool ${t.name} has a limit clamp but no limit argument`);
  }
}

function textResult(payload: unknown, isError = false, extra: ContentBlock[] = []): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload) }, ...extra],
    ...(isError ? { isError: true } : {}),
  };
}

function auditDetail(result: Record<string, unknown>): Record<string, unknown> | null {
  const out: Record<string, unknown> = {};
  for (const k of AUDIT_ID_KEYS) {
    const v = result[k];
    if (typeof v === 'number' || typeof v === 'boolean' || (Array.isArray(v) && v.every(x => typeof x === 'number'))) out[k] = Array.isArray(v) ? v.slice(0, 50) : v;
  }
  for (const [k, re] of Object.entries(AUDIT_IDENTITY_KEYS)) {
    const v = result[k];
    if (typeof v === 'string' && re.test(v)) out[k] = v;
  }
  return Object.keys(out).length ? out : null;
}

export interface RegisterBase {
  caller: Caller;
  deps: ServerDeps;
  trace: McpTrace;
}

/** The tools this caller gets (after the enable/scope/group gates). */
export function toolsFor(caller: Caller, tools: readonly AnyTool[], deps: ServerDeps): AnyTool[] {
  return tools.filter(t => callerMay(t.group, caller, deps.config.features));
}

/**
 * The schema handed to the SDK: the tool's real JSON Schema for tools/list, but a validator that accepts anything,
 * so a schema violation reaches the registry and is answered in the contract's error shape (invalid_argument,
 * audited) instead of the SDK's plain-text "Input validation error".
 */
function listedSchema(input: z.ZodType): StandardSchemaWithJSON<Record<string, unknown>, Record<string, unknown>> {
  const std = (input as unknown as { '~standard': { jsonSchema: unknown } })['~standard'];
  return { '~standard': { version: 1, vendor: 'vmray-mcp', validate: (value: unknown) => ({ value }), jsonSchema: std.jsonSchema } } as unknown as StandardSchemaWithJSON<Record<string, unknown>, Record<string, unknown>>;
}

/** A schema violation as one short sentence: field paths and zod's messages (which name types, never values). */
export function describeIssues(error: z.ZodError): string {
  return error.issues.slice(0, 5).map(i => `${i.path.length ? i.path.join('.') : 'arguments'}: ${i.message}`).join('; ').slice(0, 500);
}

export function registerTools(server: McpServer, tools: readonly AnyTool[], base: RegisterBase): void {
  const { caller, deps, trace } = base;
  const cfg = deps.config;

  const audited = (def: AnyTool): boolean => def.kind !== 'read' || (TOOL_GROUPS[def.group] as GroupSpec).audit;

  /**
   * The audit trail of one call. For an audited tool the row is written as `attempt` BEFORE the upstream call
   * (begin(); a failure refuses the call) and turned into the outcome after (end()); a refusal before begin() is
   * one row with its outcome. Every call (audited or not) also gets one audit LOG line.
   */
  const auditTrail = (def: AnyTool, args: unknown): { begin: () => boolean; end: (outcome: Exclude<AuditOutcome, 'attempt'>, ms: number, code?: string, detail?: Record<string, unknown> | null, row?: boolean) => void } => {
    const digest = argsDigest(args);
    let attemptId: number | null = null;
    const base = { actor: caller.username, actorSub: caller.sub, tool: def.name, kind: def.kind, group: def.group, argsDigest: digest };
    return {
      begin: () => {
        if (!audited(def)) return true;
        try {
          attemptId = deps.store.audit.write({ ...base, outcome: 'attempt', ms: 0 });
          return true;
        } catch (e) {
          log.audit.error('audit attempt row could not be written: call refused, VMRay not contacted', { tool: def.name, error: e instanceof Error ? e.name : 'unknown' });
          return false;
        }
      },
      end: (outcome, ms, code, detail, row = true) => {
        log.audit.info('tool call', { tool: def.name, kind: def.kind, group: def.group, actor: caller.username, args_digest: digest, outcome, ...(code ? { code } : {}), ms });
        if (!audited(def) || !row) return;
        try {
          if (attemptId !== null) deps.store.audit.finish(attemptId, outcome, ms, code ?? null, detail ?? null);
          else deps.store.audit.write({ ...base, outcome, code: code ?? null, ms, detail: detail ?? null });
        } catch (e) {
          // The call already happened: it cannot be undone. The row stays at `attempt` (or is missing): say so loudly.
          log.audit.error('AUDIT OUTCOME NOT RECORDED: the call ran but its outcome row could not be written', { tool: def.name, attempt_id: attemptId, outcome, error: e instanceof Error ? e.name : 'unknown' });
        }
      },
    };
  };

  for (const def of toolsFor(caller, tools, deps)) {
    const input = def.kind === 'read' ? def.input : (def.input as z.ZodObject).extend({ confirm: z.boolean().optional().describe(CONFIRM_DESCRIPTION) });
    server.registerTool(def.name, {
      title: def.title,
      description: def.description,
      inputSchema: listedSchema(input),
      annotations: {
        readOnlyHint: def.kind === 'read',
        destructiveHint: def.kind === 'read' ? false : !!def.destructive,
        idempotentHint: def.idempotent ?? def.kind === 'read',
        openWorldHint: def.kind === 'submit',
      },
    }, async (rawArgs: unknown): Promise<CallToolResult> => {
      const started = Date.now();
      trace.tool = def.name;
      const args = { ...((rawArgs ?? {}) as Record<string, unknown>) };
      const trail = auditTrail(def, args);
      const fail = (e: ToolError, outcome: Exclude<AuditOutcome, 'attempt'>, row = true): CallToolResult => {
        trace.outcome = outcome;
        trace.code = e.code;
        // A tool may put its target's ids into the error detail (e.g. a delete whose reply was lost): the same
        // strict key filter as a success, so nothing but ids and identity patterns reaches the row
        trail.end(outcome, Date.now() - started, e.code, e.detail ? auditDetail(e.detail) : null, row);
        return textResult({
          error: e.code, message: e.message, retryable: e.retryable,
          ...(e.retryAfterSec !== undefined ? { retry_after_sec: e.retryAfterSec } : {}),
          ...(e.detail !== undefined ? { detail: e.detail } : {}),
        }, true);
      };

      if (def.kind !== 'read') {
        // Re-checked per call: the tool list of this server was built for this caller, this is belt and braces
        if (!callerMay(def.group, caller, cfg.features)) return fail(new ToolError('forbidden', `${def.name} is not available to you`), 'refused');
        if (args.confirm !== true) {
          return fail(new ToolError('confirmation_required', `${def.name} changes VMRay state or spends quota: confirm with the user, then call again with confirm: true`), 'refused');
        }
        delete args.confirm;
      }
      if (def.limit) args.limit = clampLimit(args.limit, def.limit);
      const parsed = def.input.safeParse(args);
      if (!parsed.success) return fail(new ToolError('invalid_argument', describeIssues(parsed.error)), 'refused');
      const validArgs = parsed.data as Record<string, unknown>;
      // Fail closed: no audit attempt row, no upstream call
      if (!trail.begin()) return fail(new ToolError('audit_unavailable', `${def.name} was not attempted: the audit record could not be written; retry shortly`, true), 'refused', false);

      const timeoutMs = Math.min(def.timeoutMs ?? cfg.mcp.toolTimeoutMs, 600_000);
      const ac = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const ctx: ToolContext = {
        vmray: deps.client.bind(ac.signal),
        cache: deps.store.cache,
        store: deps.store,
        history: { record: e => { try { deps.store.history.record(caller.username, def.name, e); } catch (err) { log.cache.warn('history row could not be written', { tool: def.name, error: err instanceof Error ? err.name : 'unknown' }); } } },
        log: log.tool.child({ tool: def.name }),
        signal: ac.signal,
        deadline: started + timeoutMs,
        caller,
        config: cfg,
        submitHold: deps.submitHold,
        budgetBytes: cfg.mcp.replyBudgetBytes,
      };
      try {
        const result = await Promise.race([
          def.handler(ctx, validArgs),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              ac.abort();
              reject(new ToolError('timeout', `no answer within ${timeoutMs} ms`, true));
            }, timeoutMs);
          }),
        ]);
        const json = isContentReply(result) ? result.json : result;
        const extra = isContentReply(result) ? result.content : [];
        if (bytesOf(json) > cfg.mcp.replyBudgetBytes) {
          const keys = Object.keys(json);
          fitBudget(json, keys, k => `call ${def.name} again asking for less of "${k}" (a smaller limit, or the next offset / before_id)`, cfg.mcp.replyBudgetBytes);
        }
        trace.outcome = 'ok';
        trail.end('ok', Date.now() - started, undefined, auditDetail(json));
        return textResult(json, false, extra);
      } catch (caught) {
        const e = isToolError(caught) ? caught
          : isVmrayError(caught) ? fromVmrayError(caught)
            : new ToolError('internal_error', 'internal error in this server (logged)', false);
        const code: ErrorCode = e.code in ERROR_CODES ? e.code : 'internal_error';
        const argBound = ARGUMENT_CODES.has(code);
        const logged = argBound ? 'the arguments did not match (details in the answer only)' : e.message;
        const fields: Record<string, unknown> = { code, actor: safe(caller.username, 100), ms: Date.now() - started };
        if (isVmrayError(caught)) Object.assign(fields, { upstream: caught.endpoint, kind: caught.kind, status: caught.status ?? null });
        if (!isToolError(caught) && !isVmrayError(caught)) {
          fields.error = caught instanceof Error ? caught.name : typeof caught;
          log.tool.error(`tool ${def.name} failed: unexpected error`, { ...fields, stack: caught instanceof Error ? safe(caught.stack ?? '', 2000) : null });
        } else if (code === 'timeout' || code === 'upstream_unavailable' || code === 'upstream_auth') {
          log.tool.warn(`tool ${def.name} failed: ${safe(logged, 300)}`, fields);
        } else {
          log.tool.info(`tool ${def.name} failed: ${safe(logged, 300)}`, fields);
        }
        return fail(e, 'error');
      } finally {
        if (timer) clearTimeout(timer);
        ac.abort();
      }
    });
  }
}
