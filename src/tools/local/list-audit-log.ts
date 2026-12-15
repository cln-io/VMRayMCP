/**
 * list_audit_log: the audit trail of this server (one row per call of a submit / manage tool or a tool of an
 * audited group: who, tool, group, kind, args digest, outcome, error code, duration, the ids acted on). Arguments
 * are never stored, only their digest.
 *
 * ACCESS RULE: a caller sees only their OWN rows (matched on the verified token `sub`, never on the display name)
 * unless they are in VMRAY_MCP_AUDIT_ADMIN_GROUP (then every row; the `actor` filter picks a user). A non-admin
 * naming another actor is refused (forbidden), not silently shown their own rows.
 */
import { z } from 'zod';
import { storeOf } from '../../cache/index.js';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { listResult } from '../../mcp/reply.js';
import { GROUP_NAMES } from '../../groups.js';
import { checkWindow, isoTime, nextCall, normTime } from './shared.js';

const LIMIT = { min: 1, max: 100, default: 20 };

export const listAuditLog = defineTool({
  name: 'list_audit_log',
  title: 'List audit log',
  description: 'The audit trail of submissions, tag changes, deletions and other audited calls made through this server: '
    + 'actor, tool, group, kind, outcome (attempt | ok | error | refused; attempt = the call started and its outcome was '
    + 'never recorded), error code, ms, the ids acted on, and a digest of the arguments (never the arguments). You see your '
    + 'own rows only, unless you are an audit admin (`scope` in the reply says own | all). No VMRay call. Filters: actor '
    + '(admins), tool, group, outcome, since / until (ISO). Newest first; limit ≤ 100; older rows with `next` (before_id).',
  input: z.object({
    actor: z.string().trim().min(1).max(100).optional().describe('Username (audit admins only; others always see their own rows).'),
    tool: z.string().trim().regex(/^[a-z][a-z0-9_]{1,63}$/).optional().describe('Tool name (as listed in the audit rows).'),
    group: z.enum(GROUP_NAMES as [string, ...string[]]).optional().describe('Tool group, e.g. submit, tags, delete.'),
    outcome: z.enum(['attempt', 'ok', 'error', 'refused']).optional(),
    since: isoTime('Rows at or after this time'),
    until: isoTime('Rows before this time'),
    limit: z.number().int().optional().describe('Rows per page, 1-100 (default 20).'),
    before_id: z.number().int().positive().max(2 ** 53 - 1).optional().describe('Paging: only rows older than this row id (from `next`).'),
  }),
  limit: LIMIT,
  group: 'local',
  kind: 'read',
  handler: async (ctx, args) => {
    const adminGroup = ctx.config.features.auditAdminGroup;
    const admin = adminGroup !== '' && ctx.caller.groups.includes(adminGroup);
    if (!admin && args.actor !== undefined && args.actor !== ctx.caller.username) {
      throw new ToolError('forbidden', 'you can read only your own audit rows; call again without actor (an operator can add you to the audit admin group)');
    }
    const since = normTime('since', args.since);
    const until = normTime('until', args.until);
    checkWindow(since, until);
    const limit = args.limit ?? LIMIT.default;
    const page = storeOf(ctx.cache).audit.page({
      ...(admin ? { actor: args.actor } : { actorSub: ctx.caller.sub }),
      tool: args.tool, group: args.group, outcome: args.outcome, since, until, beforeId: args.before_id, limit,
    });
    const { limit: _l, before_id: _b, ...filters } = args;
    const last = page.rows.at(-1);
    const next = page.hasMore && last ? nextCall('list_audit_log', { ...filters, limit }, last.id) : null;
    const out = listResult(page.rows, page.total, limit, next, {
      source: 'local',
      scope: admin ? 'all' : 'own',
      ...(page.totalIsLowerBound ? { total_is_lower_bound: true } : {}),
    });
    out.truncated = page.hasMore;
    ctx.log.debug('audit log listed', { returned: page.rows.length, admin });
    return out;
  },
});
