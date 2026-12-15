/**
 * get_analysis_file: a bounded excerpt of ONE report file out of an analysis archive.
 * Endpoint: GET /rest/analysis/{id}/archive/{path}, `path` from the CLOSED allow-list ARCHIVE_FILES (report text
 * only). Arbitrary paths are refused by the schema: dropped / extracted files are live malware and belong to the
 * `downloads` group. The summary files (logs/summary_v2.json, logs/summary.json) are NOT here: get_analysis_summary
 * (analyses group) is the one tool for them. Byte cap VMRAY_MCP_MAX_REPORT_BYTES. Not cached (binary reply).
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { ToolError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { compact, fitBudget, paged } from '../../mcp/reply.js';
import { getAnalysisArchiveFile } from '../../vmray/api/media.js';
import { isVmrayError } from '../../vmray/errors.js';
import { analysisWebUrl } from '../../vmray/types.js';

/** The only archive paths this tool reads (research vmray-manage-endpoints.md, archive paths, confidence V). The
 * summary files are read by get_analysis_summary only. */
export const ARCHIVE_FILES = {
  'additional/vti_result.json': 'json',
  'additional/yara_result.json': 'json',
  'logs/stix-report.xml': 'xml',
} as const;
type ArchivePath = keyof typeof ARCHIVE_FILES;
const PATHS = Object.keys(ARCHIVE_FILES) as [ArchivePath, ...ArchivePath[]];

/** Characters of XML text per reply. */
export const XML_CHARS_PER_REPLY = 12_000;
const MAX_KEYS_LISTED = 100;

function looksLikeHtml(text: string): boolean {
  return /^\s*(<!doctype html|<html|<head|<body)/i.test(text);
}

/** `a.b.c` → the value at that own-key path of objects (at most 4 keys), or undefined. */
function resolveSection(data: unknown, section: string): unknown {
  const keys = section.split('.');
  if (keys.length > 4 || keys.some(k => k.length === 0)) return undefined;
  let v: unknown = data;
  for (const k of keys) {
    if (!v || typeof v !== 'object' || Array.isArray(v) || !Object.hasOwn(v, k)) return undefined;
    v = (v as Record<string, unknown>)[k];
  }
  return v;
}

function typeOf(v: unknown): string {
  return Array.isArray(v) ? 'array' : v === null ? 'null' : typeof v;
}

export const getAnalysisFile = defineTool({
  name: 'get_analysis_file',
  title: 'Get analysis report file',
  description: 'A bounded excerpt of one report file from an analysis archive. path is one of: additional/vti_result.json '
    + '(VTI results), additional/yara_result.json (YARA matches), logs/stix-report.xml (STIX 1). For the behaviour '
    + 'summary (processes, network, files) use get_analysis_summary instead: it reads summary_v2.json / summary.json '
    + 'as a digest. JSON: without `section` you get the top-level keys '
    + '(type, size) and a short overview; with `section` (a key, or a dotted path of up to 4 keys like "vti.matches") that part, arrays paged by offset/limit. '
    + `XML: ${XML_CHARS_PER_REPLY} characters from offset (next_offset continues). Never returns samples or dropped files. `
    + 'not_found = this analysis has no such file (or the analysis does not exist). '
    + 'Args: analysis_id, path, section?, offset?, limit?.',
  input: z.object({
    analysis_id: z.number().int().positive().max(2 ** 53 - 1).describe('VMRay analysis id (from list_analyses / get_analysis).'),
    path: z.enum(PATHS).describe('Archive path, from the fixed list.'),
    section: z.string().trim().min(1).max(100).optional().describe('JSON only: a top-level key, or a dotted key path (≤ 4 keys), to return.'),
    offset: z.number().int().min(0).max(1_000_000_000).optional().describe('JSON array section: first item; XML: first character (default 0).'),
    limit: z.number().int().optional().describe('JSON array section: items per page (1-100, default 20).'),
  }),
  limit: { min: 1, max: 100, default: 20 },
  group: 'media',
  kind: 'read',
  handler: async (ctx, args) => {
    const id = args.analysis_id;
    const path = args.path;
    const format = ARCHIVE_FILES[path];
    const offset = args.offset ?? 0;
    const limit = args.limit ?? 20;
    if (format === 'xml' && args.section !== undefined) throw new ToolError('invalid_argument', 'section: only for JSON files', false);
    const webUrl = analysisWebUrl(ctx.vmray.baseUrl, id);
    let reply;
    try {
      reply = await getAnalysisArchiveFile(ctx.vmray, id, path, {
        accept: format === 'json' ? 'application/json, application/octet-stream;q=0.5' : 'application/xml, text/xml, application/octet-stream;q=0.5',
        maxBytes: ctx.config.features.maxReportBytes,
      });
    } catch (e) {
      if (isVmrayError(e) && e.kind === 'not_found') {
        const vtiHint = path === 'additional/vti_result.json' ? `; for its VTIs use get_sample_vtis { analysis_id: ${id} } (a web analysis on 2026.4.0 had none)` : '';
        throw new ToolError('not_found', `analysis ${id} has no ${path} (or the analysis does not exist): check get_analysis; for the behaviour summary use get_analysis_summary${vtiHint}`, false, { upstream: e.endpoint });
      }
      if (isVmrayError(e) && e.kind === 'too_large') {
        throw new ToolError('upstream_too_large', `${path} of analysis ${id} is larger than VMRAY_MCP_MAX_REPORT_BYTES; open the analysis in the VMRay web UI`, false, { upstream: e.endpoint });
      }
      throw e;
    }
    const text = reply.bytes.toString('utf8').replace(/^\uFEFF/, '');
    if (looksLikeHtml(text)) throw new ToolError('upstream_unavailable', 'an HTML page answered instead of the report file (something in front of VMRay); retry later', true);
    const base = {
      analysis_id: id, path, format, bytes: reply.bytes.length,
      sha256: createHash('sha256').update(reply.bytes).digest('hex'),
    };
    ctx.history.record({ action: 'fetch', objectType: 'analysis', objectId: id, source: 'live', summary: { file: path, bytes: reply.bytes.length } });

    if (format === 'xml') {
      if (!/^\s*</.test(text)) throw new ToolError('upstream_unavailable', 'the reply is not XML (something in front of VMRay answered); retry later', true);
      const part = text.slice(offset, offset + XML_CHARS_PER_REPLY);
      const end = offset + part.length;
      const more = end < text.length;
      return {
        ...base, total_chars: text.length, offset, returned_chars: part.length, truncated: more, next_offset: more ? end : null,
        text: part, web_url: webUrl, source: 'live', fetched_at: reply.fetchedAt,
        next: more ? `get_analysis_file { analysis_id: ${id}, path: "${path}", offset: ${end} }` : null,
      };
    }

    let data: unknown;
    try { data = JSON.parse(text); } catch {
      throw new ToolError('upstream_unavailable', `${path} is not valid JSON (something in front of VMRay answered, or the file is damaged); retry later`, true);
    }
    if (!data || typeof data !== 'object') throw new ToolError('upstream_unavailable', `${path} is not a JSON object or array`, true);
    const obj = Array.isArray(data) ? null : data as Record<string, unknown>;
    const keys = obj ? Object.keys(obj) : [];
    const topLevel = keys.slice(0, MAX_KEYS_LISTED).map(k => {
      const v = obj![k];
      return { key: k, type: typeOf(v), ...(Array.isArray(v) ? { items: v.length } : v && typeof v === 'object' ? { keys: Object.keys(v).length } : {}) };
    });

    const more = (k: string): string => `get_analysis_file { analysis_id: ${id}, path: "${path}"${args.section ? `, section: "${args.section}"` : ''} } asking for less of "${k}" (smaller limit or the next offset)`;
    let out: Record<string, unknown>;
    if (args.section === undefined) {
      const content = Array.isArray(data) ? paged(data.map(i => compact(i, 3, 10, 200)), offset, limit) : compact(data, 2, 8, 200);
      out = {
        ...base, top_level: topLevel, top_level_total: keys.length,
        ...(Array.isArray(data) ? { items: content } : { overview: content }),
        web_url: webUrl, source: 'live', fetched_at: reply.fetchedAt,
        follow_up: topLevel.filter(t => t.type === 'array' || t.type === 'object').slice(0, 3).map(t => `get_analysis_file { analysis_id: ${id}, path: "${path}", section: "${t.key}" }`),
      };
    } else {
      const value = resolveSection(data, args.section);
      if (value === undefined) {
        throw new ToolError('invalid_argument', `section: ${path} has no such key path; call without section to list the top-level keys`, false);
      }
      const isArr = Array.isArray(value);
      const section = isArr ? paged((value as unknown[]).map(i => compact(i, 4, 20, 500)), offset, limit) : compact(value, 5, 20, 500);
      out = {
        ...base, section: args.section, section_type: typeOf(value), content: section ?? null,
        web_url: webUrl, source: 'live', fetched_at: reply.fetchedAt,
        next: isArr && (section as { next_offset: number | null }).next_offset !== null
          ? `get_analysis_file { analysis_id: ${id}, path: "${path}", section: "${args.section}", offset: ${(section as { next_offset: number }).next_offset}, limit: ${limit} }`
          : null,
      };
    }
    return fitBudget(out, ['content', 'items', 'overview', 'top_level'], more, ctx.budgetBytes);
  },
});
