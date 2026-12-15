/**
 * SKILLS.md: the chatbot briefing for this MCP server. An operator (or the user) pastes it into a chat client's
 * system prompt / project knowledge, or installs it as an Agent Skill, so the model knows how to use the tools
 * well. Served by GET /skills.md and friends (skills-routes.ts), the get_skills tool and the resource
 * vmray://briefing/skills.md; docs/mcp-skills.md describes the feature.
 *
 * Two halves:
 *  - a HAND-WRITTEN narrative (renderNarrative): ground rules, live vs cached data, access, identifiers and reply
 *    contracts, tools by task, what is switched off, workflows, the cost of submitting, pitfalls, answer style, a
 *    tool chooser. Per-tool lines come from skills-guide.ts and are rendered ONLY for tools the caller has; the
 *    error table comes from src/mcp/errors.ts (one source).
 *  - a GENERATED reference: a server built by the same factory as /mcp is asked, in process, for tools/list,
 *    resources/list, resources/templates/list and prompts/list AS THIS CALLER, so the reference is exactly what the
 *    caller is advertised (a disabled group's tools are absent). Nothing is called upstream; no tool runs.
 *
 * Never in the output: a secret, the VMRay base URL, issuer / JWKS URLs, any other setting's value. The only URL
 * is the MCP endpoint (from MCP_RESOURCE_URL, else a sanitised request origin: skills-url.ts).
 */
import { GROUP_NAMES, TOOL_GROUPS, type ToolGroup } from '../../groups.js';
import type { Caller } from '../../mcp/auth.js';
import { callerMay } from '../../mcp/auth.js';
import { ERROR_CODES } from '../../mcp/errors.js';
import { toolsFor, type AnyTool, type ServerDeps } from '../../mcp/registry.js';
import { log } from '../../log.js';
import { DOC_TOPICS } from '../../topics.js';
import { SKILL_MCP_REFERENCE_URI, SKILL_MCP_URI } from './skill-uris.js';
import { PROMPT_GUIDE, TASK_ORDER, TASK_TITLES, TOOL_GUIDE } from './skills-guide.js';

// ---------------------------------------------------------------------------- reference model

export interface ParamRef { name: string; type: string; required: boolean; defaultValue: string | null; description: string; enumValues: string[] | null; constraints: string | null }
export interface ToolRef { name: string; title: string | null; description: string; readOnly: boolean | null; destructive: boolean | null; params: ParamRef[] }
export interface ResourceRef { name: string; uri: string; title: string | null; description: string; mimeType: string | null }
export interface PromptRef { name: string; title: string | null; description: string; args: Array<{ name: string; required: boolean; description: string }> }
export interface Reference { tools: ToolRef[]; resources: ResourceRef[]; resourceTemplates: ResourceRef[]; prompts: PromptRef[] }

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v : null);

function typeLabel(node: Json): string {
  if (Array.isArray(node.enum)) return 'enum';
  const t = node.type;
  if (t === 'array') return isObj(node.items) ? `${typeLabel(node.items)}[]` : 'array';
  if (typeof t === 'string') return t;
  if (Array.isArray(t)) return t.filter(x => typeof x === 'string' && x !== 'null').join(' | ') || 'any';
  const alts = Array.isArray(node.anyOf) ? node.anyOf : Array.isArray(node.oneOf) ? node.oneOf : null;
  if (alts) {
    const labels = alts.filter(isObj).map(typeLabel).filter(l => l !== 'null');
    return labels.length ? [...new Set(labels)].join(' | ') : 'any';
  }
  return 'any';
}

function constraintsOf(node: Json): string | null {
  const num = (k: string): number | null => (typeof node[k] === 'number' && Math.abs(node[k] as number) < Number.MAX_SAFE_INTEGER ? node[k] as number : null);
  const parts: string[] = [];
  const min = num('minimum');
  const max = num('maximum');
  if (min !== null && max !== null) parts.push(`${min}–${max}`);
  else if (min !== null) parts.push(`≥ ${min}`);
  else if (max !== null) parts.push(`≤ ${max}`);
  const minLen = num('minLength');
  const maxLen = num('maxLength');
  if (maxLen !== null) parts.push(minLen !== null && minLen === maxLen ? `exactly ${maxLen} chars` : `max ${maxLen} chars`);
  const maxItems = num('maxItems');
  if (maxItems !== null) parts.push(`max ${maxItems} items`);
  return parts.length ? parts.join('; ') : null;
}

export function paramsOf(schema: unknown): ParamRef[] {
  if (!isObj(schema)) return [];
  const props = isObj(schema.properties) ? schema.properties : {};
  const required = new Set(Array.isArray(schema.required) ? schema.required.map(String) : []);
  return Object.entries(props).map(([name, raw]) => {
    const node = isObj(raw) ? raw : {};
    const enumValues = Array.isArray(node.enum) ? node.enum.map(String) : isObj(node.items) && Array.isArray(node.items.enum) ? node.items.enum.map(String) : null;
    return { name, type: typeLabel(node), required: required.has(name), defaultValue: node.default !== undefined ? JSON.stringify(node.default) : null, description: str(node.description) ?? '', enumValues, constraints: constraintsOf(node) };
  });
}

/** One JSON-RPC list call, followed through nextCursor (bounded). A method the server does not offer = empty. */
type Rpc = (method: string, params?: Json) => Promise<Json>;

async function listAll(rpc: Rpc, method: string, key: string): Promise<Json[]> {
  const out: Json[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 20; page++) {
    let res: Json;
    try {
      res = await rpc(method, cursor ? { cursor } : {});
    } catch (e) {
      // resources/templates/list with no template registered: "method not found" is an empty list, not a failure
      if (method !== 'tools/list' && e instanceof Error && /not found|not supported|-32601/i.test(e.message)) return out;
      throw e;
    }
    const items = res[key];
    if (Array.isArray(items)) out.push(...items.filter(isObj));
    cursor = typeof res.nextCursor === 'string' && res.nextCursor ? res.nextCursor : undefined;
    if (!cursor) break;
  }
  return out;
}

/** The reference as this caller sees it, from a server built by the /mcp factory, in process. */
export async function buildReference(caller: Caller, deps: ServerDeps, tools?: readonly AnyTool[]): Promise<Reference> {
  // Lazy: selftest.ts imports the server factory, which imports this group (a load-time cycle otherwise)
  const { inProcessRpc } = await import('../../selftest.js');
  const rpc: Rpc = (method, params = {}) => inProcessRpc(caller, deps, method, params, tools);
  const [tools_, resources, templates, prompts] = [
    await listAll(rpc, 'tools/list', 'tools'),
    await listAll(rpc, 'resources/list', 'resources'),
    await listAll(rpc, 'resources/templates/list', 'resourceTemplates'),
    await listAll(rpc, 'prompts/list', 'prompts'),
  ];
  const res = (r: Json): ResourceRef => ({ name: str(r.name) ?? '', uri: str(r.uri) ?? str(r.uriTemplate) ?? '', title: str(r.title), description: str(r.description) ?? '', mimeType: str(r.mimeType) });
  return {
    tools: tools_.map(t => {
      const ann = isObj(t.annotations) ? t.annotations : {};
      return {
        name: str(t.name) ?? '', title: str(t.title) ?? str(ann.title), description: str(t.description) ?? '',
        readOnly: typeof ann.readOnlyHint === 'boolean' ? ann.readOnlyHint : null,
        destructive: typeof ann.destructiveHint === 'boolean' ? ann.destructiveHint : null,
        params: paramsOf(t.inputSchema),
      };
    }).sort((a, b) => a.name.localeCompare(b.name)),
    resources: resources.map(res),
    resourceTemplates: templates.map(res),
    prompts: prompts.map(p => ({
      name: str(p.name) ?? '', title: str(p.title), description: str(p.description) ?? '',
      args: (Array.isArray(p.arguments) ? p.arguments.filter(isObj) : []).map(a => ({ name: str(a.name) ?? '', required: a.required === true, description: str(a.description) ?? '' })),
    })),
  };
}

// ---------------------------------------------------------------------------- the document

export interface SkillsOptions {
  /** The MCP endpoint written into the document (skills-url.ts decides it). */
  mcpUrl: string;
  generatedAt?: Date;
  /** 'caller' = the signed-in user's view; 'deployment' = every enabled group (self-test token). */
  audience?: 'caller' | 'deployment';
  /**
   * 'download' (default): stamped with the generation time. 'mcp': the skill served over the MCP Skills extension
   * (skills-mcp.ts): NO time stamp, so the same caller gets the same bytes on every request (the published digests
   * hold across stateless requests and a client's approval stays valid until the content really changes).
   */
  delivery?: 'download' | 'mcp';
  /** Tool set override (tests). */
  tools?: readonly AnyTool[];
}

export interface SkillsDoc {
  markdown: string;
  bytes: number;
  lines: number;
  tools: string[];
  prompts: string[];
  resources: number;
  mcpUrl: string;
  generatedAt: string;
  audience: 'caller' | 'deployment';
  delivery: 'download' | 'mcp';
  referenceAvailable: boolean;
  /** Tools the caller has that the narrative does not cover (should be empty; the test fails otherwise). */
  missingGuidance: string[];
  groupsAvailable: ToolGroup[];
  groupsUnavailable: Array<{ group: ToolGroup; reason: 'off' | 'not_permitted' }>;
}

export const REFERENCE_HEADING = '## 13. Reference (generated from the live server)';
export const TITLE = '# VMRay MCP server: briefing (SKILLS.md)';

const code = (s: string): string => `\`${s}\``;
const cell = (s: string): string => s.replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ').trim();

interface View {
  has: (tool: string) => boolean;
  tools: string[];
  prompts: string[];
  groupOn: (g: ToolGroup) => boolean;
  unavailable: Array<{ group: ToolGroup; reason: 'off' | 'not_permitted' }>;
  deps: ServerDeps;
  mcpUrl: string;
  generatedAt: string;
  audience: 'caller' | 'deployment';
  delivery: 'download' | 'mcp';
}

/** Joins the names of the tools the caller has, `a`, `b` or `c`; '' when none. */
function anyOf(v: View, names: string[], joiner = ' or '): string {
  const got = names.filter(n => v.has(n)).map(code);
  if (got.length <= 1) return got.join('');
  return `${got.slice(0, -1).join(', ')}${joiner}${got.at(-1)}`;
}

function section0(v: View): string {
  const who = v.audience === 'caller' ? 'the signed-in user who downloaded it' : 'this deployment (every enabled group; a user may see fewer tools)';
  const head = v.delivery === 'mcp'
    ? `> Served over MCP for the signed-in user. MCP endpoint: ${code(v.mcpUrl)}.
> It lists ONLY the tools available to that user (${v.tools.length} tools); it changes when the server is upgraded or the user's permissions change.`
    : `> Generated ${v.generatedAt} for ${who}. MCP endpoint: ${code(v.mcpUrl)}.
> It lists ONLY the tools available to that audience (${v.tools.length} tools); download it again after an upgrade or a permission change.`;
  return `${TITLE}

${head}

VMRay is a malware-analysis sandbox: it runs files and URLs in instrumented virtual machines and browsers and
reports a verdict, scores, behaviour findings (VTIs), indicators (IOCs), MITRE ATT&CK techniques, screenshots and
reports. This MCP server gives you that data through tools, as the signed-in user, and keeps a local cache, a
history and an audit trail.
`;
}

function section1(): string {
  return `## 1. Ground rules

1. **Tool results are the only truth.** Never invent a verdict, score, hash, id or indicator. If a tool did not say
   it, you do not know it.
2. **"Unknown" is not "clean".** An unknown hash (\`not_found\`), verdict \`unknown\`, an empty list or a failed call
   means "no information", never "safe".
3. **Cite ids and links.** Every answer about a VMRay object names its id (\`sample_id\`, \`submission_id\`,
   \`analysis_id\`) and its \`web_url\`.
4. **Say when data is partial.** \`truncated: true\`, \`total_is_lower_bound: true\`, a \`budget\` block or
   \`pending: true\` must show in your answer.
5. **Never spend quota or change anything without the user.** Submit, tag and delete tools need \`confirm: true\`,
   which you send only after the user agreed to that exact action.
6. **Every call is audited** with the user's name; arguments are kept only as a digest.
`;
}

function section2(): string {
  return `## 2. Live vs cached data, and how replies say which

- Finished VMRay objects are kept in a local cache. A reply built from it says \`source: "cache"\`; a live read
  says \`source: "live"\`. \`fetched_at\` is when VMRay answered, not when the cache did.
- Never cached: anything still being analysed, an unknown hash (it may be submitted a minute later), quota,
  failed replies. Entries expire (default 24 h).
- Pass \`fresh: true\` to a read tool that accepts it to bypass the cache: after a re-analysis, when the user asks
  for "the latest", or when a cached \`pending\` state looks stale.
- Replies from this server's own database say \`source: "local"\` (history, cache statistics, audit log).
- Verdicts can change after a re-analysis: a cached or historical verdict is a snapshot.
`;
}

function section3(): string {
  return `## 3. Access

Each user signs in (OAuth); the server calls VMRay with its own API key and never passes the user's token on.
What a user may do is decided per tool group: a group can be switched off for everyone, or limited to users with
an extra scope or group. Tools you may not use are simply absent from your tool list.
HTTP answers from the endpoint itself: 401 = sign in again (expired token), 403 = not allowed (scope or group),
429 = too many requests (wait \`Retry-After\`), 503 = the server is misconfigured or its sign-in keys are
unreachable (an operator must look; do not retry in a loop).
`;
}

function section4(): string {
  const errors = Object.entries(ERROR_CODES).map(([k, m]) => `| ${code(k)} | ${cell(m)} |`).join('\n');
  return `## 4. Identifiers and reply contracts

- \`sample_id\`: one file or URL VMRay knows (the same file submitted twice is one sample). \`submission_id\`: one
  act of submitting (poll it). \`analysis_id\`: one analyzer run (Dynamic VM, Web browser, Static); screenshots and
  report files belong to an analysis. \`job_id\`: a queued or running job.
- Hashes are typed by length: 32 hex = md5, 40 = sha1, 64 = sha256. The digest of an empty file is refused.
- URL samples: VMRay's file name is literally \`sample.url\`; the URL is in \`url\`. Always show \`url\`.
- Times are ISO-8601 UTC.
- Lists: \`{ total, limit, returned, truncated, next, items }\`. \`next\` is the literal next call (with
  \`after_id\` / \`before_id\` / \`offset\`) or null. \`total_is_lower_bound: true\` = at least that many.
- \`next\` is ALWAYS the literal call for the next page of the same reply (or null); \`follow_up: [...]\` = other
  calls that usually come next.
- A reply too big for the byte budget is cut and carries \`budget: { cutSections, howToGetMore }\`: follow
  \`howToGetMore\` instead of guessing.
- Errors: \`{ error, message, retryable, retry_after_sec?, detail? }\`. \`message\` names the next step; obey
  \`retry_after_sec\`; never retry a non-retryable error unchanged.

| error | meaning |
|---|---|
${errors}
`;
}

function section5(v: View): string {
  const blocks: string[] = [];
  for (const task of TASK_ORDER) {
    const lines = v.tools.filter(t => TOOL_GUIDE[t]?.task === task).map(t => `- ${code(t)}: ${TOOL_GUIDE[t].text}`);
    if (lines.length) blocks.push(`### ${TASK_TITLES[task]}\n\n${lines.join('\n')}`);
  }
  const missing = v.tools.filter(t => !TOOL_GUIDE[t]);
  if (missing.length) blocks.push(`### Tools without narrative guidance yet\n\n${missing.map(t => `- ${code(t)}: see the reference (section 13).`).join('\n')}`);
  return `## 5. Tools by task\n\n${blocks.join('\n\n') || 'No tool is available to you.'}\n`;
}

const OFF_TEXT: Partial<Record<ToolGroup, string>> = {
  submit: '**Submitting is switched off for you.** You cannot submit URLs, files or emails, and you cannot re-analyse a sample. Do not offer to; say so plainly, and point the user to the VMRay web interface or an operator.',
  tags: '**Tagging is switched off for you.** You cannot add or remove tags.',
  delete: '**Deleting is switched off for you.** You cannot delete submissions.',
  downloads: '**Sample downloads are switched off** (they hand out live malware). Describe what the file did instead.',
};

function section6(v: View): string {
  if (!v.unavailable.length) return '## 6. What is switched off\n\nNothing: every tool group is available to you.\n';
  const lines = v.unavailable.map(({ group, reason }) => {
    const why = reason === 'off' ? 'switched off in this deployment' : 'enabled, but your account lacks the permission';
    const text = OFF_TEXT[group] ?? `The ${code(group)} tools (${TOOL_GROUPS[group].description}) are not available.`;
    return `- ${text} (${code(group)}: ${why}.)`;
  });
  return `## 6. What is switched off\n\n${lines.join('\n')}\n\nNever pretend a missing tool exists, and never describe its result.\n`;
}

function section7(v: View): string {
  const wf: string[] = [];
  if (v.has('get_sample')) {
    wf.push(`### Is this hash known? How bad is it?
1. ${code('get_sample')} { hash }. \`not_found\` = VMRay has never seen it: say exactly that, not "clean".${v.has('submit_file') ? ` Offer to submit only if the user can give you the file (${code('submit_file')}).` : ''}
2. Report verdict, \`score\` as severity, threat names, \`verdict_reason\`, \`web_url\`.${v.has('search_local_history') ? `\n3. Optional: ${code('search_local_history')} { sha256 } shows whether a colleague already looked at it through this server.` : ''}`);
  }
  if (v.has('get_sample_by_url') || v.has('search_submissions')) {
    wf.push(`### Is this URL known?
1. ${anyOf(v, ['get_sample_by_url', 'search_submissions'], ', then ')} { url }.
2. Found: as above. Not found: it was never analysed${v.has('submit_url') ? ` (offer ${code('submit_url')}, with the cost, section 8)` : ''}.`);
  }
  if (v.has('get_sample') || v.has('get_submission')) {
    wf.push(`### Is it finished?
1. \`pending: true\` on a sample, or a fresh submission: ${v.has('get_submission') ? `${code('get_submission')} { submission_id }` : `${code('get_sample')} { sample_id, fresh: true } again later`}.
2. Not finished: tell the user it is running (minutes, up to an hour); poll at a sensible pace, not in a tight loop.${v.has('get_jobs') ? ` ${code('get_jobs')} shows what is still queued.` : ''}
3. Finished: ${code('get_sample')} { sample_id, fresh: true } for the final verdict.`);
  }
  const behaviour = anyOf(v, ['get_sample_vtis', 'get_sample_tree', 'get_sample_iocs', 'get_sample_mitre', 'get_analysis_summary'], ', ');
  if (behaviour) {
    wf.push(`### What did it do?
1. ${behaviour}: VTIs first (the findings behind the verdict), then the child tree (the verdict often comes from a child: the link in the PDF in the email), then indicators and techniques.
2. Summarise by severity; quote indicators defanged (\`hxxp://\`, \`example[.]test\`).`);
  }
  if (v.has('get_analysis_screenshots')) {
    wf.push(`### Show me the screenshots
1. ${anyOf(v, ['list_analyses'])}${v.has('list_analyses') ? ' { sample_id } → pick a Web or Dynamic analysis (Static has none).' : 'Take the analysis_id from the sample or submission.'}
2. ${v.has('list_analysis_screenshots') ? `${code('list_analysis_screenshots')} { analysis_id } → pick a few distinct frames, then ` : ''}${code('get_analysis_screenshots')} { analysis_id${v.has('list_analysis_screenshots') ? ', indexes' : ''} } (a few per call; \`offset\` for more). Describe what the page imitates (brand, login form).`);
  }
  if (v.has('submit_url') || v.has('submit_file') || v.has('submit_email')) {
    wf.push(`### Submit and poll
1. Look up first (free): ${anyOf(v, ['get_sample', 'get_sample_by_url'])}. The submit tools also look up and return the existing sample unless \`reanalyze: true\` (\`submit_url\` also takes \`force: true\`).
2. Tell the user what will be sent and the cost (section 8); wait for a yes.
3. ${anyOf(v, ['submit_url', 'submit_file', 'submit_email'])} with \`confirm: true\`. Keep the returned \`submission_id\`.
4. ${v.has('get_submission') ? `Poll ${code('get_submission')} { submission_id }` : `Call ${code('get_sample')} { sample_id, fresh: true } now and then`} until finished, then read the result as in "What did it do?".
5. \`quota_exceeded\` / \`rate_limited\`: stop, tell the user \`retry_after_sec\`; never resubmit in a loop.`);
  }
  if (v.has('get_quota')) wf.push(`### How much quota is left?\n1. ${code('get_quota')}: both pools and any local hold. "unknown" is never headroom.`);
  return `## 7. Workflows\n\n${wf.join('\n\n') || 'No workflow applies to the tools you have.'}\n`;
}

function section8(v: View): string {
  const f = v.deps.config.features;
  const canSubmit = v.groupOn('submit');
  const lever = `VMRay bills per report, that is per analysis, **child samples included**. A URL that leads to five more pages,
or an email with three attachments, can cost several reports. \`max_recursive_samples\` caps how many children are
analysed per submission: it is THE cost lever. This server sends ${f.defaultMaxRecursiveSamples} when the caller gives none and accepts at most
${f.maxRecursiveSamplesCap}. \`0\` analyses no children (cheap, but a verdict on an email or archive then means little).
A submission costs at most \`1 + max_recursive_samples\` reports per analyzer.`;
  if (!canSubmit) return `## 8. The cost model\n\nEvery read is free. Submitting (switched off for you) spends quota:\n${lever}\n`;
  return `## 8. The cost of submitting

Reads are free; submitting and re-analysing spend quota.
${lever}

- Ask before raising \`max_recursive_samples\`, and say why (e.g. "the verdict depends on the attachments").
- Two pools can block a submission: the licence (whole account) and this server's API key.${v.has('get_quota') ? ` ${code('get_quota')} shows both.` : ''}
- After a quota refusal the server holds further submissions (backoff, up to hours) and answers \`quota_exceeded\`
  with \`retry_after_sec\`. A submission is never retried by the server: a lost reply may already have spent quota.
`;
}

function section9(): string {
  return `## 9. Pitfalls

- **Two scores.** \`score\` (VMRay's sample_score) is the severity the VMRay UI shows; a parent shows 100 when a child
  is malicious. \`vti_score\` (sample_vti_score) is the evidence on that sample itself. Report \`score\` as "how bad";
  use \`vti_score\` only to say where the evidence is. Never average or compare them.
- **unknown ≠ clean.** Neither is \`not_found\`, an empty IOC list, nor a sample with no VTIs.
- **Verdicts live on children.** Threat names and classifications usually sit on deep children; a parent with a low
  \`vti_score\` and a high \`score\` got its verdict from a child (\`verdict_reason\` says so).
- **URL samples** are named \`sample.url\`: show the \`url\` field.
- **Pending is not final.** A sample found by hash may be pending because someone else just submitted it.
- **Clean is one run.** A sandbox sees one run in one environment; "clean" never proves safe.
- **Local history is local.** It knows only calls made through this server.
- **Don't fetch files for the user.** Nothing here downloads a file from a URL; a file must come from the user.
- **Times are UTC.** Convert for the user when it matters, and say which zone you use.
`;
}

function section10(): string {
  return `## 10. Answer style

Lead with the verdict and severity in one line, then the evidence (top VTIs, the child that carried the verdict,
key indicators), then the links (\`web_url\`) and what you could not see (pending, truncated, switched off). Defang
indicators. Keep raw JSON out of the answer unless asked. Say "VMRay has no record" rather than "safe".
`;
}

function section11(v: View): string {
  const rows: Array<[string, string[]]> = [
    ['A hash: known? how bad?', ['get_sample']],
    ['A URL: known?', ['get_sample_by_url', 'search_submissions']],
    ['Still running?', ['get_submission', 'get_jobs']],
    ['Why this verdict?', ['get_sample_vtis', 'get_sample_tree', 'get_sample_threat_names']],
    ['Indicators to block', ['get_sample_iocs']],
    ['ATT&CK techniques', ['get_sample_mitre']],
    ['Screenshots', ['list_analyses', 'list_analysis_screenshots', 'get_analysis_screenshots']],
    ['Report / summary detail', ['get_analysis_summary', 'get_analysis_file', 'get_sample_report']],
    ['The last N samples / submissions (one call: order: "newest", limit: N)', ['list_samples', 'list_submissions']],
    ['Recent activity in VMRay', ['list_samples', 'list_submissions', 'list_submissions_finished', 'get_analysis', 'get_reputation']],
    ['Quota left', ['get_quota']],
    ['Submit something', ['submit_url', 'submit_file', 'submit_email', 'reanalyze_sample']],
    ['Tag / delete', ['add_tag', 'remove_tag', 'delete_submission']],
    ['Who looked at / submitted what here', ['search_local_history', 'list_audit_log', 'get_cache_stats']],
    ['How does this work?', ['get_documentation', 'get_skills']],
  ];
  const body = rows.map(([q, names]) => [q, names.filter(n => v.has(n))] as const).filter(([, n]) => n.length).map(([q, n]) => `| ${q} | ${n.map(code).join(', ')} |`);
  return `## 11. Tool chooser\n\n| question | tools |\n|---|---|\n${body.join('\n')}\n`;
}

function section12(v: View, ref: Reference | null): string {
  const prompts = v.prompts.map(p => `- Prompt ${code(p)}: ${PROMPT_GUIDE[p] ?? (ref?.prompts.find(x => x.name === p)?.description ?? '')}`);
  const res = v.groupOn('briefing')
    ? [`- Resources ${code('vmray://docs/<topic>')}: the documentation topics (${DOC_TOPICS.map(code).join(', ')}); the same text as ${code('get_documentation')}.`,
      `- Resource ${code('vmray://briefing/skills.md')}: this briefing.`,
      `- Skill ${code(SKILL_MCP_URI)} (with ${code(SKILL_MCP_REFERENCE_URI)}): this briefing as an Agent Skill, served through the MCP Skills extension (${code('skills/list')}, ${code('skills/get')}, ${code('resources/read')}).`]
    : [];
  const lines = [...prompts, ...res];
  return `## 12. Prompts and resources\n\n${lines.join('\n') || 'None are available to you.'}\n`;
}

function renderReference(ref: Reference | null): string {
  if (!ref) {
    return `${REFERENCE_HEADING}\n\n> REFERENCE UNAVAILABLE: the live tool list could not be read when this document was generated. Download it again; the narrative above still applies.\n`;
  }
  const tools = ref.tools.map(t => {
    const flags = [t.readOnly === true ? 'read-only' : t.readOnly === false ? 'CHANGES STATE / SPENDS QUOTA' : null, t.destructive ? 'DESTRUCTIVE' : null].filter(Boolean).join(', ');
    const params = t.params.length
      ? `| parameter | type | required | default | allowed / bounds | description |\n|---|---|---|---|---|---|\n${t.params.map(p => `| ${code(p.name)} | ${p.type} | ${p.required ? 'yes' : 'no'} | ${p.defaultValue ? code(p.defaultValue) : ''} | ${cell([p.enumValues ? p.enumValues.map(code).join(', ') : '', p.constraints ?? ''].filter(Boolean).join('; '))} | ${cell(p.description)} |`).join('\n')}`
      : 'No parameters.';
    return `### ${t.name}\n\n${t.title ? `**${cell(t.title)}**${flags ? ` (${flags})` : ''}\n\n` : flags ? `(${flags})\n\n` : ''}${t.description}\n\n${params}`;
  });
  const res = [...ref.resources, ...ref.resourceTemplates].map(r => `- ${code(r.uri)}${r.title ? ` (${cell(r.title)})` : ''}: ${cell(r.description)}`);
  const prompts = ref.prompts.map(p => `- ${code(p.name)}${p.args.length ? ` (${p.args.map(a => `${a.name}${a.required ? '' : '?'}`).join(', ')})` : ''}: ${cell(p.description)}`);
  return `${REFERENCE_HEADING}

### Tools (${ref.tools.length})

${tools.join('\n\n') || 'No tools.'}

### Resources (${ref.resources.length + ref.resourceTemplates.length})

${res.join('\n') || 'None.'}

### Prompts (${ref.prompts.length})

${prompts.join('\n') || 'None.'}
`;
}

/** Narrative and reference split at the reference heading (the Agent Skill puts the reference in its own file). */
export function splitSkillsMarkdown(markdown: string): { narrative: string; reference: string | null } {
  const i = markdown.indexOf(`\n${REFERENCE_HEADING}`);
  return i < 0 ? { narrative: markdown, reference: null } : { narrative: markdown.slice(0, i + 1), reference: markdown.slice(i + 1) };
}

/** Group availability for a caller: available, or why not (switched off for everyone vs. not permitted). */
export function groupAvailability(caller: Caller, deps: ServerDeps): { on: ToolGroup[]; off: Array<{ group: ToolGroup; reason: 'off' | 'not_permitted' }> } {
  const on: ToolGroup[] = [];
  const off: Array<{ group: ToolGroup; reason: 'off' | 'not_permitted' }> = [];
  for (const g of GROUP_NAMES) {
    if (callerMay(g, caller, deps.config.features)) on.push(g);
    else off.push({ group: g, reason: deps.config.features.groups[g].enabled ? 'not_permitted' : 'off' });
  }
  return { on, off };
}

/** The whole document for this caller. Never throws for a reference failure (that section is marked instead). */
export async function buildSkillsDoc(caller: Caller, deps: ServerDeps, opts: SkillsOptions): Promise<SkillsDoc> {
  const generatedAt = (opts.generatedAt ?? new Date()).toISOString();
  let ref: Reference | null = null;
  try {
    ref = await buildReference(caller, deps, opts.tools);
  } catch (e) {
    log.app.warn('SKILLS.md reference could not be built', { error: e instanceof Error ? e.name : 'unknown' });
  }
  // Availability from what tools/list advertised to this caller; the registry filter only if that failed
  const names = ref ? ref.tools.map(t => t.name) : toolsFor(caller, opts.tools ?? (await import('../index.js')).ALL_TOOLS, deps).map(t => t.name).sort();
  const prompts = ref ? ref.prompts.map(p => p.name) : [];
  const set = new Set(names);
  const avail = groupAvailability(caller, deps);
  const view: View = {
    has: n => set.has(n), tools: names, prompts, groupOn: g => avail.on.includes(g), unavailable: avail.off, deps,
    mcpUrl: opts.mcpUrl, generatedAt, audience: opts.audience ?? 'caller', delivery: opts.delivery ?? 'download',
  };
  const markdown = [
    section0(view), section1(), section2(), section3(), section4(), section5(view), section6(view), section7(view),
    section8(view), section9(), section10(), section11(view), section12(view, ref), renderReference(ref),
  ].join('\n');
  return {
    markdown,
    bytes: Buffer.byteLength(markdown, 'utf8'),
    lines: markdown.split('\n').length,
    tools: names,
    prompts,
    resources: ref ? ref.resources.length + ref.resourceTemplates.length : 0,
    mcpUrl: opts.mcpUrl,
    generatedAt,
    audience: view.audience,
    delivery: view.delivery,
    referenceAvailable: ref !== null,
    missingGuidance: names.filter(n => !TOOL_GUIDE[n]),
    groupsAvailable: avail.on,
    groupsUnavailable: avail.off,
  };
}
