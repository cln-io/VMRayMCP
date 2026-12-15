# SKILLS.md: the chatbot briefing

A Markdown document that teaches a chat model how to use this server well. A client that supports the **MCP Skills
extension** loads it by itself over the MCP connection (no download; see "Over MCP: the Skills extension" below).
Otherwise paste it into a client's system prompt or project knowledge, install it as an Agent Skill, or let the
model read it itself (`get_skills`, or the resources `vmray://briefing/skills.md` / `skill://vmray-mcp/SKILL.md`).
It is **generated per caller**: it lists only the tools that caller has, and says plainly what is switched off.

Code: `src/tools/briefing/` — `skills-doc.ts` (generator), `skills-guide.ts` (per-tool guidance), `skills-url.ts`
(URL choice), `skills-formats.ts` (downloads), `skills-routes.ts` (HTTP), `get-skills.ts` (tool), `resources.ts`
(resources and prompts), `skills-mcp.ts` (the Skills extension), `skill-uris.ts` (skill name and `skill://` URIs).
Tests: `tests/briefing/`.

## Two halves

1. **Narrative (hand-written)**, sections 0–12: ground rules · live vs cached data (`source: cache | live | local`,
   `fetched_at`, `fresh: true`) · access (what 401 / 403 / 429 / 503 mean) · identifiers and reply contracts (the
   list envelope, `next`, `budget.howToGetMore`, the error table taken from `src/mcp/errors.ts`) · tools by task ·
   what is switched off (and whether for everyone or only for this caller) · workflows (is this hash known, is
   this URL known, is it finished, what did it do, show me the screenshots, submit and poll, quota) · the cost of
   submitting (per report, children included; `max_recursive_samples` with this deployment's default and cap) ·
   pitfalls (`score` vs `vti_score`, `unknown` ≠ clean, verdicts on children, `sample.url`, pending, UTC) · answer
   style · a tool chooser · prompts and resources.
   Per-tool lines come from `TOOL_GUIDE` in `skills-guide.ts`; every line, workflow step and chooser row is
   rendered only when the caller has that tool, so the text never sends the model to a missing tool.
2. **Reference (generated)**, section 13: a server built by the same factory as `/mcp` (`createMcpServer`) is
   asked **in process, as the caller**, for `tools/list`, `resources/list`, `resources/templates/list` and
   `prompts/list` (cursor-paged). Each tool gets its title, read-only / state-changing / destructive flags, its
   description and a parameter table (type, required, default, allowed values, bounds) from the advertised JSON
   Schema. No tool runs and VMRay is never contacted. If the lists cannot be read, the section is marked
   `REFERENCE UNAVAILABLE` and the narrative falls back to the registry filter.

## The coverage rule

`tests/briefing/skills-doc.test.ts` fails when

- a tool of `docs/TOOLS-PLAN.md` (parsed from its tables; "do not build" rows excluded) has no `TOOL_GUIDE` entry
  under its planned name and group, or a `TOOL_GUIDE` entry names a tool the plan does not have;
- a tool in the LIVE registry (`ALL_TOOLS`) has no entry (a tool added without guidance also shows up in the
  document itself under "Tools without narrative guidance yet");
- for a caller with every group on, a registered tool is missing from the narrative or from the reference;
- a disabled or forbidden group's tool appears in the narrative or has a reference section.

Adding a tool = one `TOOL_GUIDE` line (and a row in TOOLS-PLAN). Adding a prompt = one `PROMPT_GUIDE` line.

## URL in the document

The only URL is the MCP endpoint: `MCP_RESOURCE_URL` (always set when `/mcp` is active). Only if it were empty
would the request's origin be used, and then only a plain `http`/`https` scheme with a `host[:port]` of hostname /
IPv4 / `[IPv6]` characters that parses as a URL origin (`X-Forwarded-Proto` / `-Host`, first value, then `Host`);
anything else gives `http://localhost:<PORT>`. A hostile Host or forwarded header therefore never reaches text
that is pasted into a chat bot (tested). The document never contains a secret, the VMRay base URL, the JWKS URL
or another setting's value. The LibreChat download additionally carries only what the public protected-resource
metadata already publishes (the issuer-derived OAuth endpoints, the scopes).

## HTTP endpoints

| path | answer |
|---|---|
| `GET /skills.md` | the document, `text/markdown`, inline |
| `GET /skills` | JSON: `markdown`, `bytes`, `lines`, `generated_at`, `audience`, `mcp_url`, `mcp_url_source`, `tools`, `prompts`, `resources`, `reference_available`, `missing_guidance`, `groups_available`, `groups_unavailable`, `formats[]` (with their download URLs) |
| `GET /skills/download?format=<key>` | one format as an attachment |

**Access** (`Cache-Control: no-store`):

- the **same bearer access token as `/mcp`**, checked by the same verifier (issuer, signature, audience, expiry,
  access-token shape, `MCP_REQUIRED_SCOPE`), then `MCP_USER_GROUP`, then the `briefing` group's gate
  (switch, scope, user group). The document is the **caller's view**.
- or the operator's **`VMRAY_MCP_SELFTEST_TOKEN`** (when set): the **deployment view**, every enabled group,
  for fetching it with curl without an OAuth client:
  `curl -H "Authorization: Bearer $TOKEN" https://vmray-mcp.example.test/skills/download?format=skill-zip -o skill.zip`
- the Host must be the resource host or one of `MCP_ALLOWED_HOSTS` (as `/mcp`); a per-caller rate limit of
  `MCP_RATE_LIMIT_PER_MIN` applies. Refusals: 401 / 403 / 429; a misconfigured server answers 503 like `/mcp`.

## Download formats (`SKILLS_FORMATS`, the one list)

| key | file | what |
|---|---|---|
| `md` | `VMRAY-MCP-SKILLS.md` | the document as is |
| `txt` | `vmray-mcp-system-prompt.txt` | the same text, for plain-text fields |
| `skill-zip` | `vmray-mcp-skill.zip` | Agent Skill: `vmray-mcp/SKILL.md` (YAML frontmatter `name` + third-person `description` ≤ 1024 chars, the narrative, under 500 lines), `vmray-mcp/REFERENCE.md` (the generated reference), `vmray-mcp/README.md` (install notes: LibreChat, claude.ai, Claude Code) |
| `skill` | `vmray-mcp.skill` | the same archive with the `.skill` extension |
| `librechat-yaml` | `librechat-vmray-mcp.yaml` | a `librechat.yaml` `mcpServers.vmray` block: Streamable HTTP, `requiresOAuth`, `oauth` (authorize / token URL derived from an Authentik-style issuer, else placeholders pointing at the issuer's discovery document; `client_id` = the MCP URL when it is the audience; the secret as `${LIBRECHAT_VMRAY_CLIENT_SECRET}` from LibreChat's own environment), and the document as `serverInstructions` |

The zip is written by a small built-in writer (stored entries, `node:zlib` `crc32`): no archive dependency, nothing
native. The YAML is built with the pure-JS `yaml` package's `Document` API (comments per key).

## MCP surface

- Tool `get_skills { part?: narrative | reference | all, offset?, max_chars? }`: the caller's document in pages of
  characters (the whole document is larger than one reply budget); `next_offset` continues.
- Resource `vmray://briefing/skills.md`: the whole document for the caller.
- The Agent Skill `skill://vmray-mcp/SKILL.md` (+ `skill://vmray-mcp/REFERENCE.md`) through the Skills extension,
  below.
- Prompts (shown in the narrative): `triage_hash { hash }`, `explain_verdict { sample_id }`, `hunt_iocs { sample_id }`,
  and `submit_and_follow { url }` only when the caller may submit. Each prompt's steps name only tools the caller has.

## Over MCP: the Skills extension

The server implements the MCP **Skills extension** (SEP-2640, extension id `io.modelcontextprotocol/skills`) with the
SDK's own `@modelcontextprotocol/server/ext/skills` (`SkillsExtension` over a per-caller `SkillSource`;
`skills-mcp.ts`). A client with the extension finds and loads the skill without a download.

| what | value |
|---|---|
| capability | `capabilities.extensions["io.modelcontextprotocol/skills"]: {}` (beside `resources`), in `server/discover` (2026-07-28) and `initialize` (2025-11-25) |
| methods | `skills/list` (one entry), `skills/get { uri }` |
| files (resources, `resources/read`) | `skill://vmray-mcp/SKILL.md` (frontmatter `name: vmray-mcp` + description, then the narrative), `skill://vmray-mcp/REFERENCE.md` (the generated reference) |
| entry | `uri`, the frontmatter verbatim, `resources: [{ uri, digest: "sha256:…", size }]` for both files |
| `resources/list` | also lists `skill://vmray-mcp/SKILL.md` |
| `instructions` | end with one sentence naming `skill://vmray-mcp/SKILL.md` (for clients without the extension; the model reads it with `resources/read`) |

**Same content as the download.** The two files are the `vmray-mcp/SKILL.md` and `vmray-mcp/REFERENCE.md` of the
`skill-zip` download, from the same generator and the same split (`buildSkillFiles`). The zip's `README.md` (install
notes for the archive) is not served over MCP. The URL in the description is `MCP_RESOURCE_URL` (`skills-url.ts`).

**Stable bytes.** `/mcp` is stateless: `skills/list` and each later `resources/read` are separate requests. Over MCP
the document is therefore generated **without a time stamp** (`delivery: 'mcp'`: "Served over MCP for the signed-in
user"), so one caller gets the same bytes every time and the published digests and sizes (computed by the SDK's
`skillEntry` from exactly the served strings) match what the client reads.

**When the content changes, the client asks again.** Clients bind a user's approval to the digests. The content
changes when the server is upgraded (tool descriptions, guidance) or the caller's permissions change (a group
switched on or off, the user's groups or scopes): the client then shows the new version for approval again. That is
expected, not an error.

**Access.** The extension is attached only for a caller who passed `/mcp` (bearer token, `MCP_USER_GROUP`, Host /
Origin checks, rate limit) **and** the `briefing` group's gate (switch, `VMRAY_MCP_SCOPE_BRIEFING`,
`VMRAY_MCP_USER_GROUP_BRIEFING`). Anyone else gets no capability, no `skills/*` methods, no `skill://` resources and
no pointer in the instructions. Logging: the `/mcp` access line names the method (`skills/list`, `skills/get`,
`resources/read`); each served skill file adds one `skills served` line (`what: mcp:SKILL.md`, user, bytes), never
the text.

**Clients** (state of December 2026):

- **Claude Code** (public beta, v2.1.331 or later; terminal, VS Code extension, Desktop app's Code tab): add the
  server (`claude mcp add vmray --transport http https://vmray-mcp.example.test/mcp`), sign in with `/mcp`; the
  skill appears as `vmray:vmray-mcp` (`<server>:<skill>`) under `/skills` and `/`. Claude asks before loading it
  ("Allow this version"), and again after the skill's files change. Organisations on Team / Enterprise plans must
  turn MCP skills on first. Details: the Claude Code MCP documentation, "Use skills from MCP servers".
- **claude.ai connectors** used in Claude Code load MCP skills the same way (this server added as a custom
  connector). Other clients: check their own documentation for "Skills extension" support.
- **Clients without the extension** (LibreChat today, older clients): the instructions sentence points the model at
  `skill://vmray-mcp/SKILL.md`; or use the downloads above (LibreChat: `librechat-yaml` carries the document as
  `serverInstructions`).

Tests: `tests/briefing/skills-mcp.test.ts` (capability in both eras, list entry = served bytes: digest, size,
frontmatter name = URI segment; skills/get = the listed entry; refusals for `MCP_USER_GROUP`, the briefing user
group and the briefing switch; the log line).
