# Setup guide: from nothing to "ask VMRay in the chat"

Two readers:

- **Part A — the operator** who installs the server once (VMRay account, sign-in, deployment, chat client).
- **Part B — the user** who only wants to use it from the chat.

All names below are examples. Replace `vmray.example.test`, `idp.example.test`, `chat.example.test` and
`vmray-mcp.example.test` with your own. Never put real host names, keys or secrets in a repository.

There are **two different secrets** in this setup. Mixing them up is the most common mistake:

| Secret | Made in | Used by | Looks like |
|---|---|---|---|
| **VMRay API key** | VMRay, API Keys page | the vmray-mcp server (`VMRAY_API_KEY`) | about 78 characters |
| **OAuth client secret** | the identity provider (the provider's page) | the chat client only | long random string (128 characters in authentik) |

The server never sees the client secret. The chat client never sees the VMRay key.

---

## Part A — operator

### A1. A VMRay account of its own

Do not reuse a person's key or another tool's key: with its own account you can see what the server did, limit
it, and revoke it without breaking anything else.

1. VMRay → Settings (gear) → System → **Users** → *Create new user*.
   - Role: **Standard User**. Not Administrator: this key sits behind a chatbot, and an administrator key can
     manage users, settings and everybody's data.
   - *Enable API*: on. Password login is not needed.
   - Comment: say what it is for ("service account of the vmray-mcp server").
2. **Groups decide what it can read.** A new user sees only its own samples. To let it read the samples other
   tools submitted, open the user → *Edit User* → **Groups** and tick the groups of those accounts (clear the
   "Only selected groups" filter to see them all), then *Save*.
3. Settings (gear) → Analysis → **API Keys** → create a key for that user.
   - Give it a quota limit that fits (a daily limit is a cheap safety net while `submit` is off anyway).
   - The key is shown once. Copy it straight into the secret of the next step; do not paste it anywhere else.

### A2. The key as a Docker secret

On a swarm manager (the command reads the key from the prompt, so it does not land in the shell history):

```bash
read -rs -p "VMRay API key: " K && printf '%s' "$K" | docker secret create VMRAY_MCP_VMRAY_API_KEY - && unset K
```

The server reads a value that starts with `/` as a file path, so the stack sets
`VMRAY_API_KEY: "/run/secrets/VMRAY_MCP_VMRAY_API_KEY"`.

A Docker secret cannot be changed. To rotate: create a secret with a new name, point the stack at it, redeploy,
remove the old one.

### A3. Sign-in (identity provider)

The server is an OAuth *resource server*: it only checks tokens. Your identity provider issues them. The steps
below use authentik's words; any OpenID Connect provider works.

1. **A scope** the token must carry. In authentik: Customization → Property Mappings → *Scope Mapping* with the
   scope name you choose (example `vmray-mcp`). This is `MCP_REQUIRED_SCOPE`.
2. **An OAuth2/OpenID provider** (confidential client):
   - **Client ID = the resource URL**, exactly, for example `https://vmray-mcp.example.test/mcp`. The server
     checks that the token's audience (`aud`) equals `MCP_RESOURCE_URL`, and authentik puts the client ID in
     `aud`. The URL does not have to resolve; it is an identifier.
   - **Redirect URI** = the chat client's callback (for LibreChat:
     `https://chat.example.test/api/mcp/<ServerName>/oauth/callback`, where `<ServerName>` is the key you will
     use in A5 — same spelling, same capitals).
   - Scopes: `openid email profile offline_access` plus your scope from step 1.
   - Signing key: an asymmetric one (the server validates against the JWKS).
3. **An application** bound to that provider. Bind the group that may use it if you want the provider to refuse
   everybody else at sign-in.
4. Write down three values for the stack: the issuer URL, the JWKS URL, and (for A5) the client secret.

Optional: `MCP_USER_GROUP` makes the server itself require a group claim, whatever the provider allows.

### A4. Deploy the server

Start from `docker-compose.example.yml`. The values that matter:

```yaml
environment:
  VMRAY_BASE_URL: "https://vmray.example.test"
  VMRAY_API_KEY: "/run/secrets/VMRAY_MCP_VMRAY_API_KEY"
  MCP_RESOURCE_URL: "https://vmray-mcp.example.test/mcp"     # = the client ID of A3
  MCP_ISSUER: "https://idp.example.test/application/o/vmray-mcp/"
  MCP_JWKS_URL: "https://idp.example.test/application/o/vmray-mcp/jwks/"
  MCP_REQUIRED_SCOPE: "vmray-mcp"
  # MCP_USER_GROUP: "soc-analysts"
  VMRAY_MCP_DB_PATH: "/data/vmraymcp.db"
```

- **Private CA**: `VMRAY_CA_FILE` for VMRay and Node's `NODE_EXTRA_CA_CERTS` for the identity provider.
- **Proxy**: keep internal hosts in `NO_PROXY`.
- **No public name needed.** If the chat client reaches the server on an internal network (for example a swarm
  overlay, `http://<service>.<network>:3000/mcp`), list those names in `MCP_ALLOWED_HOSTS`. `MCP_RESOURCE_URL`
  stays the identifier from A3.
- **The DB is node-local** (SQLite on a volume): one replica, pinned to one node.
- **Tool groups**: the read groups are on; `submit`, `tags`, `delete`, `downloads` are off until you set
  `VMRAY_MCP_ENABLE_<GROUP>=true` (README "Tool groups"). Leave them off for the first rollout.

If your stack files live in a git repository that is synced to the hosts, **change the file in the repository**,
not on the host: a direct edit on the host is overwritten by the next sync.

Check it before touching the chat client:

```bash
docker exec $(docker ps -q -f name=<service>) node dist/cli/index.js doctor
```

`errors 0` and VMRay findings marked ok mean: configuration valid, key accepted, VMRay reachable. `--quick`
skips the VMRay checks.

### A5. Add it to the chat client (LibreChat example)

In `librechat.yaml`, under `mcpServers`:

```yaml
  VMRay:                                   # <ServerName>: must match the redirect URI of A3
    type: streamable-http
    url: "http://<service>.<network>:3000/mcp"
    startup: false
    requiresOAuth: true
    oauth:
      authorization_url: "https://idp.example.test/application/o/authorize/"
      token_url: "https://idp.example.test/application/o/token/"
      client_id: "https://vmray-mcp.example.test/mcp"
      client_secret: "<OAuth client secret from A3 — NOT the VMRay key>"
      scope: "openid email profile offline_access vmray-mcp"
      redirect_uri: "https://chat.example.test/api/mcp/VMRay/oauth/callback"
      token_exchange_method: default_post
```

LibreChat reads this file only at start: restart its app service afterwards (a short interruption; running
conversations are cut).

**The briefing (skill).** Nothing to install for clients that support the MCP Skills extension (Claude Code, also in
VS Code and the Desktop app): they load the skill `skill://vmray-mcp/SKILL.md` from the server once the user is
signed in, and ask the user to approve it; after a server upgrade or a change of the user's groups they ask again
(the content changed). LibreChat does not load MCP skills: give it the briefing with the `librechat-yaml` download
(`serverInstructions`) or as an uploaded skill (`skill-zip`), see docs/mcp-skills.md.

### A6. When it does not work

| What you see | Cause | Fix |
|---|---|---|
| Chat client: "Authentication callback failed" | wrong client secret in the chat client's config (often the VMRay key pasted there) | put the provider's client secret there, restart the chat client |
| Sign-in page says the redirect URI is not allowed | redirect URI differs from the provider's (server name, capitals, trailing slash) | make both identical |
| Server answers 401 `invalid_token`, and `doctor` / the log names the audience | the provider's client ID is not `MCP_RESOURCE_URL` | make them identical (or set `MCP_AUDIENCE` to the client ID) |
| Server answers 403 `insufficient_scope` | the scope is not requested by the client or not allowed by the provider | add it on both sides |
| Server answers 403, log says `host "…" not allowed` | the client uses a host name the server does not know | add it to `MCP_ALLOWED_HOSTS` |
| Server answers 403 after a valid sign-in, no scope problem | the user is not in `MCP_USER_GROUP` | add the user to the group, sign in again |
| `/mcp` answers 503 | a configuration error; the startup line and `doctor` name it | fix the variable named there |
| Tools work but a sample "does not exist" | the VMRay account cannot see it | add the account to that group (A1 step 2) |

A client secret can be tested without showing it. Send it to the token endpoint with a made-up code:

```bash
curl -s https://idp.example.test/application/o/token/ \
  -d grant_type=authorization_code -d code=x \
  -d client_id="https://vmray-mcp.example.test/mcp" \
  --data-urlencode client_secret@/path/to/secret-file \
  -d redirect_uri="https://chat.example.test/api/mcp/VMRay/oauth/callback"
```

`invalid_client` = the secret is wrong. `invalid_grant` = the secret is accepted (only the made-up code is
refused).

`doctor` after a first sign-in normally shows a few `no_token` refusals: that is the client discovering that it
has to sign in. More in docs/DIAGNOSE.md.

### A7. Hand-over checklist

- [ ] VMRay account of its own, Standard User, member of the groups it must read
- [ ] VMRay key only in the Docker secret
- [ ] Provider: client ID = `MCP_RESOURCE_URL`, redirect URI = the chat client's callback, scope allowed
- [ ] `doctor`: errors 0, VMRay ok
- [ ] Chat client restarted, server listed
- [ ] One real question asked (Part B) and `doctor` shows the tool call

---

## Part B — user

1. Open the chat. In the tool / MCP server list under the message box, pick **VMRay**.
2. The first time, press **Connect** (or the sign-in link the chat shows) and sign in with your normal account.
   You do this once; after that the dot next to VMRay is green.
3. Ask in plain words. Examples:
   - "Has VMRay seen the file with SHA-256 `<hash>`? What was the verdict?"
   - "Show the latest submissions and their verdicts." (the assistant asks VMRay for the newest first in one
     call; on a VMRay that cannot sort newest first it says so and uses a recent time window instead)
   - "For sample `<id>`: which indicators (domains, IPs, files) did the analysis find?"
   - "Show the screenshots of analysis `<id>`."
   - "How much VMRay quota is left this month?"
4. What it can and cannot do:
   - It **reads** what is already in VMRay. Reading costs no quota.
   - It **does not submit** files or URLs, tag or delete anything unless your operator switched that on. When it
     is on, the assistant asks you to confirm each such action.
   - It only sees the samples its VMRay account may see. "Not found" can mean "not visible to this account":
     ask your operator.
5. If the dot is not green or a question fails with a sign-in error: disconnect VMRay in the same list and
   connect again. If that does not help, tell your operator the time it happened — the server's diagnose view
   finds the request by time.
