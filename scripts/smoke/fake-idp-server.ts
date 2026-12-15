/**
 * A fake identity provider as a standalone process for the local container smoke (docs/LOCAL-SMOKE.md).
 *
 * Keys and tokens come from the test suite's JWKS helper (tests/helpers/jwks.ts): an RS256 and an ES256 signing key
 * published in the JWKS, plus an "other" RS256 key that is NOT published (a token signed with it must be refused).
 *
 *   TLS  :8443  GET <JWKS_PATH>  the JWKS, what the server under test fetches (MCP_JWKS_URL). https because the
 *               server refuses a non-loopback http JWKS URL; the certificate comes from the smoke's own CA.
 *   HTTP :9000  control plane for the driver (published on the host's loopback only):
 *               POST /mint  { key?: 'rsa'|'ec'|'other', claims?: {...}, expSec?, nbfSec?, alg? } → { token }
 *                           claims are merged over the helper's valid access-token claims; a claim set to null
 *                           is removed. Every minted token is a test token for a fake issuer.
 *               GET  /healthz · GET /requests (count of JWKS fetches)
 *
 * Env: SMOKE_TLS_DIR (server.pem, server-key.pem), IDP_TLS_PORT (8443), IDP_CONTROL_PORT (9000).
 */
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { JWTPayload } from 'jose';
import { accessClaims, mint, startJwks } from '../../tests/helpers/jwks.js';
import { JWKS_PATH } from './world.js';


const tlsDir = process.env.SMOKE_TLS_DIR ?? '/smoke-tls';
const tlsPort = Number(process.env.IDP_TLS_PORT ?? 8443);
const controlPort = Number(process.env.IDP_CONTROL_PORT ?? 9000);

interface MintRequest { key?: 'rsa' | 'ec' | 'other'; claims?: Record<string, unknown>; expSec?: number; nbfSec?: number; alg?: string }

async function main(): Promise<void> {
  const keys = await startJwks();
  // The helper serves its JWKS on loopback; this process re-serves the same document over TLS
  const jwks = await (await fetch(keys.jwksUrl)).text();
  let fetches = 0;

  const front = https.createServer({
    cert: readFileSync(join(tlsDir, 'server.pem')),
    key: readFileSync(join(tlsDir, 'server-key.pem')),
  }, (req, res) => {
    const path = new URL(req.url ?? '/', 'https://idp').pathname;
    if (req.method === 'GET' && path === JWKS_PATH) {
      fetches++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(jwks);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end('{"error":"not_found"}');
  });

  const control = http.createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://control').pathname;
    const json = (status: number, body: unknown): void => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.method === 'GET' && path === '/healthz') return json(200, { ok: true });
    if (req.method === 'GET' && path === '/requests') return json(200, { jwks_fetches: fetches });
    if (req.method === 'POST' && path === '/mint') {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        void (async () => {
          try {
            const body = (chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}) as MintRequest;
            const claims: JWTPayload = accessClaims(Object.fromEntries(Object.entries(body.claims ?? {}).filter(([, v]) => v !== null)) as JWTPayload);
            for (const [k, v] of Object.entries(body.claims ?? {})) if (v === null) delete claims[k];
            const key = keys[body.key ?? 'rsa'];
            const token = await mint(key, claims, { ...(body.alg ? { alg: body.alg } : {}), ...(body.expSec !== undefined ? { expSec: body.expSec } : {}), ...(body.nbfSec !== undefined ? { nbfSec: body.nbfSec } : {}) });
            json(200, { token });
          } catch (e) {
            json(400, { error: e instanceof Error ? e.message : String(e) });
          }
        })();
      });
      return;
    }
    json(404, { error: 'not_found' });
  });

  front.listen(tlsPort, '0.0.0.0');
  control.listen(controlPort, '0.0.0.0');
  process.stdout.write(`${JSON.stringify({ msg: 'fake idp ready', tls_port: tlsPort, control_port: controlPort, jwks_path: JWKS_PATH })}\n`);
  const stop = (): void => { front.close(); control.close(); void keys.close().finally(() => process.exit(0)); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

void main();
