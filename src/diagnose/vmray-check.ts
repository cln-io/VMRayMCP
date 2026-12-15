/**
 * Diagnosis area `vmray`: can this server reach VMRay and does VMRay accept its key? READ-only and free calls only
 * (system_info, quota_info, api_key/quota), each bounded by a timeout; never a submission.
 *
 * Steps: DNS of the base URL host · TLS handshake (certificate trust, days left) when https and no proxy is in the
 * way · system_info (is the answer VMRay's envelope or a proxy / SSO page; key accepted; version; latency) ·
 * the license pool and the API-key pool · the local submission hold (reason, pool, when it lifts).
 */
import dns from 'node:dns';
import fs from 'node:fs';
import tls from 'node:tls';
import type { Config } from '../config.js';
import type { VmrayClient } from '../vmray/client.js';
import { getSystemInfo, systemVersion } from '../vmray/api/system.js';
import { getApiKeyQuota, getQuotaInfo, readKeyPool, readLicensePool } from '../vmray/api/quota.js';
import { VmrayError } from '../vmray/errors.js';
import type { SubmitHold } from '../vmray/quota-hold.js';
import { describeUrl, hostClass } from './redact.js';
import { finding, type Finding } from './types.js';

export const PROBE_TIMEOUT_MS = 8_000;
const SLOW_MS = 3_000;

export interface VmrayCheckDeps {
  config: Config;
  client: VmrayClient;
  /** The running server's hold; absent in the CLI (the hold lives in the server's memory). */
  submitHold?: SubmitHold;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
}

/** Does undici's EnvHttpProxyAgent send this host through a proxy? (NO_PROXY: exact host, `.suffix`, `*`.) */
export function proxyFor(url: URL, env: NodeJS.ProcessEnv): boolean {
  const proxy = url.protocol === 'https:' ? (env.HTTPS_PROXY ?? env.https_proxy ?? env.HTTP_PROXY ?? env.http_proxy) : (env.HTTP_PROXY ?? env.http_proxy);
  if (!proxy || !proxy.trim()) return false;
  const no = (env.NO_PROXY ?? env.no_proxy ?? '').split(/[,\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
  const host = url.hostname.toLowerCase();
  return !no.some(n => n === '*' || host === n.replace(/^\./, '') || host.endsWith(n.startsWith('.') ? n : `.${n}`));
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let t: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([p, new Promise<never>((_, reject) => { t = setTimeout(() => reject(Object.assign(new Error(`${what} timed out`), { code: 'TIMEOUT' })), ms); })]).finally(() => clearTimeout(t));
}

async function checkDns(host: string): Promise<Finding> {
  try {
    const addrs = await withTimeout(dns.promises.lookup(host, { all: true }), 5_000, 'DNS lookup');
    const classes = [...new Set(addrs.map(a => hostClass(a.address)))];
    return finding('vmray.dns', 'ok', 'VMRay host name resolves', `${addrs.length} address${addrs.length === 1 ? '' : 'es'} (${[...new Set(addrs.map(a => `IPv${a.family}`))].join(', ')}; ${classes.join(', ')})`, '', { addresses: addrs.length, classes });
  } catch (e) {
    const code = (e as { code?: string }).code ?? 'error';
    return finding('vmray.dns', 'error', 'VMRay host name does not resolve', `DNS lookup failed (${code}).`, 'Check VMRAY_BASE_URL (typo?), the container\'s DNS, or whether the host is only reachable through a proxy (set HTTPS_PROXY).', { code });
  }
}

async function checkTls(url: URL, config: Config, now: number): Promise<Finding> {
  const port = Number(url.port || 443);
  let ca: string[] | undefined;
  try { if (config.vmray.caFile) ca = [...tls.rootCertificates, fs.readFileSync(config.vmray.caFile, 'utf8')]; } catch { ca = undefined; }
  return new Promise<Finding>(resolve => {
    // Inspection only: the handshake completes even for an untrusted certificate so the report can say WHY
    // (sock.authorized / authorizationError). Nothing is ever written to this socket; it is destroyed right away.
    const sock = tls.connect({ host: url.hostname, port, servername: net(url.hostname) ? undefined : url.hostname, rejectUnauthorized: false, ...(ca ? { ca } : {}) });
    const done = (f: Finding): void => { sock.destroy(); resolve(f); };
    sock.setTimeout(5_000, () => done(finding('vmray.tls', 'error', 'TLS handshake with VMRay timed out', `No handshake within 5 s on port ${port}.`, 'A firewall drops the connection, or the port is wrong.')));
    sock.once('error', e => done(finding('vmray.tls', 'error', 'TLS connection to VMRay failed', `Error ${(e as { code?: string }).code ?? e.name}.`, 'Check the port and the firewall; a proxy may be required (HTTPS_PROXY).', { code: (e as { code?: string }).code ?? null })));
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate();
      const days = cert?.valid_to ? Math.floor((Date.parse(cert.valid_to) - now) / 86_400_000) : null;
      const authorized = sock.authorized;
      const reason = authorized ? null : String(sock.authorizationError ?? 'unknown');
      if (!authorized && !config.vmray.tlsInsecure) {
        done(finding('vmray.tls', 'error', 'VMRay certificate is not trusted', `Verification failed: ${reason}.`, 'Mount the issuing CA as a PEM file and set VMRAY_CA_FILE (an internal CA is the usual cause). VMRAY_TLS_INSECURE=true is a last resort.', { authorized, error: reason, days_left: days }));
      } else if (days !== null && days < 0) {
        done(finding('vmray.tls', 'error', 'VMRay certificate has expired', `Expired ${-days} day(s) ago.`, 'Renew the VMRay certificate.', { days_left: days }));
      } else if (days !== null && days < 14) {
        done(finding('vmray.tls', 'warn', 'VMRay certificate expires soon', `${days} day(s) left.`, 'Renew the VMRay certificate.', { days_left: days }));
      } else {
        done(finding('vmray.tls', authorized ? 'ok' : 'warn', authorized ? 'VMRay certificate is trusted' : 'VMRay certificate is NOT verified (VMRAY_TLS_INSECURE=true)',
          `${sock.getProtocol() ?? 'TLS'}${days !== null ? `, ${days} day(s) left` : ''}${authorized ? '' : `; verification would fail: ${reason}`}.`, authorized ? '' : 'Set VMRAY_CA_FILE and remove VMRAY_TLS_INSECURE.', { authorized, days_left: days, protocol: sock.getProtocol() }));
      }
    });
  });
}

function net(host: string): boolean {
  return /^[\d.]+$/.test(host) || host.includes(':');
}

/** A VmrayError as a finding: what it means for an operator. */
export function upstreamFailure(id: string, e: unknown, what: string): Finding {
  if (!(e instanceof VmrayError)) return finding(id, 'error', `${what}: unexpected failure`, e instanceof Error ? e.name : 'unknown', 'See the log lines of this request.');
  const st = e.status !== undefined ? ` (HTTP ${e.status})` : '';
  const data = { kind: e.kind, status: e.status ?? null };
  switch (e.kind) {
    case 'auth': return finding(id, 'error', 'VMRay refused the API key', '401: the key is wrong, revoked or of another VMRay.', 'Put a valid key into VMRAY_API_KEY (or its secret file) and restart. Every tool answers upstream_auth until then.', data);
    case 'forbidden': return finding(id, 'warn', `${what}: VMRay refused this key (403)`, 'The key lacks the permission for this endpoint.', 'Give the API key\'s user the needed role in VMRay.', data);
    case 'not_envelope': return finding(id, 'error', 'The answer is not from VMRay', `${what}: a 2xx without VMRay's {result: ok, data} envelope: an SSO login page, a proxy or a maintenance page answered.`, 'Check VMRAY_BASE_URL (the VMRay host itself, not a portal); exempt this server from the SSO / web proxy in front of VMRay.', data);
    case 'http': return finding(id, 'error', `${what}: VMRay answered an error${st}`, e.message, e.status && e.status >= 300 && e.status < 400 ? 'A redirect = wrong VMRAY_BASE_URL (http vs https?) or an SSO in front.' : e.status === 404 ? 'A 404 without VMRay\'s envelope = wrong VMRAY_BASE_URL (path?) or a proxy.' : 'VMRay or something in front of it is failing; retry later, check VMRay\'s status.', data);
    case 'network': return finding(id, 'error', 'VMRay is unreachable', e.message, 'Check DNS, firewall, port and proxy (HTTPS_PROXY / NO_PROXY) from the container.', data);
    case 'timeout': case 'aborted': return finding(id, 'error', `${what}: no answer in time`, e.message, 'VMRay is slow or a firewall drops packets silently; raise VMRAY_TIMEOUT_MS only if VMRay is just slow.', data);
    case 'too_large': return finding(id, 'error', `${what}: reply over the byte cap`, e.message, 'Something unexpected answered (a page instead of JSON?).', data);
    case 'quota': return finding(id, 'warn', `${what}: quota refusal`, 'VMRay refused with a quota answer on a free read.', 'Check the quota pools in VMRay.', data);
    case 'rate_limited': return finding(id, 'warn', `${what}: rate limited (429)`, 'VMRay asks to slow down.', 'Wait; reduce parallel use.', data);
    default: return finding(id, 'warn', `${what}: VMRay error${st}`, e.message, '', data);
  }
}

export async function checkVmray(deps: VmrayCheckDeps): Promise<Finding[]> {
  const { config } = deps;
  const env = deps.env ?? process.env;
  const now = deps.now ? deps.now() : Date.now();
  const out: Finding[] = [];
  if (!config.vmray.baseUrl) return [finding('vmray.not_configured', 'error', 'VMRAY_BASE_URL is not set', '', 'Set VMRAY_BASE_URL (and VMRAY_API_KEY).')];
  if (!config.vmray.apiKey) out.push(finding('vmray.no_key', 'error', 'No VMRay API key', 'VMRAY_API_KEY is not set or its file cannot be read.', 'Set VMRAY_API_KEY (value, a file path starting with /, or a file VMRAY_API_KEY in SECRETS_DIR).'));
  const url = new URL(config.vmray.baseUrl);
  const view = describeUrl(config.vmray.baseUrl);
  const viaProxy = proxyFor(url, env);
  out.push(finding('vmray.target', 'info', `VMRay at ${view?.text ?? 'an unparsable URL'}`, viaProxy ? 'Requests go through the outbound proxy (HTTPS_PROXY / HTTP_PROXY); DNS and TLS are the proxy\'s.' : 'Direct connection (no proxy for this host).', '', { url: view, via_proxy: viaProxy }));

  if (!viaProxy) {
    out.push(await checkDns(url.hostname));
    if (url.protocol === 'https:') out.push(await checkTls(url, config, now));
  }

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), PROBE_TIMEOUT_MS);
  const vm = deps.client.bind(ac.signal);
  try {
    const t0 = performance.now();
    try {
      const r = await getSystemInfo(vm);
      const ms = Math.round(performance.now() - t0);
      const v = systemVersion(r.data);
      out.push(finding('vmray.reach', 'ok', 'VMRay answers with its own envelope and accepts the API key', `system_info in ${ms} ms${v.version ? `; VMRay ${v.version}` : ''}.`, '', { ms, ...v }));
      if (ms > SLOW_MS) out.push(finding('vmray.slow', 'warn', 'VMRay answers slowly', `system_info took ${ms} ms.`, 'Check VMRay\'s load and the network path; tool calls may hit MCP_TOOL_TIMEOUT_MS.', { ms }));
    } catch (e) {
      out.push(upstreamFailure('vmray.reach', e, 'system_info'));
      return out;
    }
    try {
      const pool = readLicensePool((await getQuotaInfo(vm)).data);
      if (!pool) out.push(finding('vmray.quota_license', 'warn', 'License quota unreadable', 'quota_info answered in an unknown shape.', ''));
      else out.push(finding('vmray.quota_license', pool.drained ? 'error' : pool.quota > 0 && pool.remaining / pool.quota < 0.1 ? 'warn' : 'ok',
        pool.drained ? 'License quota is used up: submissions are refused' : 'License quota', `${pool.remaining} of ${pool.quota} left (${pool.interval ?? 'interval unknown'})${pool.next_reset ? `, resets ${pool.next_reset}` : ''}.`,
        pool.drained ? 'Wait for the reset or raise the license; read tools keep working.' : '', { ...pool }));
    } catch (e) {
      out.push(upstreamFailure('vmray.quota_license', e, 'quota_info'));
    }
    try {
      const pool = readKeyPool((await getApiKeyQuota(vm)).data);
      if (!pool) out.push(finding('vmray.quota_key', 'info', 'API-key quota unreadable', 'api_key/quota answered in an unknown shape (unknown, never headroom).', ''));
      else out.push(finding('vmray.quota_key', pool.drained ? 'error' : pool.limit > 0 && pool.remaining / pool.limit < 0.1 ? 'warn' : 'ok',
        pool.drained ? 'This API key\'s quota is used up: submissions are refused' : 'API-key quota', `${pool.remaining} of ${pool.limit} left${pool.next_reset ? `, resets ${pool.next_reset}` : ''}.`,
        pool.drained ? 'Raise the key\'s quota in VMRay, or wait for its reset.' : '', { ...pool }));
    } catch (e) {
      const notOffered = e instanceof VmrayError && (e.kind === 'not_found' || (e.kind === 'http' && e.status === 404));
      out.push(notOffered ? finding('vmray.quota_key', 'info', 'API-key quota not offered by this VMRay', 'Unknown, never assumed to have headroom.', '') : upstreamFailure('vmray.quota_key', e, 'api_key/quota'));
    }
  } finally {
    clearTimeout(timer);
  }

  if (deps.submitHold) {
    const s = deps.submitHold.state();
    if (s.held) {
      const left = s.until ? Math.max(0, Math.round((Date.parse(s.until) - now) / 1000)) : null;
      out.push(finding('vmray.submit_hold', 'warn', `Submissions are on hold (${s.reason === 'quota' ? 'quota refusal' : 'rate limit'})`,
        `${s.reason === 'quota' ? `VMRay refused a submission for quota${s.pool ? ` (${s.pool} pool)` : ''}` : 'VMRay answered 429'}; held until ${s.until} (${left} s), step ${s.step}. Submit tools answer ${s.reason === 'quota' ? 'quota_exceeded' : 'rate_limited'} locally without contacting VMRay.`,
        'Nothing to do: when the hold lifts ONE submission is let through as a re-test. A restart clears the hold.', { ...s, seconds_left: left }));
    } else if (s.reason) {
      out.push(finding('vmray.submit_hold', 'info', 'Submission hold lapsed; the next submission is the re-test', `Last reason ${s.reason}${s.trial_running ? '; the re-test is running now' : ''}.`, '', { ...s }));
    } else {
      out.push(finding('vmray.submit_hold', 'ok', 'No submission hold', '', ''));
    }
  } else {
    out.push(finding('vmray.submit_hold', 'info', 'Submission hold not visible here', 'The hold lives in the running server\'s memory.', 'Use the /diagnose page, or `logs --url` against the server.'));
  }
  return out;
}
