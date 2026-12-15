/** Build provenance: from the image's build args (VMRAY_MCP_VERSION, VMRAY_MCP_GIT_SHA, VMRAY_MCP_BUILD_DATE), else the package version. */
import { readFileSync } from 'node:fs';

let pkgVersion = '0.0.0';
try {
  pkgVersion = (JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: string }).version ?? pkgVersion;
} catch { /* not shipped: keep the default */ }

export interface BuildInfo { version: string; git_sha: string | null; build_date: string | null }

export function buildInfo(env: NodeJS.ProcessEnv = process.env): BuildInfo {
  return {
    version: (env.VMRAY_MCP_VERSION ?? '').trim() || pkgVersion,
    git_sha: (env.VMRAY_MCP_GIT_SHA ?? '').trim() || null,
    build_date: (env.VMRAY_MCP_BUILD_DATE ?? '').trim() || null,
  };
}
