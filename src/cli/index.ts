#!/usr/bin/env node
/**
 * The diagnose CLI entry: `npm run diagnose -- <command>`, `vmray-mcp-diagnose <command>`, `node dist/cli/index.js`.
 * Commands live in src/cli/commands.ts (docs/DIAGNOSE.md). Log lines of the server code it reuses go to stderr, so
 * stdout carries only the command's answer (and stays valid JSON with --json).
 */
import { setLogSink } from '../log.js';
import { runCli } from './commands.js';

// errors, and the audit lines of what an operator ran here (vmray get, cache probe's tool calls), go to stderr
setLogSink(rec => { if (rec.level === 'error' || rec.ch === 'audit' || (process.env.LOG_LEVEL ?? '').trim().toLowerCase() === 'debug') process.stderr.write(`${JSON.stringify(rec)}\n`); });

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

const ac = new AbortController();
process.on('SIGINT', () => ac.abort());
process.on('SIGTERM', () => ac.abort());

const code = await runCli(process.argv.slice(2), {
  env: process.env,
  write: t => { process.stdout.write(t); },
  readStdin,
  color: !!process.stdout.isTTY && !(process.env.NO_COLOR ?? ''),
  signal: ac.signal,
});
process.exitCode = code;
