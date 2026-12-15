/**
 * Documentation topics for the model: one markdown file per topic under docs/topics/<topic>.md (shipped in the
 * image next to dist/). The topic list is DERIVED from that folder: adding a topic = adding a file, nothing else.
 * Each file starts with `# <Title>` and, on the next non-empty line, `> <one-line summary>`.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const TOPICS_DIR = fileURLToPath(new URL('../docs/topics/', import.meta.url));

function loadTopics(): string[] {
  const names = readdirSync(TOPICS_DIR).filter(f => /^[a-z0-9_]+\.md$/.test(f)).map(f => f.slice(0, -3)).sort();
  if (!names.includes('overview')) throw new Error(`docs/topics/overview.md is missing (looked in ${TOPICS_DIR})`);
  return names;
}

/** Every topic name, `overview` first. */
export const DOC_TOPICS: readonly [string, ...string[]] = (() => {
  const t = loadTopics();
  return ['overview', ...t.filter(n => n !== 'overview')] as [string, ...string[]];
})();

const cache = new Map<string, string>();

export function topicText(topic: string): string {
  if (!DOC_TOPICS.includes(topic)) throw new Error(`unknown topic ${topic}`);
  let text = cache.get(topic);
  if (text === undefined) {
    text = readFileSync(new URL(`${topic}.md`, new URL('../docs/topics/', import.meta.url)), 'utf8');
    cache.set(topic, text);
  }
  return text;
}

export function topicTitle(topic: string): string {
  const m = /^#\s+(.+)$/m.exec(topicText(topic));
  return m ? m[1].trim() : topic;
}

export function topicSummary(topic: string): string {
  const m = /^>\s+(.+)$/m.exec(topicText(topic));
  return m ? m[1].trim() : topicTitle(topic);
}
