/**
 * get_documentation (reference DOCS tool): the curated topics of docs/topics/*.md (the list is derived from that
 * folder; adding a topic = adding a file). The same text is served as resources vmray://docs/<topic>.
 */
import { z } from 'zod';
import { defineTool } from '../../mcp/registry.js';
import { DOC_TOPICS, topicSummary, topicText, topicTitle } from '../../topics.js';

export const getDocumentation = defineTool({
  name: 'get_documentation',
  title: 'Documentation',
  description: 'How these tools and VMRay work: verdicts and the two scores, identifiers, samples and child samples, '
    + 'analyses and findings, screenshots and reports, errors and what to do about them, quota and what costs it, '
    + 'submitting safely and its options, tags and deleting, the local cache and history. Arg: topic (omit for the '
    + 'overview and the topic list).',
  input: z.object({
    topic: z.enum(DOC_TOPICS).optional().describe('One topic; omit for the overview.'),
  }),
  group: 'briefing',
  kind: 'read',
  handler: async (_ctx, args) => {
    const topic = args.topic ?? 'overview';
    return {
      topic,
      title: topicTitle(topic),
      markdown: topicText(topic),
      topics: DOC_TOPICS.map(t => ({ topic: t, summary: topicSummary(t) })),
    };
  },
});
