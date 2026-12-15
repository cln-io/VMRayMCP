/** remove_tag: remove a tag from an analysis or a submission (reversible: the tag can be added again). */
import { defineTool } from '../../mcp/registry.js';
import { changeTag, tagInput } from './tag-target.js';

export const removeTag = defineTool({
  name: 'remove_tag',
  title: 'Remove a tag from an analysis or submission',
  description: 'Remove a tag from a VMRay analysis (analysis_id) or submission (submission_id): exactly one of the two. Changes shared VMRay '
    + 'data colleagues may rely on (add_tag puts it back); costs no quota. Reads the target first; when the record shows the '
    + 'tag is not set nothing is sent. Needs confirm: true. Args: analysis_id | submission_id, tag, confirm. Returns the ids and changed: true/false.',
  input: tagInput,
  group: 'tags',
  kind: 'manage',
  idempotent: true,
  handler: async (ctx, args) => changeTag(ctx, args, 'remove'),
});
