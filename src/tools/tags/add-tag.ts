/** add_tag: tag an analysis or a submission in VMRay (reversible metadata, visible to colleagues; no quota). */
import { defineTool } from '../../mcp/registry.js';
import { changeTag, tagInput } from './tag-target.js';

export const addTag = defineTool({
  name: 'add_tag',
  title: 'Add a tag to an analysis or submission',
  description: 'Add a tag to a VMRay analysis (analysis_id) or submission (submission_id): exactly one of the two. Changes shared VMRay data '
    + 'colleagues see; costs no quota. Reads the target first (it must exist); when it already carries the tag nothing is sent. '
    + 'Tags: letters, digits and _ . : - (1-64). The server\'s own submission marker tag cannot be added. Needs confirm: true. '
    + 'Args: analysis_id | submission_id, tag, confirm. Returns the ids and changed: true/false.',
  input: tagInput,
  group: 'tags',
  kind: 'manage',
  idempotent: true,
  handler: async (ctx, args) => changeTag(ctx, args, 'add'),
});
