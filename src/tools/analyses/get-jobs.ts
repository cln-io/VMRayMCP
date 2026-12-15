/**
 * get_jobs: the PENDING / RUNNING work of a job id, a sample or a submission.
 * GET /rest/job/{id} | /rest/job/sample/{id} | /rest/job/submission/{id}. Jobs vanish when done, so "No such element"
 * = nothing running (finished, or never existed): an empty answer, not an error. Never cached (always live).
 */
import { z } from 'zod';
import { ToolError, fromVmrayError } from '../../mcp/errors.js';
import { defineTool } from '../../mcp/registry.js';
import { getJob, listJobsOf } from '../../vmray/api/jobs.js';
import { VmrayError } from '../../vmray/errors.js';
import { normalizeJob, pageReply, type Job } from '../shared/analysis-state.js';

const ID = z.number().int().positive().max(2 ** 53 - 1);
const NONE = 'no running job: the work is finished, or the id is unknown (VMRay keeps jobs only while they run)';

export const getJobs = defineTool({
  name: 'get_jobs',
  title: 'Get running jobs',
  description: 'What VMRay is still working on: one job by job_id, or the jobs of a sample or a submission. A job is a '
    + 'pending or running analysis; VMRay drops it when it is done, so an empty answer (`running: false`) means '
    + '"finished, or unknown id" — check get_submission for the outcome. Each job: status (e.g. inwork), `finished` '
    + '(true | false | null = unknown status), analyzer, VM, created, sample and submission ids. Always read live. Args: '
    + 'job_id | sample_id | submission_id (exactly one), limit (1-100, default 50), offset.',
  input: z.object({
    job_id: ID.optional().describe('One job.'),
    sample_id: ID.optional().describe('Jobs of this sample.'),
    submission_id: ID.optional().describe('Jobs of this submission.'),
    limit: z.number().int().min(1).max(100).optional().describe('Jobs per page (1-100, default 50).'),
    offset: z.number().int().min(0).max(100_000).optional().describe('Skip this many jobs (from `next`).'),
  }),
  limit: { min: 1, max: 100, default: 50 },
  group: 'analyses',
  kind: 'read',
  handler: async (ctx, args) => {
    const given = [args.job_id, args.sample_id, args.submission_id].filter(v => v !== undefined).length;
    if (given !== 1) throw new ToolError('invalid_argument', 'give exactly one of job_id, sample_id or submission_id');
    const limit = args.limit ?? 50;
    const offset = args.offset ?? 0;
    if (args.job_id !== undefined) {
      try {
        const r = await getJob(ctx.vmray, args.job_id);
        const job = normalizeJob(r.data);
        if (!job) throw new ToolError('upstream_unavailable', 'VMRay answered with something that is not a job record', true, { job_id: args.job_id });
        return { found: true, running: job.finished !== true, job, source: 'live', fetched_at: r.fetchedAt, follow_up: job.submission_id !== null ? [`get_submission { submission_id: ${job.submission_id} }`] : [] };
      } catch (e) {
        if (e instanceof VmrayError && e.kind === 'not_found') return { found: false, running: false, job_id: args.job_id, note: NONE, source: 'live', fetched_at: new Date().toISOString(), follow_up: [] };
        if (e instanceof VmrayError) throw fromVmrayError(e, `job ${args.job_id}`);
        throw e;
      }
    }
    const of = args.sample_id !== undefined ? { sampleId: args.sample_id } : { submissionId: args.submission_id as number };
    const filter = args.sample_id !== undefined ? `sample_id: ${args.sample_id}` : `submission_id: ${args.submission_id}`;
    let rows: Job[] = [];
    let fetchedAt = new Date().toISOString();
    try {
      const r = await listJobsOf(ctx.vmray, of);
      rows = r.data.map(normalizeJob).filter((x): x is Job => x !== null);
      fetchedAt = r.fetchedAt;
    } catch (e) {
      if (!(e instanceof VmrayError && e.kind === 'not_found')) {
        if (e instanceof VmrayError) throw fromVmrayError(e, args.sample_id !== undefined ? `jobs of sample ${args.sample_id}` : `jobs of submission ${args.submission_id}`);
        throw e;
      }
    }
    const running = rows.some(j => j.finished !== true);
    return pageReply(rows, offset, limit, o => `get_jobs { ${filter}, limit: ${limit}, offset: ${o} }`, {
      running,
      ...(rows.length ? {} : { note: NONE }),
      source: 'live', fetched_at: fetchedAt,
      follow_up: args.submission_id !== undefined ? [`get_submission { submission_id: ${args.submission_id} }`] : [`list_submissions { sample_id: ${args.sample_id} }`],
    });
  },
});
