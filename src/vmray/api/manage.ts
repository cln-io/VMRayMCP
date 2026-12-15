/**
 * Manage endpoints (groups `tags`, `delete`). Every call here CHANGES VMRay state and is never retried.
 *
 *  - POST   /rest/{analysis|submission}/{id}/tag/{tag}   add a tag (vendor code: one of its integrations; reply `{result:"ok"}`)
 *  - DELETE /rest/{analysis|submission}/{id}/tag/{tag}   remove a tag (vendor code)
 *  - DELETE /rest/submission/{id}                         delete a submission (THIRD-PARTY code only, one client;
 *    what else VMRay removes with it is undocumented; not verified against a live instance)
 *  - GET    /rest/analysis/{id}                           read before acting (free)
 *
 * The tag is a path segment: always through seg(). It is passed as an echo (quota classification).
 */
import { seg, type Vmray, type VmrayReply } from '../client.js';

export type TagTarget = 'analysis' | 'submission';

export async function getAnalysisRecord(vm: Vmray, analysisId: number): Promise<VmrayReply<Record<string, unknown>>> {
  return vm.getJson(`/rest/analysis/${seg(analysisId)}`, 'object', { endpoint: 'GET analysis/{id}' });
}

export async function addTag(vm: Vmray, target: TagTarget, id: number, tag: string): Promise<VmrayReply<unknown>> {
  return vm.mutate('POST', `/rest/${target}/${seg(id)}/tag/${seg(tag)}`, { echoes: [tag], endpoint: `POST ${target}/{id}/tag/{tag}` });
}

export async function removeTag(vm: Vmray, target: TagTarget, id: number, tag: string): Promise<VmrayReply<unknown>> {
  return vm.mutate('DELETE', `/rest/${target}/${seg(id)}/tag/${seg(tag)}`, { echoes: [tag], endpoint: `DELETE ${target}/{id}/tag/{tag}` });
}

export async function deleteSubmission(vm: Vmray, submissionId: number): Promise<VmrayReply<unknown>> {
  return vm.mutate('DELETE', `/rest/submission/${seg(submissionId)}`, { endpoint: 'DELETE submission/{id}' });
}
