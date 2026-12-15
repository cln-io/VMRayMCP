/** Constants shared by the smoke's fake servers and its driver (no side effects: the servers start on import). */

/** The marker tag the smoke's second run configures (VMRAY_MCP_DEFAULT_TAGS). */
export const SMOKE_MARKER = 'vmraymcp-smoke';
/** A finished submission carrying the smoke marker: delete_submission may delete it. */
export const MARKED_SUBMISSION = 5401;
/** A finished submission without the marker: delete_submission must refuse it. */
export const UNMARKED_SUBMISSION = 5203;
/** Where add_tag / remove_tag act. */
export const TAG_SUBMISSION = 5203;
/** Path of the fake identity provider's JWKS. */
export const JWKS_PATH = '/application/o/vmray-mcp/jwks/';
