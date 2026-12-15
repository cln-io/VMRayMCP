/** Hash identifiers: the type is decided by length (32 = md5, 40 = sha1, 64 = sha256); empty-file digests refused. */

export type HashType = 'md5' | 'sha1' | 'sha256';

const BY_LENGTH: Record<number, HashType> = { 32: 'md5', 40: 'sha1', 64: 'sha256' };

/** Digests of zero bytes: they identify nothing and VMRay may answer about an unrelated empty file. */
export const EMPTY_DIGESTS: ReadonlySet<string> = new Set([
  'd41d8cd98f00b204e9800998ecf8427e',
  'da39a3ee5e6b4b0d3255bfef95601890afd80709',
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
]);

export interface ParsedHash { hash: string; type: HashType }

/** A caller's hash → lower-case hex + type, or an error sentence (for invalid_argument). */
export function parseHash(raw: string): ParsedHash | { error: string } {
  const hash = raw.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(hash)) return { error: 'hash must be hex (32 = md5, 40 = sha1, 64 = sha256 characters)' };
  const type = BY_LENGTH[hash.length];
  if (!type) return { error: `hash has ${hash.length} hex characters; expected 32 (md5), 40 (sha1) or 64 (sha256)` };
  if (EMPTY_DIGESTS.has(hash)) return { error: 'that is the digest of an empty file; it identifies nothing' };
  return { hash, type };
}
