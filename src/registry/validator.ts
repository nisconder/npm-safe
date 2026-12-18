import type { ValidationResult } from './types.js';

const MAX_PACKAGE_NAME_LENGTH = 214;
const SEGMENT_RE = /^[a-z0-9][a-z0-9._-]*$/;
const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
const KNOWN_DOMAINS = new Set(['npmjs.com', 'registry.npmjs.org', 'github.com', 'bitbucket.org', 'gitlab.com']);

const fail = (reason: string): ValidationResult => ({ valid: false, reason });

/** Validate an npm package name (unscoped or `@scope/name`). */
export function validatePackageName(name: string): ValidationResult {
  if (typeof name !== 'string' || !name) return fail('Package name must be a non-empty string.');
  if (name.length > MAX_PACKAGE_NAME_LENGTH) return fail(`Package name must not exceed ${MAX_PACKAGE_NAME_LENGTH} characters.`);
  if (name !== name.toLowerCase()) return fail('Package name must be lowercase.');
  if (/\s/.test(name)) return fail('Package name must not contain spaces or other whitespace.');

  const check = (segment: string, label: string) => SEGMENT_RE.test(segment) ? { valid: true }
    : label === 'name' ? fail(`Package name "${segment}" contains invalid characters.`)
    : fail(`Package ${label} "${segment}" contains invalid characters or a leading dot/underscore.`);
  if (!name.startsWith('@')) return /^[._]/.test(name)
    ? fail('Package name must not begin with a dot or underscore.') : check(name, 'name');
  const slash = name.indexOf('/');
  if (slash < 0) return fail('Scoped package name must contain a "/" separator.');
  const scope = name.slice(1, slash), leaf = name.slice(slash + 1);
  if (!scope) return fail('Package scope must not be empty.');
  if (!leaf) return fail('Package name segment must not be empty.');
  if (scope.startsWith('@')) return fail('Package scope must not be nested.');
  const result = check(scope, 'scope');
  return result.valid ? check(leaf, 'name segment') : result;
}
export const validateVersion = (version: string): boolean => typeof version === 'string' && SEMVER_RE.test(version);
export interface DomainValidationResult { readonly valid: boolean; readonly domain: string; }

/** Validate a URL string and extract its lowercased hostname. */
export function validateDomain(url: string): DomainValidationResult {
  if (typeof url === 'string' && url) try {
    const { hostname } = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : 'https://' + url);
    if (hostname) return { valid: true, domain: hostname.toLowerCase() };
  } catch { /* invalid URL */ }
  return { valid: false, domain: '' };
}
export const isKnownRegistryDomain = (domain: string) => typeof domain === 'string' && KNOWN_DOMAINS.has(domain.toLowerCase());
