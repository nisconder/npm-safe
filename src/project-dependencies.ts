import fs from 'node:fs';
import path from 'node:path';
import { semver } from './registry/package-version.js';
import { validatePackageName } from './registry/validator.js';
import { asRecord as object, isRecord, type JsonObject as Entry } from './json.js';
import { propertyLines, type PropertyLine } from './project-locations.js';

/** `version` is a requested selector for manifests and an exact version for locks. */
export interface ProjectDependency { readonly name: string; readonly version?: string; readonly line?: number }

function section(e: Entry, field: string, file = 'package-lock.json'): Entry {
  const map = e[field];
  if (map === undefined) return {};
  if (!isRecord(map)) throw new Error(`Invalid ${file} ${field}: expected a dependency map.`);
  return map;
}
const names = (entry: Entry, ...keys: string[]) => new Set(keys.flatMap(k => Object.keys(section(entry, k))));

// Dependency keys come from the project as well. Only display validated package names in CI errors.
function lockedName(name: string): boolean {
  // Older lockfiles can contain mixed-case names. Preserve their spelling in the identity.
  return validatePackageName(name.replace(/[A-Z]/g, letter => letter.toLowerCase())).valid;
}

function checkLockedName(name: string): void {
  if (!lockedName(name)) throw new Error('Cannot scan locked dependency: invalid package name.');
}

const registry = 'https://registry.npmjs.org/';

function checkArchive(installName: string, name: string, version: string, resolved: unknown): void {
  // npm can omit the resolved field. An explicit source must describe the identity we will scan.
  if (resolved === undefined) return;
  if (typeof resolved !== 'string' || !resolved.startsWith(registry)) {
    throw new Error(`Cannot scan locked dependency ${installName}: non-npm registry archive (redacted).`);
  }
  const leaf = name.slice(name.lastIndexOf('/') + 1);
  // Use the original path, before URL normalization, and never surface a decoder error or the URL.
  try {
    if (decodeURIComponent(resolved.slice(registry.length)) === `${name}/-/${leaf}-${version}.tgz`) return;
  } catch { /* Invalid percent encoding is not a registry identity. */ }
  throw new Error(`Cannot scan locked dependency ${installName}: registry archive does not match the locked identity.`);
}

function readJson(dir: string, name: string, locations = false) {
  try {
    const text = fs.readFileSync(path.join(dir, name), 'utf8');
    const parsed: unknown = JSON.parse(text);
    if (!isRecord(parsed)) throw new Error('Expected an object');
    return { parsed, locate: locations ? propertyLines(text, parsed) : undefined };
  } catch { throw new Error(`Cannot read ${name} in ${dir}.`); }
}

function manifestDependencies(manifest: Entry, prod: boolean, locate?: PropertyLine): ProjectDependency[] {
  const declarations = new Map<string, { spec: unknown; line?: number }>();
  for (const field of ['peerDependencies', ...(!prod ? ['devDependencies'] : []), 'dependencies', 'optionalDependencies']) {
    const group = section(manifest, field, 'package.json');
    for (const [name, spec] of Object.entries(group)) {
      if (!validatePackageName(name).valid) throw new Error('Cannot scan dependency: invalid package name.');
      if (declarations.has(name) && declarations.get(name)!.spec !== spec) {
        throw new Error(`Conflicting manifest selectors for dependency ${name}; use --lockfile to scan the resolved identity.`);
      }
      declarations.set(name, { spec, line: locate?.(group, name) });
    }
  }
  return Array.from(declarations, ([installName, { spec, line }]) => {
    if (typeof spec !== 'string') {
      throw new Error(`Cannot scan dependency ${installName}: invalid package name or version selector.`);
    }
    let name = installName, version = spec.trim();
    if (version.startsWith('npm:')) {
      const target = version.slice(4), sep = target.lastIndexOf('@');
      name = sep > 0 ? target.slice(0, sep) : target;
      version = sep > 0 ? target.slice(sep + 1) : 'latest';
    }
    if (!validatePackageName(name).valid || !version || /\.(?:tgz|tar\.gz)$/i.test(version) ||
      (semver.validRange(version) === null && !/^[A-Za-z][A-Za-z0-9._-]*$/.test(version))) {
      throw new Error(`Cannot scan dependency ${installName}: unsupported source or invalid registry version selector.`);
    }
    return { name, version: semver.valid(version) ? version.replace(/^v/, '') : version, ...(line && { line }) };
  });
}

/** Read requested manifest identities or exact locked identities. Unsupported sources fail closed. */
export function readProjectDependencies(dir: string, { prod = false, lockfile = false, locations = false } = {}): ProjectDependency[] {
  const { parsed: lock, locate } = readJson(dir, lockfile ? 'package-lock.json' : 'package.json', locations);
  if (!lockfile) return manifestDependencies(lock, prod, locate);
  const legacy = lock.lockfileVersion === 1;
  if (!legacy && lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3)
    throw new Error('Unsupported package-lock.json format: expected lockfileVersion 1, 2 or 3.');
  const tree = legacy ? section(lock, 'dependencies') : lock.packages;
  if (!isRecord(tree)) throw new Error('Invalid package-lock.json dependency map.');
  const manifest = fs.existsSync(path.join(dir, 'package.json')) ? readJson(dir, 'package.json').parsed : undefined;
  const root = manifest ?? (legacy ? {} : object(tree['']));
  if (!prod) {
    const optional = section(root, 'optionalDependencies');
    for (const name of names(root, 'dependencies', 'devDependencies')) {
      checkLockedName(name);
      if (!Object.hasOwn(optional, name) && !Object.hasOwn(tree, legacy ? name : `node_modules/${name}`))
        throw new Error(`Missing locked dependency ${name} required by root.`);
    }
  }
  const result = new Map<string, ProjectDependency>();
  const add = (installName: string, entry: Entry, line?: number): void => {
    checkLockedName(installName);
    const name = entry.name === undefined ? installName : entry.name;
    const version = typeof entry.version === 'string' ? entry.version : '';
    if (typeof name !== 'string' || !lockedName(name) || entry.link || !semver.valid(version)) {
      throw new Error(`Cannot scan locked dependency ${installName}: unsupported source or invalid locked identity.`);
    }
    checkArchive(installName, name, version, entry.resolved);
    const id = `${name}@${version}`;
    if (!result.has(id)) result.set(id, { name, version, ...(line && { line }) });
  };
  if (!prod && !legacy) {
    for (const [key, raw] of Object.entries(tree)) {
      if (/(^|\/)node_modules\//.test(key)) add(key.slice(key.lastIndexOf('node_modules/') + 13), object(raw), locate?.(tree, key));
    }
    return [...result.values()];
  }

  // Installation ancestry follows the resolved location, never the caller of a hoisted package.
  type Scope = { key: string; entry: Entry; modules: Entry; parent?: Scope };
  const top: Scope = { key: '', entry: root, modules: tree }, visited = new Set<Entry>();
  function* children(from: Scope): Generator<Scope> {
    const { entry } = from;
    const edges = legacy && (!prod || from === top && !manifest) ? Object.keys(from.modules)
      : legacy && from !== top ? Object.keys(section(entry, 'requires'))
      : names(entry, 'dependencies', 'optionalDependencies', 'peerDependencies');
    for (const name of edges) {
      checkLockedName(name);
      let parent: Scope | undefined = from;
      while (parent) {
        const key: string = legacy ? name : (parent.key ? parent.key + '/' : '') + 'node_modules/' + name;
        if (Object.hasOwn(parent.modules, key)) {
          const child = object(parent.modules[key]);
          if (!visited.has(child)) {
            visited.add(child);
            add(name, child, locate?.(parent.modules, key));
            yield { entry: child, parent, key, modules: legacy ? section(child, 'dependencies') : top.modules };
          }
          break;
        }
        parent = parent.parent;
      }
      if (parent || Object.hasOwn(object(entry.optionalDependencies), name)) continue;
      if (legacy) throw new Error(`Missing locked dependency ${name}.`);
      if (!Object.hasOwn(object(entry.peerDependencies), name))
        throw new Error(`Missing locked production dependency ${name} required by ${from.key || 'root'}.`);
    }
  }
  const stack = [children(top)];
  while (stack.length) {
    const next = stack.at(-1)!.next();
    if (next.done) stack.pop();
    else stack.push(children(next.value));
  }
  return [...result.values()];
}
