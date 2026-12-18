import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function publicRegistry(value: string): boolean {
  try {
    const url = new URL(value);
    return url.origin === "https://registry.npmjs.org" && url.protocol === "https:" && url.pathname === "/" &&
      !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
}
function unsafe(source: string, key: string): never {
  throw new Error(`Cannot verify install registry "${key}" in ${source}; the gate only scans https://registry.npmjs.org/.`);
}

// Decode a single scalar. Never guess which registry a malformed value points to.
function scalar(raw: string, source: string, key: string): string {
  const text = raw.trim();
  let value = text.replace(/\s+[#;].*$/, "").trim();
  if (text.startsWith('"')) {
    const match = /^("(?:[^"\\]|\\.)*")\s*(?:[#;].*)?$/.exec(text);
    if (!match) unsafe(source, key);
    try { value = JSON.parse(match[1]); } catch { unsafe(source, key); }
  } else if (text.startsWith("'")) {
    const match = /^'((?:[^']|'')*)'\s*(?:[#;].*)?$/.exec(text);
    if (!match) unsafe(source, key);
    value = match[1].replace(/''/g, "'");
  }
  return value.replace(/\$\{([^}]+)\}/g, (_, name) => process.env[name] ?? unsafe(source, key));
}
function checkRegistry(raw: string, source: string, key: string) {
  if (!publicRegistry(scalar(raw, source, key))) unsafe(source, key);
}
function configPath(raw: string, source: string, key: string) {
  // Environment paths are already shell-decoded. A '#' or ';' may be part of the actual filename.
  const env = source === "environment", value = env ? raw : scalar(raw, source, key);
  if (!value || /[\r\n]/.test(value) || (env && value.includes("${"))) unsafe(source, key);
  return /^~(?:[\\/]|$)/.test(value) ? path.resolve(path.join(os.homedir(), value.slice(2))) : path.resolve(value);
}
function configLines(filename: string) {
  try { return fs.readFileSync(filename, "utf8").replace(/^\uFEFF/, "").split(/\r?\n/); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw new Error(`Cannot read registry configuration ${filename}.`);
  }
}
function workspace(dir: string) {
  if ([".yaml", ".yml"].some(ext => fs.existsSync(path.join(dir, "pnpm-workspace" + ext)))) return true;
  try {
    const ws = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")).workspaces;
    return Array.isArray(ws) ? ws.length > 0 : Array.isArray(ws?.packages);
  } catch { return false; }
}

/** Validate shadowed values too. npm stops at the workspace, whereas Yarn reads parent configurations. */
export function assertPublicInstallRegistry(directory: string): void {
  const home = path.resolve(os.homedir()), npm = new Set([path.join(home, ".npmrc")]);
  let user: string | undefined, global: string | undefined, prefix: string | undefined, yarnFile = ".yarnrc.yml";
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase(), fromEnv = () => configPath(value, "environment", key);
    if (/^(?:npm_config_(?:.*[:_])?registry|yarn_(?:npm_registry_server|registry))$/.test(lower)) {
      checkRegistry(value, "environment", key);
    } else if (/^yarn_npm_scopes(?:$|__)/.test(lower)) unsafe("environment", key);
    else if (lower === "npm_config_userconfig") user = fromEnv();
    else if (lower === "npm_config_globalconfig") global = fromEnv();
    else if (lower === "npm_config_prefix") prefix = fromEnv();
    else if (lower === "yarn_rc_filename") {
      if (!value || path.basename(value) !== value || /[\\/\r\n]/.test(value)) unsafe("environment", key);
      yarnFile = value;
    }
  }
  const defaultPrefix = process.platform === "win32" && process.env.APPDATA
    ? path.join(process.env.APPDATA, "npm") : path.dirname(path.dirname(process.execPath));
  if (user) npm.add(user);
  npm.add(global ?? path.join(prefix ?? defaultPrefix, "etc", "npmrc"));
  const parents: string[] = [];
  for (let dir = path.resolve(directory); ; dir = path.dirname(dir)) {
    parents.push(dir);
    if (dir === path.dirname(dir) || (process.platform === "win32" ? dir.toLowerCase() === home.toLowerCase() : dir === home)) break;
  }
  const first = Math.max(0, parents.findIndex(dir => ["package.json", "node_modules"].some(f => fs.existsSync(path.join(dir, f)))));
  const last = Math.max(first, parents.findIndex((dir, index) => index >= first && workspace(dir)));
  for (const dir of parents.slice(0, last + 1)) npm.add(path.join(dir, ".npmrc"));

  // Configured paths can refer to other npmrc files. Set iteration visits new paths exactly once.
  for (const file of npm) for (const line of configLines(file)) {
    const text = line.trim();
    if (!text || /^[#;]/.test(text)) continue;
    const match = /^([^=]+)=(.*)$/.exec(text), raw = (match?.[1] ?? text).trim();
    const key = /^["']/.test(raw) ? scalar(raw, file, "configuration key") : raw;
    if (key.includes("\\")) unsafe(file, "escaped configuration key");
    if (/^(?:registry|@[^\s:]+:registry)(?:\[\])?$/i.test(key)) {
      if (!match || key.endsWith("[]")) unsafe(file, key);
      checkRegistry(match[2], file, key);
    } else if (match && /^(?:globalconfig|userconfig)$/i.test(key)) npm.add(configPath(match[2], file, key));
    else if (match && !global && key.toLowerCase() === "prefix") npm.add(path.join(configPath(match[2], file, key), "etc", "npmrc"));
  }
  const directories = new Set([home, ...parents]);
  for (const dir of directories) for (const name of new Set([yarnFile, ".yarnrc.yml"])) {
    const file = path.join(dir, name);
    for (const line of configLines(file)) {
      if (/^\s*#/.test(line)) continue;
      const plain = line.replace(/"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'/g, "").replace(/\s+#.*$/, "");
      if (/(?:^|\s)[&*][\w-]+|<<\s*:/.test(plain)) unsafe(file, "YAML aliases");
      if (/^\s*[?:](?:\s|$)|(?:^|\s)![^\s]|^\s*%/.test(plain)) unsafe(file, "YAML mapping syntax");
      const keys = /(?:^|[,{]\s*)\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z_][\w-]*)\s*:\s*/g;
      for (const match of line.matchAll(keys)) {
        const key = scalar(match[1], file, "configuration key");
        if (key.toLowerCase() === "npmregistryserver") checkRegistry(line.slice(match.index + match[0].length), file, key);
      }
    }
  }
  for (const dir of directories) {
    const file = path.join(dir, ".yarnrc");
    for (const line of configLines(file)) {
      if (/^\s*#/.test(line)) continue;
      const match = /^\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s]+)\s+(.*)$/.exec(line);
      if (!match) continue;
      const key = scalar(match[1], file, "configuration key");
      if (/^(?:registry|@[^\s:]+:registry)$/i.test(key)) checkRegistry(match[2], file, key);
    }
  }
}
