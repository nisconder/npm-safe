import { errorMessage } from '../json.js';
import { semver } from '../registry/package-version.js';
import { publicRegistry } from "./install-registry.js";
import { validatePackageName } from "../registry/validator.js";

export type PackageManager = "npm" | "pnpm" | "yarn";
export const NPM_INSTALL_ALIASES = ["in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall"] as const;
export type InstallVerb = "install" | "add" | "i" | "ci" | typeof NPM_INSTALL_ALIASES[number];
export type PackageManagerOptionKind = "value" | "boolean" | "unknown";

export interface RegistryInstallTarget { readonly name: string; readonly version?: string }
export interface UnsupportedInstallTarget { readonly spec: string; readonly reason: string }
export interface ParsedInstallArguments {
  readonly yes: boolean; readonly dryRun: boolean; readonly json: boolean; readonly deep: boolean;
  readonly dir?: string; readonly threshold?: number; readonly tag?: string;
  readonly pm?: PackageManager; readonly verb?: InstallVerb;
  /** Indexes identify exact argument positions, even for a name that is also an option value. */
  readonly passthrough: string[]; readonly packageNames: string[]; readonly packageIndexes: number[];
  readonly unsupportedTargets: UnsupportedInstallTarget[];
}

export class InstallArgumentError extends Error { override name = "InstallArgumentError"; }
function invalid(message: string): never { throw new InstallArgumentError(message); }
const tagPattern = /^[A-Za-z][A-Za-z0-9._-]*$/;
const isManager = (v: string): v is PackageManager => v === "npm" || v === "pnpm" || v === "yarn";
const verbs = new Set<string>(["install", "add", "i", "ci", ...NPM_INSTALL_ALIASES]);

export function parseRegistryTarget(spec: string): RegistryInstallTarget {
  if (!spec || typeof spec !== "string") invalid("An install target must not be empty.");
  if (/\.(?:tgz|tar\.gz)$/i.test(spec)) invalid("Local archives cannot be checked by the registry install gate.");
  const at = spec.lastIndexOf("@"), name = at > 0 ? spec.slice(0, at) : spec;
  if (!validatePackageName(name).valid) invalid("Only npm registry package names, versions, ranges, and dist-tags can be checked; " +
    "local paths, URLs, git sources, and aliases are unsupported.");
  if (at <= 0) return { name };
  const version = spec.slice(at + 1);
  if (!version || (!tagPattern.test(version) && semver.validRange(version) === null)) {
    invalid("Invalid registry version, range, or dist-tag. Non-registry sources cannot be checked.");
  }
  return { name, version };
}

// A foreign value-taking option can otherwise hide a real target from npm.
const flags = (list: string) => new Set(list.trim().split(/\s+/));
const common = flags(`--registry --tag --access --otp --proxy --https-proxy --cafile --cert --key`);
const npmPnpm = flags(`--workspace -w --location --prefix --cache --userconfig --globalconfig --loglevel --logs-dir
  --logs-max --save-prefix --auth-type --scope --script-shell --noproxy --fetch-retries
  --fetch-retry-factor --fetch-retry-mintimeout --fetch-retry-maxtimeout --fetch-timeout
  --lockfile-version --include --omit --only --os --cpu --libc --install-strategy`);
const pnpmOnly = flags(`--filter --filter-prod -F --dir -C --modules-dir --store-dir --virtual-store-dir --lockfile-dir
  --config --config-file --reporter --log-level --save-workspace-protocol --save-catalog-name
  --shell --child-concurrency --workspace-concurrency --package-import-method --node-linker
  --resolution-mode --link-workspace-packages --ignored-optional-dependencies --use-node-version`);
const pnpmYarn = flags(`--cwd --cache-folder --global-folder --modules-folder --network-concurrency --network-timeout
  --mode`);
const booleans = flags(`--save --save-prod -P --save-dev -D --dev --prod --save-optional -O --optional --save-peer --peer
  --save-exact -E --save-bundle -B --no-save --global -g --location-global --ignore-scripts
  --foreground-scripts --ignore-engines --ignore-platform --force -f --legacy-peer-deps
  --strict-peer-deps --prefer-dedupe --package-lock --package-lock-only --shrinkwrap --lockfile-only
  --frozen-lockfile --pure-lockfile --no-lockfile --immutable --immutable-cache --check-cache
  --offline --prefer-offline --prefer-online --audit --fund --progress --silent -s --quiet -q
  --verbose --color --unicode --timing --workspaces --include-workspace-root
  --ignore-workspace-root-check -W --recursive -r --production --strict-ssl --bin-links
  --ignore-optional --check-files --flat --exact --tilde -T --interactive -i --help -h --version -v
  --ignore-dep-scripts --ignore-pnpmfile --fix-lockfile --no-frozen-lockfile --no-optional
  --no-audit --no-fund --no-progress --engine-strict --install-links --prefer-unplugged --cached
  --refresh-lockfile --update-checksums --skip-integrity-check --non-interactive --focus
  --workspace-root --json --dry-run --yes -y --lockfile`);
const outsideGate = flags(`--prefix --cwd --dir -C --userconfig --globalconfig --config --config-file --modules-folder
  --modules-dir --lockfile-dir --use-node-version`);
const isValue = (s: string) => common.has(s) || npmPnpm.has(s) || pnpmOnly.has(s) || pnpmYarn.has(s) || /^--@[^:]+:registry$/.test(s);
const positive = (name: string) => name.replace(/^--no-/, "--");
const isBool = (name: string) => booleans.has(name) || booleans.has(positive(name)) || /^-[DPOEfgsqrWBThv]+$/.test(name);

export function packageManagerOptionKind(option: string, pm: PackageManager): PackageManagerOptionKind {
  const eq = option.indexOf("="), name = eq > 0 ? option.slice(0, eq) : option;
  if (name === "-w" || name === "--workspace") return pm === "npm" ? "value" : pm === "pnpm" ? "boolean" : "unknown";
  if (name === "--save-catalog") return pm === "pnpm" ? "boolean" : "unknown";
  if (pm === "npm" && (pnpmOnly.has(name) || pnpmYarn.has(name))) return "unknown";
  if (pm === "yarn" && (pnpmOnly.has(name) || npmPnpm.has(name))) return "unknown";
  return isValue(name) ? "value" : isBool(name) ? "boolean" : "unknown";
}
export function packageManagerOptionTakesValue(option: string, pm: PackageManager): boolean {
  return packageManagerOptionKind(option, pm) === "value";
}
export const isBooleanValue = (option: string, value: string, pm: PackageManager) =>
  value === "true" || value === "false" || (pm === "npm" && positive(option) === "--color" && value === "always");

export function parseInstallArguments(args: readonly string[], defaultPm: PackageManager = "npm"): ParsedInstallArguments {
  const passthrough: string[] = [], packageNames: string[] = [], packageIndexes: number[] = [];
  const unsupportedTargets: UnsupportedInstallTarget[] = [];
  let yes = false, dryRun = false, json = false, deep = false, separators = 0;
  let dir: string | undefined, threshold: number | undefined, tag: string | undefined;
  let pm: PackageManager | undefined, verb: InstallVerb | undefined;
  // Learn npm -w <workspace> vs pnpm -w before parsing a pre-command option.
  let manager = defaultPm;
  for (let i = 0; i < args.length && args[i] !== "--"; i++) {
    const candidate = args[i] === "--pm" ? args[i + 1] : args[i].startsWith("--pm=") ? args[i].slice(5) : "";
    if (isManager(candidate)) manager = candidate;
  }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const unsupported = (reason: string) => unsupportedTargets.push({ spec: arg, reason });
    if (arg === "--" && separators < 2) {
      if (++separators === 2) passthrough.push(arg);
      continue;
    }
    if (separators === 2 || !arg.startsWith("-")) {
      passthrough.push(arg);
      try {
        parseRegistryTarget(arg);
        packageNames.push(arg);
        packageIndexes.push(passthrough.length - 1);
      } catch (error) { unsupported(errorMessage(error)); }
      continue;
    }
    const eq = arg.indexOf("=");
    const short = eq < 0 && (/^-[FC].+/.test(arg) || (manager === "npm" && /^-w.+/.test(arg)));
    const option = short ? arg.slice(0, 2) : eq < 0 ? arg : arg.slice(0, eq);
    const inline = short ? arg.slice(2) : eq < 0 ? undefined : arg.slice(eq + 1);
    const take = () => {
      const value = inline ?? args[++i];
      if (!value || (inline === undefined && value.startsWith("-"))) invalid(`${option} requires a value.`);
      return value;
    };
    if (!separators) {
      const flag = () => inline === undefined || invalid(`${option} does not accept a value.`);
      switch (option) {
        case "--yes": case "-y": yes = flag(); continue;
        case "--dry-run": dryRun = flag(); continue;
        case "--json": json = flag(); continue;
        case "--deep": deep = flag(); continue;
        case "--dir":
          dir = take();
          if (!dir.trim()) invalid("--dir requires a non-empty directory.");
          continue;
        case "--threshold": {
          const raw = take();
          if (!/^\d+$/.test(raw) || +raw > 100) invalid("--threshold must be an integer between 0 and 100.");
          threshold = Number(raw);
          continue;
        }
        case "--pm": {
          const raw = take();
          if (!isManager(raw)) invalid("--pm must be npm, pnpm, or yarn.");
          pm = raw;
          continue;
        }
        case "--verb": {
          const raw = take();
          if (!verbs.has(raw)) invalid("--verb must be install, add, i, ci, or an npm install alias.");
          verb = raw as InstallVerb;
          continue;
        }
      }
    }
    passthrough.push(arg);
    if (manager === "pnpm" && (option === "-w" || option === "--workspace")) {
      if (option === "--workspace") unsupported("Workspace-local package sources cannot be checked by the registry install gate.");
    } else if (isValue(option)) {
      const value = take();
      if (inline === undefined) passthrough.push(value);
      if (manager === "npm" && (pnpmOnly.has(option) || pnpmYarn.has(option))) {
        unsupported(`${option} is not a supported npm install option.`);
      }
      if (option === "--tag") {
        if (!tagPattern.test(value) || semver.validRange(value) !== null) invalid("--tag requires a registry dist-tag.");
        tag = value;
      } else if ((option === "--registry" || option.endsWith(":registry")) && !publicRegistry(value)) {
        unsupported("The install gate only scans packages from https://registry.npmjs.org/.");
      } else if (outsideGate.has(option)) {
        unsupported(`${option} changes installation configuration outside the gate; use the gate's --dir option where applicable.`);
      }
    } else if (option !== "--save-catalog") {
      if (!isBool(option)) unsupported("Unrecognized package-manager option; the gate cannot safely determine its effect or arguments.");
      else if (inline !== undefined && !isBooleanValue(option, inline, manager)) invalid(`${option} accepts only true or false.`);
      // npm consumes a following literal boolean even before a positional install target.
      if (manager === "npm" && inline === undefined && packageManagerOptionKind(option, manager) === "boolean"
          && isBooleanValue(option, args[i + 1], manager)) passthrough.push(args[++i]);
    }
  }
  return { yes, dryRun, json, deep, dir, threshold, pm, verb, tag, passthrough, packageNames, packageIndexes, unsupportedTargets };
}
