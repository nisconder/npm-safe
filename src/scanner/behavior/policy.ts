import { rule, violation, Kind, Level, type ScanFinding } from '../content-rule.js';
import type { ShellFlow } from './shell-flow.js';
import { outbound } from './outbound.js';
import type { Location, StartupActivity, StartupFlow, StartupOperation, StartupPhase, StartupReview } from './types.js';

const suspect = Kind.SuspiciousDep;
const data = rule('startup-data-flow', 'Startup outbound data flow', Level.High, suspect,
  'A startup path sends credentials, the environment or linked host identifiers to an external destination.');
const code = rule('startup-code-flow', 'Startup execution of network input', Level.Critical, suspect,
  'Network input flows into a code or command interpreter reached from a package entry point.');
const script = rule('startup-remote-script', 'Network response used as a startup script', Level.High, suspect,
  'An entry point writes network data to a local file and supplies that file to a script runtime.');
const config = rule('startup-decoded-config', 'Decoded configuration executed during installation', Level.High, suspect,
  'An install entry decodes text from a bundled JSON field and passes it to a command or code interpreter.');
const file = rule('startup-file-transfer', 'File contents sent during installation', Level.High, suspect,
  'An install hook submits credential text or includes host file text with a machine or account identifier in an external HTTP request.');
const embedded = rule('startup-embedded-code', 'Embedded code activated at startup', Level.High, suspect,
  'An entry point imports a decoded JavaScript module or an installer launches a decoded Windows image.');
const cookie = rule('startup-browser-cookie', 'Browser module submits cookie data', Level.High, Kind.SensitiveExposure,
  'A module passes the complete script-readable cookie string to a fixed HTTP endpoint in a browser context.');
export const STARTUP_FLOW_RULES = [data, code, script, config, file, embedded, cookie] as const;
type Disposition = 'ignore' | 'alert' | 'single-identifier' | 'unresolved-destination';

function message(flow: StartupFlow) {
  if (flow.responseStatus) return flow.sink.kind === 'script-file'
    ? 'On HTTP 200, an entry point writes response data to a file and supplies that file to a script runtime.'
    : 'On HTTP 200, a startup path passes the response to a code or command interpreter.';
  if (flow.chunks) return 'A startup loop sends successive parts of sensitive data or linked host identifiers to an external destination.';
  if (flow.dns?.queries === 2) return 'A startup path submits two distinct host identifiers to the same DNS suffix in one traversal.';
  if (flow.dns) return 'A startup path uses linked host identifiers in a DNS query under a fixed external suffix.';
  if (flow.guard) return 'A startup path passes external response text to an interpreter when the text is nonempty.';
  if (flow.shell) return 'A startup shell command sends sensitive data or linked host identifiers to an external destination.';
  if (flow.sink.kind === 'script-file') return script.description;
  if (flow.destination === 'runtime') return 'A startup path passes network input into a code or command interpreter.';
  return 'A startup path sends sensitive data or linked host identifiers to an external destination.';
}

function finding(f: StartupFlow) {
  if (f.browserCookie) return violation(cookie, cookie.description,
    'Check which sites load this module and whether the receiving service should have access to all script-readable cookies.');
  if (f.embedded) return violation(embedded, f.embedded.format === 'pe'
    ? 'An installer writes a decoded Windows image and passes the resulting file to a process launcher.'
    : 'An entry point imports a decoded JavaScript module from a data URL.',
    'Verify the origin and purpose of the embedded code before allowing this entry point to run.');
  if (f.fileBody) return violation(file, f.inputs[0].kind === 'credential'
    ? 'An installer sends text from a credentials file to an external service after a nonempty check.'
    : 'An installer sends text from an absolute file path with a host or account identifier in one external request body.',
    'Verify the recipient and why the installer needs to send this file content.');
  if (f.decode) return violation(config, config.description,
    'Review the bundled configuration and confirm why installation needs to interpret its decoded contents.');
  const runtime = f.destination === 'runtime';
  return violation(f.sink.kind === 'script-file' ? script : runtime ? code : data, message(f), runtime
    ? 'Block installation and verify the origin and authentication of the executable input.'
    : 'Verify the recipient and the need to transmit this data at startup.');
}

// Require one specific sink. Unrelated activities in the same package cannot form a flow.
export function decideStartupFlow(flow: StartupFlow): Disposition {
  const { browserCookie: c, embedded: image, write, shell, guard, decode, fileBody, dns, phase, inputs } = flow;
  const { kind } = flow.sink, kinds = new Set(inputs.map(input => input.kind));
  const has = (key: typeof inputs[number]['kind']) => kinds.has(key);
  const install = ['preinstall', 'install', 'postinstall'].includes(phase);
  const external = flow.destination === 'external', runtime = flow.destination === 'runtime';
  if (flow.responseStatus && (!runtime || flow.responseStatus.code !== 200 || !has('remote-response') ||
      guard || shell || decode || image || fileBody || c || dns || flow.chunks ||
      (kind !== 'command' && kind !== 'dynamic-code' && kind !== 'script-file'))) return 'ignore';
  if (flow.chunks && (!external || kind !== 'http' || c || image || write || shell || guard || decode || fileBody || dns))
    return 'ignore';
  if (c || has('browser-cookie')) return c?.client === 'fetch' && (c.field === 'query' || c.field === 'body') &&
    (c.encoding === 'plain' || c.encoding === 'uri-component') && has('browser-cookie') && inputs.length === 1 &&
    phase === 'module' && external && kind === 'http' && !write && !image && !shell && !guard && !decode &&
    !fileBody && !dns ? 'alert' : 'ignore';
  if (image || has('encoded-literal')) {
    if (!image || !runtime || inputs.length !== 1 || !has('encoded-literal') || decode?.encoding !== 'base64' ||
        phase === 'bin' || guard || fileBody || dns || shell) return 'ignore';
    if (image.format === 'javascript') return image.via === 'data-import' && kind === 'dynamic-code' && !write ? 'alert' : 'ignore';
    return image.format === 'pe' && image.via === 'process' && write && kind === 'command' && install ? 'alert' : 'ignore';
  }
  if (fileBody || has('host-file') || guard?.kind === 'nonempty-file') {
    if (!fileBody || !external || kind !== 'http' || !install || guard && guard.kind !== 'nonempty-file') return 'ignore';
    if (has('credential')) return guard ? 'alert' : 'ignore';
    return has('host-file') && fileBody.json && (has('hostname') || has('account')) ? 'alert' : 'ignore';
  }
  if (runtime) {
    if (has('encoded-config')) return decode && install && (kind === 'command' || kind === 'dynamic-code') ? 'alert' : 'ignore';
    if (kind === 'script-file') return write && has('remote-response') ? 'alert' : 'ignore';
    return has('remote-response') || has('request-input') ? 'alert' : 'ignore';
  }
  const risk = outbound(inputs);
  if (risk === 'sensitive') return external ? 'alert' : 'unresolved-destination';
  return risk === 'single' && external ? 'single-identifier' : 'ignore';
}

export class StartupEvidence {
  constructor(private readonly modes?: ReadonlyMap<string, 'import' | 'require'>) {}
  readonly activities = new Map<string, StartupActivity>();
  readonly findings = new Map<string, ScanFinding>();
  private readonly completed: StartupReview[] = [];
  private readonly partial = new Map<symbol, StartupReview>();
  get reviews(): StartupReview[] {
    const result = this.completed.slice();
    for (const item of this.partial.values()) {
      if (result.length >= 8) break;
      if (!result.some(r => r.phase === item.phase && r.reason === item.reason)) result.push(item);
    }
    return result;
  }
  readonly deferred = new Set<string>();

  observe(phase: StartupPhase, ...operations: StartupOperation[]): void {
    for (const operation of operations) this.activities.set(phase + '/' + operation, { phase, operation });
  }
  recordShell(phase: StartupPhase, startupPath: readonly string[], loc: Location, { kinds, shell }: ShellFlow): void {
    this.observe(phase, 'process-launch', 'external-request');
    if (kinds.includes('hostname') || kinds.includes('account')) this.observe(phase, 'host-identity');
    this.record({ phase, startupPath, inputs: kinds.map(kind => ({ ...loc, kind })), shell,
      sink: { ...loc, kind: shell.client === 'nslookup' ? 'dns' : 'http' }, destination: 'external' });
  }
  review(item: StartupReview, request?: symbol): void {
    if (request && (item.truncated || item.reason === 'single-identifier') &&
        (this.partial.has(request) || this.partial.size < 32)) {
      if (!this.partial.has(request) || item.truncated) this.partial.set(request,item);
      return;
    }
    // Report optional path limits separately from unresolved transfers.
    if ((item.phase === 'module' || item.phase === 'bin') && !item.flow && !item.truncated)
      this.deferred.add(item.location.filePath);
    else {
      const i = this.completed.findIndex(r => r.phase === item.phase && r.reason === item.reason);
      if (i < 0 && this.completed.length < 8) this.completed.push(item);
      else if (item.fallback && this.completed[i]?.location.filePath === item.location.filePath &&
               this.completed[i].location.line === item.location.line) this.completed[i] = item;
    }
  }
  record(flow: StartupFlow, request?: symbol, fallback?: StartupReview['fallback']): void {
    const decision = decideStartupFlow(flow);
    if (decision === 'ignore') return;
    const { phase, sink, startupPath } = flow;
    const moduleLoad = phase === 'module' ? this.modes?.get(startupPath[0]) : undefined;
    if (moduleLoad) flow = { ...flow, moduleLoad };
    if (fallback) {
      if (decision === 'alert' && sink.kind === 'http' && flow.destination === 'external')
        this.review({phase,reason:'unresolved-destination',location:sink,fallback,flow:{...flow,destination:'unresolved'}});
      return;
    }
    // A later write can complete the same request without also creating
    // a single-identifier review. Unrelated requests keep their reviews.
    if (decision !== 'alert') return this.review({ phase, reason: decision, location: sink, flow },request);
    if (request) this.partial.delete(request);
    const hit = finding(flow);
    if (!this.findings.has(hit.ruleId)) this.findings.set(hit.ruleId, { ...hit,
      filePath: sink.filePath, lineNumber: sink.line, startupPath, startupFlow: flow });
  }
}
