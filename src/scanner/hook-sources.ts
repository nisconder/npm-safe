const example = /(?:^|\/)(?:__tests__|tests?|fixtures?|examples?|demos?|docs?|samples?|node_modules)\/|\.(?:test|spec)\./i;

/** Retain references to small source strings already admitted by the TAR
 * scanner. A file can qualify for several checks, but is charged only once.
 * Each parser runs on its declared target after the archive is complete. */
export class HookSources {
  readonly builds = new Map<string, string>();
  readonly credentials = new Map<string, string>();
  readonly probes = new Map<string, string>();
  readonly privileged = new Map<string, string>();
  readonly encoded = new Map<string, string>();
  readonly launchers = new Map<string, string>();
  readonly helpers = new Map<string, string>();

  // Also cap retention when callers opt into a larger text scan.
  private remaining = 8 * 1024 * 1024;
  private entries = 5_000;

  private reserve(text: string) {
    const bytes = Buffer.byteLength(text);
    if (bytes > this.remaining) return false;
    this.remaining -= bytes;
    this.entries--;
    return true;
  }

  observe(path: string, text: string) {
    if (!this.entries || !text || text.length > 16384 || text.length > this.remaining || text.includes('\uFFFD')) return;
    if (path.endsWith('.sh') || path.endsWith('.bash')) {
      if (text.length > 2048 || !text.includes('env') || !text.includes('curl') || !this.reserve(text)) return;
      this.builds.set(path, text);
    } else if (path.endsWith('.py')) {
      if (path.length > 512 || text.length > 8192 || example.test(path) ||
          !text.includes('socket') || !text.includes('dup2') || !text.includes('subprocess') || !this.reserve(text)) return;
      this.helpers.set(path, text);
    } else {
      if (!/\.c?js$/.test(path)) return;
      const credential = path.length <= 512 && text.includes('NODE_TLS_REJECT_UNAUTHORIZED') &&
        text.includes('sync-request') && text.includes('homedir') && text.includes('getBody') && text.includes('writeFileSync');
      const probe = text.includes('process') && text.includes('https') && text.includes('request') &&
        text.includes('stringify') && text.includes('POST');
      const encoded = text.includes('require') && text.includes('http') && (
        text.includes('Buffer') && text.includes('hex') && /hostname|homedir/.test(text) ||
        text.includes('class') && text.includes('exports') && text.includes('get'));
      const launcher = path.length <= 512 && text.includes('child_process') && text.includes('.py') &&
        text.includes('python') && text.includes('__dirname') && !example.test(path);
      const elevated = text.includes('sudo') && text.includes('wget') && text.includes('chmod') &&
        text.includes('execSync') && !example.test(path);
      if (!(credential || probe || encoded || launcher || elevated) || !this.reserve(text)) return;
      if (elevated) this.privileged.set(path, text);
      if (credential) this.credentials.set(path, text);
      if (probe) this.probes.set(path, text);
      if (encoded) this.encoded.set(path, text);
      if (launcher) this.launchers.set(path, text);
    }
  }
}
