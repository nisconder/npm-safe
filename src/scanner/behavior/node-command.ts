import { posix } from 'node:path';
import { shellTokens } from '../readme-shell-signals.js';

type Preload = { readonly mode: 'require' | 'import'; readonly file: string };
export interface NodeCommand {
  readonly file: string; readonly preloads: readonly Preload[]; readonly args?: readonly string[];
}

const path = (token: string) => token.length <= 512 && /^(?:\.\/)?[\w.@][\w.@ /-]*\.[cm]?js$/.test(token) &&
  !token.replace(/^\.\//,'').split('/').some(x => !x || x === '.' || x === '..' || x.toLowerCase() === 'node_modules' ||
    /^[ .]+$|[. ]$/.test(x));

/** Only the leading foreground invocation is unconditionally reached.
 * Accept literal switches and package-relative files. No shell expansion,
 * NODE_OPTIONS, custom loaders, command substitutions or host resolution. */
export function nodeCommand(text: string, root: string): NodeCommand | undefined {
  if (text.length > 4096 || /[\r\n]/.test(text)) return;
  const cmd = text.trim(), words = shellTokens(cmd);
  if (words[0]?.value !== 'node' || words[0].quoted || words.at(-1)?.end !== cmd.length) return;
  const end = words.findIndex(x=>x.operator);
  if (end >= 0 && !['||','&&',';'].includes(words[end].value)) return;
  const argv = words.slice(1,end === -1 ? undefined : end);
  if (argv.some((v,i)=>!/^[ \t]+$/.test(cmd.slice(words[i].end,v.start)))) return;
  const require: Preload[] = [], imports: Preload[] = [];
  let i = 0;
  while (i < argv.length) {
    const opt = argv[i].value;
    if (!opt.startsWith('-')) break;
    i++;
    if (opt === '--') break;
    if (/^--(?:no-warnings|no-deprecation|trace-warnings|trace-deprecation|enable-source-maps)$/.test(opt)) continue;
    const option = /^(--require|-r|--import)(?:=(.+))?$/.exec(opt);
    if (!option || option[1] === '-r' && option[2] || require.length + imports.length >= 6) return;
    const specifier = option[2] ?? argv[i++]?.value;
    if (!specifier?.startsWith('./') || !path(specifier)) return;
    const mode = option[1] === '--import' ? 'import' : 'require';
    if (mode === 'require' && specifier.endsWith('.mjs')) return;
    (mode === 'require' ? require : imports).push({ mode, file: posix.join(root,specifier) });
  }
  const target = argv[i]?.value;
  if (!target || !path(target)) return;
  const args = argv.slice(i+1).map(v=>v.value);
  if (args.some(x=>!/^[\w@.,/=:+ -]*$/.test(x))) return;
  return { file:posix.join(root,target), preloads:[...require,...imports], args:args.length <= 14 ? args : undefined };
}
