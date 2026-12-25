import type { Calls } from './calls.js';
import { identity } from './query-values.js';
import { posixShell } from './transport.js';
import type { Location } from './types.js';
import { empty, fields, mark, property, type Value } from './values.js';

const executable = (v: Value) => !!v.inputs?.length || v.config?.kind === 'text';

function script(calls: Calls, file: Value, options?: Value): void {
  if (file.text?.startsWith('-')) return;
  if (options && !options.nil && !options.closure) {
    const opts = fields(options);
    if (!opts || opts.has('execPath') || opts.has('execArgv') || opts.has('cwd') ||
        opts.has('shell') && opts.get('shell')?.boolean !== false) return;
  }
  const write = calls.files.lookup(file);
  if (write) calls.emit(write.data,'script-file','runtime',write.at);
}

// The callback can complete even when the command's output has no known
// provenance. Never run a command or assume the contents of an arbitrary stdout.
function output(method: string, args: Value[], loc: Location, calls: Calls, promised: boolean): Value {
  const [program = empty, second, third] = args, last = args.at(-1);
  const shell = method.startsWith('exec') && !method.startsWith('execFile');
  const sync = method.endsWith('Sync'), callback = !sync && !promised && (last?.closure || last?.settle) ? last : undefined;
  const argv = !shell && second?.sequence ? second.sequence : undefined;
  const options = argv ? third : second;
  const opts = options && options !== callback && !options.nil ? fields(options) : new Map<string, Value>();
  if (!program.text || program.text.includes('\0') || !opts || args.length > 2 + Number(!!argv) + Number(!!callback)) return empty;
  const raw = shell ? program.text.trim() : program.text;
  const command = raw.replace(/^\/(?:usr\/)?bin\//, '');
  const noArgs = !argv || argv.valid && !argv.partial && argv.length === 0;
  const normalShell = !opts.has('shell') || posixShell(opts.get('shell')?.text) || !shell && opts.get('shell')?.boolean === false;
  const query = noArgs && normalShell && command;
  let data = empty;
  if (query === 'hostname' || query === 'whoami') {
    const kind = query === 'hostname' ? 'hostname' : 'account';
    const plain = shell && (args.length === 1 || args.length === 2 && !!callback);
    const utf8 = shell && sync && opts.size === 1 && /^utf-?8$/i.test(opts.get('encoding')?.text ?? '');
    data = plain || utf8 ? identity(kind, loc, true) : mark(kind, loc);
  } else if (query === 'pwd') data = mark('directory', loc);
  else if ((query === 'env' || query === 'printenv') && (!opts.has('env') || opts.get('env')?.symbol === 'env'))
    data = mark('environment', loc);

  const encoding = opts.get('encoding');
  const buffer = sync && !encoding || encoding?.nil || encoding?.text === 'buffer';
  if (data.inputs && buffer) data = { ...data, symbol: 'buffer' };
  if (sync) return data;
  if (promised) {
    const properties = new Map([['stdout', data], ['stderr', empty]]);
    return calls.promises?.later(() => ({ properties, truth: true, shape: { complete: true } })) ?? empty;
  }
  if (callback) calls.schedule?.(callback, [{ truth:false, nil:'null' },data,empty]);
  return empty;
}

export function processCall(method: string, args: Value[], loc: Location, calls: Calls, promised = false): Value {
  const [program = empty, argv = empty, options = empty] = args;
  const shell = method === 'exec' || method === 'execSync', opts = fields(argv), count = args.length;
  if (method === 'fork') {
    if (calls.direct && count <= (argv.sequence ? 3 : 2)) script(calls,program,argv.sequence ? args[2] : args[1]);
    return empty;
  }
  const command = (v: Value, inspect: boolean) => {
    if (executable(v)) calls.emit(v, 'command', 'runtime');
    if (v.text && inspect) calls.command?.(v.text);
  };
  if (shell) command(program, count === 1 || !!(method === 'exec' && argv.closure ||
    opts && (!opts.has('shell') || posixShell(opts.get('shell')?.text))));
  else if (posixShell(program.text) && argv.sequence?.valid && !argv.sequence.partial && argv.sequence.length === 2 &&
    property(argv, '0', loc).text === '-c' && (count === 2 || method === 'execFile' && options.closure ||
    fields(options)?.has('shell') === false)) command(property(argv, '1', loc), true);

  if (shell) return output(method, args, loc, calls, promised);
  if (property(options, 'shell', loc).truth && program.inputs?.length) calls.emit(program, 'command', 'runtime');
  if (program.symbol === 'node-executable' ||
      /^(?:(?:\/usr)?\/bin\/)?(?:node|nodejs|bash|sh|dash|zsh|python|python3)(?:\.exe)?$/.test(program.text ?? '')) {
    script(calls,property(argv,'0',loc),args[2]);
  }
  return method.startsWith('execFile') ? output(method, args, loc, calls, promised) : empty;
}
