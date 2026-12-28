import { rule, violation, Kind, Level } from './content-rule.js';

export const CONFIG_CREDENTIAL_RULE = rule('config-credential', 'Credential material in a published configuration file',
  Level.High, Kind.SensitiveExposure,
  'A packaged configuration contains a literal token, a cloud access key pair or a complete private key block.');

type Config = 'npm' | 'env' | 'aws' | 'pem';
const examples = /(?:^|[\/_.-])(?:__tests__|tests?|specs?|fixtures?|mocks?|samples?|examples?|demos?|docs?|templates?|dummy|fake)(?:[\/_.-]|$)/i;
export function credentialConfig(path: string): Config | undefined {
  if (path.length > 512 || !/(?:\/\.npmrc|\/\.env(?:\.[a-z.]+)?|\/credentials|\/id_\w+|\.(?:key|pem))$/i.test(path) ||
      examples.test(path)) return;
  if (/\/\.npmrc$/i.test(path)) return 'npm';
  if (/\/\.env(?:\.local|\.(?:dev|development|ci|preview|staging|prod|production)(?:\.local)?)?$/i.test(path)) return 'env';
  if (/\/\.aws\/credentials$/i.test(path)) return 'aws';
  if (/(?:\/id_(?:rsa|dsa|ed25519|ecdsa)|\.(?:key|pem))$/i.test(path)) return 'pem';
}

// Keep one line at a time, including the last unterminated line. Never parse a
// configuration with the environment, a shell, a credential helper or the network.
function* lines(text: string) {
  let start = 0, number = 1;
  for (let i = 0; i <= text.length; i++) {
    if (i !== text.length && text[i] !== '\r' && text[i] !== '\n') continue;
    yield { line: i - start <= 4096 ? text.slice(start, i).trim() : undefined, number };
    if (text[i] === '\r' && text[i + 1] === '\n') i++;
    start = i + 1;
    number++;
  }
}

const filler = /example|sample|dummy|placeholder|replace[-_]?me|your[-_]?(?:token|key)|changeme|not[-_]?real|0123456789|abcdefghijk/i;
const varied = (s: string) => !filler.test(s) && new Set(s).size >= 12 && /[0-9]/.test(s) &&
  /[a-z]/.test(s) && /[A-Z]/.test(s) && !/(.)\1{7}/.test(s);
const npmKey = /^(?:\/\/[a-z0-9.-]+(?::\d{1,5})?(?:\/[\w.@%-]*)*:)?_authToken$/i;

type Material = 'npm token' | 'GitHub token' | 'AWS access key pair' | 'private key block';
type Match = { material: Material; number: number };

function credentials(text: string, kind: Config): Match | undefined {
  if (!/(?:_authToken|(?:NPM|NODE_AUTH|GH|GITHUB)_TOKEN|aws_secret_access_key)/i.test(text)) return;
  let access = false, secret = 0;
  for (const { line, number } of lines(text)) {
    if (line === undefined || line.startsWith('[')) { access = false; secret = 0; continue; }
    if (!line || line[0] === '#' || line[0] === ';') continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const field = line.slice(0, eq).trim();
    const key = kind === 'env' ? field.replace(/^export[ \t]+/, '') : field;
    const literal = /^(["']?)([a-z0-9_+/=-]{20,128})\1(?:[ \t]+[#;].*)?$/i.exec(line.slice(eq + 1).trim())?.[2];
    if (!literal) continue;
    const npm = kind === 'npm' && npmKey.test(key);
    if ((npm || kind === 'env' && /^(?:NPM|NODE_AUTH)_TOKEN$/.test(key)) &&
        /^npm_[a-zA-Z0-9]{36,96}$/.test(literal) && varied(literal.slice(4)))
      return { material: 'npm token', number };
    if ((npm || kind === 'env' && /^(?:GH|GITHUB|NODE_AUTH)_TOKEN$/.test(key)) &&
        /^(?:gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})$/.test(literal) &&
        varied(literal.slice(literal.startsWith('github_pat_') ? 11 : 4))) return { material: 'GitHub token', number };
    if (kind === 'npm') continue;
    if (/^aws_access_key_id$/i.test(key))
      access = /^(?:AKIA|ASIA)[A-Z0-9]{16}$/.test(literal) && !filler.test(literal) && new Set(literal).size >= 8;
    if (/^aws_secret_access_key$/i.test(key))
      secret = /^[a-zA-Z0-9+/]{40}$/.test(literal) && varied(literal) ? number : 0;
    if (access && secret) return { material: 'AWS access key pair', number: secret };
  }
}

function privateKey(text: string): Match | undefined {
  if (!text.includes('PRIVATE KEY-----')) return;
  let label: string | undefined, first = 0, length = 0, prefix = '', padded = false;
  for (const { line, number } of lines(text)) {
    const header = line && /^-----BEGIN ((?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----$/.exec(line);
    if (header) {
      label = header[1]; first = number; length = 0; prefix = ''; padded = false;
    } else if (label) {
      if (line === '-----END ' + label + '-----' && length >= 128 && length % 4 === 0 &&
          new Set(prefix).size >= 16 && !filler.test(prefix)) return { material: 'private key block', number: first };
      if (!line || padded || length + line.length > 65536 || !/^[a-zA-Z0-9+/]+={0,2}$/.test(line)) {
        label = undefined;
        continue;
      }
      if (prefix.length < 128) prefix += line.slice(0, 128 - prefix.length);
      length += line.length;
      padded = line.endsWith('=');
    }
  }
}

export function configCredential(text: string, kind: Config, filePath: string) {
  const found = kind === 'pem' ? privateKey(text) : credentials(text, kind);
  if (!found) return;
  // The value, surrounding assignment, profile name and registry never leave
  // this check. Report only a category and a location, even in verbose mode.
  return violation(CONFIG_CREDENTIAL_RULE,
    'Possible ' + found.material + ' in a published configuration file. Its validity has not been checked.',
    'Check the file privately. If the credential is genuine, revoke or rotate it and exclude it from future releases.',
    { filePath, lineNumber: found.number });
}
