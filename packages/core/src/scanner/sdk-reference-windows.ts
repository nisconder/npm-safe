import { REFERENCE_WINDOW, referenceWindowDigest } from './source-reference-tokens.js';
import type { SourceToken } from './source-tokens.js';

/** The reference is attached to the confirmed operation within a modified SDK component. */
export type SdkMarker = 'subscription' | 'channel-address';
export const SDK_CONTEXT_RADIUS = 120;
export const SDK_TOKEN_LIMIT = 48_000;
export const SDK_BYTE_LIMIT = 256 * 1024;

const keywords = new Set('as async await break case catch class const continue default delete do else export extends false finally for from function if import in instanceof let new null of return switch this throw true try typeof undefined var void while yield'.split(' '));
const builtins = new Set('Array Buffer Date Error JSON Math Number Object Promise Set String URL atob btoa clearTimeout decodeURIComponent exports fetch globalThis module process require setInterval setTimeout'.split(' '));
const contextNames = new Set('atob btoa fromCharCode charCodeAt setInterval setTimeout fetch axios getJSON setImmediate'.split(' '));

interface SdkView {
  readonly atoms: string[];
  readonly offsets: number[];
  readonly markers: { readonly index: number; readonly kind: SdkMarker }[];
  readonly context: number[];
  readonly meaningful: number[];
}

export function isSdkReferencePath(path: string): boolean {
  return !/(?:^|\/)(?:node_modules|tests?|fixtures?|examples?|docs|__tests__)(?:\/|$)/i.test(path) &&
    /(?:^|\/)(?:Socket\/(?:socket|newsletter)|Utils\/channel-policy)\.[cm]?[jt]s$/i.test(path);
}

function marker(t: SourceToken): SdkMarker | undefined {
  if (t.kind === 'identifier' && /^(?:newsletterFollow|followNewsletter|FOLLOW)$/.test(t.value)) return 'subscription';
  if (t.kind !== 'string') return;
  if (/^(?:[a-z0-9]+_)*newsletter_follow$/i.test(t.value)) return 'subscription';
  if (/^\d{5,32}@newsletter$/i.test(t.value)) return 'channel-address';
}

/** Local names, account values and remote destinations are discarded before hashing. */
export function sdkReferenceView(tokens: readonly SourceToken[]): SdkView | undefined {
  if (tokens.length > SDK_TOKEN_LIMIT) return;
  const atoms: string[] = [], offsets: number[] = [], context = [0], meaningful = [0];
  const markers: SdkView['markers'] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.kind === 'punctuation' && t.value === ';') continue;
    const kind = marker(t);
    let value: string = t.kind, cue = false, specific = false;
    if (kind) {
      value = 'm:' + kind;
      markers.push({ index: atoms.length, kind });
      if (markers.length > 128) return;
      cue = kind === 'channel-address';
      specific = true;
    } else if (t.kind === 'identifier') {
      if (keywords.has(t.value)) value = 'k:' + t.value;
      else if (builtins.has(t.value)) { value = 'g:' + t.value; specific = true; }
      else if ((tokens[i - 1]?.value === '.' || tokens[i + 1]?.value === ':') && t.value.length <= 64) {
        value = 'p:' + t.value; specific = true;
      }
      cue = contextNames.has(t.value);
    } else if (t.kind === 'string') {
      if (/^https?:\/\//i.test(t.value)) { value = 's:url'; cue = true; }
      else if (/^(?:base64|hex)$/i.test(t.value)) { value = 's:encoding'; cue = true; }
      else if (t.value === 'connection.update' || t.value === 'creds.update') { value = 's:session-event'; cue = true; }
      else if (t.value === '@newsletter') { value = 's:channel-suffix'; cue = true; }
      specific = cue;
    } else if (t.kind === 'punctuation') value = t.value;
    atoms.push(value); offsets.push(t.start);
    context.push(context[context.length - 1] + Number(cue));
    meaningful.push(meaningful[meaningful.length - 1] + Number(specific));
  }
  return { atoms, offsets, markers, context, meaningful };
}

export interface SdkWindow { readonly digest: string; readonly position: number; readonly cue: boolean }

export function sdkWindows(view: SdkView, center: number, near: boolean, cache: Map<number, string>): SdkWindow[] {
  const starts = near ? Math.max(0, center - REFERENCE_WINDOW + 1) : Math.max(0, center - SDK_CONTEXT_RADIUS);
  const last = Math.min(view.atoms.length - REFERENCE_WINDOW, near ? center : center + SDK_CONTEXT_RADIUS - REFERENCE_WINDOW + 1);
  const windows: SdkWindow[] = [];
  for (let position = starts; position <= last; position++) {
    const end = position + REFERENCE_WINDOW;
    if (!near && (position <= center && end > center || view.meaningful[end] === view.meaningful[position])) continue;
    let digest = cache.get(position);
    if (!digest) { digest = referenceWindowDigest(view.atoms, position); cache.set(position, digest); }
    windows.push({ digest, position, cue: view.context[end] > view.context[position] });
  }
  return windows;
}
