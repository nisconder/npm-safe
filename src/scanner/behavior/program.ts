import { parse, type Node, type Program } from 'acorn';
import { boundedSourceLimit } from '../source-tokens.js';
import type { Location } from './types.js';

export type Format = 'commonjs' | 'module';
export interface Source { readonly text: string; readonly format: Format }

export interface ArchiveView {
  readonly allowInstallAddress?: boolean;
  readConfig?(relative: string): string | undefined;
  read(path: string): Source | undefined;
  resolve(from: string, specifier: string, format?: Format): string | undefined;
}

export const MAX_FILE = 96 * 1024, MAX_DEPTH = 6;
export class AnalysisLimit extends Error {}

export const at = (path: readonly string[], node?: Node): Location => ({
  filePath: path[path.length - 1], line: node?.loc?.start.line ?? 1,
});

/** Shared limits across all three lifecycle entries, including imported programs.
 * No filesystem resolver, dynamic loader, code generator or evaluator is involved. */
export class Programs {
  private readonly trees = new Map<string, Program | null>();
  private remaining = 48_000;
  private tokens = 64_000;
  private commandChars = 32_768;
  browserHint = false;
  private readonly limit: number;
  constructor(readonly archive: ArchiveView, maxTokens?: number) {
    this.limit = boundedSourceLimit(maxTokens, 16_384);
  }

  get parsedFiles(): number { return [...this.trees.values()].filter(Boolean).length; }

  step(depth: number): void {
    if (--this.remaining < 0 || depth > 72) throw new AnalysisLimit();
  }

  chargeCommand(length: number): void {
    if ((this.commandChars -= length) < 0) throw new AnalysisLimit();
  }
  read(file: string, source: Source): Program | null {
    const existing = this.trees.get(file);
    if (existing !== undefined) return existing;
    if (this.trees.size >= 12 || source.text.length > MAX_FILE) throw new AnalysisLimit();
    let left = this.limit;
    let tree: Program | null;
    try {
      tree = parse(source.text, {
        sourceType: source.format, ecmaVersion: 'latest', locations: true,
        onToken: token => {
          if (--left < 0 || --this.tokens < 0) throw new AnalysisLimit();
          if ('value' in token && (token.value === 'cookie' || token.value === 'document')) this.browserHint = true;
        },
      });
    } catch (error) {
      if (error instanceof AnalysisLimit || error instanceof RangeError) throw new AnalysisLimit();
      tree = null;
    }
    this.trees.set(file, tree);
    return tree;
  }
}
