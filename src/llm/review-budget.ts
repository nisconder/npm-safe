export interface SourceReviewLimits {
  readonly maxCalls: number;
  readonly maxPromptChars?: number;
}

function assertCount(value: number, key: string): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`${key} must be a non-negative safe integer`);
  return value;
}

/** Share one instance across concurrent checks; reservations charge synchronously before calls. */
export class SourceReviewBudget {
  readonly #maxCalls: number;
  readonly #maxPromptChars: number;
  #calls = 0;
  #chars = 0;
  constructor(limits: SourceReviewLimits) {
    this.#maxCalls = assertCount(limits.maxCalls, 'maxCalls');
    this.#maxPromptChars = assertCount(limits.maxPromptChars ?? Number.MAX_SAFE_INTEGER, 'maxPromptChars');
  }
  get usedCalls(): number { return this.#calls; }
  get usedPromptChars(): number { return this.#chars; }
  reserve(promptChars: number): boolean {
    assertCount(promptChars, 'promptChars');
    if (this.#calls >= this.#maxCalls || promptChars > this.#maxPromptChars - this.#chars) return false;
    this.#calls++;
    this.#chars += promptChars;
    return true;
  }
}
