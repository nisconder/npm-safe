import readline from "node:readline/promises";
export async function confirmInput(question: string, output: NodeJS.WritableStream) {
  const rl = readline.createInterface({ input: process.stdin, output });
  try {
    const eof = new Promise<string>(resolve => rl.once("close", () => resolve("")));
    const answer = await Promise.race([rl.question(question), eof]);
    return /^y(es)?$/i.test(answer.trim());
  } catch { return false; }
  finally { rl.close(); }
}
