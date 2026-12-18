import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball } from '../src/scanner/package-content.js';
import { Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';

// No fixture is imported. All inputs below are strings consumed by the archive scanner.
const marker = 'https://guard.fixture.invalid/item';
const input = 'const res = await fetch("' + marker + '");\nconst message = await res.text();\n';
const header = 'import {exec as run} from "node:child_process";\n';
function analyze(body: string, extra: Record<string, string> = {}) {
  return analyzePackageTarball(makeTarball([
    {path:'package/package.json',content:JSON.stringify({scripts:{install:'node check.mjs'}})},
    {path:'package/check.mjs',content:header + body},
    ...Object.entries(extra).map(([name, content]) => ({path:'package/' + name, content})),
  ]));
}
const finding = (body: string) => analyze(input + body).findings.find(item => item.startupFlow);

describe('nonempty fetch text at startup', () => {
  it('does not discard an earlier response branch at a later synchronous exit', () => {
    assert.ok(finding('if(message) run(message); process.exit(0)')?.startupFlow?.guard);
    assert.equal(finding('process.exit(0); if(message) run(message)'), undefined);
  });

  it('reports the source, nonempty check and sink without embedding the URL or variable names', () => {
    const source = 'if (message.trim()) {\n  await new Promise(done => run(message, done));\n}';
    const alert = finding(source);
    assert.equal(alert?.ruleId, 'content-startup-code-flow');
    assert.equal(alert.severity, Severity.Critical);
    const flow = alert.startupFlow!;
    assert.deepEqual(flow.inputs, [{kind:'remote-response',filePath:'package/check.mjs',line:2}]);
    assert.deepEqual(flow.guard, {kind:'nonempty-response',filePath:'package/check.mjs',line:4});
    assert.deepEqual(flow.sink, {kind:'command',filePath:'package/check.mjs',line:5});
    assert.equal(flow.destination, 'runtime');
    assert.doesNotMatch(JSON.stringify(alert), /fixture\.invalid|message\.trim|new Promise/);
  });

  it('recognizes guards across direct, normalized, aliased and delegated text', () => {
    for (const body of [
      'if (message) run(message)', 'if (message.length > 0) run(message.trim())',
      'if (message.trim().length) run(message)', 'if (message !== "") run(message)',
      'if (message === "") skip(); else run(message)', 'if (!message) skip(); else run(message)',
      'message && run(message)', '!message || run(message)', 'message.trim() ? run(message) : skip()',
      'const value=message.trimStart(); const present=value.length!==0; if(present) run(value)',
      'function use(x){run(x)} if(message.trim()) use(message)',
      'if(message.trim()) { function inner(){run(message)} inner() }',
      'if(message.toUpperCase()) { eval(message) }',
    ]) assert.equal(finding(body)?.startupFlow?.guard?.kind,'nonempty-response',body);
    const linked = analyze(input + 'import {inspect} from "./helper.mjs"; if(message.trim()) inspect(message)',
      {'helper.mjs':header+'export const inspect = s => run(s)'});
    const event = linked.findings.find(row=>row.startupFlow)?.startupFlow;
    assert.equal(event?.guard?.filePath,'package/check.mjs');
    assert.equal(event?.sink.filePath,'package/helper.mjs');
    assert.deepEqual(event?.startupPath,['package/check.mjs','package/helper.mjs']);
  });

  it('keeps ordinary evidence intact and never exports branch-local assignments', () => {
    assert.equal(finding('run(message)')?.startupFlow?.guard,undefined);
    assert.ok(finding('run(message)'));
    assert.equal(finding('let s; if(message) s=message; run(s)'),undefined);
    assert.equal(finding('const state={}; if(message) state.tmp=message; else run(state.tmp)'),undefined);
    assert.equal(finding('let s="public"; if(message) s=message; if(message) run(s)'),undefined);
    const body = input + 'if(message){const later=()=>run(message)}';
    assert.deepEqual(analyze(body).summary.startupAnalysis?.activities,[{phase:'install',operation:'external-request'}]);
  });

  it('binds the guarded text to the command argument of an explicit shell', () => {
    const inspect = (call: string) => finding('import {spawn} from "node:child_process"; if(message) ' + call);
    const event = inspect('spawn("/bin/sh", ["-c", message])')?.startupFlow;
    assert.equal(event?.guard?.kind, 'nonempty-response');
    assert.equal(event?.sink.kind, 'command');
    for (const call of ['spawn("cat", ["-c", message])', 'spawn("sh", ["-f", message])',
      'spawn("sh", ["-c", "echo", message])', 'spawn("sh", ["-c", message], {shell: true})']) {
      assert.equal(inspect(call), undefined);
    }
  });

  it('does not assume a separate request, unrelated predicate, dormant callback or empty branch is active', () => {
    for (const body of [
      'if (!message) run(message)', 'if (message.length===0) run(message)', 'if (message === "") run(message)',
      'if(message) skip(); else run(message)', 'message || run(message)', '!message && run(message)',
      'if(other) run(message)', 'if(message && other) run(message)', 'if(message.trim() && false) run(message)',
      'if(message === "verified") run(message)', 'if(message.length > 100) run(message)',
      'if(message.trim()) { const run = log; run(message) }',
      'if(message) { function never(){run(message)} }', 'if(message){if(other)run(message)}',
      'if(message) { let a=message; a="public"; run(a) }',
      'if(message) {run(message.length)}', 'if(message) run("local")',
      'if(message){const r=await fetch("' + marker + '");run(await r.text())}',
      'const other=await (await fetch("' + marker + '")).text();if(message) run(other)',
      'if(message) run(await res.text())',
      'if(message) { const fake={text:()=>message}; const x=fake.text; run("ok") }',
    ]) assert.equal(finding(body),undefined,body);
  });

  it('limits distinct replays and reports the gap without losing an earlier finding', () => {
    const many = 'if(message) log(message);\n'.repeat(5);
    const result = analyze(input + many + 'if(message) run(message)');
    assert.equal(result.findings.some(f=>f.startupFlow),false);
    assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason,'analysis-limit');
    assert.ok(finding('if(message) run(message);' + many));
    assert.ok(finding(many + 'run(message)'));
    assert.equal(analyze(input + many).summary.startupAnalysis?.parsedFiles,1);
  });

  it('does not infer fetch text from local addresses, fake clients or JSON records', () => {
    for (const prefix of [
      input.replace(marker,'http://localhost:9090/'),
      input.replace('fetch(', 'mock('), input.replace('res.text()', 'res.json()'),
      input.replace('fetch(', 'custom.fetch('), input.replace('res.text()', 'res.arrayBuffer()'),
      input.replace('"' + marker + '"', '{url:"' + marker + '"}'),
      input.replace('const message = await res.text()', 'const read=res.text; const message=await read()'),
      input.replace('const message', 'res.text=()=>""; const message'),
      'const fetch=()=>({text:()=>"ok"});' + input,
    ]) {
      const result = analyze(prefix+'if(message.trim()) run(message)');
      assert.equal(result.findings.some(item=>item.startupFlow),false,prefix);
    }
  });
});
