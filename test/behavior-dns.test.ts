import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzePackageTarball, scanPackageTarball } from '../src/scanner/package-content.js';
import { Severity } from '../src/scanner/types.js';
import { makeTarball } from './helpers/package-tarball.js';

// Only the scanner reads these in-memory fixtures. No commands or DNS requests run.
const prefix = [
  'const sys=require("node:os"), dns=require("node:dns"), cp=require("node:child_process");',
  'const machine=sys.hostname();',
  'const account=sys.userInfo().username;',
].join('\n') + '\n';
const path = 'package/check.cjs';
const label = 'account+"."+machine+".demo.invalid"';
const next = 'x=>dns.resolve(x+".demo.invalid",()=>{})';
const pair = '[account,machine].forEach(' + next + ')';
const manifest = { scripts: { install: 'node check.cjs' } };
const archive = (text: string, root: object = manifest, helper?: string) => makeTarball([
  { path: 'package/package.json', content: JSON.stringify(root) },
  { path, content: prefix + text },
  ...(helper ? [{ path: 'package/helper.cjs', content: helper }] : []),
]);
const scan = (...args: Parameters<typeof archive>) => analyzePackageTarball(archive(...args));
const finding = (...args: Parameters<typeof archive>) => scan(...args).findings.find(f => f.startupFlow?.dns);

describe('interpolated DNS queries', () => {
  it('requires linked values in actual query labels and preserves only source locations', async () => {
    const source = 'const {lookup:query}=dns;\nquery(' + label + ',()=>{});';
    const tar = archive(source);
    const result = analyzePackageTarball(tar);
    assert.deepEqual(await scanPackageTarball(tar), result);
    const alert = finding(source);
    assert.equal(alert?.ruleId, 'content-startup-data-flow');
    assert.equal(alert.severity, Severity.High);
    assert.deepEqual(alert.startupFlow, {
      phase: 'install', startupPath: [path], destination: 'external', sink: { filePath: path, line: 5, kind: 'dns' },
      inputs: [{ filePath: path, line: 3, kind: 'account' }, { filePath: path, line: 2, kind: 'hostname' }],
      dns: { client: 'node:dns', queries: 1 },
    });
    assert.doesNotMatch(JSON.stringify(alert), /demo\.invalid|machine|192\.0\.2|username/);
    assert.deepEqual(result.summary.startupAnalysis?.reviews, []);
    assert.ok(finding('require("dns/promises").resolve(' + label + ', "TXT")'));
    assert.ok(finding('dns.promises.lookup(' + label + ')'));
    assert.ok(finding('dns.resolve4(' + label + ',()=>{})', { main: 'check.cjs' }));
  });

  it('accepts explicit process arguments, direct templates and a reachable linked helper', () => {
    for (const tool of ['nslookup', 'host']) {
      for (const source of [
        'cp.exec("' + tool + ' "+(' + label + '))',
        'cp.execSync("/usr/bin/' + tool + ' "+(' + label + ')+" 192.0.2.5")',
        'cp.spawn("' + tool + '",[' + label + '])',
        'cp.execFile("' + tool + '",[' + label + ',"192.0.2.5"],()=>{})',
        'cp.execFileSync("/bin/' + tool + '",[' + label + '])',
        'cp.spawn("sh",["-c","' + tool + ' "+(' + label + ')])',
        'cp.exec(`' + tool + ' ${account}.${machine}.demo.invalid`,()=>{})',
      ]) {
        const item = finding(source);
        assert.deepEqual(item?.startupFlow?.dns, { client: tool, queries: 1 }, source);
        assert.doesNotMatch(JSON.stringify(item), /demo\.invalid|192\.0\.2/);
      }
    }
    const helper = 'module.exports=x=>require("node:dns").resolve4(x,()=>{})';
    const flow = finding('require("./helper.cjs")(' + label + ')', manifest, helper)?.startupFlow;
    assert.deepEqual(flow?.startupPath, [path, 'package/helper.cjs']);
    assert.equal(flow.sink.filePath, 'package/helper.cjs');
  });

  it('does not infer a destination from untrusted prefixes, local labels or altered arguments', () => {
    for (const suffix of ['.local', '.demo.localhost', '.demo.local', '.demo.home.arpa', '.intranet.internal',
      '.demo.lan', '.demo.localdomain', '.127.0.0.1', '.0.0.0.0', '.demo', '.demo..invalid', '.-demo.invalid',
      '.demo.invalid/option', '.demo.invalid:42', '.demo.invalid&junk', '.demo.invalid\\0', '.demo.invalid extra',
      '.' + 'a'.repeat(64) + '.invalid', '.' + 'example.'.repeat(33) + 'invalid']) {
      const q = label.replace('.demo.invalid', suffix);
      for (const src of ['dns.lookup(' + q + ',()=>{})', 'cp.exec("host "+(' + q + '))']) {
        assert.equal(finding(src), undefined, src);
      }
    }
    for (const source of [
      'const name=' + label, 'console.log(' + label + ')', 'function later(){dns.resolve(' + label + ',()=>{})}',
      'dns.lookup(' + label + ')', 'dns.lookup=mock;dns.lookup(' + label + ',()=>{})',
      'mock.lookup(' + label + ',()=>{})', 'dns.resolve("demo.invalid",()=>{})',
      'dns.lookup(unknown+"."+' + label + ',()=>{})', 'dns.lookup(' + label + '+unknown,()=>{})',
      'dns.lookup(' + label.replace('account', 'sys.userInfo({encoding:"buffer"}).username') + ',()=>{})',
      'dns.lookup(' + label.replace('account', 'account.replace(/.*/g,"fixed")') + ',()=>{})',
      'dns.lookup(' + label.replace('machine', 'machine.replace(/./g,"")') + ',()=>{})',
      'cp.exec("echo host "+(' + label + '))', 'cp.exec("host "+(' + label + ')+" ; true")',
      'cp.exec("host "+(' + label + '),{shell:"custom"})', 'cp.exec("host "+(' + label + ')+" 127.0.0.1")',
      'cp.spawn("echo",[' + label + '])', 'cp.spawn("host",[' + label + '],{shell:true})',
      'cp.spawn("host",["-f",' + label + '])', 'cp.spawn("host",[' + label + ',server])',
      'const args=[' + label + '];args.pop();cp.spawn("host",args)',
      'let query=' + label + ';query="local";dns.lookup(query,()=>{})',
      'const fn=()=>cp.exec("host "+(' + label + '));if(unknown)fn()',
    ]) assert.equal(finding(source), undefined, source);
  });

  it('recognizes a complete loopback suffix only for local name lookup', () => {
    const call = (suffix: string) => 'dns.lookup(' + label.replace('.demo.invalid', suffix) + ',()=>{})';
    for (const suffix of ['.localhost', '.node.localhost.', '.LOCALHOST.']) {
      const x = scan(call(suffix));
      assert.deepEqual(x.summary.startupAnalysis?.reviews, []);
      assert.equal(x.findings.some(f => f.startupFlow), false);
    }
    assert.ok(finding(call('.localhost.demo.invalid')));
    assert.ok(finding(call('.notlocalhost.invalid')));
    const explicit = scan(call('.box.localhost').replace('dns.lookup', 'dns.resolve'));
    assert.equal(explicit.summary.startupAnalysis?.reviews[0]?.reason, 'unresolved-destination');
  });

  it('preserves identity through case changes and complete UTF-8 stdout reads only', () => {
    for (const source of ['machine.toUpperCase()', 'machine.toLowerCase().trim()',
      'cp.execSync("hostname").toString().trimEnd()',
      'cp.execSync("hostname",{encoding:"utf8"}).trim().toLowerCase()']) {
      assert.ok(finding('dns.lookup(' + label.replace('machine', source) + ',()=>{})'), source);
    }
    for (const source of ['cp.execSync("hostname").toString("hex").trim()',
      'cp.execSync("hostname").toString("utf8", 0, 1).trim()', 'cp.execSync("hostname").toString().trimStart()',
      'cp.execSync("hostname",{encoding:"utf8",shell:"other"}).trim()', 'machine.toUpperCase().replace(/.+/g,"x")']) {
      assert.equal(finding('dns.lookup(' + label.replace('machine', source) + ',()=>{})'), undefined, source);
    }
  });

  it('allows only a bounded, unmodified resolver prefix and counts no resolver as a second identity', () => {
    const list = 'const servers=dns.getServers();';
    const pick = 'const head=servers.length>0?servers[0]:"fallback";';
    const use = 'cp.exec("host "+head+"."+(' + label + '))';
    const flow = finding(list + pick + use)?.startupFlow;
    assert.deepEqual(flow?.inputs.map(x => x.kind), ['account', 'hostname']);
    assert.doesNotMatch(JSON.stringify(flow), /servers|demo\.invalid|fallback/);
    assert.equal(finding(list + pick + use.replace('account+"."+', '')), undefined);
    // A definitely empty list selects the known literal fallback. No list value is used.
    assert.ok(finding(list + 'const alias=servers;alias.length=0;' + pick + use));
    for (const mutation of ['servers[0]=variable;', 'if(flag)servers.push(value);', 'mutate(servers);',
      'const other=servers;other[0]=value;', 'servers.splice(0);', 'delete servers[0];']) {
      assert.equal(finding(list + mutation + pick + use), undefined, mutation);
    }
    for (const choice of [pick.replace('servers[0]', 'other[0]'), pick.replace('servers[0]', 'servers[1]'),
      pick.replace('fallback', 'not safe'), pick.replace('"fallback"', 'dynamic')]) {
      assert.equal(finding(list + choice + use), undefined, choice);
    }
  });

  it('withdraws a query when an alias, argument list or input property can have changed', () => {
    for (const mutation of [
      'alias.lookup=mock', 'delete alias.lookup', 'alias[key]=mock', 'if(flag) alias[key]=mock',
      'Object.assign(alias, patch)', 'if(flag) Object.defineProperty(alias,"lookup",desc)', 'change(alias)',
    ]) {
      assert.equal(finding('const alias=dns;' + mutation + ';dns.lookup(' + label + ',()=>{})'), undefined, mutation);
    }
    for (const mutation of [
      'delete other[0]', 'other[0]="local"', 'other.pop()', 'if(flag) other.shift()', 'update(other)',
      'if(flag) other[key]()', 'Object.assign(other,{0:"local"})',
    ]) {
      assert.equal(finding('const args=[' + label + '],other=args;' + mutation + ';cp.spawn("host",args)'), undefined, mutation);
    }
    const input = 'const u=sys.userInfo();u.username="fixed";';
    assert.equal(finding(input + 'dns.resolve(' + label.replace('account', 'u.username') + ',()=>{})'), undefined);
    // An already captured function retains its own identity.
    assert.ok(finding('const look=dns.lookup;dns.lookup=mock;look(' + label + ',()=>{})'));
  });

  it('pairs two distinct inputs only at one site in one bounded synchronous traversal', () => {
    assert.deepEqual(finding(pair)?.startupFlow?.dns, { client: 'node:dns', queries: 2 });
    assert.deepEqual(scan(pair).summary.startupAnalysis?.reviews, []);
    const once = '[machine].forEach(' + next + ')';
    assert.equal(scan(once).summary.startupAnalysis?.reviews[0]?.reason, 'single-identifier');
    for (const code of [
      once, pair.replace('account,machine','account,account'), pair.replace('forEach', 'map'),
      pair.replace('x=>','async x=>'), 'const send=' + next + ';[machine].forEach(send);[account].forEach(send)',
      'const send=' + next + ';send(machine);send(account)',
      'dns.resolve(machine+".demo.invalid",()=>{});dns.resolve(account+".demo.invalid",()=>{})',
      '[account,machine].forEach((x,i)=>dns.lookup(x+(i?".a.invalid":".b.invalid"),()=>{}))',
      '[account,machine].forEach((x,i)=>cp.spawn("host",[x+".demo.invalid",i?"192.0.2.1":"192.0.2.2"]))',
      '[account,machine].forEach((x,i)=>{if(i)dns.lookup(x+".demo.invalid",()=>{});else dns.lookup(x+".demo.invalid",()=>{})})',
      '[machine,...unknown,account].forEach(' + next + ')',
    ]) assert.equal(finding(code), undefined, code);
  });

  it('keeps line-oriented stdout opaque until normalization and rejects arbitrary replacements', () => {
    const input = 'cp.exec("hostname",(err,out)=>{if(err)return;const m=out.trim().replace(/\\./g,"-");' +
      'cp.exec("whoami",(err,out)=>{if(err)return;const a=out.trim();' +
      '[a,m].forEach(part=>cp.exec("nslookup "+part+".demo.invalid 192.0.2.8"));});});';
    assert.deepEqual(finding(input)?.startupFlow?.dns, { client: 'nslookup', queries: 2 });
    for (const bad of [input.replace('trim()', 'trimStart()'), input.replace('trim().', ''),
      input.replace('/\\./g', '/.*/g'), input.replace('"-"', '"arbitrary"'), input.replace('whoami','other'),
      input.replace('out.trim()', 'dynamic.trim()')]) assert.equal(finding(bad), undefined);
  });

  it('bounds labels, fragment counts and repeated command inspection', () => {
    const repeated = 'const q="host "+machine+".' + 'd'.repeat(1900) + '.invalid";' + 'cp.exec(q);'.repeat(18);
    const result = scan(repeated);
    assert.equal(result.summary.startupAnalysis?.reviews[0]?.reason, 'analysis-limit');
    assert.equal(result.findings.some(f => f.startupFlow), false);
    const wide = 'account+"."+' + 'machine+"."+'.repeat(18) + '"demo.invalid"';
    assert.equal(finding('cp.exec("host "+(' + wide + '))'), undefined);
    assert.equal(finding('cp.exec("host "+machine+".' + 'x'.repeat(2100) + '.invalid")'), undefined);
  });
});

describe('exit and event ordering', () => {
  it('honors a definite synchronous exit without discarding earlier feasible paths', () => {
    for (const abort of ['process.exit(0)', 'function stop(){ process.exit() } stop()',
      'const {exit:stop}=require("process");stop()', 'if(true)process.exit()']) {
      assert.equal(finding(abort + ';' + pair), undefined, abort);
      assert.equal(finding('setTimeout(()=>{' + pair + '},0);' + abort), undefined, abort);
    }
    assert.ok(finding(pair + '; process.exit(0)'));
    assert.ok(finding('process.exit=()=>{};process.exit();' + pair));
    assert.ok(finding('const p=require("node:process");p.exit=mock;process.exit();' + pair));
    assert.ok(finding('if(flag) process.exit(0);' + pair));
  });

  it('does not stop the caller at a deferred exit or force a fallback after a conditional return', () => {
    for (const task of ['queueMicrotask(()=>process.exit())', 'setTimeout(()=>process.exit(),10)',
      'setImmediate(()=>process.exit())', 'Promise.resolve().then(()=>process.exit())',
      'require("http").get("http://fixture.invalid",()=>process.exit())', 'cp.exec("hostname",()=>process.exit())']) {
      assert.ok(finding(task + ';' + pair), task);
    }
    const choose = 'function select(){if(process.platform==="win32")return "known";return null}';
    assert.ok(finding(choose + 'if(!select())process.exit();' + pair));
    assert.equal(finding(choose.replace('process.platform==="win32"', 'false') +
      'if(!select())process.exit();' + pair), undefined);
  });

  it('does not pair asynchronous tasks and uses settled timer arguments', () => {
    assert.ok(finding('setImmediate(q=>dns.resolve(q,()=>{}),' + label + ')'));
    assert.equal(finding('queueMicrotask(q=>dns.resolve(q,()=>{}),' + label + ')'), undefined);
    assert.equal(finding('let q=' + label + ';setImmediate(()=>dns.resolve(q,()=>{}));q="local";'), undefined);
    for (const action of ['setImmediate(()=>send(x))', 'Promise.resolve(x).then(send)']) {
      assert.equal(finding('const send=' + next + ';[machine,account].forEach(x=>' + action + ')'), undefined);
    }
  });
});
