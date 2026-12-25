import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { fixedSocketPeer } from '../src/scanner/content-socket-shell.js';
import { inspect } from '../src/scanner/source-inspection.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';

// Exercise argument resolution in a plain parser fixture. There are no
// socket clients, command interpreters, subprocesses or running packages.
function resolved(source: string): boolean {
  const view = inspect(source,tokenizeSource(source));
  const site = view.tokens.findIndex(t=>t.value==='inspectPair');
  assert.ok(site>=0);
  return fixedSocketPeer(view,view.args(site+1));
}

describe('fixed TCP endpoint evidence', () => {
  const setup = 'const host="example.invalid"; const port=443;';
  it('uses only preceding constant bindings visible from the same lexical path', () => {
    for (const src of [
      'inspectPair(443,"example.invalid")',
      'inspectPair(443,"example."+"invalid")',
      setup+'inspectPair(port,host)',
      setup+'function nested(){inspectPair(port,host)}',
      setup+'const p=port;const h=host;inspectPair(p,h)',
      setup+'{const host="localhost";}inspectPair(port,host)',
    ]) assert.equal(resolved(src),true,src);
    for (const src of [
      'inspectPair(port,host);'+setup,
      setup+'function nested(host){inspectPair(port,host)}',
      setup+'{const host="localhost";inspectPair(port,host)}',
      setup+'{inspectPair(port,host);const port=8000;}',
      setup+'inspectPair(port,host);host="localhost"',
      setup+'inspectPair(port,host);port+=1',
      'let port=443;const host="example.invalid";inspectPair(port,host)',
      'const port=readPort();inspectPair(port,"example.invalid")',
      'const host=flag?"example.invalid":"localhost";inspectPair(443,host)',
      'const host="example.invalid";inspectPair(443,obj.host)',
      'inspectPair(443,unknown())',
      'inspectPair(443,"example."+suffix)',
      'inspectPair(443,"local"+"host")',
      'inspectPair()', 'inspectPair(443)', 'inspectPair("443","example.invalid")',
    ]) assert.equal(resolved(src),false,src);
  });
  it('limits the reference chain and rejects nonnumeric or out-of-range ports', () => {
    let code = 'const p0=1;';
    for (let i=0;i<10;i++) {
      assert.equal(resolved(code+'inspectPair(p'+i+',"example.invalid")'),i<6);
      code+='const p'+(i+1)+'=p'+i+';';
    }
    for (const port of [1,65535]) assert.equal(resolved('inspectPair('+port+',"example.invalid")'),true);
    for (const port of ['0','-1','1.2','65536','1e3','0x50','01','44+1','null','true'])
      assert.equal(resolved('inspectPair('+port+',"example.invalid")'),false,port);
  });
  it('normalizes local and wildcard addresses and rejects URL-like host fields', () => {
    for (const host of ['localhost','Localhost.','example.localhost','127.0.0.1','127.1','0x7f000001',
      '2130706433','0.0.0.0','::1','::','0:0:0:0:0:0:0:1','::ffff:127.0.0.1','::ffff:0:0','[::1]',
      'a@example.invalid','example.invalid:123','https://example.invalid','x y','x..y','', 'x'.repeat(255)])
      assert.equal(resolved('const h='+JSON.stringify(host)+';inspectPair(1,h)'),false,host);
    for (const host of ['example.invalid','192.0.2.1','2001:db8::1','10.10.10.10'])
      assert.equal(resolved('const h='+JSON.stringify(host)+';inspectPair(1,h)'),true,host);
  });
});
