import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { startupOwners } from '../src/scanner/content-install-history.js';
import { secretSyntax } from '../src/scanner/secret-flow-syntax.js';
import { tokenizeSource } from '../src/scanner/source-tokens.js';
import { executablePositions } from '../src/scanner/startup-control-flow.js';

function reachesMarker(text: string) {
  const syntax = secretSyntax(text, tokenizeSource(text));
  const marker = syntax.tokens.findIndex(t => t.value === 'marker');
  const isRequest = (i: number) => syntax.tokens[i].value === 'fixture';
  assert.ok(marker > 0);
  return startupOwners(syntax, isRequest, executablePositions(syntax)).has(syntax.owner(marker));
}

describe('startup event ownership', () => {
  it('requires both the request creation and the event registration to be executable', () => {
    const start = 'const ticket = fixture.create(); ';
    const listen = "ticket.on('finish', () => { marker(); });";
    assert.equal(reachesMarker(start + listen), true);
    assert.equal(reachesMarker(start + 'if (false) ' + listen), false);
    assert.equal(reachesMarker(start + 'return; ' + listen), false);
    assert.equal(reachesMarker('if (false) { ' + start + listen + ' }'), false);
    assert.equal(reachesMarker(start + 'ticket.on = recorder; ' + listen), false);
  });
});
