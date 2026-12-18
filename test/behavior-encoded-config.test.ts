import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { inspectEncodedField } from '../src/scanner/behavior/encoded-config.js';

describe('inspectEncodedField', () => {
  it('accepts canonical hex, base64, and base64url payloads with UTF-8 byte counts', () => {
    const sample = '👍ÿ?\tline\n你好';
    const utf8Bytes = Buffer.byteLength(sample, 'utf8');

    const hexPayload = Buffer.from(sample, 'utf8').toString('hex');
    const hexUpperPayload = hexPayload.toUpperCase();
    const base64Payload = Buffer.from(sample, 'utf8').toString('base64');
    const base64urlPayload = Buffer.from(sample, 'utf8').toString('base64url');

    assert.equal(base64Payload.includes('+'), true);
    assert.equal(base64Payload.includes('/'), true);
    assert.equal(base64urlPayload.includes('-'), true);
    assert.equal(base64urlPayload.includes('_'), true);

    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ cfg: hexPayload, meta: { ok: true, count: 1 } }), 'cfg', 'hex'),
      { encoding: 'hex', bytes: utf8Bytes }
    );
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ cfg: hexUpperPayload }), 'cfg', 'HEX'),
      { encoding: 'hex', bytes: utf8Bytes }
    );
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ cfg: base64Payload }), 'cfg', 'Base64'),
      { encoding: 'base64', bytes: utf8Bytes }
    );
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ cfg: base64urlPayload }), 'cfg', 'bAsE64uRl'),
      { encoding: 'base64url', bytes: utf8Bytes }
    );
  });

  it('accepts valid padding variants for base64 and base64url without leaking decoded text', () => {
    const oneByteBase64 = Buffer.from('a', 'utf8').toString('base64');
    const twoByteBase64 = Buffer.from('ab', 'utf8').toString('base64');
    const threeByteBase64 = Buffer.from('abc', 'utf8').toString('base64');

    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: oneByteBase64 }), 'k', 'base64'), {
      encoding: 'base64',
      bytes: 1,
    });
    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: twoByteBase64 }), 'k', 'base64'), {
      encoding: 'base64',
      bytes: 2,
    });
    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: threeByteBase64 }), 'k', 'base64'), {
      encoding: 'base64',
      bytes: 3,
    });

    const marker = 'INERT_MARKER_DO_NOT_LEAK_9182';
    const encodedMarker = Buffer.from(marker, 'utf8').toString('base64url');
    const result = inspectEncodedField(JSON.stringify({ k: encodedMarker }), 'k', 'base64url');
    assert.deepEqual(result, {
      encoding: 'base64url',
      bytes: Buffer.byteLength(marker, 'utf8'),
    });
    assert.deepEqual(Object.keys(result), ['encoding', 'bytes']);
    assert.equal(JSON.stringify(result).includes(marker), false);

    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: 'YQ' }), 'k', 'base64url'), {
      encoding: 'base64url',
      bytes: 1,
    });
    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: 'YWI' }), 'k', 'base64url'), {
      encoding: 'base64url',
      bytes: 2,
    });
    assert.deepEqual(inspectEncodedField(JSON.stringify({ k: 'YQ==' }), 'k', 'base64url'), {
      encoding: 'base64url',
      bytes: 1,
    });
  });

  it('allows newlines and tabs while rejecting whitespace-only and binary control payloads', () => {
    const allowed = Buffer.from('line1\r\n\tline2', 'utf8').toString('hex');
    assert.deepEqual(inspectEncodedField(JSON.stringify({ v: allowed }), 'v', 'hex'), {
      encoding: 'hex',
      bytes: 13,
    });

    const whitespaceOnlyHex = Buffer.from('  \t\r\n  ', 'utf8').toString('hex');
    assert.equal(inspectEncodedField(JSON.stringify({ v: whitespaceOnlyHex }), 'v', 'hex'), undefined);

    const nulHex = Buffer.from('abc\0def', 'utf8').toString('hex');
    assert.equal(inspectEncodedField(JSON.stringify({ v: nulHex }), 'v', 'hex'), undefined);

    const escHex = Buffer.from('abc\x1b[31m', 'utf8').toString('hex');
    assert.equal(inspectEncodedField(JSON.stringify({ v: escHex }), 'v', 'hex'), undefined);

    const delHex = Buffer.from('abc\x7fdef', 'utf8').toString('hex');
    assert.equal(inspectEncodedField(JSON.stringify({ v: delHex }), 'v', 'hex'), undefined);

    const c1Hex = Buffer.from('abc\u0085def', 'utf8').toString('hex');
    assert.equal(inspectEncodedField(JSON.stringify({ v: c1Hex }), 'v', 'hex'), undefined);
  });

  it('rejects duplicate target keys including escape-equivalent keys', () => {
    assert.equal(
      inspectEncodedField('{"cfg":"6869","cfg":"6869"}', 'cfg', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"cfg":"6869","\\u0063fg":"6869"}', 'cfg', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"cfg":123,"\\u0063fg":"6869"}', 'cfg', 'hex'),
      undefined
    );
    // Unique top-level escaped target key is accepted; nested same-named key is independent.
    assert.deepEqual(
      inspectEncodedField('{"\\u0063fg":"6869","nested":{"cfg":"6869"}}', 'cfg', 'hex'),
      { encoding: 'hex', bytes: 2 }
    );
  });

  it('rejects dangerous prototype keys', () => {
    assert.equal(
      inspectEncodedField('{"__proto__":"6869"}', '__proto__', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"constructor":"6869"}', 'constructor', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"prototype":"6869"}', 'prototype', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"\\u005f_proto__":"6869"}', '__proto__', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"__proto__":{"x":1},"cfg":"6869"}', 'cfg', 'hex'),
      undefined
    );
    assert.equal(
      inspectEncodedField('{"cfg":"6869","nested":{"__proto__":1}}', 'cfg', 'hex'),
      undefined
    );
  });

  it('rejects invalid encodings, truncation, invalid UTF-8, and non-canonical padding', () => {
    assert.equal(inspectEncodedField('{"v":"6869"}', 'v', 'utf8'), undefined);
    assert.equal(inspectEncodedField('{"v":"6869"}', 'v', ' hex'), undefined);

    // Hex failures
    assert.equal(inspectEncodedField('{"v":""}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"686"}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"0x6869"}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"68 69"}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"zz"}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"ff"}', 'v', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"v":"c328"}', 'v', 'hex'), undefined);

    // Base64 failures (unpadded, wrong pad, wrong alphabet, non-zero pad bits)
    assert.equal(inspectEncodedField('{"v":"YQ"}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"YQ="}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"YWI=="}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"YR=="}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"YWJ="}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"8J-RjQ=="}', 'v', 'base64'), undefined);
    assert.equal(inspectEncodedField('{"v":"====="}', 'v', 'base64'), undefined);

    // Base64url failures
    assert.equal(inspectEncodedField('{"v":"A"}', 'v', 'base64url'), undefined);
    assert.equal(inspectEncodedField('{"v":"YR"}', 'v', 'base64url'), undefined);
    assert.equal(inspectEncodedField('{"v":"YWJ"}', 'v', 'base64url'), undefined);
    assert.equal(inspectEncodedField('{"v":"8J+RjQ"}', 'v', 'base64url'), undefined);
    assert.equal(inspectEncodedField('{"v":"YQ="}', 'v', 'base64url'), undefined);
  });

  it('enforces JSON, field, encoded payload, and depth boundaries', () => {
    const maxField = 'f'.repeat(128);
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ [maxField]: '6162' }), maxField, 'hex'),
      { encoding: 'hex', bytes: 2 }
    );
    const overField = 'f'.repeat(129);
    assert.equal(
      inspectEncodedField(JSON.stringify({ [overField]: '6162' }), overField, 'hex'),
      undefined
    );
    assert.equal(inspectEncodedField('{"":"6162"}', '', 'hex'), undefined);

    const maxHex = '61'.repeat(8192);
    assert.equal(maxHex.length, 16384);
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ k: maxHex }), 'k', 'hex'),
      { encoding: 'hex', bytes: 8192 }
    );
    const overHex = '61'.repeat(8193);
    assert.equal(overHex.length, 16386);
    assert.equal(
      inspectEncodedField(JSON.stringify({ k: overHex }), 'k', 'hex'),
      undefined
    );

    const maxBase64Url = 'TWFu'.repeat(4096);
    assert.equal(maxBase64Url.length, 16384);
    assert.deepEqual(
      inspectEncodedField(JSON.stringify({ k: maxBase64Url }), 'k', 'base64url'),
      { encoding: 'base64url', bytes: 12288 }
    );
    const overBase64Url = maxBase64Url + 'YQ';
    assert.equal(overBase64Url.length, 16386);
    assert.equal(
      inspectEncodedField(JSON.stringify({ k: overBase64Url }), 'k', 'base64url'),
      undefined
    );

    // JSON length boundary: 65536 allowed, 65537 rejected
    const basePrefix = '{"k":"6162","pad":"';
    const baseSuffix = '"}';
    const padExact = 'a'.repeat(65536 - basePrefix.length - baseSuffix.length);
    const maxJson = basePrefix + padExact + baseSuffix;
    assert.equal(maxJson.length, 65536);
    assert.deepEqual(inspectEncodedField(maxJson, 'k', 'hex'), { encoding: 'hex', bytes: 2 });

    const overJson = basePrefix + padExact + 'a' + baseSuffix;
    assert.equal(overJson.length, 65537);
    assert.equal(inspectEncodedField(overJson, 'k', 'hex'), undefined);

    // Depth boundary: 32 total nested containers allowed, 33 rejected
    const depth32 = `{"k":"6162","n":${'['.repeat(31)}1${']'.repeat(31)}}`;
    assert.deepEqual(inspectEncodedField(depth32, 'k', 'hex'), { encoding: 'hex', bytes: 2 });

    const depth33 = `{"k":"6162","n":${'['.repeat(32)}1${']'.repeat(32)}}`;
    assert.equal(inspectEncodedField(depth33, 'k', 'hex'), undefined);
  });

  it('rejects malformed, truncated, non-object, or non-string JSON inputs', () => {
    assert.equal(inspectEncodedField('', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('[]', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('"6162"', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":"6162"', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":"6162"} trailing', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":"6162",}', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":123}', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":true}', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":null}', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"nested":{"k":"6162"}}', 'k', 'hex'), undefined);
    assert.equal(inspectEncodedField('{"k":"6162","bad":01}', 'k', 'hex'), undefined);
  });
});
