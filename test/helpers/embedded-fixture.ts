/** Inert analysis fixtures only. No executable instructions, entry point,
 * import table, on-disk image or invocation of a package entry point. */
export function imageHeader(machine = 0x8664): Buffer {
  const bytes = Buffer.alloc(512);
  bytes.write('MZ');
  bytes.writeUInt32LE(128, 0x3c);
  bytes.write('PE', 128);
  bytes.writeUInt16LE(machine, 132);
  bytes.writeUInt16LE(1, 134);
  bytes.writeUInt16LE(machine === 0x14c ? 224 : 240, 148);
  bytes.writeUInt16LE(2, 150);
  bytes.writeUInt16LE(machine === 0x14c ? 0x10b : 0x20b, 152);
  return bytes;
}

export const moduleText = 'export const fixtureText = "示例";'.padEnd(340, ' ');
export const moduleLiteral = Buffer.from(moduleText).toString('base64');
export const importExample = [
  'const encoded="' + moduleLiteral + '";',
  'const content=Buffer.from(encoded,"base64").toString("utf-8");',
  'const address="data:text/javascript;charset=utf-8,"+encodeURIComponent(content);',
  'import(address);',
].join('\n');

export const imageExample = [
  'import fs from "node:fs"; import cp from "node:child_process";',
  'const encoded="' + imageHeader().toString('base64') + '";',
  'const bytes=Buffer.from(encoded,"base64");',
  'const writer=fs.createWriteStream("./fixture.tmp");',
  'writer.write(bytes);',
  'writer.end(()=>{',
  '  fs.rename("./fixture.tmp","./fixture.exe",err=>{',
  '    if(err) return;',
  '    cp.execFile("./fixture.exe");',
  '  });',
  '});',
].join('\n');
