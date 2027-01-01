// Static inventory only. A linked dispatch target need not execute on this CPU.
// node scripts/audit-x64-isa.mjs target/release/cloudsync.exe [other PE/ELF...]
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { resolve } from 'node:path';
import { createInterface } from 'node:readline';

const groups = {
  BMI1: /^(andn|bextr|blsi|blsmsk|blsr)$/,
  BMI2: /^(bzhi|mulx|pdep|pext|rorx|sarx|shlx|shrx)$/,
  POPCNT: /^popcnt$/, LZCNT: /^lzcnt$/, TZCNT: /^tzcnt$/,
  AES_NI: /^aes(enc|dec|imc|keygen)/, VAES: /^vaes(enc|dec)/,
  PCLMULQDQ: /^pclmul/, VPCLMULQDQ: /^vpclmul/,
  CRC32: /^crc32$/, SHA_NI: /^sha(1|256)/,
  VNNI: /^vpdp(bus|bss|bsu|buu|wss|wsu|wus|wuu)d/,
  AMX: /^(ldtilecfg|sttilecfg|tile(load|store|zero|release)|tdp|ttdp|tcmm)/,
  streaming_integer: /^v?movntdq$/, streaming_other: /^v?movnt(ps|pd|i)$/,
};
const opcodes = new Map();
const run = promisify(execFile);
async function buildVerifier() {
  const manifest = fileURLToPath(new URL('./release-hash/Cargo.toml', import.meta.url));
  const target = fileURLToPath(new URL('../target/release-hash-host', import.meta.url));
  const { stdout } = await run('cargo', ['build', '--quiet', '--release', '--locked',
    '--manifest-path', manifest, '--target-dir', target, '--message-format=json']);
  const tool = stdout.trim().split(/\r?\n/).map(line => JSON.parse(line))
    .find(item => item.target?.name === 'cloudsync-release-hash' && item.executable);
  if (!tool) throw Error('BLAKE3 verifier unavailable');
  return tool.executable;
}
async function digest(file) {
  const { stdout } = await run(verifier, [resolve(file)]);
  const result = stdout.trim();
  if (!/^[0-9a-f]{64}$/.test(result)) throw Error('Invalid BLAKE3 result');
  return result;
}
async function inspect(file) {
  const blake3 = await digest(file);
  const child = spawn('objdump', ['-d', '-Mintel', '--no-show-raw-insn', resolve(file)],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  const completed = new Promise((ok, fail) => {
    child.once('error', fail);
    child.once('close', code => code === 0 ? ok() : fail(Error('objdump failed: ' + code)));
  });
  const counts = Object.fromEntries([...Object.keys(groups), 'ymm', 'zmm'].map(k => [k, 0]));
  let x64 = false, decoded = 0, unknown = 0;
  const read = async () => {
    for await (const line of createInterface({ input: child.stdout, crlfDelay: Infinity })) {
      if (!x64 && /file format .*x86-64/.test(line)) x64 = true;
      const match = /^\s*[\da-f]+:\s+(\S+)/.exec(line);
      if (!match) continue;
      const op = match[1];
      if (op === '(bad)' || op === '.byte') { unknown++; continue; }
      decoded++;
      if (!opcodes.has(op)) opcodes.set(op, Object.keys(groups).find(k => groups[k].test(op)));
      const group = opcodes.get(op);
      if (group) counts[group]++;
      if (line.includes('ymm')) counts.ymm++;
      if (line.includes('zmm')) counts.zmm++;
    }
  };
  await Promise.all([completed, read()]);
  if (!x64 || !decoded || await digest(file) !== blake3) throw Error('Invalid or changed x64 input: ' + file);
  return { file, blake3, decoded, unknown, counts };
}
const files = process.argv.slice(2);
if (!files.length) throw Error('Supply at least one x64 executable or library');
const verifier = await buildVerifier();
const results = [];
for (const file of files) results.push(await inspect(file));
console.log(JSON.stringify(results, null, 2));
