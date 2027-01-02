// A test program that ends without all results must fail and name them.
// Checks scripts/with-test-times.mjs with a stand-in for libtest.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const runner = fileURLToPath(new URL('../scripts/with-test-times.mjs', import.meta.url));
const directory = mkdtempSync(join(tmpdir(), 'test-times-'));
const standIn = join(directory, 'stand-in.mjs');
const env = { ...process.env };
delete env.CLOUDSYNC_OUTER_TEST_PROGRAM;

function run(output, { code = 0, errors = '', names = ['a', 'b', 'c'], args = [], kill = false } = {}) {
  writeFileSync(standIn, `
if (process.argv.includes('--list')) console.log(${JSON.stringify(names.map(name => `${name}: test`).join('\n'))});
else {
  process.stdout.write(${JSON.stringify(output)});
  process.stderr.write(${JSON.stringify(errors)});
  ${kill ? "process.kill(process.pid, 'SIGKILL');" : `process.exitCode = ${code};`}
}`);
  const { status, stdout } = spawnSync(process.execPath, [runner, process.execPath, standIn, ...args], { encoding: 'utf8', env });
  return { status, stdout, without: [...stdout.matchAll(/^no result: (.+)$/gm)].map(match => match[1]) };
}

try {
  const good = 'running 3 tests\ntest a ... ok\ntest b - should panic ... ok <0.100s>\ntest c ... ignored, why\n' +
    'test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 4 filtered out; finished in 0.1s\n';
  let result = run(good);
  assert.equal(result.status, 0);
  assert(!result.stdout.includes('::error'));
  assert(result.stdout.includes(good), 'the output passes unchanged');

  const failed = 'running 3 tests\ntest a ... FAILED\ntest b ... ok\ntest c ... ok\n' +
    'test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n';
  result = run(failed, { code: 101 });
  assert.equal(result.status, 101);
  assert(!result.stdout.includes('::error'), 'an ordinary failure is no crash');

  result = run('running 3 tests\ntest a ... ok\n', { code: 1, errors: "thread 'b' (12) has overflowed its stack\n" });
  assert.equal(result.status, 1);
  assert.deepEqual(result.without, ['b', 'c']);
  assert.match(result.stdout, /2 of 3 tests have no result\. Running: b$/m);

  result = run('running 3 tests\ntest a ... ok\ntest b ... some output\n', { code: 3, args: ['--test-threads=1'] });
  assert.match(result.stdout, /Running: b$/m);
  assert.deepEqual(result.without, ['b', 'c']);

  result = run('running 3 tests\ntest a ... output\nok\ntest b ... ok\n');
  assert.equal(result.status, 1, 'an early exit with code 0 fails as well');
  assert.deepEqual(result.without, ['c']);

  result = run('running 3 tests\ntest a ... running 1 test\ntest z ... ok\n' +
    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n', { code: 101 });
  assert.equal(result.status, 101);
  assert(result.stdout.includes('::error'), 'the summary of an inner program does not count');

  assert.notEqual(run('', { code: 0 }).status, 0, 'a program without any count fails');
  if (process.platform !== 'win32') {
    result = run('running 3 tests\n', { kill: true });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /ended with SIGKILL, 3 of 3 tests/);
  }
  console.log('A test program without all results is reported.');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
