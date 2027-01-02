// Runs one test program, for Cargo (tests/gated-fixtures.ps1 sets it as the runner)
// and for scripts/test-programs.mjs.
// A program that crashes or exits early reports no failed test. So the results are
// compared with the number of tests that it announced, and the tests without a
// result are named. That is a failure, also with exit code 0.
// libtest reports durations only with RUSTC_BOOTSTRAP, and setting that for Cargo
// itself would rebuild the dependencies whose build scripts watch it.
import { spawn, spawnSync } from 'node:child_process';
import { basename } from 'node:path';

const [program, ...args] = process.argv.slice(2);
// Only the outer program is counted. A test can start the program or Cargo again.
const outer = !process.env.CLOUDSYNC_OUTER_TEST_PROGRAM && !args.includes('--list');
const env = { ...process.env, CLOUDSYNC_OUTER_TEST_PROGRAM: '1' };
if (args.includes('-Zunstable-options')) env.RUSTC_BOOTSTRAP = '1';

if (!outer) {
  const result = spawnSync(program, args, { stdio: 'inherit', env });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} else {
  const seen = { selected: undefined, complete: false, finished: new Set(), open: [], overflowed: undefined };
  process.stdout.write('Counting one test program\n');
  const child = spawn(program, args, { stdio: ['inherit', 'pipe', 'pipe'], env });
  forward(child.stdout, process.stdout, line => readResult(seen, line));
  forward(child.stderr, process.stderr, line => {
    seen.overflowed ??= /^thread '([^']+)'.* has overflowed its stack/.exec(line)?.[1];
  });
  // A process that a test left behind can hold the pipes open.
  child.on('exit', () => setTimeout(() => { child.stdout.destroy(); child.stderr.destroy(); }, 10_000).unref());
  const [code, signal] = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (...end) => resolve(end));
  });
  let status = code ?? 1;
  // libtest itself ends with 0 or 101, after a summary of all tests.
  if (![0, 101].includes(code) || !seen.complete) {
    report(seen, code, signal);
    status ||= 1;
  }
  process.stdout.write(`Finished counting one test program: exit ${status}\n`);
  process.exitCode = status;
}

function forward(from, to, read) {
  const decoder = new TextDecoder();
  let rest = '';
  from.on('data', chunk => {
    if (!to.write(chunk)) {
      from.pause();
      to.once('drain', () => from.resume());
    }
    const lines = (rest + decoder.decode(chunk, { stream: true })).split('\n');
    rest = lines.pop();
    for (const line of lines) read(line.trimEnd());
  });
  from.on('end', () => read(rest));
}

function readResult(seen, line) {
  const running = /^running (\d+) tests?$/.exec(line);
  if (running) { seen.selected ??= Number(running[1]); return; }
  const summary = /^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured;/.exec(line);
  if (summary) {
    // A test can print the summary of a program that it started.
    if (summary.slice(1).reduce((sum, count) => sum + Number(count), 0) === seen.selected) seen.complete = true;
    return;
  }
  // Output of a test can stand between its name and its result.
  for (const [, name] of line.matchAll(/(?:^|\s)test (\S+)(?: - should panic)? \.\.\./g)) seen.open.push(name);
  if (/(?:^|\W)(?:ok|FAILED)(?: <[\d.]+s>)?$/.test(line) || /\.\.\. ignored\b/.test(line)) {
    const name = /(?:^|\s)test (\S+)/.test(line) ? seen.open.pop() : seen.open.shift();
    if (name) seen.finished.add(name);
  }
}

function report(seen, code, signal) {
  const listed = spawnSync(program, [...args, '--list'], { env, encoding: 'utf8', maxBuffer: 1 << 28 });
  const names = [...(listed.stdout ?? '').matchAll(/^(.+): (?:test|benchmark)\r?$/gm)].map(match => match[1]);
  const without = names.filter(name => !seen.finished.has(name));
  const oneThread = args.includes('--test-threads=1');
  const running = seen.overflowed ?? (oneThread ? seen.open.at(-1) : undefined);
  const known = { 0xC00000FD: 'stack overflow', 0xC0000005: 'access violation', 0xC0000409: 'fail fast' }[code];
  const end = signal ?? (code > 255 ? `0x${code.toString(16).toUpperCase()}` : `exit code ${code}`);
  process.stdout.write(`\n::error title=Test program did not finish::${basename(program)} ended with ${end}` +
    `${known ? ` (${known})` : ''}, ${without.length} of ${seen.selected ?? names.length} tests have no result.` +
    `${running ? ` Running: ${running}` : ''}\n` + without.map(name => `no result: ${name}\n`).join(''));
}
