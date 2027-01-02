// Cargo test runner for tests/gated-fixtures.ps1. libtest reports durations only
// with RUSTC_BOOTSTRAP, and setting that for Cargo itself would rebuild the
// dependencies whose build scripts watch it. Only the test process gets it.
import { spawnSync } from 'node:child_process';
import { writeSync } from 'node:fs';

const [program, ...args] = process.argv.slice(2);
// Nesting can occur if a test itself invokes Cargo. Only the outer wrapper
// emits count delimiters; the last libtest summary before its end is its own.
const outer = !process.env.CLOUDSYNC_OUTER_TEST_PROGRAM;
if (outer) writeSync(1, 'Counting one test program\n');
const result = spawnSync(program, args, { stdio: 'inherit',
  env: { ...process.env, CLOUDSYNC_OUTER_TEST_PROGRAM: '1', RUSTC_BOOTSTRAP: '1' } });
const status = result.status ?? 1;
if (outer) writeSync(1, 'Finished counting one test program: exit ' + status + '\n');
if (result.error) throw result.error;
process.exitCode = status;

