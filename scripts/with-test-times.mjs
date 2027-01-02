// Cargo test runner for tests/gated-fixtures.ps1. libtest reports durations only
// with RUSTC_BOOTSTRAP, and setting that for Cargo itself would rebuild the
// dependencies whose build scripts watch it. Only the test process gets it.
import { spawnSync } from 'node:child_process';
import { writeSync } from 'node:fs';

const [program, ...args] = process.argv.slice(2);
// The count of tests that follows belongs to this program. Later ones come from tests
// that start the program again.
writeSync(1, 'Counting one test program\n');
const result = spawnSync(program, args, { stdio: 'inherit', env: { ...process.env, RUSTC_BOOTSTRAP: '1' } });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
