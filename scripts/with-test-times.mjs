// Cargo test runner for tests/gated-fixtures.ps1. libtest reports durations only
// with RUSTC_BOOTSTRAP, and setting that for Cargo itself would rebuild the
// dependencies whose build scripts watch it. Only the test process gets it.
import { spawnSync } from 'node:child_process';

const [program, ...args] = process.argv.slice(2);
const result = spawnSync(program, args, { stdio: 'inherit', env: { ...process.env, RUSTC_BOOTSTRAP: '1' } });
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
