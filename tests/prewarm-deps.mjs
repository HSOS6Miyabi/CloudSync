// Offline regression with a cold, disposable cache. The only registry crates
// used here already belong to the real CloudSync graph.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
mkdirSync(join(root, 'target'), { recursive: true });
const cwd = mkdtempSync(join(root, 'target', 'deps-test-'));
function put(path, text) {
  mkdirSync(dirname(join(cwd, path)), { recursive: true });
  writeFileSync(join(cwd, path), text);
}
function run(cmd, ...args) {
  const env = { ...process.env };
  delete env.CARGO_TARGET_DIR;
  delete env.CARGO_BUILD_BUILD_DIR;
  const result = spawnSync(cmd, args, { cwd, env, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim().split(/\r?\n/).filter(Boolean).map(JSON.parse)
    .filter(x => x.reason === 'compiler-artifact');
}
const manifest = name => '[package]\nname="' + name + '"\nversion="0.1.0"\nedition="2021"\n';
try {
  put('scripts/prewarm-deps.mjs', readFileSync(join(root, 'scripts/prewarm-deps.mjs')));
  put('Cargo.toml', manifest('cloudsync') + `
[workspace]
members=["sdk/rust","sdk/transfer-io","sdk/protocol-digest"]
exclude=["sdk/vendor/sample", "crates/vendor/cc"]
[features]
webdav-http3=[]
[profile.release-fast]
inherits="release"
[build-dependencies]
cc="1"
[dependencies]
wps365-sdk={path="sdk/rust"}
cloudsync-transfer-io={path="sdk/transfer-io"}
protocol-digest={path="sdk/protocol-digest"}
sample={path="sdk/vendor/sample"}
[patch.crates-io]
cc={path="crates/vendor/cc"}
`);
  put('sdk/vendor/sample/Cargo.toml', manifest('sample'));
  put('sdk/vendor/sample/src/lib.rs', '');
  // A patched registry crate, in a folder next to workspace members.
  put('crates/vendor/cc/Cargo.toml', manifest('cc').replace('0.1.0', '1.99.0'));
  put('crates/vendor/cc/src/lib.rs', '');
  put('sdk/transfer-io/Cargo.toml', manifest('cloudsync-transfer-io'));
  put('sdk/transfer-io/src/lib.rs', '');
  put('sdk/protocol-digest/Cargo.toml', manifest('protocol-digest'));
  put('sdk/protocol-digest/src/lib.rs', 'compile_error!("do not compile protocol code during prewarm");');
  put('sdk/rust/Cargo.toml', manifest('wps365-sdk') + '[dependencies]\nitoa="1"\nsample={path="../vendor/sample"}\n');
  put('sdk/rust/src/lib.rs', 'compile_error!("must not compile the SDK during prewarm");');
  put('src/main.rs', 'fn main() { wps365_sdk::call(); }');
  put('build.rs', 'extern crate cc; fn main() {}');
  run('cargo', 'generate-lockfile', '--offline');
  const warm = run(process.execPath, 'scripts/prewarm-deps.mjs', '--offline', '--json');
  assert(warm.some(x => x.target.name === 'itoa' && !x.fresh));
  assert(!warm.some(x => x.target.name === 'wps365_sdk'));
  put('sdk/protocol-digest/src/lib.rs', '');
  for (const dir of ['first', 'second']) {
    put('sdk/rust/src/lib.rs', 'pub fn call() { println!("' + dir + '"); }');
    const actual = run('cargo', 'fast', '--offline', '--target-dir', dir, '--message-format=json');
    const deps = actual.filter(x => x.package_id.startsWith('registry+'));
    assert(deps.some(x => x.target.name === 'itoa'));
    assert(deps.every(x => x.fresh));
    for (const name of ['sample', 'cc']) assert(actual.some(x => x.target.name === name && x.fresh), name);
    assert(actual.some(x => x.target.name === 'wps365_sdk' && !x.fresh));
  }
  // Explicit dedicated build directory: the same isolated fixture graph
  // warms independently; a spaced path is passed as one Cargo config argument.
  const isolated = join(cwd, 'target', 'seat-cache owned space');
  put('outside/retained.txt', 'foreign fixture bytes');
  const alias = join(cwd, 'target', 'seat-cache linked');
  symlinkSync(join(cwd, 'outside'), alias, 'junction');
  for (const bad of ['target/relative', join(cwd, 'outside'), join(cwd, 'target'), join(cwd, 'target', 'debug'), alias]) {
    const rejected = spawnSync(process.execPath, ['scripts/prewarm-deps.mjs', '--graph', '--build-dir', bad], { cwd, encoding: 'utf8' });
    assert.notEqual(rejected.status, 0, 'invalid explicit build directory: ' + bad);
  }
  assert.equal(readFileSync(join(cwd, 'outside', 'retained.txt'), 'utf8'), 'foreign fixture bytes');
  const isolatedWarm = run(process.execPath, 'scripts/prewarm-deps.mjs', '--offline', '--json', '--build-dir', isolated);
  assert(isolatedWarm.some(x => x.target.name === 'itoa' && !x.fresh));
  const isolatedBuild = run('cargo', 'build', '--locked', '--offline', '--profile', 'release-fast', '--features', 'webdav-http3', '--bins',
    '--config', 'build.build-dir=' + JSON.stringify(isolated), '--target-dir', 'isolated-out', '--message-format=json');
  assert(isolatedBuild.some(x => x.target.name === 'itoa' && x.fresh));
  assert(isolatedBuild.filter(x => x.package_id.startsWith('registry+')).every(x => x.fresh));
  run(process.execPath, 'scripts/prewarm-deps.mjs', '--offline', '--json', '--tests', '--features=');
  const tests = run('cargo', 'cached-test', '--no-run', '--offline', '--target-dir', 'tests-out', '--message-format=json');
  assert(tests.some(x => x.target.name === 'itoa' && x.fresh));
  const dev = run('cargo', 'cached-build', '--offline', '--target-dir', 'dev-out', '--message-format=json');
  assert(dev.some(x => x.target.name === 'itoa' && x.fresh));
  // The cache key follows the third-party graph, not the crates that use it.
  const graph = () => {
    const result = spawnSync(process.execPath, ['scripts/prewarm-deps.mjs', '--graph'], { cwd, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout;
  };
  const before = graph();
  const workspace = readFileSync(join(cwd, 'Cargo.toml'), 'utf8');
  put('Cargo.toml', workspace.replace('members=[', 'members=["crates/moved",'));
  put('crates/moved/Cargo.toml', manifest('moved') + '[dependencies]\nitoa="1"\nwps365-sdk={path="../../sdk/rust"}\n');
  put('crates/moved/src/lib.rs', 'compile_error!("must not compile a new member during prewarm");');
  run('cargo', 'generate-lockfile', '--offline');
  assert.equal(graph(), before);
  const moved = run(process.execPath, 'scripts/prewarm-deps.mjs', '--offline', '--json', '--tests', '--features=');
  assert(moved.filter(x => x.package_id.startsWith('registry+')).every(x => x.fresh));
  put('crates/moved/Cargo.toml', manifest('moved') + '[dependencies]\nitoa={version="1",features=["no-panic"]}\n');
  assert.notEqual(graph(), before);
  console.log('Passed cold prewarm, SDK exclusion and reuse across two output directories.');
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
