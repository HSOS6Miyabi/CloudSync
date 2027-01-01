// Prebuild the real third-party feature graph without compiling project sources.
// Run Cargo from the checkout so .cargo/config.toml and target flags still apply.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const root = fileURLToPath(new URL('../', import.meta.url));
const cache = join(root, 'target');
const { values } = parseArgs({ options: {
  profile: { type: 'string' },
  features: { type: 'string', default: 'webdav-http3' },
  target: { type: 'string' },
  jobs: { type: 'string', short: 'j' },
  offline: { type: 'boolean' },
  tests: { type: 'boolean' },
  check: { type: 'boolean' },
  json: { type: 'boolean' },
} });

const { packages } = JSON.parse(execFileSync('cargo',
  ['metadata', '--locked', '--no-deps', '--format-version', '1'],
  { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
const names = new Set(packages.map(pkg => pkg.name));
mkdirSync(cache, { recursive: true });
const temp = mkdtempSync(join(cache, 'prewarm-'));
function writeStub(path, contents) {
  if (isAbsolute(path) || path.startsWith('..')) throw new Error('Not in workspace: ' + path);
  const dest = join(temp, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, contents);
}
try {
  // Keep local dependency edges (including SDK feature unification), but give
  // the empty stand-ins distinct package IDs. Never replace real SDK artifacts.
  for (const path of ['Cargo.lock', ...packages.map(pkg => relative(root, pkg.manifest_path))]) {
    const source = readFileSync(join(root, path), 'utf8');
    // Leave directory components like sdk/protocol-digest untouched.
    const shadow = source.replace(/(?<![\w/-])[\w-]+/g, word => names.has(word) ? 'prewarm-' + word : word);
    writeStub(path, shadow);
  }
  for (const pkg of packages) {
    writeStub(join(relative(root, dirname(pkg.manifest_path)), 'src/lib.rs'), '');
    for (const target of pkg.targets) {
      if (target.kind.includes('bin')) writeStub(relative(root, target.src_path), 'fn main() {}');
    }
  }
  writeStub('build.rs', 'extern crate cc; fn main() {}');
  // Cargo fingerprints path dependencies relative to the workspace root.
  // Keep that relative path and the source mtimes without copying the vendor tree.
  const vendor = join(root, 'sdk', 'vendor');
  if (existsSync(vendor)) symlinkSync(vendor, join(temp, 'sdk', 'vendor'), 'junction');
  const args = [values.check ? 'check' : 'build', '--locked', '--manifest-path', join(temp, 'Cargo.toml'),
    '--target-dir', join(temp, 'artifacts'), '--config', 'build.build-dir=' + JSON.stringify(cache),
    '--profile', values.profile ?? (values.tests ? 'test' : 'release-fast'),
    values.tests ? '--tests' : '--lib'];
  for (const key of ['features', 'target', 'jobs']) {
    if (values[key]) args.push('--' + key, values[key]);
  }
  if (values.offline) args.push('--offline');
  if (values.json) args.push('--message-format=json');
  const result = spawnSync('cargo', args, { cwd: root, stdio: 'inherit' });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(temp, { recursive: true, force: true });
}
