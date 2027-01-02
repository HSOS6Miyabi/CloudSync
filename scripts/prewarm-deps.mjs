// Prebuild the real third-party feature graph without compiling project sources.
// Run Cargo from the checkout so .cargo/config.toml and target flags still apply.
import { execFileSync, spawnSync } from 'node:child_process';
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const root = fileURLToPath(new URL('../', import.meta.url));
const defaultCache = join(root, 'target');
const { values } = parseArgs({ options: {
  profile: { type: 'string' },
  'build-dir': { type: 'string' },
  features: { type: 'string', default: 'webdav-http3' },
  target: { type: 'string' },
  jobs: { type: 'string', short: 'j' },
  offline: { type: 'boolean' },
  tests: { type: 'boolean' },
  check: { type: 'boolean' },
  json: { type: 'boolean' },
  graph: { type: 'boolean' },
  vendored: { type: 'boolean' },
} });

// This explicit option is for a caller-owned persistent seat build directory,
// not a new output directory or an alias of another mutable Cargo cache.
// A direct child keeps it outside the default Cargo profile directories and
// avoids following nested links. The existing default behavior is unchanged.
function explicitBuildDirectory(value) {
  if (!isAbsolute(value)) throw new Error('--build-dir must be absolute');
  const candidate = resolve(value);
  const name = relative(defaultCache, candidate);
  if (!name || isAbsolute(name) || name.startsWith('..') || dirname(name) !== '.' ||
      /^(debug|release|release-fast|tmp|prewarm-.*|deps-test-.*)$/i.test(name)) {
    throw new Error('--build-dir must be a dedicated direct child of this workspace target directory');
  }
  const verifyOrdinary = (path, expected) => {
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (stat && (!stat.isDirectory() || stat.isSymbolicLink() || relative(expected, realpathSync(path)) !== '')) {
      throw new Error('--build-dir must not use a symlink, junction or aliased target directory');
    }
  };
  const actualRoot = realpathSync(root);
  const actualTarget = join(actualRoot, 'target');
  verifyOrdinary(defaultCache, actualTarget);
  verifyOrdinary(candidate, join(actualTarget, basename(candidate)));
  return candidate;
}
const cache = values['build-dir'] === undefined ? defaultCache : explicitBuildDirectory(values['build-dir']);

// Third-party sources in this repository are what the workspace excludes.
const vendored = (readFileSync(join(root, 'Cargo.toml'), 'utf8').match(/^exclude\s*=\s*\[([^\]]*)\]/m)?.[1] ?? '')
  .split(',').map(path => path.trim().replaceAll('"', '')).filter(Boolean);
if (values.vendored) {
  console.log(vendored.join('\n'));
  process.exit();
}

const { packages } = JSON.parse(execFileSync('cargo',
  ['metadata', '--locked', '--no-deps', '--format-version', '1'],
  { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
const names = new Set(packages.map(pkg => pkg.name));

// --graph prints what decides the third-party layer and stops. CI hashes it for
// the cache key. Workspace members are left out: moving code and its dependencies
// into another member prints the same text.
if (values.graph) {
  const text = path => readFileSync(join(root, path), 'utf8').replaceAll('\r', '');
  const requests = new Set();
  for (const pkg of packages) {
    for (const dep of pkg.dependencies) {
      if (names.has(dep.name)) continue;
      requests.add(JSON.stringify([dep.name, dep.req, dep.kind, dep.target, dep.optional,
        dep.uses_default_features, [...dep.features].sort()]));
    }
    for (const item of Object.values(pkg.features).flat()) {
      if (item.startsWith('dep:') || (item.includes('/') && !names.has(item.split('/')[0].replace('?', '')))) requests.add(item);
    }
  }
  const locked = text('Cargo.lock').split('\n\n').filter(entry => entry.includes('\nsource = '));
  const settings = text('Cargo.toml').split(/^(?=\[)/m).filter(table => /^\[(profile|patch)\b/.test(table));
  console.log([...[...requests].sort(), ...locked, ...settings, text('scripts/prewarm-deps.mjs')].map(part => part.trim()).join('\n'));
  process.exit();
}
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
      const path = relative(root, target.src_path);
      if (target.kind.some(kind => kind === 'bin' || kind === 'custom-build')) writeStub(path, 'fn main() {}');
      else if (target.kind.some(kind => kind === 'lib' || kind === 'proc-macro')) writeStub(path, '');
    }
  }
  // Cargo fingerprints path dependencies relative to the workspace root.
  // Keep that relative path and the source mtimes without copying the sources.
  for (const path of vendored) {
    mkdirSync(dirname(join(temp, path)), { recursive: true });
    symlinkSync(join(root, path), join(temp, path), 'junction');
  }
  const args = [values.check ? 'check' : 'build', '--locked', '--manifest-path', join(temp, 'Cargo.toml'),
    '--target-dir', join(temp, 'artifacts'), '--config', 'build.build-dir=' + JSON.stringify(cache),
    '--profile', values.profile ?? (values.tests ? 'test' : 'release-fast'),
    // Tests run for every member, and their development dependencies differ.
    ...(values.tests ? ['--workspace', '--tests'] : ['--lib'])];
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
