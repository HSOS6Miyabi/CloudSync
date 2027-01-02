// Build the test programs of the workspace once, and run them on another machine.
//
//   node scripts/test-programs.mjs build --lib --test unix_socket
//   node scripts/test-programs.mjs pack tests.tar.zst
//   node scripts/test-programs.mjs unpack tests.tar.zst
//   node scripts/test-programs.mjs run --lib some::filter -- --test-threads=1
//   node scripts/test-programs.mjs path p6_direct_pack_split_acceptance
//
// build and run take the options of `cargo test`. Several builds add to one list.
// run starts the programs as Cargo does: in the directory of their package, with the
// same lines in the output. It is not cargo nextest, because that gives every test a
// process of its own. Many tests here share state within a process, and
// tests/gated-fixtures.ps1 counts what libtest reports.
//
// Programs contain absolute paths of the checkout and of target/debug/cloudsync, so
// both machines need the same checkout path. The hosted runners of one system have it.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const list = join(root, 'target/test-programs.json');
const [command, ...args] = process.argv.slice(2);

function fail(message) {
  console.error(`::error::${message}`);
  process.exit(1);
}

function spawn(program, parameters, options = {}) {
  const result = spawnSync(program, parameters, { cwd: root, stdio: 'inherit', maxBuffer: 1 << 30, ...options });
  if (result.error) throw result.error;
  return result;
}

// The options of cargo test that CI uses. Anything else is refused, not ignored.
function select(parameters) {
  const end = parameters.indexOf('--');
  const selection = { kinds: new Set(), tests: [], features: [], filter: [], keepGoing: false,
    libtest: end < 0 ? [] : parameters.slice(end + 1) };
  const options = end < 0 ? [...parameters] : parameters.slice(0, end);
  while (options.length) {
    const [option, inline] = options.shift().split(/=(.*)/s);
    const value = () => inline ?? options.shift() ?? fail(`${option} needs a value`);
    switch (option) {
      case 'test': case '--locked': case '--workspace': break;
      case '--no-fail-fast': selection.keepGoing = true; break;
      case '--lib': selection.kinds.add('lib'); break;
      case '--bins': selection.kinds.add('bin'); break;
      case '--examples': selection.kinds.add('example'); break;
      case '--test': selection.tests.push(value()); break;
      case '--features': selection.features.push(...value().split(',')); break;
      default:
        if (option.startsWith('-')) fail(`test-programs.mjs does not know ${option}`);
        selection.filter.push(option);
    }
  }
  if (!selection.kinds.size && !selection.tests.length) fail('Name the test programs: --lib, --bins, --examples or --test');
  return selection;
}

function programs() {
  if (!existsSync(list)) fail('No test programs here. Run build or unpack first');
  return JSON.parse(readFileSync(list, 'utf8'));
}

function build() {
  const { features } = select(args);
  const result = spawn('cargo', ['test', '--locked', '--workspace', ...args, '--no-run',
    '--message-format=json-render-diagnostics'], { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8' });
  if (result.status !== 0) process.exit(result.status ?? 1);
  const known = new Map((existsSync(list) ? programs() : []).map(program => [program.file, program]));
  for (const line of result.stdout.split('\n')) {
    if (!line.startsWith('{')) continue;
    const message = JSON.parse(line);
    if (message.reason !== 'compiler-artifact' || !message.executable) continue;
    const path = file => relative(root, file).replaceAll('\\', '/');
    known.set(path(message.executable), {
      file: path(message.executable),
      name: message.target.name,
      kind: message.target.kind.find(kind => ['bin', 'example', 'test'].includes(kind)) ?? 'lib',
      source: path(message.target.src_path),
      directory: path(dirname(message.manifest_path)),
      // Without the test profile it is the product, which some tests start.
      test: message.profile.test,
      features: features.toSorted(),
    });
  }
  writeFileSync(list, JSON.stringify([...known.values()], null, 1));
  console.log(`${known.size} programs in target/test-programs.json`);
}

function tool(program, ...parameters) {
  if (spawn(program, parameters).status !== 0) fail(`${program} failed`);
}

// zstd runs on its own, because not every tar on a Windows runner knows it.
function pack() {
  const names = 'target/test-programs.txt';
  // tests/gated-fixtures.ps1 -Parts notes there how many tests each part has to start.
  const notes = ['target/test-programs.json', 'target/test-parts.json'].filter(file => existsSync(join(root, file)));
  writeFileSync(join(root, names), [...notes, ...programs().map(program => program.file)].join('\n') + '\n');
  tool('tar', '-cf', 'target/test-programs.tar', '-T', names);
  tool('zstd', '-q', '-f', '-T0', '-3', '--rm', 'target/test-programs.tar', '-o', args[0] ?? fail('Name the archive'));
}

function unpack() {
  mkdirSync(join(root, 'target'), { recursive: true });
  tool('zstd', '-q', '-f', '-d', args[0] ?? fail('Name the archive'), '-o', 'target/test-programs.tar');
  tool('tar', '-xf', 'target/test-programs.tar');
  console.log(`${programs().length} programs unpacked`);
}

function path() {
  const program = programs().find(program => program.test && program.name === args[0]);
  console.log(join(root, (program ?? fail(`The archive has no ${args[0]}`)).file));
}

function run() {
  const wanted = select(args);
  const matches = program => program.test && (wanted.kinds.has(program.kind) ||
    program.kind === 'test' && wanted.tests.some(name => name === '*' || name === program.name));
  // A program can be there with different features. Take the build that has all
  // wanted ones and the fewest others.
  const chosen = new Map();
  for (const program of programs().filter(matches)) {
    if (!wanted.features.every(feature => program.features.includes(feature))) continue;
    const key = [program.directory, program.kind, program.name].join('\0');
    const other = chosen.get(key);
    if (!other || program.features.length < other.features.length) chosen.set(key, program);
  }
  const named = [...chosen.values()].map(program => program.name);
  const missing = wanted.tests.filter(name => name !== '*' && !named.includes(name));
  if (!chosen.size || missing.length) fail(`The archive has no such test program: ${missing.join(', ') || args.join(' ')}`);
  let failed = 0;
  // Set by tests/gated-fixtures.ps1, which measures the time of every test.
  const wrapper = process.env.CLOUDSYNC_TEST_RUNNER;
  for (const program of chosen.values()) {
    const file = join(root, program.file);
    const source = relative(join(root, program.directory), join(root, program.source));
    console.error(`     Running ${program.kind === 'test' ? '' : 'unittests '}${source} (${relative(root, file)})`);
    const parameters = [...wanted.filter, ...wanted.libtest];
    const directory = join(root, program.directory);
    const { status } = spawn(wrapper ? process.execPath : file, wrapper ? [wrapper, file, ...parameters] : parameters,
      { cwd: directory, env: { ...process.env, CARGO_MANIFEST_DIR: directory } });
    if (status === 0) continue;
    failed++;
    const target = program.kind === 'test' ? `--test ${program.name}` : program.kind === 'lib' ? '--lib' : `--${program.kind} ${program.name}`;
    console.error(`error: test failed, to rerun pass \`${target}\` (exit code ${status})`);
    if (!wanted.keepGoing) break;
  }
  process.exit(failed ? 101 : 0);
}

({ build, pack, unpack, run, path }[command] ?? (() => fail('Use build, pack, unpack, run or path')))();
