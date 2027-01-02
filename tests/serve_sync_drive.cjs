// Automated verification for crates/serve/src/serve/index.html (P0-C, P1-A, P1-B).
// Run: node tests/serve_sync_drive.cjs
'use strict'

const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

const HTML_PATH = path.resolve(__dirname, '..', 'crates', 'serve', 'src', 'serve', 'index.html')
const html = fs.readFileSync(HTML_PATH, 'utf8')

// ---------------------------------------------------------------------------
// 1. Static offline & hygiene checks
// ---------------------------------------------------------------------------
assert.doesNotMatch(html, /<script[^>]+src\s*=\s*["']?https?:/i, 'must not embed external script CDNs')
assert.doesNotMatch(html, /<link[^>]+href\s*=\s*["']?https?:/i, 'must not embed external stylesheet/font CDNs')
assert.doesNotMatch(html, /fonts\.googleapis\.com/i, 'must not reference Google Fonts')

// Check no duplicate id="..." in HTML markup outside <script>.
const htmlNoScript = html.replace(/<script[\s\S]*?<\/script>/gi, '')
const seenIds = new Set()
for (const m of htmlNoScript.matchAll(/\bid="([^"]+)"/g)) {
  assert.ok(!seenIds.has(m[1]), 'duplicate HTML id: ' + m[1])
  seenIds.add(m[1])
}

const scriptMatches = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)]
assert.equal(scriptMatches.length, 1, 'expected exactly one inline <script> block')
const jsSource = scriptMatches[0][1]

// Verify no classic browser alert/confirm/prompt calls in inline JS.
assert.doesNotMatch(jsSource, /(?:^|[^\w.])(?:alert|confirm|prompt)\s*\(/, 'must not use classic alert/confirm/prompt')

// Parse inline JS syntax cleanly.
const compiled = new vm.Script(jsSource, { filename: 'crates/serve/src/serve/index.html' })
console.log('[OK] static offline hygiene, unique IDs, and vm.Script syntax parse passed')

// ---------------------------------------------------------------------------
// 2. Minimal DOM + fetch sandbox to execute the exact inline script
// ---------------------------------------------------------------------------
const activeTimers = new Set()
function makeSandbox(fetchImpl) {
  const elements = new Map()
  function makeNode(tag, id = '') {
    const attrs = new Map()
    const classes = new Set()
    const listeners = new Map()
    const children = []
    const node = {
      tagName: String(tag || 'DIV').toUpperCase(),
      id,
      hidden: false,
      disabled: false,
      checked: false,
      indeterminate: false,
      value: '',
      textContent: '',
      title: '',
      max: 100,
      min: 0,
      scrollLeft: 0,
      scrollWidth: 0,
      scrollTop: 0,
      open: false,
      style: {},
      dataset: {},
      children,
      classList: {
        add: (...c) => c.forEach((x) => classes.add(x)),
        remove: (...c) => c.forEach((x) => classes.delete(x)),
        toggle: (x, force) => {
          const on = force !== undefined ? Boolean(force) : !classes.has(x)
          if (on) classes.add(x)
          else classes.delete(x)
          return on
        },
        contains: (x) => classes.has(x),
      },
      get className() {
        return [...classes].join(' ')
      },
      set className(v) {
        classes.clear()
        String(v || '').split(/\s+/).filter(Boolean).forEach((x) => classes.add(x))
      },
      setAttribute: (k, v) => attrs.set(k, String(v)),
      getAttribute: (k) => attrs.get(k) ?? null,
      removeAttribute: (k) => attrs.delete(k),
      append: (...items) => {
        for (const it of items) children.push(it)
      },
      replaceChildren: (...items) => {
        children.length = 0
        for (const it of items) children.push(it)
      },
      addEventListener: (ev, fn) => {
        const list = listeners.get(ev) || []
        list.push(fn)
        listeners.set(ev, list)
      },
      removeEventListener: () => {},
      querySelector: () => null,
      querySelectorAll: () => [],
      closest: () => null,
      focus: () => {},
      select: () => {},
      scrollIntoView: () => {},
      showModal: () => { node.open = true },
      close: () => { node.open = false },
      get lastElementChild() { return children[children.length - 1] || makeNode('DIV') },
      get childElementCount() { return children.length },
      get parentElement() { return makeNode('DIV') },
    }
    return node
  }

  // Pre-seed all HTML IDs with hidden attribute respected.
  for (const m of htmlNoScript.matchAll(/<([a-z0-9-]+)\b([^>]*\bid="([^"]+)"[^>]*)>/gi)) {
    const [, tag, attrStr, id] = m
    const n = makeNode(tag, id)
    if (/\bhidden\b/i.test(attrStr)) n.hidden = true
    elements.set(id, n)
  }

  const memStorage = () => {
    const map = new Map()
    return {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => map.set(k, String(v)),
      removeItem: (k) => map.delete(k),
    }
  }

  const document = {
    getElementById: (id) => {
      if (!elements.has(id)) elements.set(id, makeNode('DIV', id))
      return elements.get(id)
    },
    querySelector: () => makeNode('DIV'),
    querySelectorAll: () => [],
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    createDocumentFragment: () => makeNode('FRAGMENT'),
    body: makeNode('BODY'),
  }

  const sandbox = {
    document,
    location: { origin: 'http://127.0.0.1:8080', hash: '' },
    localStorage: memStorage(),
    sessionStorage: memStorage(),
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    navigator: { clipboard: { writeText: async () => {} } },
    crypto: require('node:crypto').webcrypto,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    AbortController,
    Intl,
    BigInt,
    Date,
    Math,
    JSON,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Map,
    Set,
    Promise,
    Error,
    setTimeout: (fn, ms, ...args) => {
      const h = setTimeout(() => { activeTimers.delete(h); fn(...args) }, ms)
      activeTimers.add(h)
      return h
    },
    clearTimeout: (h) => {
      activeTimers.delete(h)
      clearTimeout(h)
    },
    queueMicrotask,
    fetch: fetchImpl,
    XMLHttpRequest: function MockXHR() {},
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    console,
  }
  sandbox.window = sandbox
  sandbox.globalThis = sandbox
  const ctx = vm.createContext(sandbox)
  compiled.runInContext(ctx)
  return { sandbox, elements, ctx }
}

const flush = () => new Promise((r) => setTimeout(r, 30))

async function main() {
  // -------------------------------------------------------------------------
  // 3. Legacy mode (404 on /_cloudsync/sync/v1/workspaces)
  // -------------------------------------------------------------------------
  const legacyCalls = []
  const legacy = makeSandbox(async (u) => {
    legacyCalls.push(String(u))
    if (String(u).startsWith('/_cloudsync/sync/v1/')) {
      return { ok: false, status: 404, json: async () => ({}) }
    }
    if (String(u).startsWith('/api/list')) {
      return { ok: true, status: 200, json: async () => [] }
    }
    if (String(u).startsWith('/_cloudsync/info')) {
      return { ok: true, status: 200, json: async () => ({ source: 'root', preprocess: {} }) }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  })
  await flush()
  assert.ok(legacyCalls.some((u) => u === '/_cloudsync/sync/v1/workspaces'), 'should auto-detect workspaces')
  assert.equal(legacy.elements.get('syncBar').hidden, true, 'legacy 404 must keep #syncBar hidden')
  assert.equal(legacy.elements.get('problemPanel').hidden, true, 'legacy 404 must keep #problemPanel hidden')
  assert.equal(legacy.elements.get('activityPanel').hidden, true, 'legacy 404 must keep #activityPanel hidden')
  assert.equal(legacy.elements.get('uploadPanel').hidden, true, 'legacy 404 must keep #uploadPanel hidden')
  console.log('[OK] legacy 404 mode hides all sync-drive UI cleanly')

  const api = legacy.sandbox.__CLOUDSYNC_SYNC__
  assert.ok(api, 'expected __CLOUDSYNC_SYNC__ helper exports')

  // -------------------------------------------------------------------------
  // 4. Upload curve formula matching src/transfer/limits.rs
  // -------------------------------------------------------------------------
  const MiB = 1024 * 1024
  assert.equal(api.computeThreadsFor(0), 1)
  assert.equal(api.computeThreadsFor(1 * MiB), 1)
  assert.equal(api.computeThreadsFor(32 * MiB - 1), 1)
  assert.equal(api.computeThreadsFor(32 * MiB), 2)
  assert.equal(api.computeThreadsFor(100 * MiB), 2)
  assert.equal(api.computeThreadsFor(128 * MiB), 3)
  assert.equal(api.computeThreadsFor(1000 * MiB), 4)
  assert.equal(api.computeThreadsFor(10000 * MiB), 6)

  const defaultPreview = api.previewThreadCurve()
  assert.deepEqual(
    JSON.parse(JSON.stringify(defaultPreview.map((p) => [p.mib, p.threads]))),
    [[1, 1], [100, 2], [1000, 4], [10000, 6]]
  )

  const custom = { threshold_mib: 8, growth: 2, threads_per_file: 4 }
  assert.equal(api.computeThreadsFor(8 * MiB - 1, custom), 1)
  assert.equal(api.computeThreadsFor(8 * MiB, custom), 2)
  assert.equal(api.computeThreadsFor(16 * MiB, custom), 3)
  assert.equal(api.computeThreadsFor(32 * MiB, custom), 4)
  assert.equal(api.computeThreadsFor(10000 * MiB, custom), 4)
  assert.equal(
    api.computeThreadsFor(BigInt('18446744073709551615'), { threshold_mib: 8, growth: 2, threads_per_file: 3 }),
    3
  )
  console.log('[OK] upload curve formula matches src/transfer/limits.rs')

  // Check distinct stage labels
  assert.equal(api.UPLOAD_STAGE_LABELS.received, '已接收')
  assert.equal(api.UPLOAD_STAGE_LABELS.persisted, '本地落盘')
  assert.equal(api.UPLOAD_STAGE_LABELS.verifying, '核对中')
  assert.equal(api.UPLOAD_STAGE_LABELS.confirmed, '远端已确认')

  // -------------------------------------------------------------------------
  // 5. Bounded concurrent upload coordinator
  // -------------------------------------------------------------------------
  let inFlight = 0
  let maxInFlight = 0
  const activeNames = new Set()
  let dupOverlap = false
  const dirCalls = []
  const abortedTasks = []
  const progressBeforeConfirm = []

  const coord = api.createUploadCoordinator({
    getLimits: () => ({ files: 2, threads_per_file: 4, threshold_mib: 32, growth: 4 }),
    ensureDir: async (dir) => {
      dirCalls.push(dir)
      await new Promise((r) => setTimeout(r, 10))
    },
    onAbort: async (task) => {
      abortedTasks.push(task.relPath)
    },
    uploadFile: async (task, signal, helpers) => {
      inFlight += 1
      maxInFlight = Math.max(maxInFlight, inFlight)
      if (activeNames.has(task.targetPath)) dupOverlap = true
      activeNames.add(task.targetPath)
      try {
        helpers.setProgress(task.size, 'received')
        progressBeforeConfirm.push({ relPath: task.relPath, progress: task.progress, stage: task.stage })
        if (task.relPath === 'fail.bin') {
          await new Promise((r) => setTimeout(r, 15))
          throw Error('simulated network drop')
        }
        if (task.relPath === 'cancel-me.bin') {
          await new Promise((resolve, reject) => {
            const t = setTimeout(resolve, 200)
            signal.addEventListener('abort', () => { clearTimeout(t); reject(Error('aborted')) }, { once: true })
          })
        } else {
          await new Promise((r) => setTimeout(r, 25))
        }
        helpers.setStage('verifying')
        await new Promise((r) => setTimeout(r, 5))
        helpers.setStage('confirmed')
      } finally {
        activeNames.delete(task.targetPath)
        inFlight -= 1
      }
    },
  })

  const added = coord.enqueue([
    { file: { name: 'a.bin', size: 100 }, relPath: 'sub/dir/a.bin' },
    { file: { name: 'b.bin', size: 100 }, relPath: 'sub/dir/b.bin' },
    { file: { name: 'dup.bin', size: 100 }, relPath: 'dup.bin' },
    { file: { name: 'dup.bin', size: 100 }, relPath: 'dup.bin' },
    { file: { name: 'fail.bin', size: 100 }, relPath: 'fail.bin' },
    { file: { name: 'cancel-me.bin', size: 100 }, relPath: 'cancel-me.bin' },
  ], 'root')

  // Wait until cancel-me starts, then cancel it
  await new Promise((r) => setTimeout(r, 5))
  const cancelTask = added.find((t) => t.relPath === 'cancel-me.bin')
  await coord.cancel(cancelTask.id)

  await new Promise((r) => setTimeout(r, 220))
  const states = new Map()
  for (const t of coord.getTasks()) {
    states.set(t.id, t)
  }
  assert.ok(maxInFlight <= 2, 'must enforce F=2 max parallel uploads, got ' + maxInFlight)
  assert.equal(dupOverlap, false, 'same-name targets must be serialized')
  assert.deepEqual(dirCalls, ['root', 'root/sub', 'root/sub/dir'], 'parent dir creation must be deduplicated')
  assert.equal(abortedTasks.includes('cancel-me.bin'), true, 'cancel must release quota via onAbort')
  assert.equal(added[0].status, 'confirmed', 'sibling a.bin must confirm')
  assert.equal(added[1].status, 'confirmed', 'sibling b.bin must confirm')
  assert.equal(added[2].status, 'confirmed', 'first dup.bin must confirm')
  assert.equal(added[3].status, 'confirmed', 'second dup.bin must confirm')
  assert.equal(added[4].status, 'failed', 'fail.bin must be isolated as failed')
  assert.equal(added[5].status, 'cancelled', 'cancel-me.bin must be cancelled')
  for (const snap of progressBeforeConfirm) {
    assert.ok(snap.progress < 100, 'must never show 100% before remote confirmation for ' + snap.relPath)
  }
  assert.equal(coord.getActiveCount(), 0, 'all slots must be released after batch settles')
  console.log('[OK] concurrent upload coordinator (F cap, same-name lock, dir dedup, isolation, cancel)')

  // -------------------------------------------------------------------------
  // 6. Missing-item batch confirmation modal math (4 with 1 protected)
  // -------------------------------------------------------------------------
  const missing = api.normalizeMissingBatch({
    items: [
      { id: '1', path: 'docs/a.txt', protected: false },
      { id: '2', path: 'docs/b.txt', protected: false },
      { id: '3', path: 'docs/c.txt', protected: false },
      { id: '4', path: 'docs/locked.txt', protected: true, protection_reason: '本地已修改' },
    ],
  })
  assert.equal(missing.total, 4)
  assert.equal(missing.deleteCount, 3)
  assert.equal(missing.restoreCount, 4)
  assert.equal(missing.protectedCount, 1)
  assert.equal(missing.needsCheckbox, true)
  assert.equal(missing.deleteLabel, '同步删除 3 项')
  assert.equal(missing.restoreLabel, '恢复 4 项')

  const singleMissing = api.normalizeMissingBatch({ items: [{ id: '1', path: 'only.txt' }] })
  assert.equal(singleMissing.needsCheckbox, false, 'single missing item needs no checkbox')
  console.log('[OK] missing-item batch modal math (4-with-1-protected -> delete=3, restore=4)')

  // -------------------------------------------------------------------------
  // 7. Conflict 5-choice preview/payload & capability gating
  // -------------------------------------------------------------------------
  const allChoices = api.filterConflictChoices({ allow_replace_local: true, allow_replace_remote: true })
  assert.deepEqual(
    Array.from(allChoices.map((c) => c.value)),
    ['details', 'keep_both', 'keep_latest', 'keep_remote', 'keep_local']
  )
  const noLocalReplace = api.filterConflictChoices({ allow_replace_local: false, allow_replace_remote: true })
  assert.deepEqual(Array.from(noLocalReplace.map((c) => c.value)), ['details', 'keep_both', 'keep_local'])
  const roChoices = api.filterConflictChoices({ readonly: true })
  assert.deepEqual(Array.from(roChoices.map((c) => c.value)), ['details', 'keep_both'])

  assert.equal(api.resolveConflictChoice({ local_time: 1000, remote_time: 1000 }, 'keep_latest'), 'keep_both')
  assert.equal(api.resolveConflictChoice({ local_time: 0, remote_time: 1000 }, 'keep_latest'), 'keep_both')
  assert.equal(api.resolveConflictChoice({ local_time: 1000, remote_time: -1 }, 'keep_latest'), 'keep_both')
  assert.equal(api.resolveConflictChoice({ local_time: 2000, remote_time: 1000 }, 'keep_latest'), 'keep_local')
  assert.equal(api.resolveConflictChoice({ local_time: 1000, remote_time: 2000 }, 'keep_latest'), 'keep_remote')

  const preview = api.previewConflictBatch([
    { id: 'a', path: 'a.txt', local_time: 1000, remote_time: 1000 },
    { id: 'b', path: 'b.txt', local_time: 2000, remote_time: 1000 },
    { id: 'c', path: 'c.txt', local_time: 1000, remote_time: 2000 },
  ], 'keep_latest')
  assert.equal(preview.keepBoth, 1)
  assert.equal(preview.keepLocal, 1)
  assert.equal(preview.keepRemote, 1)

  const p1 = api.buildConflictPayload({
    generation: 'gen-42',
    batchId: 'review-7',
    expectedRevision: 5,
    itemIds: ['a', 'c'],
    choice: 'keep_both',
  })
  const p2 = api.buildConflictPayload({
    generation: 'gen-42',
    batchId: 'review-7',
    expectedRevision: 5,
    itemIds: ['a', 'c'],
    choice: 'keep_both',
  })
  assert.equal(p1.kind, 'resolve_conflicts')
  assert.equal(p1.generation, 'gen-42')
  assert.equal(p1.batch_id, 'review-7')
  assert.equal(p1.expected_revision, 5)
  assert.deepEqual(Array.from(p1.item_ids), ['a', 'c'])
  assert.equal(p1.choice, 'keep_both')
  assert.ok(p1.request_id && p2.request_id && p1.request_id !== p2.request_id, 'request_id must be unique per submission')
  console.log('[OK] conflict 5-choice preview, tie -> keep_both, capability gating, payload')

  // -------------------------------------------------------------------------
  // 8. Red > yellow ancestor rollup & deduplication
  // -------------------------------------------------------------------------
  const rolled1 = api.rollupProblems([
    { workspace_id: 'w1', category: 'network', batch_id: 'b1', stage: 'upload', severity: 'error', path: 'a/b/err.bin' },
    { workspace_id: 'w1', category: 'network', batch_id: 'b1', stage: 'upload', severity: 'error', path: 'a/b/err.bin' },
    { workspace_id: 'w1', category: 'conflict', batch_id: 'c1', stage: 'review', severity: 'warning', path: 'a/b/warn.txt' },
  ])
  assert.equal(rolled1.items.length, 2, 'duplicate (ws, category, batch_id, stage) must dedup')
  assert.equal(rolled1.byPath.get('a/b').severity, 'error')
  assert.equal(rolled1.byPath.get('a').severity, 'error')
  assert.equal(rolled1.byPath.get('').severity, 'error')

  // Clear the red error -> ancestor must fall back to yellow warning!
  const rolled2 = api.rollupProblems([
    { workspace_id: 'w1', category: 'conflict', batch_id: 'c1', stage: 'review', severity: 'warning', path: 'a/b/warn.txt' },
  ])
  assert.equal(rolled2.byPath.get('a/b').severity, 'warning')
  assert.equal(rolled2.byPath.get('a').severity, 'warning')
  assert.equal(rolled2.byPath.get('').severity, 'warning')

  const rolled3 = api.rollupProblems([])
  assert.equal(rolled3.byPath.size, 0)
  console.log('[OK] red > yellow ancestor rollup & deduplication')

  // -------------------------------------------------------------------------
  // 9. Error actions, chunk validation, exclusions, SSE parser
  // -------------------------------------------------------------------------
  for (const k of ['network', 'upload_unconfirmed', 'auth', 'quota', 'preprocessor', 'conflict']) {
    const acts = api.errorActionsFor(k)
    assert.ok(acts.length >= 1)
    assert.ok(acts.every((a) => !a.label.includes('清空索引')), 'never suggest clearing index')
  }
  assert.equal(api.errorActionsFor('upload_unconfirmed')[0].label, '核对上传并继续')
  assert.equal(api.errorActionsFor('auth')[0].label, '重新登录')
  assert.equal(api.errorActionsFor('quota')[0].label, '检查可用空间')
  assert.equal(api.errorActionsFor('preprocessor')[0].label, '检查前处理设置')
  assert.equal(api.errorActionsFor('network')[0].label, '立即重试')

  assert.equal(api.validateChunkConfig(4, 4), '')
  assert.equal(api.validateChunkConfig(64, 128), '')
  assert.notEqual(api.validateChunkConfig(6, 64), '')
  assert.notEqual(api.validateChunkConfig(64, 32), '')

  assert.deepEqual(Array.from(api.exclusionActionsFor({ scope: 'in_scope', exclusion: 'none' })), ['exclude'])
  assert.deepEqual(Array.from(api.exclusionActionsFor({ scope: 'in_scope', exclusion: 'manual' })), ['unexclude'])
  assert.deepEqual(Array.from(api.exclusionActionsFor({ scope: 'in_scope', exclusion: 'inherited' })), [])
  assert.deepEqual(Array.from(api.exclusionActionsFor({ scope: 'out_of_scope', exclusion: 'none' })), [])

  const sse = api.parseSseChunks(': keepalive\n\nevent: update\nid: 2\ndata: {"sequence":2}\n\ndata: {"seq')
  assert.equal(sse.events.length, 1)
  assert.equal(sse.events[0].event, 'update')
  assert.equal(JSON.parse(sse.events[0].data).sequence, 2)
  assert.equal(sse.rest, 'data: {"seq')
  console.log('[OK] error actions, chunk 4 MiB validation, exclusions, SSE parser')

  // -------------------------------------------------------------------------
  // 10. Sync-enabled boot: #syncBar visible, CSRF header on POST, no token in SSE URL
  // -------------------------------------------------------------------------
  const syncRequests = []
  const synced = makeSandbox(async (u, init = {}) => {
    const urlStr = String(u)
    syncRequests.push({ url: urlStr, method: init.method || 'GET', headers: init.headers || {} })
    if (urlStr === '/_cloudsync/sync/v1/workspaces') {
      return { ok: true, status: 200, json: async () => ({ workspaces: [{ workspace_id: 'ws-1', name: '资料盘' }] }) }
    }
    if (urlStr === '/_cloudsync/sync/v1/workspaces/ws-1/snapshot') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          workspace_id: 'ws-1',
          name: '资料盘',
          state: 'idle',
          generation: 'gen-1',
          sequence: 3,
          csrf_token: 'csrf-secret-xyz',
          last_success_at: 1700000000,
          limits: { files: 4, threads_per_file: 8, threshold_mib: 32, growth: 4 },
          capabilities: { history: true, preprocessors: true, allow_replace_local: true, allow_replace_remote: true },
          problems: [],
          activities: [],
        }),
      }
    }
    if (urlStr.startsWith('/_cloudsync/sync/v1/workspaces/ws-1/items')) {
      return { ok: true, status: 200, json: async () => ({ items: [] }) }
    }
    if (urlStr.startsWith('/_cloudsync/sync/v1/workspaces/ws-1/events')) {
      return { ok: true, status: 200, body: { getReader: () => ({ read: async () => ({ done: true }) }) } }
    }
    if (urlStr.startsWith('/_cloudsync/sync/v1/workspaces/ws-1/commands')) {
      return { ok: true, status: 202, json: async () => ({ command_id: 'cmd-1' }) }
    }
    if (urlStr.startsWith('/api/list')) {
      return { ok: true, status: 200, json: async () => [] }
    }
    if (urlStr.startsWith('/_cloudsync/info')) {
      return { ok: true, status: 200, json: async () => ({ source: 'root', preprocess: {} }) }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  })
  await flush()
  assert.equal(synced.elements.get('syncBar').hidden, false, 'syncBar must show when workspace exists')
  assert.equal(synced.elements.get('syncWsName').textContent, '资料盘')
  const sseReq = syncRequests.find((r) => r.url.includes('/events'))
  assert.ok(sseReq, 'must connect SSE events stream')
  assert.ok(!/token=|auth=|bearer=/i.test(sseReq.url), 'SSE URL must not carry auth tokens')
  synced.elements.get('syncPauseBtn').onclick()
  await flush()
  const cmdReq = syncRequests.find((r) => r.url.endsWith('/commands'))
  assert.ok(cmdReq, 'pause button must POST /commands')
  assert.equal(cmdReq.headers['X-CloudSync-CSRF'], 'csrf-secret-xyz', 'must send X-CloudSync-CSRF on mutating command')
  console.log('[OK] sync-enabled boot, SSE header-only auth, CSRF header on mutating command')

  console.log('ALL SERVE SYNC-DRIVE TESTS PASSED')
}

main()
  .catch((err) => {
    console.error(err)
    process.exitCode = 1
  })
  .finally(() => {
    for (const h of activeTimers) clearTimeout(h)
    activeTimers.clear()
  })
