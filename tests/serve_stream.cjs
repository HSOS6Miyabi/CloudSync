// Reproducible loopback transfer and recovery tests. Node 20+, curl with SigV4.
// Set SERVE_MIB, SERVE_CLIENTS and SERVE_EACH_MIB for large/high-concurrency runs.
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path')
const { spawn, spawnSync, execFileSync } = require('node:child_process'),
  { once } = require('node:events')
const { randomUUID, createHash } = require('node:crypto'),
  { createInterface } = require('node:readline')
const assert = require('node:assert/strict')
const exe = path.resolve(
  process.argv[2] || 'target/debug/cloudsync' + (process.platform === 'win32' ? '.exe' : ''),
)
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'cloudsync-wire-'))
const pass = randomUUID(),
  auth = 'Basic ' + Buffer.from('admin:' + pass).toString('base64')
const share = path.join(base, 'public')
fs.mkdirSync(share)
const mb = 1024 * 1024,
  active = new Set()
const clients = Number(process.env.SERVE_CLIENTS || 8)
async function serve(name, options, extra = []) {
  const state = path.join(base, 'state-' + name)
  const env = {
    ...process.env,
    CLOUDSYNC_SERVE_PASSWORD: pass,
    LAB_USER: 'admin',
    LAB_PASS: pass,
    NO_PROXY: '127.0.0.1',
  }
  let args = ['--root', share]
  if (options) {
    const cfg = path.join(base, name + '.json')
    fs.writeFileSync(cfg, JSON.stringify(options))
    args = ['--storage', cfg]
  }
  const p = spawn(
    exe,
    [
      'serve',
      ...args,
      '--state',
      state,
      '--listen',
      '127.0.0.1:0',
      ...(extra.includes('--transfers') ? [] : ['--transfers', String(Math.max(clients, 8))]),
      ...extra,
    ],
    { env, windowsHide: true },
  )
  active.add(p)
  const lines = createInterface({ input: p.stderr })
  const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(30000) })
  lines.on('line', (l) => console.error(name, l))
  const url = line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0]
  assert.ok(url, line)
  return { url, p, state }
}
async function stop(p) {
  if (p.exitCode === null && !p.signalCode) {
    const done = once(p, 'exit')
    p.kill()
    await done
  }
  active.delete(p)
}
function peak(p) {
  if (process.platform === 'win32')
    return Number(
      execFileSync(
        'powershell.exe',
        ['-NoProfile', '-Command', '(Get-Process -Id ' + p.pid + ').PeakWorkingSet64'],
        { windowsHide: true, encoding: 'utf8' },
      ),
    )
  if (process.platform === 'linux')
    return Number(fs.readFileSync('/proc/' + p.pid + '/status', 'utf8').match(/VmHWM:\s+(\d+)/)[1]) * 1024
  return null
}
async function roundtrip(s, key, len, redirect = false, seed = 1) {
  const block = Buffer.alloc(256 * 1024, seed)
  const input = createHash('sha256'),
    output = createHash('sha256')
  async function* source() {
    for (let off = 0; off < len; off += block.length) {
      block.writeUInt32LE(off / block.length, 0)
      const slice = Buffer.from(block.subarray(0, Math.min(block.length, len - off)))
      input.update(slice)
      yield slice
    }
  }
  const url = s.url + '/dav/' + encodeURIComponent(key)
  const put = await fetch(url, {
    method: 'PUT',
    headers: { Authorization: auth, 'Content-Length': String(len), 'If-None-Match': '*' },
    body: source(),
    duplex: 'half',
  })
  assert.equal(
    put.status,
    201,
    'PUT ' + key + ' returned ' + put.status + ' ' + (await put.text()).slice(0, 160),
  )
  let get = await fetch(url, { redirect: 'manual' })
  if (redirect) {
    assert.equal(get.status, 302, 'expected direct download, got ' + get.status)
    assert.ok(get.headers.get('location').includes('X-Amz-Signature'))
    get = await fetch(get.headers.get('location'))
  }
  assert.equal(get.status, 200, 'GET ' + key + ' returned ' + get.status)
  let bytes = 0
  for await (const b of get.body) {
    output.update(b)
    bytes += b.length
  }
  assert.equal(bytes, len)
  const hash = input.digest('hex')
  assert.equal(output.digest('hex'), hash)
  return hash
}
async function measure(s, label, count, size, redirect = false) {
  const start = Date.now()
  let maxState = 0
  function sample() {
    let total = 0
    for (const f of fs.readdirSync(s.state, { recursive: true })) {
      try {
        const st = fs.statSync(path.join(s.state, f))
        if (st.isFile()) total += st.size
      } catch {}
    }
    maxState = Math.max(total, maxState)
  }
  const timer = setInterval(sample, 100)
  try {
    const hashes = await Promise.all(
      Array.from({ length: count }, (_, i) => roundtrip(s, label + i + '.bin', size, redirect, i + 1)),
    )
    sample()
    console.log(
      JSON.stringify({
        label,
        count,
        bytesEach: size,
        elapsedMs: Date.now() - start,
        peakRssBytes: peak(s.p),
        peakStateBytes: maxState,
        verified: hashes.length,
        sha256: hashes[0],
      }),
    )
  } finally {
    clearInterval(timer)
  }
}
function sign(s, method, key, status, data, headers = []) {
  const args = [
    '-sS',
    '--noproxy',
    '*',
    '--aws-sigv4',
    'aws:amz:us-east-1:s3',
    '-u',
    'admin:' + pass,
    '-X',
    method,
    '-i',
    '-w',
    '%{http_code}',
    s.url + '/cloudsync/' + key,
  ]
  for (const h of headers) args.push('-H', h)
  if (data) args.push('-H', 'Expect:', '--data-binary', '@-')
  const out = execFileSync('curl', args, { input: data, windowsHide: true, encoding: 'utf8' })
  assert.ok([status].flat().map(String).includes(out.slice(-3)), out.slice(0, 500))
  return out
}
// Hold a conditional PUT open long enough for a different client to win.
// Watching the private temporary sibling confirms the request passed its
// initial precondition before we send the second PUT.
async function conditionalWrite(s) {
  const key = 'conditional'
  const etag = sign(s, 'PUT', key, 200, 'before').match(/etag:\s*("[^"]+")/i)[1]
  const source = path.join(base, 'slow.bin')
  fs.writeFileSync(source, Buffer.alloc(mb, 4))
  const slow = spawn('curl', [
    '-sS', '--noproxy', '*', '--aws-sigv4', 'aws:amz:us-east-1:s3',
    '-u', 'admin:' + pass, '-X', 'PUT', '-H', 'If-Match: ' + etag, '-H', 'Expect:',
    '--limit-rate', '384k', '--max-time', '20', '--data-binary', '@' + source,
    '-w', '%{http_code}', s.url + '/cloudsync/' + key,
  ], { windowsHide: true })
  const done = once(slow, 'exit')
  let result = ''
  slow.stdout.setEncoding('utf8').on('data', chunk => { result += chunk })
  try {
    const hasStage = () => fs.readdirSync(share).some(name => name.startsWith('.cloudsync-serve-'))
    for (let i = 0; i < 250 && !hasStage() && slow.exitCode === null; i++) {
      await new Promise(resolve => setTimeout(resolve, 20))
    }
    assert.ok(hasStage(), 'conditional PUT did not start staging: ' + result.slice(-80))
    sign(s, 'PUT', key, 200, 'winner')
    assert.equal((await done)[0], 0)
    assert.equal(result.slice(-3), '412', 'stale conditional PUT reached publication')
    assert.equal(fs.readFileSync(path.join(share, key), 'utf8'), 'winner')
    assert.equal(hasStage(), false)
    console.log('conditional PUT preserves concurrent changes')
  } finally {
    if (slow.exitCode === null) { slow.kill(); await done }
  }
}
// Narrow owned localhost fixture. Test exact BLAKE3 output using the
// independent published BLAKE3 test vector for "abc", not an MD5 ETag guess.
function checksumContract(s) {
  const b3 = '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'
  const md5 = '900150983cd24fb0d6963f7d28e17f72'
  const md5Header = 'Content-MD5: kAFQmDzST7DWlj99KOF/cg=='
  const wrongHeader = 'Content-MD5: 1B2M2Y8AsgTpgAmY7PhCfg=='
  const tagOf = reply => reply.match(/etag:\s*("([^"]+)")/i)[1]
  const key = 'checksum-contract'
  const tag = tagOf(sign(s, 'PUT', key, 200, 'abc'))
  assert.equal(tag, '"' + b3 + '"')
  assert.equal(tagOf(sign(s,'GET',key,200,null,['If-Match: '+tag])),tag)
  sign(s, 'PUT', key, [400,500], 'different', [wrongHeader])
  assert.equal(fs.readFileSync(path.join(share,key),'utf8'),'abc')
  assert.equal(tagOf(sign(s,'PUT',key,200,'abc',[md5Header])),'"' + md5 + '"')
  sign(s,'GET',key,412,null,['If-Match: '+tag])
  assert.equal(tagOf(sign(s,'PUT',key,200,'abc',['If-Match: "'+md5+'"'])),tag)

  const multi='checksum-parts'
  const upload=sign(s,'POST',multi+'?uploads',200).match(/<UploadId>([^<]+)/)[1]
  const part=multi+'?partNumber=1&uploadId='+upload
  sign(s,'PUT',part,[400,500],'abc',[wrongHeader])
  const ptag=tagOf(sign(s,'PUT',part,200,'abc',[md5Header]))
  assert.equal(ptag,tag) // request MD5 checked; part proof still BLAKE3.
  const completed=sign(s,'POST',multi+'?uploadId='+upload,200,
    '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>'+ptag+'</ETag></Part></CompleteMultipartUpload>')
  const combined=completed.match(/<ETag>"([^"]+)"<\/ETag>/)[1]
  assert.match(combined,/^[0-9a-f]{64}-1$/)
  assert.equal(tagOf(sign(s,'GET',multi,200,null,['If-Match: "'+combined+'"'])),'"' + combined + '"')
  assert.equal(fs.readFileSync(path.join(share,multi),'utf8'),'abc')
  console.log('S3_CHECKSUM_CONTRACT_PASS')
}
async function recovery(s, name, options) {
  const key = 'resume-' + name
  const id = sign(s, 'POST', key + '?uploads', 200).match(/<UploadId>([^<]+)/)[1]
  const part = (n, b) =>
    sign(s, 'PUT', key + '?partNumber=' + n + '&uploadId=' + id, 200, b).match(/etag:\s*"([^"]+)"/i)[1]
  const first = part(1, Buffer.alloc(5 * mb, 65))
  await stop(s.p)
  s = await serve(name, options)
  assert.ok(sign(s, 'GET', key + '?uploadId=' + id, 200).includes(first))
  const last = part(2, 'end')
  sign(
    s,
    'POST',
    key + '?uploadId=' + id,
    200,
    '<CompleteMultipartUpload>' +
      [first, last]
        .map((t, i) => '<Part><PartNumber>' + (i + 1) + '</PartNumber><ETag>"' + t + '"</ETag></Part>')
        .join('') +
      '</CompleteMultipartUpload>',
  )
  const reply = await fetch(s.url + '/dav/' + key, { headers: { Range: 'bytes=5242879-' } })
  assert.equal(await reply.text(), 'Aend')
  const copied = 'copy-' + name
  const copyId = sign(s, 'POST', copied + '?uploads', 200).match(/<UploadId>([^<]+)/)[1]
  const result = sign(s, 'PUT', copied + '?partNumber=1&uploadId=' + copyId, 200, null, [
    'x-amz-copy-source: /cloudsync/' + key,
    'x-amz-copy-source-range: bytes=5242879-5242882',
  ])
  const tag = result.match(/<ETag>([^<]+)/)[1]
  sign(
    s,
    'POST',
    copied + '?uploadId=' + copyId,
    200,
    '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>' +
      tag +
      '</ETag></Part></CompleteMultipartUpload>',
  )
  assert.equal(await (await fetch(s.url + '/dav/' + copied)).text(), 'Aend')
  console.log(name, 'restart, multipart integrity and UploadPartCopy passed')
  return s
}
async function direct(s) {
  const key = '浏览器 直传.bin'
  let id = ''
  const api = async (op, extra = {}) => {
    const r = await fetch(s.url + '/api/parts?' + new URLSearchParams({ op, id, path: key, ...extra }), {
      method: 'POST',
      headers: { Authorization: auth },
    })
    assert.equal(r.status, 200, op + ' returned ' + r.status)
    return r.json()
  }
  id = (await api('begin')).id
  assert.ok(id)
  const data = Buffer.alloc(6 * mb, 7)
  const { url } = await api('sign', { n: 1, len: data.length })
  const r = await fetch(url, { method: 'PUT', body: data })
  assert.equal(r.status, 200, 'direct PUT returned ' + r.status + ' ' + (await r.text()))
  await api('receipt', { n: 1, len: data.length, tag: r.headers.get('etag') })
  await api('finish', { n: 1, len: data.length })
  assert.deepEqual(fs.readFileSync(path.join(share, key)), data)
  console.log('presigned direct browser part and completion passed')
}
async function failureChecks() {
  const s = await serve('limits', null, ['--staging-mib', '1', '--transfers', '1'])
  try {
    const req = require('node:http').request(s.url + '/dav/interrupted', {
      method: 'PUT',
      headers: { Authorization: auth, 'Content-Length': String(4 * mb) },
    })
    req.on('error', () => {})
    req.write(Buffer.alloc(mb))
    const delay = (n) => new Promise((r) => setTimeout(r, n))
    await delay(250)
    const busy = await fetch(s.url + '/api/list')
    assert.equal(busy.status, 503)
    assert.equal(busy.headers.get('retry-after'), '1')
    req.destroy()
    await delay(400)
    assert.equal(fs.existsSync(path.join(share, 'interrupted')), false)
    assert.equal(
      fs.readdirSync(share).some((f) => f.startsWith('.cloudsync-serve-')),
      false,
    )
    const id = sign(s, 'POST', 'quota?uploads', 200).match(/<UploadId>([^<]+)/)[1]
    sign(s, 'PUT', 'quota?partNumber=1&uploadId=' + id, 500, Buffer.alloc(2 * mb, 9))
    const saved = sign(s, 'PUT', 'quota?partNumber=1&uploadId=' + id, 200, Buffer.alloc(mb, 7))
    const tag = saved.match(/etag:\s*"([^"]+)"/i)[1]
    const piece = fs.readdirSync(s.state, { recursive: true }).find((f) => f.includes('serve-part-'))
    fs.writeFileSync(path.join(s.state, piece), Buffer.alloc(mb, 8))
    sign(
      s,
      'POST',
      'quota?uploadId=' + id,
      500,
      '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"' +
        tag +
        '"</ETag></Part></CompleteMultipartUpload>',
    )
    assert.equal(fs.existsSync(path.join(share, 'quota')), false)
    sign(s, 'DELETE', 'quota?uploadId=' + id, 204)
    assert.equal(
      fs.readdirSync(s.state, { recursive: true }).some((f) => f.includes('serve-part-')),
      false,
    )
    console.log('admission, cancellation, staging quota and release passed')
  } finally {
    await stop(s.p)
  }
}

// Optional real Chrome test with a loopback CORS reverse proxy over an S3 server.
async function browserCheck(upstream) {
  const unsupported = spawnSync(exe, ['serve', '--root', share, '--listen', '127.0.0.1:0'], {
    env: { ...process.env, CLOUDSYNC_SERVE_PASSWORD: pass, CLOUDSYNC_SERVE_UPLOAD_MODE: 'direct' },
    encoding: 'utf8',
    timeout: 5000,
    windowsHide: true,
  })
  assert.notEqual(unsupported.status, 0)
  assert.match(unsupported.stderr, /requires a native S3 backend/)
  const http = require('node:http')
  const { chromium } = require('../tools/wps-email-login/node_modules/playwright-core')
  const target = new URL(upstream.url)
  let direct = 0,
    relays = 0,
    cors = true
  const proxy = http.createServer((req, res) => {
    const headers = cors
      ? {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'PUT,GET,HEAD,OPTIONS',
          'Access-Control-Allow-Headers': '*',
          'Access-Control-Expose-Headers': 'ETag',
        }
      : {}
    if (req.method === 'OPTIONS') {
      res.writeHead(204, headers)
      res.end()
      return
    }
    if (req.method === 'PUT' && req.url.includes('partNumber=')) {
      if (req.headers.origin) direct++
      else relays++
    }
    const r = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        method: req.method,
        path: req.url,
        headers: req.headers,
      },
      (reply) => {
        res.writeHead(reply.statusCode, { ...reply.headers, ...headers })
        reply.pipe(res)
      },
    )
    r.on('error', () => {
      res.writeHead(502)
      res.end()
    })
    req.pipe(r)
  })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  const chrome = await chromium.launch({ channel: 'chrome', headless: true })
  try {
    const cfg = {
      backend: 's3',
      processor_family: 'cloudsync',
      options: {
        endpoint: 'http://127.0.0.1:' + proxy.address().port,
        bucket: 'cloudsync',
        region: 'us-east-1',
        disable_config_load: 'true',
        disable_ec2_metadata: 'true',
      },
      credentials: { access_key_id: 'LAB_USER', secret_access_key: 'LAB_PASS' },
    }
    const gateway = await serve('browser', cfg)
    const page = await chrome.newPage()
    page.setDefaultTimeout(90000)
    page.on('pageerror', (err) => console.error(err))
    await page.goto(gateway.url)
    await page.click('#account')
    await page.fill('#pass', pass)
    await page.click('#ok')
    await page.waitForSelector('#controls:visible')
    for (const [name, allow] of [
      ['direct.bin', true],
      ['relay.bin', false],
    ]) {
      cors = allow
      const file = path.join(base, name)
      const content = Buffer.alloc(17 * mb + 91, allow ? 17 : 39)
      fs.writeFileSync(file, content)
      await page.setInputFiles('#files', file)
      await page.waitForFunction(
        (n) =>
          !!document.querySelector('#error').textContent ||
          Array.from(document.querySelectorAll('#items .name')).some((a) => a.textContent.trim() === n),
        name,
      )
      assert.equal(await page.locator('#error').textContent(), '')
      assert.deepEqual(fs.readFileSync(path.join(share, name)), content)
    }
    assert.equal(direct, 2)
    assert.equal(relays, 2)
    console.log('Chrome direct upload and CORS fallback verified', { direct, relays })
    for (const policy of ['direct', 'proxy']) {
      const server = await serve('browser-' + policy, cfg, ['--upload-mode', policy])
      const request = async (op, id = '') =>
        fetch(server.url + '/api/parts?' + new URLSearchParams({ op, path: 'policy.bin', id }), {
          method: 'POST',
          headers: { Authorization: auth },
        })
      const plan = await (await request('begin')).json()
      assert.equal(plan.direct, policy === 'direct')
      assert.equal(plan.requireDirect, policy === 'direct')
      const status = await (await request('status', plan.id)).json()
      assert.equal(status.requireDirect, plan.requireDirect)
      assert.equal(status.direct, plan.direct)
      assert.equal((await request(plan.direct ? 'relay' : 'sign', plan.id)).status, 403)
      assert.equal((await request('abort', plan.id)).status, 200)
      await page.goto(server.url)
      await page.click('#account')
      await page.fill('#pass', pass)
      await page.click('#ok')
      await page.waitForSelector('#controls:visible')
      cors = true
      for (const size of [0, 71, 6 * mb]) {
        const name = policy + size + '.bin'
        const content = Buffer.alloc(size, 43)
        await page.setInputFiles('#files', { name, mimeType: 'application/octet-stream', buffer: content })
        await page.waitForFunction(
          (n) => !!document.querySelector('#error').textContent ||
            Array.from(document.querySelectorAll('#items .name')).some((a) => a.textContent.trim() === n),
          name,
        )
        assert.equal(await page.locator('#error').textContent(), '')
        assert.deepEqual(fs.readFileSync(path.join(share, name)), content)
      }
      assert.equal(direct, 5)
      if (plan.direct) {
        cors = false
        await page.setInputFiles('#files', { name: 'blocked.bin', mimeType: 'text/plain', buffer: Buffer.from('blocked') })
        await page.waitForSelector('#error:not(:empty)')
        assert.match(await page.locator('#error').textContent(), /禁止代理/)
        assert.equal(fs.existsSync(path.join(share, 'blocked.bin')), false)
        assert.equal(relays, 2)
        await page.click('#cancel')
      } else {
        assert.ok(relays > 2)
      }
      console.log('Chrome upload policy verified', policy, { direct, relays })
      await stop(server.p)
    }
    await page.goto(upstream.url)
    await page.click('#account')
    await page.fill('#pass', pass)
    await page.click('#ok')
    await page.check('#resume')
    const file = path.join(base, 'resumable.bin')
    const data = Buffer.alloc(18 * mb + 11, 67)
    fs.writeFileSync(file, data)
    let first = 0,
      paused = false
    await page.route('**/api/parts?**', async (route) => {
      const params = new URL(route.request().url()).searchParams
      if (params.get('op') === 'relay') {
        if (params.get('n') === '1') first++
        if (params.get('n') === '2' && !paused) {
          paused = true
          await page.click('#pause')
          await route.abort().catch(() => {})
          return
        }
      }
      await route.continue()
    })
    await page.setInputFiles('#files', file)
    await page.waitForSelector('#modal', { state: 'hidden' })
    assert.ok(paused)
    await page.reload()
    await page.waitForSelector('#controls:visible')
    await page.setInputFiles('#files', file)
    await page.getByText('resumable.bin', { exact: true }).waitFor()
    assert.equal(first, 1)
    assert.deepEqual(fs.readFileSync(path.join(share, 'resumable.bin')), data)
    console.log('Chrome pause, reload and resume verified')
  } finally {
    await chrome.close()
    proxy.closeAllConnections()
    proxy.close()
  }
}

async function run() {
  let upstream = await serve('local')
  const size = Number(process.env.SERVE_MIB || 32) * mb + 113
  const each = Number(process.env.SERVE_EACH_MIB || 8) * mb + 17
  const mode = process.env.SERVE_TEST || 'all'
  if (mode === 'browser') await browserCheck(upstream)
  if (['checksums','all'].includes(mode)) checksumContract(upstream)
  if (['limits', 'all'].includes(mode)) await failureChecks()
  if (['conditional', 'local', 'all'].includes(mode)) await conditionalWrite(upstream)
  if (['local', 'all'].includes(mode)) {
    upstream = await recovery(upstream, 'local')
    await measure(upstream, 'local', 1, size)
    await measure(upstream, 'concurrent', clients, each)
  }
  if (['webdav', 'all'].includes(mode)) {
    const dav = await serve('dav', {
      backend: 'webdav',
      processor_family: 'cloudsync',
      options: { endpoint: upstream.url + '/dav/' },
      credentials: { username: 'LAB_USER', password: 'LAB_PASS' },
    })
    await measure(dav, 'webdav', 1, Math.max(9 * mb, size))
    await stop(dav.p)
  }
  if (['s3', 'wire', 'all'].includes(mode)) {
    const cfg = {
      backend: 's3',
      processor_family: 'cloudsync',
      options: {
        endpoint: upstream.url,
        bucket: 'cloudsync',
        region: 'us-east-1',
        disable_config_load: 'true',
        disable_ec2_metadata: 'true',
      },
      credentials: { access_key_id: 'LAB_USER', secret_access_key: 'LAB_PASS' },
    }
    let gateway = await serve('s3', cfg)
    gateway = await recovery(gateway, 's3', cfg)
    await direct(gateway)
    const proxy = await serve('proxy', cfg, ['--download-mode', 'proxy'])
    const proxied = await fetch(proxy.url + '/dav/copy-s3', { redirect: 'manual' })
    assert.equal(proxied.status, 200)
    assert.equal(await proxied.text(), 'Aend')
    await stop(proxy.p)
    const redirect = await serve('redirect', cfg, ['--download-mode', 'redirect', '--link-ttl', '120'])
    const signed = await fetch(redirect.url + '/dav/copy-s3', { redirect: 'manual' })
    assert.equal(signed.status, 302)
    const link = new URL(signed.headers.get('location'))
    assert.equal(link.searchParams.get('X-Amz-Expires'), '120')
    assert.equal(await (await fetch(link)).text(), 'Aend')
    await stop(redirect.p)
    console.log('forced proxy, redirect and TTL passed')
    if (mode === 'wire') return
    await measure(gateway, 'native', 1, size, true)
    await measure(gateway, 'native-concurrent', clients, each, true)
  }
}
run()
  .catch((e) => {
    console.error(e)
    process.exitCode = 1
  })
  .finally(async () => {
    for (const p of active) await stop(p)
    fs.rmSync(base, { recursive: true, force: true })
  })
