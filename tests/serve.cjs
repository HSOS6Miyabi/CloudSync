// Run after cargo build with Node 20+ and curl with --aws-sigv4.
const assert = require('node:assert/strict')
const { spawn, execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const { tmpdir } = require('node:os')
const { once } = require('node:events')
const { createInterface } = require('node:readline')
const { randomUUID } = require('node:crypto')

async function run() {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'cloudsync-serve-'))
  const password = randomUUID()
  const root = path.join(dir, 'share')
  fs.mkdirSync(path.join(root, 'public', '.cloudsync-direct'), { recursive: true })
  fs.writeFileSync(path.join(root, 'private'), 'outside')
  const config = path.join(dir, 'storage.json')
  fs.writeFileSync(config, JSON.stringify({ backend: 'local', processor_family: 'cloudsync', options: { root } }))
  const exe = process.argv[2] || 'target/debug/cloudsync' + (process.platform === 'win32' ? '.exe' : '')
  const proc = spawn(
    exe,
    [
      'serve',
      '--storage',
      config,
      '--prefix',
      'public',
      '--state',
      path.join(dir, 'state'),
      '--listen',
      '127.0.0.1:0',
    ],
    {
      env: { ...process.env, CLOUDSYNC_SERVE_PASSWORD: password },
      windowsHide: true,
    },
  )
  try {
    const lines = createInterface({ input: proc.stderr })
    const [line] = await once(lines, 'line', { signal: AbortSignal.timeout(15000) })
    const base = line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0]
    assert.ok(base, line)
    const basic = 'Basic ' + Buffer.from('admin:' + password).toString('base64')
    async function request(method, url, status, auth, headers = {}, body) {
      if (auth) headers.Authorization = auth
      const res = await fetch(base + url, { method, headers, body })
      assert.equal(res.status, status, method + ' ' + url + ' returned ' + res.status)
      return res.text()
    }
    assert.match(await request('GET', '/', 200), /CloudSync/)
    assert.deepEqual(JSON.parse(await request('GET', '/api/list', 200)), [])
    await request('GET', '/api/list?path=..', 400)
    await request('GET', '/dav/.cloudsync-direct/owner.json', 403)
    await request('GET', '/dav/private', 404)
    await request('PUT', '/dav/file', 401)
    await request('POST', '/api/login', 401, 'Basic invalid')
    const token = await request('POST', '/api/login', 200, basic)
    const scratch = '/dav/.cloudsync-upload-' + randomUUID().replaceAll('-', '')
    await request('PUT', scratch, 201, token, {}, 'pending')
    await request('GET', scratch, 404)
    assert.deepEqual(JSON.parse(await request('GET', '/api/list', 200)), [])
    await request('DELETE', scratch, 204, token)
    // Exercise the HTTP read path as well as the logical stat/list layer.
    const share = path.join(root, 'public')
    const literal = '电影 %20%2F'
    fs.writeFileSync(path.join(share, literal), 'literal target')
    fs.writeFileSync(path.join(share, 'literal.strm'), literal + '\n')
    fs.writeFileSync(path.join(share, 'url.strm'), 'https://example.org/d/' + encodeURIComponent(literal) + '\n')
    for (const name of ['literal.strm', 'url.strm']) {
      assert.equal(await request('GET', '/dav/' + name, 200), 'literal target')
      fs.unlinkSync(path.join(share, name))
    }
    fs.unlinkSync(path.join(share, literal))
    const outside = path.join(dir, 'outside %20')
    fs.writeFileSync(outside, 'do not serve')
    const link = path.join(share, 'outside')
    try {
      fs.symlinkSync(outside, link, 'file')
    } catch (e) {
      if (process.platform !== 'win32' || e.code !== 'EPERM') throw e
    }
    if (fs.existsSync(link)) {
      assert.equal(await request('GET', '/dav/outside.strma', 200), outside + '\n')
      assert.equal(await request('GET', '/dav/outside.strma', 206, null, { Range: 'bytes=-4' }), '%20\n')
      fs.unlinkSync(link)
    }
    await request('MKCOL', '/dav/sub', 201, token)
    await request('PUT', '/dav/file', 201, token, {}, 'abcdef')
    await request('PUT', '/dav/file', 412, token, { 'If-None-Match': '*' }, 'oops')
    assert.equal(await request('GET', '/dav/file', 206, null, { Range: 'bytes=1-3' }), 'bcd')
    await request('PROPFIND', '/dav/', 207, basic, { Depth: '1' })
    await request('COPY', '/dav/file', 201, basic, { Destination: base + '/dav/sub/copy' })
    await request('MOVE', '/dav/sub/copy', 201, basic, { Destination: base + '/dav/moved' })
    await request('MOVE', '/dav/sub', 409, basic, { Destination: base + '/dav/' })
    assert.equal(await request('GET', '/dav/moved', 200), 'abcdef')
    await request('DELETE', '/dav/moved', 204, token)
    await request('POST', '/api/logout', 204, token)
    await request('DELETE', '/dav/file', 401, token)
    await request('GET', '/cloudsync/file', 403, null, { 'x-amz-date': '20260101T000000Z' })
    function s3(method, key, status, body) {
      const args = [
        '--noproxy',
        '*',
        '-sS',
        '--aws-sigv4',
        'aws:amz:us-east-1:s3',
        '-u',
        'admin:' + password,
        '-X',
        method,
        '-i',
        '-w',
        '%{http_code}',
        base + '/cloudsync/' + key,
      ]
      if (body) args.push('-H', 'Expect:', '--data-binary', '@-')
      const raw = execFileSync('curl', args, { input: body, encoding: 'utf8', windowsHide: true })
      assert.equal(raw.slice(-3), String(status), raw.slice(0, 600))
      return raw
    }
    const begin = () => s3('POST', 'large?uploads', 200).match(/<UploadId>([^<]+)/)[1]
    const id = begin()
    assert.ok(s3('GET', '?uploads', 200).includes(id))
    const part = (n, data) =>
      s3('PUT', 'large?partNumber=' + n + '&uploadId=' + id, 200, data).match(/etag:\s*"([^"]+)"/i)[1]
    const first = part(1, Buffer.alloc(5 * 1024 * 1024, 65)),
      second = part(2, 'end')
    const finish = (tag, status) =>
      s3(
        'POST',
        'large?uploadId=' + id,
        status,
        '<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"' +
          tag +
          '"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"' +
          second +
          '"</ETag></Part></CompleteMultipartUpload>',
      )
    finish('wrong', 400)
    await request('GET', '/dav/large', 404)
    assert.match(s3('GET', 'large?uploadId=' + id, 200), /<PartNumber>2/)
    const completed = finish(first, 200)
    const validator = s3('GET', '?list-type=2&prefix=large', 200).match(/<ETag>([^<]+)/)[1]
    assert.ok(completed.includes(validator))
    assert.equal(await request('GET', '/dav/large', 206, null, { Range: 'bytes=5242879-' }), 'Aend')
    s3('DELETE', 'large?uploadId=' + begin(), 204)
    s3('DELETE', 'large', 204)
    // Exercise CloudSync's own clients against the same process.
    const profiles = [
      {
        backend: 's3',
        processor_family: 'cloudsync',
        options: {
          endpoint: base,
          bucket: 'cloudsync',
          region: 'us-east-1',
          disable_config_load: 'true',
          disable_ec2_metadata: 'true',
        },
        credentials: { access_key_id: 'LAB_USER', secret_access_key: 'LAB_PASS' },
      },
      {
        backend: 'webdav',
        processor_family: 'cloudsync',
        options: { endpoint: base + '/dav/' },
        credentials: { username: 'LAB_USER', password: 'LAB_PASS' },
      },
    ]
    for (const profile of profiles) {
      const client = path.join(dir, profile.backend + '.json')
      fs.writeFileSync(client, JSON.stringify(profile))
      const out = execFileSync(exe, ['storage-test', '--storage', client, '--write'], {
        env: { ...process.env, LAB_USER: 'admin', LAB_PASS: password, NO_PROXY: '127.0.0.1' },
        windowsHide: true,
        encoding: 'utf8',
        timeout: 30000,
      })
      assert.match(out, /Storage connection test passed/)
    }
    console.log('serve web, WebDAV and S3 checks passed')
  } finally {
    if (proc.exitCode === null) {
      const stopped = once(proc, 'exit')
      proc.kill()
      await stopped
    }
    fs.rmSync(dir, { recursive: true, force: true })
  }
}
run().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
