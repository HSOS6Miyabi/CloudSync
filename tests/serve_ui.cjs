// Run with node tests/serve_ui.cjs <cloudsync.exe>. Uses only a temporary
// local share, a loopback port and a disposable headless browser profile.
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const { once } = require('node:events')
const { spawn } = require('node:child_process')
const { createInterface } = require('node:readline')
const { randomUUID } = require('node:crypto')
const assert = require('node:assert/strict')
const { chromium } = require('../tools/wps-email-login/node_modules/playwright-core')

async function main() {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'serve-ui-'))
  const root = path.join(folder, 'public')
  fs.mkdirSync(root)
  const pass = randomUUID()
  const server = spawn(process.argv[2] || 'target/debug/cloudsync', [
    'serve', '--root', root, '--state', path.join(folder, 'state'), '--listen', '127.0.0.1:0',
  ], {
    windowsHide: true,
    env: { ...process.env, CLOUDSYNC_SERVE_PASSWORD: pass, CLOUDSYNC_SERVE_USER: 'admin' },
  })
  let browser
  try {
    const [line] = await once(createInterface({ input: server.stderr }), 'line', { signal: AbortSignal.timeout(30000) })
    const base = line.match(/http:\/\/127\.0\.0\.1:\d+/)?.[0]
    assert.ok(base, line)
    browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'chrome', headless: true })
    const page = await browser.newPage({ viewport: { width: 1024, height: 768 } })
    page.setDefaultTimeout(10000)
    const errors = []
    page.on('pageerror', e => errors.push(e.message))

    const sample = Array.from({ length: 5000 }, (_, i) => ({
      name: '数据表' + (i * 173 % 5000) + '.csv', dir: false, size: i, mtime: 123456,
    }))
    let fail = false
    await page.route('**/api/list?*', route => route.fulfill(fail ? { status: 404 } : { json: sample }))
    await page.goto(base)
    const first = page.locator('#items .name span').first()
    await first.waitFor()
    assert.equal(await first.textContent(), '数据表0.csv')
    await page.click('#view')
    await page.click('[data-sort=size]')
    await page.click('[data-sort=size]')
    assert.equal(await first.textContent(), '数据表' + (4999 * 173 % 5000) + '.csv')
    await page.click('[data-sort=name]')
    await page.click('#view')
    assert.equal(await first.textContent(), '数据表0.csv')
    assert.equal(await page.locator('#items .row').count(), 100)
    assert.equal(await page.locator('#pages').textContent(), '50')
    await page.click('#next')
    assert.equal(await first.textContent(), '数据表100.csv')
    await page.fill('#page', '50')
    await page.press('#page', 'Enter')
    assert.equal(await first.textContent(), '数据表4900.csv')
    assert.ok(await page.isDisabled('#next'))
    await page.fill('#search', '数据表930.')
    assert.equal(await first.textContent(), '数据表930.csv')
    assert.ok(await page.isHidden('#pager'))
    for (const width of [320, 375, 560, 768, 1200]) {
      await page.setViewportSize({ width, height: 768 })
      for (let view = 0; view < 2; view++) {
        assert.equal(await page.evaluate(() => document.body.scrollWidth <= innerWidth), true, 'overflow at ' + width)
        const link = page.getByRole('button', { name: /复制链接 数据表930/ })
        const menu = page.getByRole('button', { name: /更多操作 数据表930/ })
        assert.ok(await link.isVisible() || await menu.isVisible())
        assert.ok(await page.isVisible('[data-sort=mtime]'))
        assert.ok(await page.isVisible('[data-sort=size]'))
        await page.click('#view')
      }
    }
    fail = true
    await page.click('#refresh')
    await page.getByText('重新加载', { exact: true }).waitFor()
    await page.fill('#search', '')
    await page.click('#view')
    assert.match(await page.textContent('#items'), /目录不存在/)
    await page.unroute('**/api/list?*')
    await page.getByText('重新加载', { exact: true }).click()
    await page.getByText('此目录为空', { exact: true }).waitFor()

    await page.click('#account')
    await page.fill('#pass', pass)
    await page.click('#ok')
    await page.waitForSelector('#controls:visible')
    await page.reload()
    await page.waitForSelector('#controls:visible')
    await page.click('#new')
    await page.fill('#filename', 'CON.txt')
    await page.click('#ok')
    await page.waitForSelector('#error:not(:empty)')
    await page.fill('#filename', '新建文件夹')
    await page.click('#ok')
    await first.waitFor()
    assert.ok(fs.statSync(path.join(root, '新建文件夹')).isDirectory())
    await page.getByRole('button', { name: /更多操作 新建文件夹/ }).click()
    await page.getByText('重命名', { exact: true }).click()
    await page.fill('#filename', '已重命名')
    await page.click('#ok')
    await page.getByText('已重命名', { exact: true }).waitFor()
    assert.ok(fs.statSync(path.join(root, '已重命名')).isDirectory())

    // A destination picker must remain bounded and searchable in a large share.
    await page.setViewportSize({ width: 320, height: 640 })
    const choices = Array.from({ length: 1200 }, (_, i) => ({ name: '备份' + i, dir: true }))
    fs.mkdirSync(path.join(root, '备份1199'))
    await page.getByRole('button', { name: /更多操作 已重命名/ }).click()
    await page.route('**/api/list?*', route => route.fulfill({ json: choices }))
    await page.getByText('复制到…', { exact: true }).click()
    await page.waitForSelector('#filterFolders:visible')
    assert.equal(await page.locator('#folders button').count(), 50)
    await page.click('#folderPages button:last-child')
    assert.equal(await page.locator('#folders button').first().textContent(), '备份50')
    await page.fill('#filterFolders', '备份1199')
    assert.equal(await page.locator('#folders button').count(), 1)
    assert.ok(await page.evaluate(() => {
      const form = document.querySelector('dialog')
      return form.scrollWidth <= form.clientWidth && form.getBoundingClientRect().width <= innerWidth
    }))
    await page.unroute('**/api/list?*')
    await page.click('#folders button')
    await page.waitForSelector('#ok:enabled')
    await page.click('#ok')
    await page.waitForSelector('#modal', { state: 'hidden' })
    assert.ok(fs.statSync(path.join(root, '备份1199', '已重命名')).isDirectory())
    assert.ok(fs.statSync(path.join(root, '已重命名')).isDirectory())

    const token = await page.evaluate(() => sessionStorage.getItem('serve'))
    const headers = { Authorization: token }
    const api = async (op, extra = {}, body) => fetch(base + '/api/parts?' +
      new URLSearchParams({ op, path: 'resumed.bin', ...extra }), { method: 'POST', headers, body })
    const { id } = await (await api('begin', { size: 6 << 20, resumable: true })).json()
    assert.ok(id)
    const meta = { id, n: 1, len: 7 }
    const old = await (await api('relay', meta, 'initial')).json()
    const changed = await (await api('relay', meta, 'changed')).json()
    assert.ok(old.tag && changed.tag && old.tag !== changed.tag)
    const state = await (await api('status', { id })).json()
    assert.equal(state.tags[1], changed.tag)
    const finish = tag => api('finish', { ...meta, verify_tags: true }, JSON.stringify([tag]))
    assert.equal((await finish(old.tag)).status, 409)
    assert.equal(fs.existsSync(path.join(root, 'resumed.bin')), false)
    assert.ok((await finish(changed.tag)).ok)
    assert.equal(fs.readFileSync(path.join(root, 'resumed.bin'), 'utf8'), 'changed')
    // An expired tab must not retain administrator controls across reload.
    await fetch(base + '/api/logout', { method: 'POST', headers })
    await page.reload()
    await page.waitForFunction(() => !sessionStorage.getItem('serve'))
    assert.ok(await page.isHidden('#controls'))
    assert.deepEqual(errors, [])
    console.log('Serve browser paging, responsive actions, error recovery, session and part consistency passed')
  } finally {
    await browser?.close()
    if (server.exitCode === null && server.pid) {
      const exited = once(server, 'exit')
      server.kill()
      await exited
    }
    fs.rmSync(folder, { recursive: true, force: true })
  }
}
main().catch(e => { console.error(e); process.exitCode = 1 })
