const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const read = name => fs.readFileSync(path.join(__dirname, name), 'utf8')
const library = '/*\n' + read('blake3.LICENSE') + '*/\n' + read('blake3.js')
const page = read('index.html').replace('/* CLOUDSYNC_BLAKE3 */', () => library)
const script = page.split('<script>')[1].split('</script>')[0]
new vm.Script(script)
const fingerprint = script.match(/async function fingerprint\(piece\) \{[\s\S]+?\n      \}/)[0]
const context = vm.createContext({ btoa, Uint8Array, canPersist: true, signal: { aborted: false } })
vm.runInContext(library + '\n' + fingerprint, context)
async function check () {
  const tag = hex => 'blake3:' + Buffer.from(hex, 'hex').toString('base64')
  assert.equal(await context.fingerprint(new Blob(['abc'])),
    tag('6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'))
  const data = new Uint8Array(4 * 1024 * 1024 + 1)
  const expected = tag(Buffer.from(context.CloudSyncHash.blake3(data)).toString('hex'))
  assert.equal(await context.fingerprint(new Blob([data])), expected)
  data[data.length - 1]++
  assert.notEqual(await context.fingerprint(new Blob([data])), expected)
  context.signal.aborted = true
  await assert.rejects(context.fingerprint(new Blob([data])))
  context.canPersist = false
  assert.equal(await context.fingerprint(new Blob([data])), null)
}
check().then(() => console.log('PASS browser BLAKE3 resume fingerprints'))
