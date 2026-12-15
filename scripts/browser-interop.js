import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const suites = [
  path.join(rootDir, 'test/browser.interop.v1.test.js'),
  path.join(rootDir, 'test/browser.interop.v2.test.js')
]

const started = performance.now()
const result = spawnSync(process.execPath, ['--test', ...suites], {
  cwd: rootDir,
  stdio: 'inherit'
})

if (result.status !== 0) {
  process.exit(result.status ?? 1)
}

const elapsedMs = Math.round(performance.now() - started)
console.log(`browser-interop v1+v2 ok (${elapsedMs}ms)`)
