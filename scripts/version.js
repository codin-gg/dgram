import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'

const rootPkg = JSON.parse(readFileSync('package.json', 'utf8'))
const v = process.env.npm_new_version ?? rootPkg.version
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'))

lock.name = rootPkg.name
lock.version = v
if (lock.packages?.['']) {
  lock.packages[''].name = rootPkg.name
  lock.packages[''].version = v
}

const bump = (entry) => {
  entry.version = v
  if (entry.dependencies) {
    for (const dep of Object.keys(entry.dependencies)) {
      if (dep.startsWith('@dgram/')) entry.dependencies[dep] = `^${v}`
    }
  }
}

const staged = []
for (const dir of readdirSync('packages')) {
  const key = `packages/${dir}`
  const file = `${key}/package.json`
  const pkg = JSON.parse(readFileSync(file, 'utf8'))
  bump(pkg)
  if (lock.packages?.[key]) bump(lock.packages[key])
  writeFileSync(file, JSON.stringify(pkg, null, 2) + '\n')
  staged.push(file)
}

writeFileSync('package-lock.json', JSON.stringify(lock, null, 2) + '\n')
if (process.env.npm_lifecycle_event === 'version' && process.env.npm_config_git_tag_version !== 'false') {
  execFileSync('git', ['add', ...staged])
}
