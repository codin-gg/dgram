import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'

const rootPkg = JSON.parse(readFileSync('package.json', 'utf8'))
const cliVer = process.argv[2]?.trim().replace(/^v/, '')
const v = cliVer || process.env.npm_new_version || rootPkg.version
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'))

if (rootPkg.version !== v) {
  rootPkg.version = v
  writeFileSync('package.json', JSON.stringify(rootPkg, null, 2) + '\n')
}

lock.name = rootPkg.name
lock.version = v
if (lock.packages?.['']) {
  lock.packages[''].name = rootPkg.name
  lock.packages[''].version = v
}

const bump = (entry) => {
  entry.version = v
  for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
    if (!entry[field]) continue
    for (const dep of Object.keys(entry[field])) {
      if (dep.startsWith('@dgram/')) entry[field][dep] = `^${v}`
    }
  }
}

const staged = ['package-lock.json']
for (const dir of readdirSync('packages').sort()) {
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
