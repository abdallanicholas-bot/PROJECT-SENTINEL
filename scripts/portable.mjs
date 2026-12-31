// Collects the release program and the WebView2 loader in a zip file that runs without installation.
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'

const { version } = JSON.parse(readFileSync('package.json', 'utf8'))
const release = join(process.env.CARGO_TARGET_DIR ?? 'target', 'release')
const name = `Project Sentinel ${version} portable`
const out = resolve('dist-portable', name)
mkdirSync(out, { recursive: true })
copyFileSync(join(release, 'project-sentinel.exe'), join(out, 'Project Sentinel.exe'))
// The GNU toolchain links the loader dynamically, MSVC does not need it.
const loader = join(release, 'WebView2Loader.dll')
if (existsSync(loader)) copyFileSync(loader, join(out, 'WebView2Loader.dll'))
copyFileSync('LICENSE', join(out, 'LICENSE.txt'))
// The tar that ships with Windows writes zip files and needs no shell.
execFileSync(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe'), ['-a', '-cf', `${name}.zip`, name], { cwd: resolve('dist-portable') })
console.log(`${out}.zip, ${(statSync(`${out}.zip`).size / 1e6).toFixed(1)} MB`)
