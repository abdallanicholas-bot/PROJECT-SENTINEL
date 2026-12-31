/* global setTimeout, URLSearchParams, fetch, AbortSignal */
// Compares Sentinel's vulnerability matching with known answers, using the real records of the National Vulnerability Database.
// The first run downloads about 120 MB, which the public request limit stretches to a quarter of an hour or more. Later runs reuse
// target/accuracy. Delete that folder for fresh records.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const dir = resolve(process.argv[2] ?? 'target/accuracy')
mkdirSync(dir, { recursive: true })
const source = readFileSync('crates/sentinel-core/src/engines/vuln.rs', 'utf8')
const table = (name) => source.split(`const ${name}:`)[1].split('\n];')[0]
const products = [
  ...[...table('PRODUCTS').matchAll(/p!\(\s*\[[^\]]*\],\s*"[^"]*",\s*"([^"]*)",\s*"([^"]*)"/g)].map((m) => [m[1], m[2]]),
  ...[...table('ALSO').matchAll(/\("[^"]*", "([^"]*)", "([^"]*)"\)/g)].map((m) => [m[1], m[2]]),
].map(([vendor, product]) => [vendor, product.replace(/\\\\/g, '\\')])
const wait = (ms) => new Promise((r) => setTimeout(r, ms))

for (const [vendor, product] of products) {
  const file = join(dir, `${vendor}__${product.replace(/\\/g, '')}.json`)
  if (existsSync(file)) continue
  const vulnerabilities = []
  let total = 1
  let failures = 0
  while (vulnerabilities.length < total) {
    const query = new URLSearchParams({ virtualMatchString: `cpe:2.3:a:${vendor}:${product}`, resultsPerPage: '2000', startIndex: String(vulnerabilities.length) })
    try {
      const r = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?${query}`, { headers: { 'User-Agent': 'ProjectSentinel/1.0' }, signal: AbortSignal.timeout(90_000) })
      if (!r.ok) throw new Error(`The service answered ${r.status}`)
      const page = await r.json()
      total = page.totalResults
      vulnerabilities.push(...page.vulnerabilities)
      if (!page.vulnerabilities.length) break
    } catch (e) {
      if (++failures === 8) throw e
      await wait(12_000)
    }
    await wait(6_500)
  }
  writeFileSync(file, JSON.stringify({ totalResults: total, vulnerabilities }))
  console.log(`${vendor} ${product}: ${vulnerabilities.length} records`)
}
execFileSync('cargo', ['run', '-q', '--release', '-p', 'sentinel-core', '--example', 'accuracy', '--', dir, 'tests/accuracy/cases.txt'], { stdio: 'inherit' })
