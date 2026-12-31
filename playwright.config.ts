import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: 'tests',
  outputDir: 'test-results',
  timeout: 30_000,
  fullyParallel: true,
  workers: 3,
  reporter: 'list',
  projects: [
    { name: 'ui', testDir: 'tests/ui', use: { baseURL: 'http://localhost:4173', channel: 'msedge', viewport: { width: 1320, height: 860 } } },
    // Runs against the packaged application. See TESTING.md.
    { name: 'app', testDir: 'tests/app', workers: 1, timeout: 120_000 },
  ],
  webServer: process.argv.join(' ').match(/--project[= ]app/) ? undefined : { command: 'npx vite preview', url: 'http://localhost:4173', reuseExistingServer: false },
})
