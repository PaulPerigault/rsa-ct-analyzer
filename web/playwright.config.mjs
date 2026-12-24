import { defineConfig, devices } from '@playwright/test';

const port = 4392;

export default defineConfig({
  testDir: 'e2e',
  forbidOnly: Boolean(process.env.CI),
  reporter: 'list',
  use: { baseURL: `http://127.0.0.1:${port}` },
  projects: [{ name: 'chromium', use: devices['Desktop Chrome'] }],
  webServer: {
    command: `node e2e/server.mjs ${port}`,
    port,
    reuseExistingServer: false,
  },
});
