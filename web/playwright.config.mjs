import { defineConfig, devices } from '@playwright/test';

const port = 4392;

export default defineConfig({
  testDir: 'e2e',
  forbidOnly: Boolean(process.env.CI),
  reporter: 'list',
  use: { baseURL: `http://127.0.0.1:${port}` },
  // The CI uses the Chrome of the runner: nothing is downloaded without a checksum.
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], channel: process.env.CI ? 'chrome' : undefined },
    },
  ],
  webServer: {
    command: `node e2e/server.mjs ${port}`,
    port,
    reuseExistingServer: false,
  },
});
