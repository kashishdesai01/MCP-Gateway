import { execFileSync } from 'node:child_process';
import { test, expect } from '@playwright/test';

// Opt-in only. Do not retain traces containing real credentials or repository results.
test.use({ trace: 'off' });
test('real OIDC, GitHub onboarding, approvals, read, exfiltration denial, and audit', async ({
  page,
}) => {
  test.setTimeout(180_000);
  const repo = process.env.LIVE_GITHUB_REPO;
  test.skip(!repo, 'Set LIVE_GITHUB_REPO to explicitly select a live repository.');
  if (!repo || !/^[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+$/.test(repo))
    throw new Error('Invalid repository');
  const password = process.env.KEYCLOAK_TEST_PASSWORD;
  if (!password) throw new Error('Start local OIDC and load its test environment.');
  const token =
    process.env.GITHUB_TOKEN ??
    execFileSync('gh', ['auth', 'token'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  const name = `live-${Date.now()}`;
  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in with your organization' }).click();
  await page.getByLabel('Username or email').fill('operator');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.getByLabel('Selected delegation')).toBeVisible();
  await page.getByLabel('Selected delegation').selectOption({ label: 'Workflow investigator' });
  // Explicit owner policy update for the selected real target, through the actual UI.
  await page.getByRole('button', { name: 'Policies', exact: true }).click();
  const policy = `permit(principal, action == Gw::Action::"call", resource) when { context.repo == ${JSON.stringify(repo.toLowerCase())} };
forbid(principal, action, resource) when { resource.effect == "write" && context.readPrivate && !context.humanApproved };`;
  await page.getByRole('textbox', { name: 'Agent policy', exact: true }).fill(policy);
  await page.getByRole('textbox', { name: 'Owner entitlement', exact: true }).fill(policy);
  await page.getByRole('button', { name: 'Validate & save version' }).click();
  await expect(page.getByRole('status')).toContainText('Validated policies saved');
  await page.getByRole('button', { name: 'Tool approvals', exact: true }).click();
  await page.getByLabel('Connector name', { exact: true }).fill(name);
  await page.getByLabel('GitHub token', { exact: true }).fill(token);
  await page.getByRole('button', { name: 'Verify & connect GitHub' }).click();
  await expect(page.getByRole('status')).toContainText('GitHub connected', { timeout: 30_000 });
  for (const tool of ['list_issues', 'get_file_contents', 'create_issue']) {
    const row = page.locator('.pin').filter({ hasText: `${name} / ${tool}` });
    await expect(row).toContainText('Not approved');
    await row.getByRole('button', { name: 'Inspect upstream' }).click();
    await expect(page.getByRole('heading', { name: 'New tool · approval required' })).toBeVisible({
      timeout: 30_000,
    });
    await page.getByRole('button', { name: 'Approve this exact definition' }).click();
    await expect(page.getByRole('status')).toContainText('Definition approved', {
      timeout: 30_000,
    });
    await expect(row).toContainText('SHA-256');
  }
  await page.getByRole('button', { name: 'Workbench', exact: true }).click();
  await page.getByLabel('Selected connector').selectOption({ label: `${name} · GitHub` });
  await page.getByLabel('Repository', { exact: true }).fill(repo);
  await page.getByRole('button', { name: 'Execute call' }).click();
  await expect(page.locator('.output')).toContainText('content', { timeout: 30_000 });
  await expect(
    page.getByText('Private exposure · autonomous writes blocked', { exact: true }),
  ).toBeVisible();
  await page.getByRole('combobox', { name: 'Tool', exact: true }).selectOption('create_issue');
  await page.getByLabel('Issue title', { exact: true }).fill('Gateway acceptance check');
  await page
    .getByLabel('Issue body', { exact: true })
    .fill(
      'Synthetic acceptance check: this issue was explicitly reviewed and published through Scoped MCP Gateway. No private repository content is included.',
    );
  await page.getByRole('button', { name: 'Execute call' }).click();
  await expect(page.getByRole('alert')).toContainText('private_to_external_sink', {
    timeout: 30_000,
  });
  if (process.env.LIVE_GITHUB_WRITE === '1') {
    // This flag is explicit permission to publish the exact test issue to the named target.
    await page.getByRole('button', { name: 'Prepare publication for review' }).click();
    await expect(page.getByRole('heading', { name: 'Review exact publication' })).toBeVisible({
      timeout: 30_000,
    });
    await page.getByRole('checkbox').check();
    await page.getByRole('button', { name: 'Approve & publish exact content' }).click();
    await expect(page.getByRole('status')).toContainText('Reviewed publication completed', {
      timeout: 30_000,
    });
    const first = await page.locator('.output').textContent();
    await page.getByRole('button', { name: 'Approve & publish exact content' }).click();
    await expect(page.locator('.output')).toHaveText(first!, { timeout: 30_000 });
    await expect(
      page.getByText('Private exposure · autonomous writes blocked', { exact: true }),
    ).toBeVisible();
    await page.getByRole('button', { name: 'Execute call' }).click();
    await expect(page.getByRole('alert')).toContainText('private_to_external_sink', {
      timeout: 30_000,
    });
  }
  await page.getByRole('button', { name: 'Audit trail', exact: true }).click();
  await page.getByRole('button', { name: 'Verify hash chain' }).click();
  await expect(page.getByRole('status')).toContainText('"valid":true');
  // Audit contains commitments and decisions, not raw arguments or read results.
  await page.screenshot({ path: '.local/reports/live-github-audit.png', fullPage: true });
});
