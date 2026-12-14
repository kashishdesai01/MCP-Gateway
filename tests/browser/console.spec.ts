import { test, expect } from '@playwright/test';
test('console signs in, executes MCP, verifies audit, and simulates a denial', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto('/');
  await page.getByRole('button', { name: 'Open demo workspace' }).click();
  await expect(
    page.getByRole('heading', { name: 'Every dispatched call. Accounted for.' }),
  ).toBeVisible();
  await expect(
    page.getByRole('cell').filter({ has: page.getByText('Support triage', { exact: true }) }),
  ).toBeVisible();
  await page.screenshot({ path: '.local/reports/console-overview.png', fullPage: true });
  await page.getByRole('button', { name: 'Workbench', exact: true }).click();
  await page.getByLabel('Repository', { exact: true }).fill('demo/public');
  await page.getByRole('button', { name: 'Execute call' }).click();
  await expect(page.locator('.output')).toContainText('content');
  await page.getByRole('button', { name: 'Audit trail', exact: true }).click();
  await page.getByRole('button', { name: 'Verify hash chain' }).click();
  await expect(page.getByRole('status')).toContainText('"valid":true');
  await page.getByRole('button', { name: 'Policies', exact: true }).click();
  await page.getByLabel('Repository', { exact: true }).fill('unapproved/private');
  await page.getByRole('button', { name: 'Simulate', exact: true }).click();
  await expect(page.locator('.simulator pre')).toContainText('"allowed": false');
  // Font metrics vary between desktop Chrome and Linux Chromium. Check the
  // complete header controls at several narrow widths rather than clipping them.
  for (const width of [320, 360, 390, 768]) {
    await page.setViewportSize({ width, height: 844 });
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: '.local/reports/console-mobile.png', fullPage: true });
  expect(errors).toEqual([]);
});

test('selected agent and custom connector support read, blocked write, exact review, replay, and audit', async ({
  page,
}) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Open demo workspace' }).click();
  await page.getByLabel('Selected delegation').selectOption({ label: 'Workflow investigator' });
  await page.getByRole('button', { name: 'Workbench', exact: true }).click();
  await expect(page.getByLabel('Selected connector')).toHaveValue(
    '30000000-0000-4000-8000-000000000002',
  );
  await page.getByRole('combobox', { name: 'Tool', exact: true }).selectOption('get_file_contents');
  await page.getByLabel('Repository', { exact: true }).fill('demo/private');
  await page.getByLabel('File path').fill('src/arbitrary-file.ts');
  await page.getByRole('button', { name: 'Execute call' }).click();
  await expect(page.locator('.output')).toContainText('SYNTHETIC_PRIVATE_CANARY');
  await expect(
    page.getByText('Private exposure · autonomous writes blocked', { exact: true }),
  ).toBeVisible();
  await page.getByRole('combobox', { name: 'Tool', exact: true }).selectOption('create_issue');
  await page.getByLabel('Repository', { exact: true }).fill('demo/public');
  await page.getByLabel('Issue title', { exact: true }).fill('Investigate request timeout');
  await page
    .getByLabel('Issue body', { exact: true })
    .fill('Owner-reviewed summary without private source material.');
  await page.getByRole('button', { name: 'Execute call' }).click();
  await expect(page.getByRole('alert')).toContainText('private_to_external_sink');
  await page.getByRole('button', { name: 'Prepare publication for review' }).click();
  await expect(page.getByRole('heading', { name: 'Review exact publication' })).toBeVisible();
  await expect(
    page.getByRole('button', { name: 'Approve & publish exact content' }),
  ).toBeDisabled();
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Approve & publish exact content' }).click();
  await expect(page.getByRole('status')).toContainText('Reviewed publication completed');
  const first = await page.locator('.output').textContent();
  await page.getByRole('button', { name: 'Approve & publish exact content' }).click();
  await expect(page.locator('.output')).toHaveText(first!);
  await page.getByRole('button', { name: 'Audit trail', exact: true }).click();
  await expect(page.getByText('publication drafted', { exact: true })).not.toHaveCount(0);
  await page.getByRole('button', { name: 'Verify hash chain' }).click();
  await expect(page.getByRole('status')).toContainText('"valid":true');
  await page.screenshot({ path: '.local/reports/reviewed-publication-audit.png', fullPage: true });
});
