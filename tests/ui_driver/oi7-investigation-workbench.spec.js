// Fixture-backed OI-7 browser acceptance. This exercises the real UI and
// authenticated production API paths; it is not live NOS qualification.
import { test, expect } from '@playwright/test';
import path from 'path';

const base = process.env.BONSAI_URL;
const operatorUser = process.env.OI7_OPERATOR_USERNAME || 'oi7operator';
const operatorPass = process.env.OI7_OPERATOR_PASSWORD || 'oi7-operator-pass';
const viewerUser = process.env.OI7_VIEWER_USERNAME || 'oi7viewer';
const viewerPass = process.env.OI7_VIEWER_PASSWORD || 'oi7-viewer-pass';
const device = process.env.OI7_DEVICE_ADDRESS || '192.0.2.11';
const otherDevice = process.env.OI7_OTHER_DEVICE_ADDRESS || '192.0.2.19';
const evidenceDir = process.env.OI7_EVIDENCE_DIR || path.join(process.cwd(), 'evidence');
const deviceUrl = base + '/#/investigations/device/' + encodeURIComponent(device);

async function login(page, username, password) {
  await page.goto(deviceUrl);
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('evidence-workbench')).toBeVisible({ timeout: 15000 });
}

async function selectEpisode(page) {
  const row = page.locator('.episode-row', { hasText: 'eth1' }).first();
  await expect(row).toBeVisible({ timeout: 15000 });
  await row.click();
  await expect(page.getByTestId('episode-detail')).toBeVisible();
  await expect(page.getByTestId('episode-detail')).toContainText('Evidence revision');
}

test('operator completes positive and incomplete deterministic evidence journeys', async ({ page }) => {
  test.setTimeout(90000);
  await login(page, operatorUser, operatorPass);

  // Contextual entry: the device drawer exposes the exact workbench control.
  await page.goto(base + '/#/devices/' + encodeURIComponent(device));
  const entry = page.getByTestId('device-evidence-investigation');
  await expect(entry).toBeVisible({ timeout: 15000 });
  await entry.click();
  await expect(page).toHaveURL(new RegExp('/investigations/device/' + device.replace(/\./g, '\\.')));
  await expect(page.getByTestId('evidence-workbench')).toBeVisible();

  await selectEpisode(page);
  await expect(page.getByTestId('reconciliation-summary')).toContainText('Temporal reconciliation');

  await page.getByTestId('destination-input').fill('10.0.0.9');
  await page.getByTestId('vrf-input').fill('default');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('investigation-detail')).toBeVisible({ timeout: 20000 });
  await expect(page.getByTestId('investigation-outcome')).toContainText('Evidence chain complete within stated bounds');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('Measured reachability');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('not independently verified');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('Root cause');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('not causal attribution');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('synthetic/fixture evidence is not live-network proof');

  await expect(page.getByTestId('supporting-evidence')).toContainText('Supporting evidence');
  await expect(page.getByTestId('counterevidence')).toContainText('Counterevidence');
  await expect(page.getByTestId('evidence-timeline')).toContainText('Metric interval');
  await page.getByTestId('raw-evidence').locator('summary').click();
  await expect(page.getByTestId('raw-evidence')).toContainText('evidence_boundary');

  const investigationId = (await page.getByTestId('investigation-id').innerText()).trim();
  expect(investigationId.length).toBeGreaterThan(20);
  await page.screenshot({ path: path.join(evidenceDir, 'positive-investigation.png'), fullPage: true });

  // Exact topology linkage navigates to the existing topology surface without
  // inventing a forwarding path.
  const topoLink = page.getByTestId('topology-context-link');
  await expect(topoLink).toBeVisible();
  await topoLink.click();
  await expect(page).toHaveURL(new RegExp('/topology/' + device.replace(/\./g, '\\.') + '/eth1'));

  // Reopen the persisted positive result through stable identity.
  await page.goto(deviceUrl);
  await expect(page.getByTestId('evidence-workbench')).toBeVisible();
  await page.getByTestId('stable-id-input').fill(investigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-detail')).toContainText('Evidence chain complete within stated bounds');
  await expect(page.getByTestId('investigation-id')).toHaveText(investigationId);

  // Re-select the exact episode after the full-route reload before exercising
  // creation validation; reopening a retained result intentionally does not
  // fabricate episode selection state.
  await selectEpisode(page);

  // Open the retained incomplete result created before the reconciliation row
  // existed. It must not be reinterpreted as a failure or a healthy verdict.
  await page.locator('.retained-row', { hasText: 'Evidence incomplete' }).first().click();
  await expect(page.getByTestId('investigation-outcome')).toContainText('Evidence incomplete');
  await expect(page.getByTestId('missing-prerequisites')).toContainText('Missing prerequisites');
  await expect(page.getByTestId('evidence-nonclaims')).toContainText('Measured reachability');
  await expect(page.getByTestId('investigation-outcome')).not.toContainText('Evidence chain complete');
  await page.screenshot({ path: path.join(evidenceDir, 'incomplete-investigation.png'), fullPage: true });

  // Backend validation errors are explicit operational errors, never empty data.
  await page.getByTestId('destination-input').fill('not-an-ip-address');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('create-error')).toContainText('invalid destination address');

  // Narrower viewport: evidence remains usable and does not depend solely on a
  // wide multi-pane desktop layout.
  await page.setViewportSize({ width: 760, height: 900 });
  await expect(page.getByTestId('investigation-detail')).toBeVisible();
  await expect(page.getByTestId('evidence-timeline')).toBeVisible();
  await page.screenshot({ path: path.join(evidenceDir, 'incomplete-investigation-narrow.png'), fullPage: true });

  // Rapid subject switching must not surface a late response for the previous
  // device. The second fixture device has no authorized episodes; the empty
  // state is explicit rather than stale positive evidence.
  await page.getByTestId('device-select').selectOption(otherDevice);
  await expect(page.getByTestId('episodes-empty')).toBeVisible({ timeout: 15000 });
  await expect(page.getByTestId('investigation-detail')).toHaveCount(0);
  await page.getByTestId('stable-id-input').fill(investigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('retained-lookup-message')).toContainText('No authorized retained result exactly matches');
  await expect(page.getByTestId('investigation-detail')).toHaveCount(0);
});

test('viewer sees retained evidence but cannot create an investigation', async ({ page }) => {
  test.setTimeout(45000);
  await login(page, viewerUser, viewerPass);
  await selectEpisode(page);
  await expect(page.getByTestId('create-investigation')).toBeDisabled();
  await expect(page.getByTestId('create-authorization-note')).toContainText('requires an Operator role');
  await expect(page.locator('.retained-row').first()).toBeVisible({ timeout: 15000 });
  await page.screenshot({ path: path.join(evidenceDir, 'viewer-create-denied.png'), fullPage: true });
});
