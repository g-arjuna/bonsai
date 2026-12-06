// @ts-check
// BN-024 positive EOS/cEOS L2 browser journey through the authenticated
// production API and controlled typed-protobuf gNMI CLI-origin server.
import { test, expect } from '@playwright/test';
import path from 'path';

const base = process.env.BONSAI_URL;
const username = process.env.EOS_OPERATOR_USERNAME || 'xrdoperator';
const password = process.env.EOS_OPERATOR_PASSWORD || 'xrd-operator-pass';
const device = process.env.EOS_DEVICE_ADDRESS || '127.0.0.1:6030';
const evidenceDir = process.env.EOS_EVIDENCE_DIR || path.join(process.cwd(), 'evidence');

test('operator collects and inspects controlled EOS L2 shadow evidence through production API', async ({ page }) => {
  test.setTimeout(60000);
  expect(base, 'BONSAI_URL must be supplied by the Rust controlled-browser harness').toBeTruthy();
  await page.goto(base + '/#/devices/' + encodeURIComponent(device));
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();

  const panel = page.getByRole('region', { name: 'EOS L2 shadow evidence' });
  await expect(panel).toBeVisible({ timeout: 15000 });
  await expect(panel).toContainText('fixed read-only gNMI CLI-origin GET');
  await expect(panel).toContainText('experimental fixture-backed format support');
  await expect(panel).toContainText('No retained EOS L2 evidence yet');

  await panel.getByRole('button', { name: 'Collect EOS L2 snapshot' }).click();
  await expect(panel).toContainText(/Capture (success|partial success):/, { timeout: 20000 });
  await expect(panel).toContainText('lldp.eos_json');
  await expect(panel).toContainText('arpnd.eos_json');
  await expect(panel).toContainText('mac.eos_table');
  await expect(panel).toContainText('vlan.eos_json');
  await expect(panel).toContainText('shadow only');
  await expect(panel).toContainText('not verified physical topology, measured reachability or independent installed forwarding proof');
  await expect(panel).toContainText('not atomic across the device');
  await expect(panel).not.toContainText('authoritative projection active');

  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toBeVisible({ timeout: 15000 });
  await expect(assessment).toContainText('complete scoped assessment', { timeout: 15000 });
  await expect(assessment).toContainText('spine01');
  await expect(assessment).toContainText('mac_address:44:38:39:ba:d2:34');
  await expect(assessment).toContainText('interface_name');
  await expect(assessment).toContainText('candidate');
  await expect(assessment).toContainText('unresolved');
  await expect(assessment).toContainText('stale');
  await expect(assessment).toContainText('not a current atomic network snapshot');
  await expect(assessment).not.toContainText('authoritative projection active');
  await assessment.screenshot({ path: path.join(evidenceDir, 'eos-cross-nos-assessment-positive.png') });
  await panel.screenshot({ path: path.join(evidenceDir, 'eos-l2-controlled-positive.png') });
});
