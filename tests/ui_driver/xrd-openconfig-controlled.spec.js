// @ts-check
// BN-024 positive XRd OpenConfig browser journey. Unlike the intercepted
// state-control spec, this test is driven by the Rust harness's real
// authenticated production HTTP API and controlled typed-protobuf gNMI server.
import { test, expect } from '@playwright/test';
import path from 'path';

const base = process.env.BONSAI_URL;
const username = process.env.XRD_OPERATOR_USERNAME || 'xrdoperator';
const password = process.env.XRD_OPERATOR_PASSWORD || 'xrd-operator-pass';
const device = process.env.XRD_DEVICE_ADDRESS || '127.0.0.1:57400';
const evidenceDir = process.env.XRD_EVIDENCE_DIR || path.join(process.cwd(), 'evidence');

test('operator collects and inspects controlled XRd shadow evidence through production API', async ({ page }) => {
  test.setTimeout(60000);
  expect(base, 'BONSAI_URL must be supplied by the Rust controlled-browser harness').toBeTruthy();
  await page.goto(base + '/#/devices/' + encodeURIComponent(device));
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();

  const panel = page.getByRole('region', { name: 'XRd OpenConfig interface evidence' });
  await expect(panel).toBeVisible({ timeout: 15000 });
  await expect(panel).toContainText('model-driven Subscribe ONCE');
  await expect(panel).toContainText('shadow only');
  await expect(panel).toContainText('exact inventory artifact');
  await expect(panel).toContainText('No retained XRd interface evidence yet');

  await panel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await expect(panel).toContainText('Capture completed within scope: 2 typed interface facts retained', { timeout: 20000 });
  await expect(panel.getByRole('row', { name: /MgmtEth0\/RP0\/CPU0\/0/ })).toContainText('1514');
  await expect(panel.getByRole('row', { name: /Null0/ })).toContainText('1500');
  await expect(panel).toContainText('1000 Mb/s');
  await expect(panel).toContainText('d2:72:77:bd:1d:65');
  await expect(panel).toContainText('172.100.106.21/24');
  await expect(panel).toContainText('addressing does not establish VRF attachment');
  await expect(panel).toContainText('shadow only');
  await expect(panel).not.toContainText('authoritative projection active');

  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toBeVisible({ timeout: 15000 });
  await expect(assessment).toContainText('complete scoped assessment', { timeout: 15000 });
  await expect(assessment).toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(assessment).toContainText('172.100.106.21/24');
  await expect(assessment).toContainText('Native LLDP evidence is unsupported or not yet acquired');
  await expect(assessment).toContainText('not a current atomic network snapshot');
  await expect(assessment).not.toContainText('authoritative projection active');
  await panel.screenshot({ path: path.join(evidenceDir, 'xrd-openconfig-controlled-positive.png') });
});
