// @ts-check
// BN-024 real stored EOS mixed-generation assessment browser acceptance. The
// Rust harness persists two vendor-shaped EOS observations through the producer
// contract and then runs this journey against the authenticated production API.
import { test, expect } from '@playwright/test';
import path from 'path';

const base = process.env.BONSAI_URL;
const username = process.env.EOS_OPERATOR_USERNAME || 'xrdoperator';
const password = process.env.EOS_OPERATOR_PASSWORD || 'xrd-operator-pass';
const device = process.env.EOS_DEVICE_ADDRESS || '198.51.100.166:6030';
const evidenceDir = process.env.EOS_EVIDENCE_DIR || path.join(process.cwd(), 'evidence');

test('operator inspects real stored EOS mixed-generation assessment through production API', async ({ page }) => {
  test.setTimeout(60000);
  expect(base, 'BONSAI_URL must be supplied by the Rust controlled-browser harness').toBeTruthy();
  await page.goto(base + '/#/devices/' + encodeURIComponent(device));
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();

  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toBeVisible({ timeout: 15000 });
  await expect(assessment).toContainText('validated retained shadow evidence', { timeout: 15000 });
  await expect(assessment).toContainText('complete scoped assessment', { timeout: 15000 });
  await expect(assessment).toContainText('spine01');
  await expect(assessment).toContainText('mac_address:44:38:39:ba:d2:34');
  await expect(assessment).toContainText('shadow only');
  await expect(assessment).toContainText('not a current atomic network snapshot');
  await expect(assessment).not.toContainText('authoritative projection active');

  await assessment.getByText('Acquisition lifecycle').click();
  await expect(assessment).toContainText('arpnd.neighbor');
  await expect(assessment).toContainText('lldp.neighbor');
  await expect(assessment).toContainText('retained evidence');
  await expect(assessment).toContainText('attempt and retained-evidence identities are independent');

  await expect(assessment.getByText(/Retained evidence provenance/)).toBeVisible();
  await expect(assessment).toContainText('arpnd.eos_json');
  await expect(assessment).toContainText('lldp.eos_json');
  await expect(assessment).toContainText('one-sided retained local LLDP evidence with authorized inventory corroboration');
  await expect(assessment).toContainText('candidate');
  await expect(assessment).toContainText('unresolved');
  await expect(assessment).toContainText('reciprocal evidence');
  await assessment.screenshot({ path: path.join(evidenceDir, 'eos-mixed-generation-assessment.png') });
});
