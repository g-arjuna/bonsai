// @ts-check
// BN-024 positive SR Linux browser journey. Unlike the intercepted state-control
// spec, this test is driven by the Rust harness's real authenticated production
// HTTP API and controlled typed-protobuf gNMI server. The typed payloads are
// controlled synthetic model-contract inputs, not live vendor capture evidence.
import { test, expect } from '@playwright/test';
import path from 'path';

const base = process.env.BONSAI_URL;
const username = process.env.SRL_OPERATOR_USERNAME || 'srloperator';
const password = process.env.SRL_OPERATOR_PASSWORD || 'srl-operator-pass';
const device = process.env.SRL_DEVICE_ADDRESS || '127.0.0.1:57400';
const evidenceDir = process.env.SRL_EVIDENCE_DIR || path.join(process.cwd(), 'evidence');

test('operator collects and inspects controlled SR Linux shadow evidence through production API', async ({ page }) => {
  test.setTimeout(60000);
  expect(base, 'BONSAI_URL must be supplied by the Rust controlled-browser harness').toBeTruthy();
  await page.goto(base + '/#/devices/' + encodeURIComponent(device));
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();

  const panel = page.getByRole('region', { name: 'SR Linux native interface and network-instance evidence' });
  await expect(panel).toBeVisible({ timeout: 15000 });
  await expect(panel).toContainText('native srl_nokia model-driven read-only snapshot');
  await expect(panel).toContainText('shadow only');
  await expect(panel).toContainText('exact inventory artifact');
  await expect(panel).toContainText('No retained SR Linux interface evidence yet');

  await panel.getByRole('button', { name: 'Collect SR Linux snapshot' }).click();
  await expect(panel).toContainText('Capture completed within scope: 3 interface facts and 3 network-instance facts retained', { timeout: 20000 });
  await expect(panel).toContainText('ethernet-1/1.100');
  await expect(panel).toContainText('index 100');
  await expect(panel).toContainText('198.51.100.1/24');
  await expect(panel).toContainText('2001:db8::1/64');
  await expect(panel).toContainText('configured attachment via interface_ref');
  await expect(panel).toContainText('independent family acquisitions; mixed generations are not an atomic device snapshot');
  await expect(panel).toContainText('not operational membership proof');
  await expect(panel).not.toContainText('authoritative projection active');

  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toBeVisible({ timeout: 15000 });
  await expect(assessment).toContainText('validated retained shadow evidence');
  await expect(assessment).toContainText('complete scoped assessment', { timeout: 15000 });
  await expect(assessment).toContainText('ethernet-1/1.100');
  await expect(assessment).toContainText('subif 100');
  await expect(assessment).toContainText('198.51.100.1/24');
  await expect(assessment).toContainText('Configured network-instance attachment');
  await expect(assessment).toContainText('default');
  await expect(assessment).toContainText('configured attachment observed unknown temporal compatibility');
  await expect(assessment).toContainText('not operational membership');
  await expect(assessment).toContainText('Native LLDP evidence is unsupported or not yet acquired');
  await expect(assessment).toContainText('not a current atomic network snapshot');
  await expect(assessment).not.toContainText('authoritative projection active');
  await assessment.screenshot({ path: path.join(evidenceDir, 'cross-nos-assessment-positive.png') });
  await panel.screenshot({ path: path.join(evidenceDir, 'srlinux-controlled-positive.png') });
});
