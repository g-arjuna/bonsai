// @ts-check
// BN-024 browser acceptance for the XRd OpenConfig native-interface panel.
// These journeys use deterministic API interception for UI-state controls;
// backend production-path validation is separate Rust controlled-gNMI coverage.
import { test, expect } from '@playwright/test';

const DEVICE_ADDR = '198.51.100.24';
const ENC_ADDR = encodeURIComponent(DEVICE_ADDR);
const ARTIFACT = 'ios-xr/xrd-control-plane:24.4.2';

function xrdFact(name, mtu, oper = 'up', admin = 'up') {
  return {
    fact_id: `${name}-xrd-fact-0123456789`,
    fact_kind: 'interface.state',
    subject: { entity: name, network_namespace: 'default' },
    payload: {
      produced_by: 'native_xrd_openconfig', parser_revision: 'browser-fixture', mapping_revision: 'browser-fixture',
      fields: {
        administrative_state: { state: 'known', value: admin },
        operational_state: { state: 'known', value: oper },
        ifindex: { state: 'known', value: 3 },
        interface_type: { state: 'known', value: 'physical' },
        mtu: { state: 'known', value: mtu },
        speed: { state: 'known', value: { value: 1000, unit: 'megabits_per_second' } },
        mac_address: { state: 'known', value: 'd2:72:77:bd:1d:65' },
        ip_addresses: { state: 'known', value: ['172.100.106.21/24'] },
        ipv6_addresses: { state: 'unknown' },
      },
    },
    quality: { completeness: 'partial' },
  };
}

function capture(outcome = 'completed_within_scope', facts = [xrdFact('MgmtEth0/RP0/CPU0/0', 1514)]) {
  return {
    capture_id: 'xrd-browser-cap', device_id: 'netbox:device:xrd1', device_address: `${DEVICE_ADDR}:57400`,
    collector_id: 'bonsai-local', execution_generation: 1,
    profile: 'xrd-openconfig-interfaces-subscribe-once',
    acquisition_contract: 'xrd_openconfig_subscribe_once_v1',
    subscription_path: '/openconfig-interfaces:interfaces/interface[name=*]',
    outcome, failure_detail: outcome === 'completed_within_scope' ? null : 'transport terminated before initial synchronization',
    started_at: '2026-01-01T00:00:00Z', started_at_ns: 1, connected_at: '2026-01-01T00:00:00Z',
    sync_at: outcome === 'completed_within_scope' ? '2026-01-01T00:00:01Z' : null,
    completed_at: '2026-01-01T00:00:01Z', completed_at_ns: Date.now() * 1000000,
    response_count: 9, update_count: 8, capture_bytes: 3000, capture_sha256: 'abc',
    exact_artifact: true, qualification_disposition: 'experimental_exact_inventory_artifact_shadow',
    model_revisions: { 'openconfig-interfaces': '3.0.0' },
    normalization: facts.length === 0 ? { payload_state: 'empty' } : null,
    typed_facts: facts, shadow_only: true,
  };
}

function support(exact = true, artifact = ARTIFACT) {
  return {
    profile: 'xrd-openconfig-interfaces-subscribe-once',
    subscription_path: '/openconfig-interfaces:interfaces/interface[name=*]',
    exact_artifact_required: ARTIFACT,
    inventory_software_build: artifact,
    exact_inventory_artifact: exact,
    capability_prerequisites: { encoding: 'JSON_IETF' },
    shadow_only: true,
    authoritative_projection: 'none',
  };
}

function body(state = {}) {
  const cap = capture(state.outcome || 'completed_within_scope', state.facts);
  return {
    state: state.noEvidence ? 'evidence_unavailable' : 'available',
    support: support(state.exact !== false, state.artifact || ARTIFACT),
    freshness: state.stale ? 'stale' : 'fresh', age_seconds: state.stale ? 7200 : 30, stale_after_seconds: 3600,
    evidence: state.noEvidence ? null : { observation_id: 'obs', device_id: 'netbox:device:xrd1', network_namespace: 'default', updated_at_ns: 2, latest_capture: cap },
    latest_attempt: state.latestOutcome ? { attempt_id: 'attempt', device_id: 'netbox:device:xrd1', network_namespace: 'default', updated_at_ns: 2, capture: capture(state.latestOutcome, []) } : null,
    promotion: 'shadow_only', authoritative_projection: 'none',
  };
}

function device(artifact = ARTIFACT, address = DEVICE_ADDR, hostname = 'xrd1', externalId = 'netbox:device:xrd1') {
  return {
    address, hostname, vendor: 'xrd', role: 'router', site: 'lab', enabled: true,
    inventory_platform: 'xrd', software_build: artifact, collector_id: null, health: 'unknown',
    acquisition: 'explicit', acquisition_plan_state: null, acquisition_plan_id: null, schema_binding: null,
    updated_at_ns: 1, external_id: externalId, selected_paths: [], subscription_statuses: [],
    interfaces: [], bgp_neighbors: [], lldp_neighbors: [], recent_changes: [], detections: [], resolution_audit: [], created_at_ns: 1, created_by: 'test',
  };
}

async function install(page, state = {}) {
  state.role = state.role || 'operator';
  await page.route(`**/api/devices/${ENC_ADDR}/**`, (route) => route.fulfill({ json: {} }));
  await page.route('**/api/devices**', (route) => route.fulfill({ json: { devices: [device(state.artifact || ARTIFACT)] } }));
  await page.route('**/api/events**', (route) => route.abort());
  await page.route('**/api/auth/me', (route) => route.fulfill({ json: { username: 'browser-op', role: state.role } }));
  await page.route('**/api/setup/status', (route) => route.fulfill({ json: { is_first_run: false } }));
  await page.route(`**/api/devices/${ENC_ADDR}`, (route) => route.fulfill({ json: device(state.artifact || ARTIFACT) }));
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/xrd-openconfig/collect`, (route) => {
    state.collects = (state.collects || 0) + 1;
    return route.fulfill({ json: { state: 'completed_within_scope', capture: capture(), support: support(), promotion: 'shadow_only', authoritative_projection: 'none' } });
  });
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/xrd-openconfig`, (route) => {
    if (state.denied) return route.fulfill({ status: 403, json: { error: 'routing_scope_violation' } });
    return route.fulfill({ json: body(state) });
  });
}

async function openPanel(page) {
  await page.goto(`/#/devices/${ENC_ADDR}`);
  const panel = page.getByRole('region', { name: 'XRd OpenConfig interface evidence' });
  await expect(panel).toBeVisible();
  return panel;
}

test('operator sees exact-qualified shadow evidence, typed facts, and can collect once', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  await expect(panel).toContainText('model-driven Subscribe ONCE');
  await expect(panel).toContainText('shadow only');
  await expect(panel).toContainText('exact inventory artifact');
  await expect(panel.getByRole('row', { name: /MgmtEth0\/RP0\/CPU0\/0/ })).toContainText('1514');
  await expect(panel).toContainText('1000 Mb/s');
  await expect(panel).toContainText('d2:72:77:bd:1d:65');
  await expect(panel).toContainText('172.100.106.21/24');
  await expect(panel).toContainText('addressing does not establish VRF attachment');
  // Unrelated intercepted-route notifications must not obscure the evidence
  // panel in the representative screenshot.
  const dismiss = page.getByRole('button', { name: 'Dismiss' });
  for (let i = 0; i < 4 && (await dismiss.count()) > 0; i += 1) await dismiss.first().click();
  await panel.screenshot({ path: '../../runtime/driver_results/xrd-openconfig-panel.png' });
  await panel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(1);
});

test('viewer can inspect but cannot collect', async ({ page }) => {
  await install(page, { role: 'viewer' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('operator role required');
  await expect(panel.getByRole('button', { name: 'Collect XRd snapshot' })).toHaveCount(0);
  await expect(panel).toContainText('MgmtEth0/RP0/CPU0/0');
});

test('unsupported artifact is explicit and collection action is withheld', async ({ page }) => {
  await install(page, { role: 'operator', exact: false, artifact: 'ios-xr/xrd-control-plane:24.4.1' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('unsupported profile');
  await expect(panel).toContainText('does not carry the exact approved immutable artifact');
  await expect(panel.getByRole('button', { name: 'Collect XRd snapshot' })).toHaveCount(0);
});

test('partial latest attempt is not rendered as complete healthy evidence', async ({ page }) => {
  await install(page, { role: 'operator', latestOutcome: 'partial' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('Latest acquisition is partial; it is not complete current evidence');
  await expect(panel).not.toContainText('network health');
});

test('missing evidence remains distinct from positive empty evidence', async ({ page }) => {
  await install(page, { role: 'operator', noEvidence: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('No retained XRd interface evidence yet');
  await expect(panel).toContainText('Missing evidence remains distinct from a positively established empty interface population');
});

test('synchronized empty scoped population is explicit and not missing evidence', async ({ page }) => {
  await install(page, { role: 'operator', facts: [] });
  const panel = await openPanel(page);
  await expect(panel).toContainText('positively established an empty interface population');
  await expect(panel).not.toContainText('No retained XRd interface evidence yet');
});


test('duplicate collection clicks are admission-suppressed to one request', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect XRd snapshot' });
  await button.evaluate((node) => { node.click(); node.click(); });
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(1);
});

test('denied XRd evidence access remains explicit rather than empty or healthy', async ({ page }) => {
  await install(page, { role: 'viewer', denied: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('denied for this scope or role');
  await expect(panel).toContainText('operator role required');
  await expect(panel).not.toContainText('positively established an empty interface population');
});

test('switching devices fences stale XRd facts out of the next device view', async ({ page }) => {
  const other = '198.51.100.25';
  const encOther = encodeURIComponent(other);
  const state = { role: 'operator' };
  await install(page, state);
  await page.route(`**/api/devices/${encOther}`, (route) => route.fulfill({
    json: device(ARTIFACT, other, 'xrd2', 'netbox:device:xrd2'),
  }));
  await page.route(`**/api/devices/${encOther}/native-interfaces/xrd-openconfig`, (route) => route.fulfill({
    json: body({ noEvidence: true }),
  }));
  const firstPanel = await openPanel(page);
  await expect(firstPanel).toContainText('MgmtEth0/RP0/CPU0/0');

  await page.goto(`/#/devices/${encOther}`);
  const panel = page.getByRole('region', { name: 'XRd OpenConfig interface evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained XRd interface evidence yet');
  await expect(panel).not.toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(panel).not.toContainText('172.100.106.21/24');
});
