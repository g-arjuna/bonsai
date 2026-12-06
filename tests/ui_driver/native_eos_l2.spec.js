// @ts-check
// BN-024 deterministic intercepted UI-state controls for the EOS/cEOS L2 panel.
// Production acquisition proof belongs to the Rust controlled-gNMI browser harness.
import { test, expect } from '@playwright/test';

const DEVICE_ADDR = '198.51.100.44';
const ENC_ADDR = encodeURIComponent(DEVICE_ADDR);
const OTHER_ADDR = '198.51.100.45';
const ENC_OTHER = encodeURIComponent(OTHER_ADDR);

function fact(kind, entity, fields = {}) {
  return {
    fact_id: `${kind}-${entity}-0123456789`, fact_kind: kind,
    subject: { entity, network_namespace: 'default' },
    payload: { produced_by: 'browser-control', parser_revision: 'browser', mapping_revision: 'browser', fields, state: 'known' },
    quality: { completeness: 'partial' }, lifecycle: 'active'
  };
}

function families(failed = false) {
  return [
    { feature: 'lldp.eos_json', fact_kind: 'lldp.neighbor', command_key: 'lldp', capture_id: 'browser-eos-cap', observed_at: '2026-01-01T00:00:01Z', observed_at_ns: '1767225600123456789', retention_basis: 'latest_batch_complete', output_digest_semantics: 'sha256_extracted_reserialized_canonical_json', facts_omitted_by_retention: 0, acquisition_outcome: failed ? 'failed' : 'complete', normalization_outcome: failed ? 'capture_failed' : 'complete_usable', facts_emitted: 1, facts_retained: failed ? 0 : 1, positive_empty_population: false },
    { feature: 'arpnd.eos_json', fact_kind: 'arpnd.neighbor', command_key: 'arpnd', capture_id: 'browser-eos-cap', observed_at: '2026-01-01T00:00:01Z', observed_at_ns: '1767225600123456789', retention_basis: 'latest_batch_complete', output_digest_semantics: 'sha256_extracted_reserialized_canonical_json', facts_omitted_by_retention: 0, acquisition_outcome: 'complete', normalization_outcome: 'complete_usable', facts_emitted: 1, facts_retained: 1, positive_empty_population: false },
    { feature: 'mac.eos_table', fact_kind: 'mac.forwarding', command_key: 'mac', capture_id: 'browser-eos-cap', observed_at: '2026-01-01T00:00:01Z', observed_at_ns: '1767225600123456789', retention_basis: 'latest_batch_complete', output_digest_semantics: 'sha256_extracted_reserialized_canonical_json', facts_omitted_by_retention: 0, acquisition_outcome: 'complete', normalization_outcome: 'complete_usable', facts_emitted: 1, facts_retained: 1, positive_empty_population: false },
    { feature: 'vlan.eos_json', fact_kind: 'vlan.bridge_domain', command_key: 'vlan', capture_id: 'browser-eos-cap', observed_at: '2026-01-01T00:00:01Z', observed_at_ns: '1767225600123456789', retention_basis: 'latest_batch_complete', output_digest_semantics: 'sha256_extracted_reserialized_canonical_json', facts_omitted_by_retention: 0, acquisition_outcome: 'complete', normalization_outcome: 'complete_usable', facts_emitted: 1, facts_retained: 1, positive_empty_population: false },
  ];
}

function commands() {
  return [
    ['version', 'show version'],
    ['lldp', 'show lldp neighbors detail'],
    ['arpnd', 'show arp vrf all'],
    ['mac', 'show mac-address-table unicast'],
    ['vlan', 'show vlan brief'],
  ].map(([key, command]) => ({
    command_key: key, command, gnmi_path: `cli:/${command}`, outcome: 'complete',
    started_at: '2026-01-01T00:00:00Z', completed_at: '2026-01-01T00:00:01Z', started_at_ns: '1767225600000000000', completed_at_ns: '1767225600123456789',
    output_bytes: 10, output_sha256: 'a'.repeat(64), raw_output_retained: true,
  }));
}

function evidence(facts = [fact('lldp.neighbor', 'Ethernet1', { system_name: { value: 'spine01' }, port_id: { value: 'Ethernet1' } })], failed = false) {
  return {
    device_id: 'netbox:device:eos1', device_address: `${DEVICE_ADDR}:6030`, collector_id: 'bonsai-local',
    profile: 'eos-cli-gnmi-l2-shadow-v1', acquisition_contract: 'eos_gnmi_cli_l2_read_only_v1',
    transport: 'gnmi_cli_origin_get', platform: 'arista.eos', release_raw: '4.37.0F', network_namespace: 'default',
    capture_id: 'browser-eos-cap', started_at: '2026-01-01T00:00:00Z', started_at_ns: '1767225600000000000', completed_at: '2026-01-01T00:00:01Z', completed_at_ns: '1767225600123456789',
    atomic_snapshot: false, inventory_revision_ns: 1, execution_generation: null, shadow_only: true,
    qualification: 'experimental_shadow_controlled_structured', commands: commands(), families: families(failed), facts,
    facts_emitted: facts.length, facts_retained: facts.length, fact_retention_truncated: false,
    interpretation_outcome: failed ? 'partial_usable' : 'complete_usable', normalization_report: { feature_families: families(failed), latest_batch_interpretation_outcome: failed ? 'partial_usable' : 'complete_usable', retained_population_interpretation_outcome: failed ? 'partial_usable' : 'complete_usable', mixed_generation_retention: false },
  };
}

function body(state = {}) {
  return {
    state: state.noEvidence ? 'evidence_unavailable' : 'available',
    freshness: state.stale ? 'stale' : 'fresh', age_seconds: state.stale ? 7200 : 20, stale_after_seconds: 3600,
    support: { profile: 'eos-cli-gnmi-l2-shadow-v1', shadow_only: true, authoritative_projection: 'none' },
    current_eligibility: { state: state.eligibility || 'eligible', reason: 'browser control' },
    evidence: state.noEvidence ? null : evidence(state.facts, state.failed),
    acquisition: null,
    latest_attempt: state.latestFailed ? { attempt_id: 'browser-attempt', device_id: 'netbox:device:eos1', device_address: `${DEVICE_ADDR}:6030`, network_namespace: 'default', started_at_ns: '1767225600000000000', finished_at_ns: '1767225600123456789', outcome: 'failed', failure_class: 'capture_transport_or_interpretation_failed', failure_detail: 'controlled failure', interpretation_outcome: null, capture_id: null, observation_id: null, inventory_revision_ns: '1', execution_generation: null, facts_emitted: 0, facts_retained: 0, families: families(true) } : null,
    retained_evidence: { mixed_family_capture_generations: !!state.mixedGeneration, oldest_family_observed_at_ns: '1767225600123456789', newest_family_observed_at_ns: '1767225600123456789' },
    promotion: 'shadow_only', authoritative_projection: 'none',
  };
}

function device(address = DEVICE_ADDR, hostname = 'eos1', externalId = 'netbox:device:eos1') {
  return {
    address, hostname, vendor: 'arista.eos', role: 'leaf', site: 'lab', enabled: true,
    inventory_platform: 'arista.eos', software_build: null, collector_id: null, health: 'unknown',
    acquisition: 'automatic', acquisition_plan_state: null, acquisition_plan_id: null, schema_binding: null,
    updated_at_ns: 1, external_id: externalId, selected_paths: [], subscription_statuses: [],
    interfaces: [], bgp_neighbors: [], lldp_neighbors: [], recent_changes: [], detections: [], resolution_audit: [], created_at_ns: 1, created_by: 'test',
  };
}

async function install(page, state = {}) {
  state.role = state.role || 'operator';
  await page.route(`**/api/devices/${ENC_ADDR}/**`, (route) => route.fulfill({ json: {} }));
  await page.route('**/api/devices**', (route) => route.fulfill({ json: { devices: [device()] } }));
  await page.route('**/api/events**', (route) => route.abort());
  await page.route('**/api/auth/me', (route) => route.fulfill({ json: { username: 'browser-op', role: state.role } }));
  await page.route('**/api/setup/status', (route) => route.fulfill({ json: { is_first_run: false } }));
  await page.route(`**/api/devices/${ENC_ADDR}`, (route) => route.fulfill({ json: device() }));
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/eos-l2/collect`, async (route) => {
    state.collects = (state.collects || 0) + 1;
    if (state.delayCollectMs) await new Promise((resolve) => setTimeout(resolve, state.delayCollectMs));
    if ((state.collectFailures || 0) >= state.collects) return route.fulfill({ status: 422, json: { reason_code: 'no_usable_records', description: 'EOS capture completed but did not yield usable typed evidence' } });
    return route.fulfill({ json: { state: 'completed', outcome: 'success', observation_id: 'obs', capture_id: 'cap', device_id: 'netbox:device:eos1', facts_emitted: 1, facts_retained: 1, families: families(), current_eligibility: { state: 'eligible' }, authoritative_projection: 'none' } });
  });
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/eos-l2`, (route) => {
    state.evidenceGets = (state.evidenceGets || 0) + 1;
    if (state.denied || (state.denySecondGet && state.evidenceGets > 1)) return route.fulfill({ status: 403, json: { error: 'routing_scope_violation' } });
    if (state.malformedGet) return route.fulfill({ json: { state: 'available' } });
    const payload = body(state);
    if (state.mixedGeneration && payload.evidence) payload.evidence.families[1].capture_id = 'prior-eos-cap';
    if (state.malformedLatest) payload.latest_attempt = {};
    if (state.foreignLatest) payload.latest_attempt = { ...payload.latest_attempt, device_id: 'netbox:device:foreign' };
    if (state.firstPartial && payload.evidence) {
      payload.evidence.interpretation_outcome = 'partial_usable';
      payload.evidence.families[0].normalization_outcome = 'partial_usable';
      payload.evidence.families[0].retention_basis = 'latest_batch_partial_first_usable_evidence';
      payload.evidence.normalization_report.feature_families = payload.evidence.families;
      payload.evidence.normalization_report.latest_batch_interpretation_outcome = 'partial_usable';
      payload.evidence.normalization_report.retained_population_interpretation_outcome = 'partial_usable';
    }
    if (state.priorRetained && payload.evidence) {
      payload.evidence.interpretation_outcome = 'complete_usable';
      payload.evidence.families[0].retention_basis = 'prior_complete_retained_after_partial_batch';
      payload.evidence.normalization_report.feature_families = payload.evidence.families;
      payload.evidence.normalization_report.latest_batch_interpretation_outcome = 'partial_usable';
      payload.evidence.normalization_report.retained_population_interpretation_outcome = 'complete_usable';
      payload.latest_attempt = { attempt_id: 'browser-attempt-partial', device_id: 'netbox:device:eos1', device_address: `${DEVICE_ADDR}:6030`, network_namespace: 'default', started_at_ns: '1767225600000000000', finished_at_ns: '1767225600123456789', outcome: 'failed', failure_class: 'capture_transport_or_interpretation_failed', failure_detail: 'controlled partial batch', interpretation_outcome: 'partial_usable', capture_id: null, observation_id: null, inventory_revision_ns: '1', execution_generation: null, facts_emitted: 0, facts_retained: 0, families: families(true) };
    }
    if (state.positiveEmpty && payload.evidence) {
      const vlan = payload.evidence.families.find((f) => f.feature === 'vlan.eos_json');
      Object.assign(vlan, { facts_emitted: 0, facts_retained: 0, positive_empty_population: true, retention_basis: 'latest_batch_complete_positive_empty_replacement' });
      payload.evidence.facts = payload.evidence.facts.filter((f) => f.fact_kind !== 'vlan.bridge_domain');
      payload.evidence.facts_retained = payload.evidence.facts.length;
    }
    if (state.manyFacts && payload.evidence) {
      payload.evidence.facts = Array.from({ length: 49 }, (_, i) => fact('lldp.neighbor', `Ethernet${i + 1}`, { system_name: { value: `spine${i + 1}` }, port_id: { value: 'Ethernet1' } }));
      payload.evidence.facts_emitted = 49;
      payload.evidence.facts_retained = 49;
    }
    return route.fulfill({ json: payload });
  });
}

async function openPanel(page) {
  await page.goto(`/#/devices/${ENC_ADDR}`);
  const panel = page.getByRole('region', { name: 'EOS L2 shadow evidence' });
  await expect(panel).toBeVisible();
  return panel;
}

test('operator sees multifamily shadow evidence and bounded qualification language', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  await expect(panel).toContainText('fixed read-only gNMI CLI-origin GET');
  // Lossless decimal-string nanosecond timestamps are accepted without
  // collapsing exact evidence identity into unsafe JavaScript numbers.
  await expect(panel).toContainText('lldp.eos_json');
  await expect(panel).toContainText('spine01');
  await expect(panel).toContainText('not verified physical topology, measured reachability or independent installed forwarding proof');
  await panel.getByRole('button', { name: 'Collect EOS L2 snapshot' }).click();
  await expect(panel).toContainText('Capture success: 1/1 typed facts retained');
  expect(state.collects).toBe(1);
});


test('mixed retained family capture generations are explicit and not atomic snapshot evidence', async ({ page }) => {
  await install(page, { role: 'operator', mixedGeneration: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('different capture generations');
  await expect(panel).toContainText('not an atomic snapshot');
});

test('malformed successful retrieval response is a contract error, not empty evidence', async ({ page }) => {
  await install(page, { role: 'operator', malformedGet: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('No retained EOS L2 evidence yet');
});

test('denied evidence access is explicit and never becomes positive empty evidence', async ({ page }) => {
  await install(page, { role: 'viewer', denied: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('denied for this scope or role');
  await expect(panel).not.toContainText('positive empty');
});

test('switching devices fences stale EOS facts out of the next device view', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  await page.route(`**/api/devices/${ENC_OTHER}`, (route) => route.fulfill({ json: device(OTHER_ADDR, 'eos2', 'netbox:device:eos2') }));
  await page.route(`**/api/devices/${ENC_OTHER}/native-interfaces/eos-l2`, (route) => route.fulfill({ json: { ...body({ noEvidence: true }), evidence: null } }));
  const firstPanel = await openPanel(page);
  await expect(firstPanel).toContainText('spine01');
  await page.goto(`/#/devices/${ENC_OTHER}`);
  const panel = page.getByRole('region', { name: 'EOS L2 shadow evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained EOS L2 evidence yet');
  await expect(panel).not.toContainText('spine01');
});

test('delayed collection response is fenced when device selection changes', async ({ page }) => {
  const state = { role: 'operator', delayCollectMs: 900 };
  await install(page, state);
  await page.route(`**/api/devices/${ENC_OTHER}`, (route) => route.fulfill({ json: device(OTHER_ADDR, 'eos2', 'netbox:device:eos2') }));
  await page.route(`**/api/devices/${ENC_OTHER}/native-interfaces/eos-l2`, (route) => route.fulfill({ json: { ...body({ noEvidence: true }), evidence: null } }));
  const firstPanel = await openPanel(page);
  await firstPanel.getByRole('button', { name: 'Collect EOS L2 snapshot' }).click();
  await page.goto(`/#/devices/${ENC_OTHER}`);
  const panel = page.getByRole('region', { name: 'EOS L2 shadow evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained EOS L2 evidence yet');
  await page.waitForTimeout(1100);
  await expect(panel).not.toContainText('Capture success');
  await expect(panel).not.toContainText('spine01');
  expect(state.collects).toBe(1);
});

test('denied post-collection refresh suppresses the success claim and clears prior evidence', async ({ page }) => {
  const state = { role: 'operator', denySecondGet: true };
  await install(page, state);
  const panel = await openPanel(page);
  await expect(panel).toContainText('spine01');
  await panel.getByRole('button', { name: 'Collect EOS L2 snapshot' }).click();
  await expect(panel).toContainText('denied for this scope or role');
  await expect(panel).not.toContainText('Capture success');
});


test('first partial acquisition remains prominently partial rather than complete coverage', async ({ page }) => {
  await install(page, { role: 'operator', firstPartial: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('partial usable');
  await expect(panel).toContainText('latest batch partial first usable evidence');
  await expect(panel).toContainText('Latest attempt');
});

test('previous complete evidence retained after a partial newer batch is explicit', async ({ page }) => {
  await install(page, { role: 'operator', priorRetained: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('prior complete retained after partial batch');
  await expect(panel).toContainText('latest batch partial usable');
  await expect(panel).toContainText('latest attempt: capture failed');
});

test('genuine positive-empty replacement is distinguished from missing or failed evidence', async ({ page }) => {
  await install(page, { role: 'operator', positiveEmpty: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('latest batch complete positive empty replacement');
  await expect(panel).toContainText('positive empty yes');
});

test('explicit acquisition ineligibility removes collection affordance and preserves read-only evidence', async ({ page }) => {
  await install(page, { role: 'operator', eligibility: 'ineligible_explicit_authority_missing' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('ineligible explicit authority missing');
  await expect(panel.getByRole('button', { name: 'Collect EOS L2 snapshot' })).toHaveCount(0);
  await expect(panel).toContainText('spine01');
});

test('viewer receives read-only evidence without collection affordance', async ({ page }) => {
  await install(page, { role: 'viewer' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('operator role required');
  await expect(panel).toContainText('spine01');
});

test('malformed latest-attempt lifecycle metadata fails structural validation', async ({ page }) => {
  await install(page, { role: 'operator', malformedLatest: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
});

test('foreign lifecycle identity is rejected rather than rendered as this device evidence', async ({ page }) => {
  await install(page, { role: 'operator', latestFailed: true, foreignLatest: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
});

test('display-limit disclosure does not claim the visible rows are the complete population', async ({ page }) => {
  await install(page, { role: 'operator', manyFacts: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('Presentation limited to 48 of 49 retained typed facts');
  await expect(panel).toContainText('not the source population size');
});

test('failed acquisition remains explicit and a successful retry replaces the failure state', async ({ page }) => {
  const state = { role: 'operator', collectFailures: 1 };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect EOS L2 snapshot' });
  await button.click();
  await expect(panel).toContainText('EOS capture completed but did not yield usable typed evidence');
  await expect(panel).not.toContainText('Capture success');
  await button.click();
  await expect(panel).toContainText('Capture success: 1/1 typed facts retained');
  expect(state.collects).toBe(2);
});
