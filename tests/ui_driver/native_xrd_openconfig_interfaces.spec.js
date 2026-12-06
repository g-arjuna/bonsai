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
    acquisition_contract: 'xrd_openconfig_gnmi_subscribe_once_interfaces',
    subscription_path: '/openconfig-interfaces:interfaces/interface[name=*]',
    outcome, failure_detail: outcome === 'completed_within_scope' ? null : 'transport terminated before initial synchronization',
    started_at: '2026-01-01T00:00:00Z', started_at_ns: 1, connected_at: '2026-01-01T00:00:00Z',
    sync_at: outcome === 'completed_within_scope' ? '2026-01-01T00:00:01Z' : null,
    completed_at: '2026-01-01T00:00:01Z', completed_at_ns: Date.now() * 1000000,
    response_count: 9, update_count: 8, capture_bytes: 3000, capture_sha256: 'a'.repeat(64), transport_completed_at_ns: 2,
    exact_artifact: true, qualification_disposition: 'experimental_exact_inventory_artifact_shadow',
    model_revisions: { 'openconfig-interfaces': '3.0.0' },
    normalization: { payload_state: facts.length === 0 ? 'empty' : 'known' },
    completeness: outcome === 'completed_within_scope' ? {
      transport_completion: 'complete', scoped_synchronization: 'established', normalization_outcome: 'complete',
      population_completeness: facts.length === 0 ? 'positively_empty' : 'complete', field_coverage: 'complete',
      durable_publication: 'published', latest_usable_evidence: 'usable_within_shadow_scope',
    } : {
      transport_completion: outcome === 'partial' ? 'partial' : 'failed', scoped_synchronization: outcome === 'partial' ? 'established' : 'missing',
      normalization_outcome: outcome === 'partial' ? 'partial' : 'not_attempted', population_completeness: outcome === 'partial' ? 'partial' : 'unknown',
      field_coverage: outcome === 'partial' ? 'partial' : 'unknown', durable_publication: 'published', latest_usable_evidence: 'not_usable',
    },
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
    current_eligibility: { state: state.exact === false ? 'unsupported_exact_artifact' : (state.eligibility || 'eligible'), reason: 'browser control' },
    freshness: state.stale ? 'stale' : 'fresh', age_seconds: state.stale ? 7200 : 30, stale_after_seconds: 3600,
    evidence: state.noEvidence ? null : { observation_id: 'obs', device_id: 'netbox:device:xrd1', network_namespace: 'default', updated_at_ns: 2, latest_capture: cap },
    latest_attempt: state.latestOutcome ? { attempt_id: 'attempt', device_id: 'netbox:device:xrd1', network_namespace: 'default', updated_at_ns: 2, capture: capture(state.latestOutcome, []) } : null,
    promotion: 'shadow_only', authoritative_projection: 'none',
  };
}

function assessmentBody(state = {}, externalId = 'netbox:device:xrd1', address = DEVICE_ADDR) {
  const interfaceName = 'MgmtEth0/RP0/CPU0/0';
  const interfaces = state.noEvidence ? [] : [{
    interface: interfaceName,
    canonical_interface: interfaceName,
    network_namespace: 'default',
    identity_kind: 'physical',
    native_name: interfaceName,
    administrative_state: 'up',
    operational_state: 'up',
    interface_type: 'physical',
    ipv4_addresses: ['172.100.106.21/24'],
    ipv6_addresses: [],
    fact_id: 'xrd-assessment-browser-fact',
    capture_id: 'xrd-assessment-browser-cap',
    collector_id: 'bonsai-local',
    observed_at: '2026-01-01T00:00:00Z',
    lifecycle: 'active',
    evidence_disposition: 'validated_retained_shadow_fact_mixed_generation_possible',
  }];
  return {
    schema: 'bonsai-native-interface-assessment-v1',
    state: state.noEvidence ? 'evidence_unavailable' : (state.incompleteScan ? 'incomplete_bounded_scan' : 'complete_scoped_assessment'),
    canonical_device: externalId,
    device_address: address,
    vendor: 'cisco.xrd',
    profile: 'xrd-openconfig-interfaces-subscribe-once',
    namespace: 'default',
    evidence_available: !state.noEvidence,
    authorization_scope: { restricted_key: false, candidate_inventory_enrichment_scope: 'authorized_inventory' },
    feature_states: {
      interface_state: state.noEvidence ? 'not_acquired' : 'available',
      network_instance_attachment: 'unsupported_no_structured_network_instance_population',
      lldp_adjacency: 'unsupported_no_native_lldp_population',
    },
    envelopes: [],
    assessment: {
      interfaces,
      interface_relationships: { scopes: [] },
      network_instance_attachments: [],
      lldp_adjacency: null,
      assessment_disposition: state.noEvidence ? 'evidence_unavailable' : (state.incompleteScan ? 'incomplete_bounded_scan' : 'complete_scoped_assessment'),
      limitations: ['retained shadow evidence assessment only; not a current atomic network snapshot'],
      truncated: !!state.incompleteScan,
      input_coverage: {
        interface: { admitted_facts: interfaces.length, omitted_relevant_facts: 0 },
        network_instance: { admitted_facts: 0, omitted_relevant_facts: 0 },
        lldp: { admitted_facts: 0, omitted_relevant_facts: state.incompleteScan ? 3 : 0 },
        other: { admitted_facts: 0, omitted_relevant_facts: 0 },
        relevant_fact_omissions: state.incompleteScan ? ['lldp.neighbor'] : [],
        inventory_identity_scan_complete: !state.incompleteScan,
      },
    },
    acquisition_lifecycle: {
      latest_attempt_outcome: state.latestOutcome || (state.noEvidence ? 'none' : 'success'),
      latest_usable_evidence_available: !state.noEvidence,
      attempt_capture_id: state.noEvidence ? null : 'xrd-assessment-browser-cap',
      retained_capture_id: state.noEvidence ? null : 'xrd-assessment-browser-cap',
      independent_attempt_and_retained_identity: true,
      family_lifecycle: [],
    },
    resource_bounds: {
      max_input_facts: 2048,
      max_inventory_candidates: 128,
      max_inventory_remote_identity_candidates: 64,
      max_concurrent_assessments: 4,
      assessment_deadline_seconds: 10,
      max_output_bytes: 262144,
    },
    output_truncated: false,
    output_omissions: {
      interfaces: 0,
      network_instance_attachments: 0,
      lldp_assessments: 0,
      lifecycle_rows: 0,
    },
    authoritative_projection: 'none',
    promotion: 'shadow_only',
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
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/xrd-openconfig/collect`, async (route) => {
    state.collects = (state.collects || 0) + 1;
    if (state.collectDelayMs) await new Promise((resolve) => setTimeout(resolve, state.collectDelayMs));
    if (state.malformedCollect) {
      return route.fulfill({ json: { state: 'completed_within_scope', capture: { outcome: 'completed_within_scope', typed_facts: [] } } });
    }
    const failed = state.firstCollectFails && state.collects === 1;
    const outcome = failed ? 'transport_failed' : (state.collectOutcome || 'completed_within_scope');
    const payload = { state: outcome === 'completed_within_scope' ? 'completed_within_scope' : 'capture_not_completed', capture: capture(outcome, failed ? [] : undefined), support: support(), promotion: 'shadow_only', authoritative_projection: 'none' };
    return route.fulfill({ status: failed ? 409 : 200, json: payload });
  });
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/xrd-openconfig`, (route) => {
    state.evidenceGets = (state.evidenceGets || 0) + 1;
    if (state.denied || (state.denySecondGet && state.evidenceGets > 1)) {
      return route.fulfill({ status: 403, json: { error: 'routing_scope_violation' } });
    }
    if (state.malformedGet) return route.fulfill({ json: { state: 'available' } });
    const payload = body(state);
    if (state.mismatchedGet && payload.evidence) {
      payload.evidence.device_id = 'netbox:device:other';
      payload.evidence.latest_capture.device_id = 'netbox:device:other';
    }
    return route.fulfill({ json: payload });
  });
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/assessment`, async (route) => {
    state.assessmentGets = (state.assessmentGets || 0) + 1;
    if (state.assessmentDelayMs) await new Promise((resolve) => setTimeout(resolve, state.assessmentDelayMs));
    if (state.denied) return route.fulfill({ status: 403, json: { error: 'routing_scope_violation' } });
    if (state.assessmentStatus) return route.fulfill({ status: state.assessmentStatus, json: { error: state.assessmentError || 'native_assessment_unavailable' } });
    if (state.malformedAssessment) return route.fulfill({ json: { schema: 'bonsai-native-interface-assessment-v1', state: 'complete_scoped_assessment' } });
    const payload = assessmentBody(state);
    if (state.mismatchedAssessment) {
      payload.canonical_device = 'netbox:device:foreign';
      payload.device_address = '198.51.100.99';
    }
    if (state.losslessIdentity) {
      payload.assessment.interfaces[0].observed_at_ns = '9007199254740993';
      payload.assessment.interfaces[0].capture_id = 'capture-9007199254740993';
    }
    return route.fulfill({ json: payload });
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
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('complete scoped assessment');
  await expect(assessment).toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(assessment).toContainText('Native LLDP evidence is unsupported or not yet acquired');
});

test('unsupported artifact is explicit and collection action is withheld', async ({ page }) => {
  await install(page, { role: 'operator', exact: false, artifact: 'ios-xr/xrd-control-plane:24.4.1' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('unsupported exact artifact');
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
  await expect(page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' }))
    .toContainText('Native assessment evidence is denied for this scope or role');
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
  await page.route(`**/api/devices/${encOther}/native-interfaces/assessment`, (route) => route.fulfill({
    json: assessmentBody({ noEvidence: true }, 'netbox:device:xrd2', other),
  }));
  const firstPanel = await openPanel(page);
  await expect(firstPanel).toContainText('MgmtEth0/RP0/CPU0/0');
  const firstAssessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(firstAssessment).toContainText('MgmtEth0/RP0/CPU0/0');

  await page.goto(`/#/devices/${encOther}`);
  const panel = page.getByRole('region', { name: 'XRd OpenConfig interface evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained XRd interface evidence yet');
  await expect(panel).not.toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(panel).not.toContainText('172.100.106.21/24');
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('No usable retained native evidence is available for assessment');
  await expect(assessment).not.toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(assessment).not.toContainText('172.100.106.21/24');
});


test('two consecutive successful collections clear busy state and issue exactly two requests', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect XRd snapshot' });
  await button.click();
  await expect(panel).toContainText('Capture completed within scope');
  await expect(button).toBeEnabled();
  await button.click();
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(2);
});

test('failed collection clears busy state and successful retry remains possible', async ({ page }) => {
  const state = { role: 'operator', firstCollectFails: true };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect XRd snapshot' });
  await button.click();
  await expect(panel).toContainText('XRd interface collection did not complete');
  await expect(button).toBeEnabled();
  await button.click();
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(2);
});

test('malformed successful collection response is a contract error, not positive empty evidence', async ({ page }) => {
  const state = { role: 'operator', malformedCollect: true };
  await install(page, state);
  const panel = await openPanel(page);
  await panel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('Capture completed within scope: 0 typed interface facts');
  await expect(panel.getByRole('button', { name: 'Collect XRd snapshot' })).toBeEnabled();
});

test('delayed collection response cannot populate or disable the next device subject', async ({ page }) => {
  const other = '198.51.100.25';
  const encOther = encodeURIComponent(other);
  const state = { role: 'operator', collectDelayMs: 150 };
  await install(page, state);
  await page.route(`**/api/devices/${encOther}`, (route) => route.fulfill({
    json: device(ARTIFACT, other, 'xrd2', 'netbox:device:xrd2'),
  }));
  await page.route(`**/api/devices/${encOther}/native-interfaces/xrd-openconfig`, (route) => route.fulfill({
    json: body({ noEvidence: true }),
  }));
  const firstPanel = await openPanel(page);
  await firstPanel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await page.goto(`/#/devices/${encOther}`);
  const panel = page.getByRole('region', { name: 'XRd OpenConfig interface evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained XRd interface evidence yet');
  await expect(panel).not.toContainText('Capture completed within scope');
  await expect(panel.getByRole('button', { name: 'Collect XRd snapshot' })).toBeEnabled();
});

test('degraded latest attempt retains prior usable evidence without claiming current completeness', async ({ page }) => {
  await install(page, { role: 'operator', latestOutcome: 'partial' });
  const panel = await openPanel(page);
  await expect(panel.getByRole('row', { name: /MgmtEth0\/RP0\/CPU0\/0/ })).toBeVisible();
  await expect(panel).toContainText('Latest acquisition is partial');
  await expect(panel).toContainText('retained evidence is historical shadow evidence');
  await expect(panel).toContainText('population complete');
});

test('display limit is disclosed as presentation-only when retained facts exceed 64', async ({ page }) => {
  const facts = Array.from({ length: 65 }, (_, i) => xrdFact(`GigabitEthernet0/0/0/${i}`, 1500 + i));
  await install(page, { role: 'operator', facts });
  const panel = await openPanel(page);
  await expect(panel).toContainText('Presentation limited to 64 of 65 retained typed facts');
  await expect(panel).toContainText('display limit, not the interface population size');
});

test('malformed successful retrieval response is a contract error, not empty evidence', async ({ page }) => {
  await install(page, { role: 'operator', malformedGet: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('No retained XRd interface evidence yet');
  await expect(panel).not.toContainText('positively established an empty interface population');
});

test('mismatched retained device identity is rejected rather than rendered', async ({ page }) => {
  await install(page, { role: 'operator', mismatchedGet: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('MgmtEth0/RP0/CPU0/0');
});

test('denied post-collection refresh clears prior evidence and suppresses the success claim', async ({ page }) => {
  const state = { role: 'operator', denySecondGet: true };
  await install(page, state);
  const panel = await openPanel(page);
  await expect(panel).toContainText('MgmtEth0/RP0/CPU0/0');
  await panel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await expect(panel).toContainText('denied for this scope or role');
  await expect(panel).not.toContainText('Capture completed within scope');
  await expect(panel).not.toContainText('MgmtEth0/RP0/CPU0/0');
});

test('current eligibility suppression is server-driven and distinct from retained evidence', async ({ page }) => {
  await install(page, { role: 'operator', eligibility: 'disabled_acquisition' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('disabled acquisition');
  await expect(panel).toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(panel.getByRole('button', { name: 'Collect XRd snapshot' })).toHaveCount(0);
});

test('malformed successful assessment response is a contract error rather than inferred evidence', async ({ page }) => {
  await install(page, { role: 'operator', malformedAssessment: true });
  await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('malformed success response');
  await expect(assessment).not.toContainText('complete scoped assessment');
  await expect(assessment).not.toContainText('MgmtEth0/RP0/CPU0/0');
});

test('foreign mismatched assessment response identity is rejected rather than rendered', async ({ page }) => {
  await install(page, { role: 'operator', mismatchedAssessment: true });
  await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('malformed success response');
  await expect(assessment).not.toContainText('complete scoped assessment');
  await expect(assessment).not.toContainText('MgmtEth0/RP0/CPU0/0');
});

test('incomplete bounded assessment scan is explicit and not complete absence', async ({ page }) => {
  await install(page, { role: 'operator', incompleteScan: true });
  await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('incomplete bounded scan');
  await expect(assessment).toContainText('3 relevant facts omitted');
  await expect(assessment).toContainText('relevant omissions: lldp.neighbor');
  await expect(assessment).toContainText('authorized inventory scan incomplete');
  await expect(assessment).not.toContainText('complete scoped assessment');
});

test('lossless assessment identity values remain exact browser transport strings', async ({ page }) => {
  await install(page, { role: 'operator', losslessIdentity: true });
  await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('complete scoped assessment');
  await expect(assessment).toContainText('MgmtEth0/RP0/CPU0/0');
  const text = await page.evaluate(async (device) => {
    const response = await fetch('/api/devices/' + encodeURIComponent(device) + '/native-interfaces/assessment');
    return response.text();
  }, DEVICE_ADDR);
  expect(text).toContain('\"observed_at_ns\":\"9007199254740993\"');
  expect(text).toContain('capture-9007199254740993');
});

test('assessment capacity and timeout failures remain explicit rather than empty evidence', async ({ page }) => {
  const state = { role: 'operator', assessmentStatus: 503, assessmentError: 'assessment_capacity_exhausted' };
  await install(page, state);
  await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('assessment_capacity_exhausted');
  await expect(assessment).not.toContainText('No usable retained native evidence');
});

test('assessment refresh is token-driven without a reactive request loop', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('complete scoped assessment');
  expect(state.assessmentGets).toBe(1);
  await page.waitForTimeout(150);
  expect(state.assessmentGets).toBe(1);
  await panel.getByRole('button', { name: 'Collect XRd snapshot' }).click();
  await expect(panel).toContainText('Capture completed within scope');
  await expect(assessment).toContainText('complete scoped assessment');
  expect(state.assessmentGets).toBe(2);
});

test('delayed assessment response cannot populate the next device subject', async ({ page }) => {
  const other = '198.51.100.25';
  const encOther = encodeURIComponent(other);
  const state = { role: 'operator', assessmentDelayMs: 250 };
  await install(page, state);
  await page.route(`**/api/devices/${encOther}`, (route) => route.fulfill({
    json: device(ARTIFACT, other, 'xrd2', 'netbox:device:xrd2'),
  }));
  await page.route(`**/api/devices/${encOther}/native-interfaces/xrd-openconfig`, (route) => route.fulfill({
    json: body({ noEvidence: true }),
  }));
  await page.route(`**/api/devices/${encOther}/native-interfaces/assessment`, (route) => route.fulfill({
    json: assessmentBody({ noEvidence: true }, 'netbox:device:xrd2', other),
  }));
  await openPanel(page);
  await page.goto(`/#/devices/${encOther}`);
  const assessment = page.getByRole('region', { name: 'Cross-NOS retained evidence assessment' });
  await expect(assessment).toContainText('No usable retained native evidence');
  await expect(assessment).not.toContainText('MgmtEth0/RP0/CPU0/0');
  await expect(assessment).not.toContainText('complete scoped assessment');
});
