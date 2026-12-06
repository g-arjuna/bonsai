// @ts-check
// BN-024 browser acceptance for the SR Linux native interface/network-instance panel.
// These journeys use deterministic API interception for UI-state controls;
// backend production-path validation is separate Rust controlled-gNMI coverage.
import { test, expect } from '@playwright/test';

const DEVICE_ADDR = '198.51.100.34';
const ENC_ADDR = encodeURIComponent(DEVICE_ADDR);
const ARTIFACT = 'ghcr.io/nokia/srlinux@sha256:ad3d4a533674cf2e2e7321fef38806a6c66e3d56a3e8693c45fc2b4206078dd6';
const DEVICE_ID = 'netbox:device:srl1';
const PROFILE = 'srlinux-native-interface-network-instance-once-v1';
const IFACE_PATH = '/srl_nokia-interfaces:interface[name=*]';
const NI_PATH = '/srl_nokia-network-instance:network-instance[name=*]';
// Deliberately beyond JavaScript's exact integer range; serialized API nanoseconds
// remain decimal strings end to end in the operator boundary.
const START_NS = '1767225600000000001';
const MID_NS = '1767225600000000002';
const COMPLETE_NS = '1767225600001000003';
const INGEST_NS = '1767225600002000004';

const PARSER_REVISION = 'srlinux-native-interface-normalizer-2026-03-31-r1';
const MAPPING_REVISION = 'srlinux-native-interface-map-2026-03-31-r1';

function factEnvelope({ kind, subject, fields, family }) {
  const captureId = `srl-browser-cap-${family}`;
  return {
    schema_version: 1,
    fact_id: `${kind}-${subject.entity}-${family}`.replaceAll(/[^a-zA-Z0-9_.-]/g, '-'),
    fact_kind: kind,
    subject: {
      device_id: DEVICE_ID,
      scope: null,
      network_namespace: 'default',
      afi_safi: null,
      ...subject,
    },
    source: {
      collector_id: 'bonsai-local',
      source_kind: 'gnmi_srlinux_native',
      capture_id: captureId,
      session_epoch: START_NS,
      sequence: 0,
      exporter_id: null,
    },
    observed_at: '2026-01-01T00:00:00Z',
    ingested_at: null,
    valid_from: null,
    valid_until: null,
    payload: {
      produced_by: 'native_srlinux',
      parser_revision: PARSER_REVISION,
      mapping_revision: MAPPING_REVISION,
      fields,
    },
    payload_sha256: '0'.repeat(64),
    evidence_sha256: '0'.repeat(64),
    quality: { completeness: 'unknown', missing_fields: [], notes: [] },
    trust: 'device_asserted',
    authority: null,
    lifecycle: 'active',
    withdrawn_reason: null,
    superseded_by: null,
    lifecycle_changed_at: null,
    evidence: [{ kind: 'raw_gnmi_subscribe_once', sha256: (family === 'interfaces' ? 'a' : 'b').repeat(64), locator: null }],
  };
}

function ifaceFact(nativeName, parent, index, ipv4, oper = 'up', admin = 'up') {
  return factEnvelope({
    kind: 'interface.state',
    family: 'interfaces',
    subject: {
      namespace: 'interface',
      plane: 'operational',
      entity: parent,
      vrf: null,
      interface_identity: { kind: 'subinterface', parent_entity: parent, subinterface_index: index, vendor_native_name: nativeName },
    },
    fields: {
      interface_name: nativeName,
      administrative_state: { state: 'known', value: admin },
      operational_state: { state: 'known', value: oper },
      ifindex: { state: 'known', value: 101 + index },
      interface_type: { state: 'known', value: 'routed' },
      mtu: { state: 'known', value: index === 0 ? 9000 : 1500 },
      speed: { state: 'unsupported', detail: 'logical capacity not physical speed' },
      mac_address: { state: 'unsupported' },
      parent_interface: parent,
      ip_addresses: { state: 'known', value: ipv4 ? [ipv4] : [] },
      ipv6_addresses: { state: 'known', value: index === 0 ? ['2001:db8::1/64'] : [] },
    },
  });
}

function baseIfaceFact() {
  return factEnvelope({
    kind: 'interface.state',
    family: 'interfaces',
    subject: { namespace: 'interface', plane: 'operational', entity: 'ethernet-1/1', vrf: null },
    fields: {
      interface_name: 'ethernet-1/1',
      administrative_state: { state: 'known', value: 'up' }, operational_state: { state: 'known', value: 'up' },
      ifindex: { state: 'known', value: 11 }, interface_type: { state: 'unknown', detail: 'no positively modeled native type leaf' },
      mtu: { state: 'known', value: 9216 }, mac_address: { state: 'known', value: 'aa:bb:cc:dd:ee:ff' },
      ip_addresses: { state: 'unknown' }, ipv6_addresses: { state: 'unknown' },
    },
  });
}

function networkStateFact() {
  return factEnvelope({
    kind: 'network_instance.state',
    family: 'network-instances',
    subject: { namespace: 'network_instance', plane: 'operational', entity: 'default', vrf: null },
    fields: {
      network_instance_name: 'default', instance_type: { state: 'known', value: 'default' },
      administrative_state: { state: 'known', value: 'enable' }, operational_state: { state: 'known', value: 'up' },
    },
  });
}

function attachmentFact(index) {
  return factEnvelope({
    kind: 'network_instance.attachment',
    family: 'network-instances',
    subject: {
      namespace: 'interface', plane: 'configured', entity: 'ethernet-1/1', vrf: 'default',
      interface_identity: { kind: 'subinterface', parent_entity: 'ethernet-1/1', subinterface_index: index, vendor_native_name: `ethernet-1/1.${index}` },
    },
    fields: {
      network_instance_name: 'default', interface_name: 'ethernet-1/1', subinterface_index: index,
      vendor_native_name: `ethernet-1/1.${index}`, attachment_source: 'interface_ref',
      membership_authority: 'configured', operational_state: { state: 'known', value: index === 0 ? 'up' : 'down' },
    },
  });
}

function interfaceFacts() {
  return [
    baseIfaceFact(),
    ifaceFact('ethernet-1/1.0', 'ethernet-1/1', 0, '192.0.2.1/31'),
    ifaceFact('ethernet-1/1.100', 'ethernet-1/1', 100, '198.51.100.1/24', 'down', 'down'),
  ];
}

function networkFacts() {
  return [networkStateFact(), attachmentFact(0), attachmentFact(100)];
}

function family(kind, outcome = 'completed_within_scope', facts = undefined, positiveEmpty = false) {
  const isIface = kind === 'interfaces';
  const typedFacts = facts ?? (isIface ? interfaceFacts() : networkFacts());
  const complete = outcome === 'completed_within_scope';
  return {
    family: kind,
    capture_id: `srl-browser-cap-${kind}`,
    acquisition_contract: isIface ? 'srlinux_native_interfaces_gnmi_once_v1' : 'srlinux_native_network_instances_gnmi_once_v1',
    subscription_path: isIface ? IFACE_PATH : NI_PATH,
    device_id: DEVICE_ID,
    network_namespace: 'default',
    collector_id: 'bonsai-local',
    batch_capture_id: 'srl-browser-cap',
    profile: PROFILE,
    inventory_revision_ns: START_NS,
    execution_generation: null,
    exact_artifact: true,
    qualification_disposition: 'experimental_exact_profile_shadow_only',
    normalizer_id: complete ? 'interface_srlinux_native_normalizer' : null,
    normalizer_revision: complete ? 'srlinux-native-interface-normalizer-2026-03-31-r1' : null,
    mapping_revision: complete ? 'srlinux-native-interface-map-2026-03-31-r1' : null,
    outcome,
    failure_detail: complete ? null : 'transport or normalization did not complete',
    started_at_ns: START_NS,
    completed_at_ns: complete ? COMPLETE_NS : MID_NS,
    first_response_received_at_ns: START_NS,
    last_response_received_at_ns: START_NS,
    sync_at_ns: complete ? MID_NS : null,
    transport_completed_at_ns: complete ? MID_NS : null,
    response_count: 2,
    update_count: typedFacts.length,
    capture_bytes: 2048,
    protobuf_message_bytes: 1024,
    capture_envelope_bytes: 2048,
    capture_sha256: (isIface ? 'a' : 'b').repeat(64),
    advertised_model_revisions: isIface ? { 'srl_nokia-interfaces': '2026-03-31', 'srl_nokia-if-ip': '2026-03-31' } : { 'srl_nokia-network-instance': '2026-03-31' },
    normalization: { facts_emitted: typedFacts.length },
    typed_facts: typedFacts,
    completeness: complete ? {
      transport_completion: 'complete', scoped_synchronization: 'established', normalization_outcome: 'complete',
      population_completeness: positiveEmpty || typedFacts.length === 0 ? 'positive_empty' : 'complete_within_scope',
      field_coverage: 'explicitly_reported', durable_publication: 'published',
      latest_usable_evidence: positiveEmpty || typedFacts.length === 0 ? 'usable_positive_empty_shadow_scope' : 'usable_within_shadow_scope',
    } : {
      transport_completion: 'partial', scoped_synchronization: 'missing', normalization_outcome: 'not_attempted',
      population_completeness: 'unavailable', field_coverage: 'unknown', durable_publication: 'published', latest_usable_evidence: 'not_usable_failed_attempt',
    },
    usable: complete,
    raw_capture_sha256: (isIface ? 'a' : 'b').repeat(64),
  };
}

function capture(outcome = 'completed_within_scope', ifaceFactsOverride = undefined, networkFactsOverride = undefined) {
  const iface = family('interfaces', outcome, ifaceFactsOverride);
  const ni = family('network-instances', outcome, networkFactsOverride);
  return {
    capture_id: 'srl-browser-cap', device_id: DEVICE_ID, device_address: `${DEVICE_ADDR}:57400`, collector_id: 'bonsai-local',
    inventory_revision_ns: START_NS, execution_generation: null, profile: PROFILE, exact_artifact: true,
    qualification_disposition: 'experimental_exact_profile_shadow_only', outcome,
    failure_detail: outcome === 'completed_within_scope' ? null : 'capture did not complete',
    started_at: '2026-01-01T00:00:00Z', started_at_ns: START_NS, completed_at: '2026-01-01T00:00:01Z', completed_at_ns: COMPLETE_NS,
    interface_family: iface, network_instance_family: ni, shadow_only: true,
    non_atomic_snapshot_disclosure: 'independent families; not an atomic device snapshot',
  };
}

function support(exact = true, artifact = ARTIFACT) {
  return {
    profile: PROFILE,
    subscription_path: IFACE_PATH,
    exact_artifact_required: ARTIFACT,
    inventory_software_build: artifact,
    exact_inventory_artifact: exact,
    inventory_platform_identity_conflict: false,
    capability_prerequisites: { encoding: 'JSON_IETF' },
    remote_collector_capture: 'unsupported_fail_closed',
    shadow_only: true,
    authoritative_projection: 'none',
  };
}

function body(state = {}) {
  const cap = capture(state.outcome || 'completed_within_scope', state.ifaceFacts, state.networkFacts);
  return {
    state: state.noEvidence ? (state.latestOutcome ? 'no_usable_retained_evidence' : 'evidence_unavailable') : 'available',
    support: support(state.exact !== false, state.artifact || ARTIFACT),
    current_eligibility: { state: state.exact === false ? 'unsupported_exact_artifact' : (state.eligibility || 'eligible'), reason: state.exact === false ? 'inventory does not carry the exact qualified experimental SR Linux artifact' : 'browser control' },
    freshness: state.stale ? 'stale' : 'fresh', age_seconds: state.stale ? 7200 : 30, stale_after_seconds: 3600,
    evidence: state.noEvidence ? null : {
      observation_id: 'obs', device_id: DEVICE_ID, network_namespace: 'default', updated_at_ns: COMPLETE_NS,
      ingested_at: '2026-01-01T00:00:02Z', ingested_at_ns: INGEST_NS, last_replayed_at: null, last_replayed_at_ns: null,
      interface_family: cap.interface_family, network_instance_family: cap.network_instance_family, latest_batch_identity: cap.capture_id,
      retained_batch_identities: [cap.capture_id], mixed_generation: false,
    },
    latest_attempt: state.latestOutcome || state.noEvidence === false ? {
      attempt_id: 'attempt', device_id: DEVICE_ID, network_namespace: 'default', updated_at_ns: COMPLETE_NS,
      ingested_at: '2026-01-01T00:00:02Z', ingested_at_ns: INGEST_NS, last_replayed_at: null, last_replayed_at_ns: null,
      capture: capture(state.latestOutcome || 'completed_within_scope', [], []),
    } : null,
    promotion: 'shadow_only', authoritative_projection: 'none',
  };
}

function device(artifact = ARTIFACT, address = DEVICE_ADDR, hostname = 'srl1', externalId = DEVICE_ID) {
  return {
    address, hostname, vendor: 'nokia.srlinux', role: 'router', site: 'lab', enabled: true,
    inventory_platform: 'nokia.srlinux', software_build: artifact, collector_id: null, health: 'unknown',
    acquisition: 'automatic', acquisition_plan_state: null, acquisition_plan_id: null, schema_binding: null,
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
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/srlinux-native/collect`, async (route) => {
    state.collects = (state.collects || 0) + 1;
    if (state.collectDelayMs) await new Promise((resolve) => setTimeout(resolve, state.collectDelayMs));
    if (state.malformedCollect) return route.fulfill({ json: { state: 'completed_within_scope', capture: { outcome: 'completed_within_scope' }, promotion: 'shadow_only', authoritative_projection: 'none' } });
    const failed = state.firstCollectFails && state.collects === 1;
    const outcome = failed ? 'transport_failed' : (state.collectOutcome || 'completed_within_scope');
    const payload = { state: outcome === 'completed_within_scope' ? 'completed_within_scope' : 'capture_not_completed', capture: capture(outcome), support: support(), promotion: 'shadow_only', authoritative_projection: 'none' };
    return route.fulfill({ status: outcome === 'completed_within_scope' ? 200 : 409, json: payload });
  });
  await page.route(`**/api/devices/${ENC_ADDR}/native-interfaces/srlinux-native`, (route) => {
    state.evidenceGets = (state.evidenceGets || 0) + 1;
    if (state.denied || (state.denySecondGet && state.evidenceGets > 1)) return route.fulfill({ status: 403, json: { error: 'routing_scope_violation' } });
    if (state.malformedGet) return route.fulfill({ json: { state: 'available' } });
    const payload = body(state);
    if (state.mismatchedGet && payload.evidence) payload.evidence.device_id = 'netbox:device:other';
    if (state.mutatePayload) state.mutatePayload(payload);
    return route.fulfill({ json: payload });
  });
}

async function openPanel(page) {
  await page.goto(`/#/devices/${ENC_ADDR}`);
  const panel = page.getByRole('region', { name: 'SR Linux native interface and network-instance evidence' });
  await expect(panel).toBeVisible();
  return panel;
}

test('operator sees structured hierarchy, addresses, configured network-instance attachment, and collects once', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  await expect(panel).toContainText('native srl_nokia model-driven read-only snapshot');
  await expect(panel).toContainText('shadow only');
  await expect(panel).toContainText('exact inventory artifact');
  await expect(panel).toContainText('ethernet-1/1.100');
  await expect(panel).toContainText('index 0');
  await expect(panel).toContainText('index 100');
  await expect(panel).toContainText(COMPLETE_NS);
  await expect(panel).toContainText('198.51.100.1/24');
  await expect(panel).toContainText('2001:db8::1/64');
  await expect(panel).toContainText('configured attachment via interface_ref');
  await expect(panel).toContainText('independent family acquisitions; mixed generations are not an atomic device snapshot');
  await expect(panel).toContainText('not operational membership proof');
  await panel.screenshot({ path: '../../runtime/driver_results/srlinux-native-panel.png' });
  await panel.getByRole('button', { name: 'Collect SR Linux snapshot' }).click();
  await expect(panel).toContainText('Capture completed within scope: 3 interface facts and 3 network-instance facts retained');
  expect(state.collects).toBe(1);
});

test('viewer can inspect but cannot collect', async ({ page }) => {
  await install(page, { role: 'viewer' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('operator role required');
  await expect(panel.getByRole('button', { name: 'Collect SR Linux snapshot' })).toHaveCount(0);
  await expect(panel).toContainText('ethernet-1/1.0');
});

test('unsupported artifact is explicit and collection action is withheld', async ({ page }) => {
  await install(page, { role: 'operator', exact: false, artifact: 'ghcr.io/nokia/srlinux:25.7.1' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('unsupported exact artifact');
  await expect(panel).toContainText('does not carry the exact approved immutable artifact');
  await expect(panel.getByRole('button', { name: 'Collect SR Linux snapshot' })).toHaveCount(0);
});

test('missing evidence remains distinct from positive-empty family evidence', async ({ page }) => {
  await install(page, { role: 'operator', noEvidence: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('No retained SR Linux interface evidence yet');
  await expect(panel).toContainText('Missing evidence is not an empty interface or network-instance population');
});

test('positive-empty family populations are explicit scoped observations', async ({ page }) => {
  await install(page, { role: 'operator', ifaceFacts: [], networkFacts: [] });
  const panel = await openPanel(page);
  await expect(panel).toContainText('positively established an empty interface population');
  await expect(panel).toContainText('positively established an empty network-instance population');
  await expect(panel).not.toContainText('No retained SR Linux interface evidence yet');
});

test('partial latest attempt is not rendered as complete current evidence', async ({ page }) => {
  await install(page, { role: 'operator', latestOutcome: 'partial' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('Latest acquisition is partial; it is not complete current evidence');
  await expect(panel).toContainText('ethernet-1/1.0');
});

test('malformed successful retrieval response is a contract error, not empty evidence', async ({ page }) => {
  await install(page, { role: 'operator', malformedGet: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('No retained SR Linux interface evidence yet');
  await expect(panel).not.toContainText('positively established an empty interface population');
});

test('mismatched retained device identity is rejected rather than rendered', async ({ page }) => {
  await install(page, { role: 'operator', mismatchedGet: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('ethernet-1/1.100');
});

test('duplicate collection clicks are admission-suppressed to one request', async ({ page }) => {
  const state = { role: 'operator' };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect SR Linux snapshot' });
  await button.evaluate((node) => { node.click(); node.click(); });
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(1);
});

test('failed collection clears busy state and successful retry remains possible', async ({ page }) => {
  const state = { role: 'operator', firstCollectFails: true };
  await install(page, state);
  const panel = await openPanel(page);
  const button = panel.getByRole('button', { name: 'Collect SR Linux snapshot' });
  await button.click();
  await expect(panel).toContainText('SR Linux interface collection did not complete');
  await expect(button).toBeEnabled();
  await button.click();
  await expect(panel).toContainText('Capture completed within scope');
  expect(state.collects).toBe(2);
});

test('malformed successful collection response is a contract error, not positive evidence', async ({ page }) => {
  const state = { role: 'operator', malformedCollect: true };
  await install(page, state);
  const panel = await openPanel(page);
  await panel.getByRole('button', { name: 'Collect SR Linux snapshot' }).click();
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('Capture completed within scope');
});

test('switching devices fences stale SR Linux facts out of the next device view', async ({ page }) => {
  const other = '198.51.100.35';
  const encOther = encodeURIComponent(other);
  const state = { role: 'operator' };
  await install(page, state);
  await page.route(`**/api/devices/${encOther}`, (route) => route.fulfill({ json: device(ARTIFACT, other, 'srl2', 'netbox:device:srl2') }));
  await page.route(`**/api/devices/${encOther}/native-interfaces/srlinux-native`, (route) => route.fulfill({ json: body({ noEvidence: true }) }));
  const firstPanel = await openPanel(page);
  await expect(firstPanel).toContainText('ethernet-1/1.100');
  await page.goto(`/#/devices/${encOther}`);
  const panel = page.getByRole('region', { name: 'SR Linux native interface and network-instance evidence' });
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('No retained SR Linux interface evidence yet');
  await expect(panel).not.toContainText('ethernet-1/1.100');
  await expect(panel).not.toContainText('198.51.100.1/24');
});

test('denied SR Linux evidence access remains explicit rather than empty or healthy', async ({ page }) => {
  await install(page, { role: 'viewer', denied: true });
  const panel = await openPanel(page);
  await expect(panel).toContainText('denied for this scope or role');
  await expect(panel).toContainText('operator role required');
  await expect(panel).not.toContainText('positively established an empty interface population');
});


test('foreign retained typed facts are rejected rather than rendered', async ({ page }) => {
  await install(page, {
    role: 'operator',
    mutatePayload(payload) {
      payload.evidence.interface_family.typed_facts[0].subject.device_id = 'netbox:device:foreign';
    },
  });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('ethernet-1/1.100');
});

test('swapped family slots are malformed retained evidence, not a missing population', async ({ page }) => {
  await install(page, {
    role: 'operator',
    mutatePayload(payload) {
      const iface = payload.evidence.interface_family;
      payload.evidence.interface_family = payload.evidence.network_instance_family;
      payload.evidence.network_instance_family = iface;
    },
  });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('positively established an empty interface population');
});

test('configured attachment subject mismatch is rejected rather than positively presented', async ({ page }) => {
  await install(page, {
    role: 'operator',
    mutatePayload(payload) {
      payload.evidence.network_instance_family.typed_facts[1].subject.interface_identity.subinterface_index = 100;
    },
  });
  const panel = await openPanel(page);
  await expect(panel).toContainText('malformed or mismatched success response');
  await expect(panel).not.toContainText('configured attachment via interface_ref');
});

test('mixed-generation retained families remain explicitly qualified', async ({ page }) => {
  await install(page, {
    role: 'operator',
    mutatePayload(payload) {
      const family = payload.evidence.network_instance_family;
      family.batch_capture_id = 'srl-browser-cap-older';
      family.capture_id = 'srl-browser-cap-older-network-instances';
      for (const fact of family.typed_facts) fact.source.capture_id = family.capture_id;
      payload.evidence.retained_batch_identities = ['srl-browser-cap', 'srl-browser-cap-older'];
      payload.evidence.mixed_generation = true;
    },
  });
  const panel = await openPanel(page);
  await expect(panel).toContainText('currently mixed-generation, freshness bounded by oldest family');
  await expect(panel).toContainText('ethernet-1/1.0');
});

test('latest failed attempt remains distinct from previous usable evidence', async ({ page }) => {
  await install(page, { role: 'operator', latestOutcome: 'transport_failed' });
  const panel = await openPanel(page);
  await expect(panel).toContainText('Latest acquisition is transport failed; it is not complete current evidence');
  await expect(panel).toContainText('ethernet-1/1.0');
});

test('missing independent interface family is unknown, not positive empty', async ({ page }) => {
  await install(page, {
    role: 'operator',
    mutatePayload(payload) {
      payload.evidence.interface_family = null;
    },
  });
  const panel = await openPanel(page);
  await expect(panel).toContainText('No usable interface facts retained');
  await expect(panel).toContainText('not proof of an empty interface population');
  await expect(panel).toContainText('ethernet-1/1.0');
});

test('cancelled collection is explicit and not presented as complete evidence', async ({ page }) => {
  await install(page, { role: 'operator', collectOutcome: 'cancelled' });
  const panel = await openPanel(page);
  await panel.getByRole('button', { name: 'Collect SR Linux snapshot' }).click();
  await expect(panel).toContainText('SR Linux interface collection did not complete');
  await expect(panel).toContainText('SR Linux acquisition cancelled');
  await expect(panel).not.toContainText('Capture completed within scope');
});
