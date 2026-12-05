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
const secondInvestigationId = process.env.OI7_SECOND_INVESTIGATION_ID || '';
const adminApiKey = process.env.OI7_ADMIN_API_KEY || '';

async function login(page, username, password) {
  await page.goto(deviceUrl);
  await expect(page.getByLabel('Username')).toBeVisible({ timeout: 15000 });
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('evidence-workbench')).toBeVisible({ timeout: 15000 });
}

async function selectEpisode(page, episodeId = null) {
  const row = episodeId
    ? page.locator('.episode-row', { hasText: episodeId }).first()
    : page.locator('.episode-row', { hasText: 'eth1' }).first();
  await expect(row).toBeVisible({ timeout: 15000 });
  await row.click();
  await expect(page.getByTestId('episode-detail')).toBeVisible();
  await expect(page.getByTestId('episode-detail')).toContainText('Evidence revision');
  if (episodeId) await expect(page.getByTestId('episode-detail')).toContainText(episodeId);
}

async function listRetainedInvestigations(page) {
  return page.evaluate(async (deviceAddress) => {
    const response = await fetch(`/api/devices/${encodeURIComponent(deviceAddress)}/failure-investigations?limit=100`);
    if (!response.ok) throw new Error(`retained lookup failed: ${response.status}`);
    return response.json();
  }, device);
}

function reconPayload(episodeId, reconciliationId, relationship) {
  return {
    device: 'inventory:lab:device:frr1',
    evidence_boundary: 'controlled browser response-interception fixture for asynchronous UI ownership only',
    results: [{
      detection_id: reconciliationId,
      reconciliation_id: reconciliationId,
      episode_id: episodeId,
      canonical_subject: 'lab\u0000inventory:lab:device:frr1',
      interface_name: 'eth1',
      status: 'finalized',
      temporal_relationship: relationship,
      dependency: { qualification: 'dependency_not_observed' },
      topology_comparison: { qualification: 'not_computed' },
      logical_path_comparison: { qualification: 'not_computed' },
      causal_qualification: 'no_temporal_causal_qualification_prerequisites_incomplete',
      missing_prerequisites: [],
    }],
    pending: [],
    scan_complete: true,
    scan_incomplete: false,
    response_truncated: false,
  };
}

function exactInvestigationPayload(investigation) {
  return {
    device: investigation.device_identity,
    evidence_boundary: investigation.evidence_boundary,
    results: [{
      investigation,
      detection_id: investigation.investigation_id,
      published_at_ns: '145',
    }],
    scan_complete: true,
    scan_incomplete: false,
    response_truncated: false,
  };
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
  await expect(page.getByTestId('evidence-workbench')).toContainText('No AI provider is required');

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

  // Actual DOM evidence: the exact eth1 parallel adjacency is highlighted, the
  // parallel eth2 edge remains unhighlighted, and highlighting is adjacency
  // context rather than forwarding-path proof.
  await expect(page.locator('#topo-svg')).toBeVisible({ timeout: 15000 });
  await expect(page.locator('line.topo-link[data-src-iface="eth1"]')).toHaveCount(1, { timeout: 15000 });
  await expect(page.locator('line.topo-link[data-src-iface="eth2"]')).toHaveCount(1);
  await expect(page.locator('line.topo-link.exact-context-link[data-src-iface="eth1"]')).toHaveCount(1);
  await expect(page.locator('line.topo-link.exact-context-link[data-src-iface="eth2"]')).toHaveCount(0);
  await expect(page.locator('line.topo-link[data-exact-context="true"]')).toHaveCount(1);
  await page.screenshot({ path: path.join(evidenceDir, 'topology-exact-parallel-highlight.png'), fullPage: true });

  // Select episode 1, then open the immutable retained investigation for
  // episode 2. The detail must remain bound to episode 2's exact historical
  // identity/window rather than borrowing the currently selected episode.
  await page.goto(deviceUrl);
  await expect(page.getByTestId('evidence-workbench')).toBeVisible();
  await selectEpisode(page, 'ep-oi7-1');
  expect(secondInvestigationId.length).toBeGreaterThan(20);
  await page.getByTestId('stable-id-input').fill(secondInvestigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-id')).toHaveText(secondInvestigationId, { timeout: 15000 });
  await expect(page.getByTestId('historical-detail-state')).toBeVisible({ timeout: 15000 });
  const secondOverview = await page.getByTestId('investigation-overview').innerText();
  expect(secondOverview).toContain('200 ns');
  expect(secondOverview).toContain('240 ns');
  expect(secondOverview).not.toContain('100 ns');
  await page.getByTestId('raw-evidence').locator('summary').click();
  await expect(page.getByTestId('raw-evidence')).toContainText('ep-oi7-2');
  await expect(page.getByTestId('raw-evidence')).not.toContainText('ep-oi7-1');
  await page.screenshot({ path: path.join(evidenceDir, 'investigation-context-isolation.png'), fullPage: true });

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
  const denied = await page.evaluate(async (deviceAddress) => {
    const response = await fetch(`/api/devices/${encodeURIComponent(deviceAddress)}/failure-investigations`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ episode_id: 'ep-oi7-1', destination: '10.0.0.9', vrf: 'default' }),
    });
    return { status: response.status, body: await response.json().catch(() => ({})) };
  }, device);
  expect(denied.status, JSON.stringify(denied)).toBe(403);
  await page.screenshot({ path: path.join(evidenceDir, 'viewer-create-denied.png'), fullPage: true });
});

test('episode reconciliation requests are independently fenced during rapid episode switching', async ({ page }) => {
  test.setTimeout(45000);
  await login(page, operatorUser, operatorPass);
  let releaseFirst;
  const firstGate = new Promise((resolve) => { releaseFirst = resolve; });
  await page.route('**/api/devices/*/oi5-reconciliation**', async (route) => {
    const url = new URL(route.request().url());
    const episodeId = url.searchParams.get('episode_id');
    if (episodeId === 'ep-oi7-1') {
      await firstGate;
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reconPayload('ep-oi7-1', 'stale-recon-ep1', 'stale_first_response')) });
    } else {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reconPayload('ep-oi7-2', 'new-recon-ep2', 'newer_second_response')) });
    }
  });

  await selectEpisode(page, 'ep-oi7-1');
  await selectEpisode(page, 'ep-oi7-2');
  await expect(page.getByTestId('reconciliation-summary')).toContainText('newer second response', { timeout: 10000 });
  releaseFirst();
  await page.waitForTimeout(250);
  await expect(page.getByTestId('reconciliation-summary')).toContainText('newer second response');
  await expect(page.getByTestId('reconciliation-summary')).not.toContainText('stale first response');
});

test('device switching invalidates delayed creation and leaves the new subject usable', async ({ page }) => {
  test.setTimeout(45000);
  await login(page, operatorUser, operatorPass);
  const retained = await listRetainedInvestigations(page);
  const staleInvestigation = retained.results.find((row) => row.investigation?.episode_id === 'ep-oi7-2')?.investigation;
  expect(staleInvestigation).toBeTruthy();
  let releaseCreation;
  const creationGate = new Promise((resolve) => { releaseCreation = resolve; });
  await page.route('**/api/devices/*/failure-investigations', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    await creationGate;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ investigation: staleInvestigation, persisted: true, response_truncated: false }),
    });
  });

  await selectEpisode(page, 'ep-oi7-1');
  await page.getByTestId('destination-input').fill('10.0.0.9');
  await page.getByTestId('vrf-input').fill('default');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('create-investigation')).toBeDisabled();

  await page.getByTestId('device-select').selectOption(otherDevice);
  await expect(page.getByTestId('investigation-detail')).toHaveCount(0);
  await page.getByTestId('device-select').selectOption(device);
  await selectEpisode(page, 'ep-oi7-1');
  await page.getByTestId('destination-input').fill('10.0.0.9');
  await expect(page.getByTestId('create-investigation')).toBeEnabled();

  releaseCreation();
  await page.waitForTimeout(350);
  await expect(page.getByTestId('investigation-detail')).toHaveCount(0);
  await expect(page.getByTestId('create-notice')).toHaveCount(0);
});

test('out-of-order exact investigation identity responses cannot replace the newest lookup', async ({ page }) => {
  test.setTimeout(45000);
  await login(page, operatorUser, operatorPass);
  const retained = await listRetainedInvestigations(page);
  const first = retained.results.find((row) => row.investigation?.episode_id === 'ep-oi7-1' && row.investigation?.outcome === 'completed_bounded_temporal_evidence_chain')?.investigation;
  const second = retained.results.find((row) => row.investigation?.episode_id === 'ep-oi7-2')?.investigation;
  expect(first).toBeTruthy();
  expect(second).toBeTruthy();

  let releaseOlder;
  const olderGate = new Promise((resolve) => { releaseOlder = resolve; });
  await page.route('**/api/devices/*/failure-investigations**', async (route) => {
    const url = new URL(route.request().url());
    const wanted = url.searchParams.get('investigation_id');
    if (!wanted) return route.continue();
    if (wanted === 'response-contract-mismatch') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(exactInvestigationPayload(first)) });
    }
    if (wanted === second.investigation_id) {
      await olderGate;
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(exactInvestigationPayload(second)) });
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(exactInvestigationPayload(first)) });
  });

  // Older exact-ID request for the second investigation is delayed; the newer
  // first-investigation lookup completes first and must remain authoritative.
  await page.getByTestId('stable-id-input').fill(second.investigation_id);
  await page.getByTestId('open-stable-id').click();
  await page.getByTestId('stable-id-input').fill(first.investigation_id);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-id')).toHaveText(first.investigation_id, { timeout: 10000 });
  releaseOlder();
  await page.waitForTimeout(350);
  await expect(page.getByTestId('investigation-id')).toHaveText(first.investigation_id);

  // A successful exact-ID response with a nonmatching identity is a response
  // contract error and is never accepted as a fallback row.
  await page.getByTestId('stable-id-input').fill('response-contract-mismatch');
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('retained-lookup-message')).toContainText('invalid successful response', { timeout: 10000 });
  await expect(page.getByTestId('investigation-id')).not.toHaveText('response-contract-mismatch');
});

test('malformed success, unavailable backend, timeout and capacity UI states fail closed explicitly', async ({ page }) => {
  test.setTimeout(60000);
  await login(page, operatorUser, operatorPass);
  await selectEpisode(page, 'ep-oi7-1');

  // These intercepted statuses are deterministic UI-state controls only; they
  // are not claimed as proof of backend resource exhaustion or timeout behavior.
  const statuses = [503, 504, 503];
  let postCount = 0;
  await page.route('**/api/devices/*/failure-investigations', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    const status = statuses[Math.min(postCount++, statuses.length - 1)];
    const error = status === 503 && postCount === 3 ? 'investigation_capacity_exhausted' : status === 503 ? 'native_evidence_unavailable' : 'investigation_deadline_exceeded';
    await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify({ error, message: error }) });
  });
  await page.getByTestId('destination-input').fill('10.0.0.9');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('create-error')).toContainText('unavailable or bounded capacity is exhausted');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('create-error')).toContainText('bounded backend analysis deadline expired');
  await expect(page.getByTestId('create-error')).toContainText('does not prove the backend worker was cancelled');
  await page.getByTestId('create-investigation').click();
  await expect(page.getByTestId('create-error')).toContainText('capacity');
  await page.screenshot({ path: path.join(evidenceDir, 'backend-unavailable-timeout-capacity.png'), fullPage: true });
  await page.unroute('**/api/devices/*/failure-investigations');

  const retainedForContract = await listRetainedInvestigations(page);
  const validInvestigation = retainedForContract.results[0]?.investigation;
  expect(validInvestigation).toBeTruthy();
  let exactContractCount = 0;
  await page.route('**/api/devices/*/failure-investigations**', async (route) => {
    exactContractCount += 1;
    if (exactContractCount === 1) {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ device: 'inventory:lab:device:frr1' }) });
    }
    const unsupported = { ...validInvestigation, schema_version: 'unsupported-test-schema' };
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(exactInvestigationPayload(unsupported)) });
  });
  await page.getByTestId('stable-id-input').fill(secondInvestigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('retained-lookup-message')).toContainText('invalid successful response');
  await expect(page.getByTestId('retained-lookup-message')).toContainText('not converted into empty evidence');
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('retained-lookup-message')).toContainText('unsupported investigation schema');
  await page.screenshot({ path: path.join(evidenceDir, 'malformed-success-fails-closed.png'), fullPage: true });
});

test('scan metadata and unavailable historical detail are explicit rather than silent empty evidence', async ({ page }) => {
  test.setTimeout(45000);
  await page.route('**/api/devices/*/operational-episodes**', async (route) => {
    const url = new URL(route.request().url());
    if (url.searchParams.get('episode_id') === 'ep-oi7-2') {
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          device: 'inventory:lab:device:frr1',
          schema_version: 'operational-interface-episodes-v1',
          episodes: [],
          scan_complete: true,
          scan_incomplete: false,
          response_truncated: false,
          empty_result_semantics: 'no_retained_episode_exactly_matching_authorized_filters',
        }),
      });
    }
    const response = await route.fetch();
    const body = await response.json();
    body.scan_complete = false;
    body.scan_incomplete = true;
    body.response_truncated = true;
    body.empty_result_semantics = 'bounded_scan_incomplete_empty_response_does_not_establish_absence';
    await route.fulfill({ response, json: body });
  });
  await login(page, operatorUser, operatorPass);
  await expect(page.getByTestId('episode-scan-note')).toContainText('Episode scan incomplete');
  await expect(page.getByTestId('episode-scan-note')).toContainText('does not establish absence');

  await page.getByTestId('stable-id-input').fill(secondInvestigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-id')).toHaveText(secondInvestigationId, { timeout: 10000 });
  await expect(page.getByTestId('historical-detail-state')).toContainText('unavailable, evicted or no longer authorized', { timeout: 10000 });
  await expect(page.getByTestId('historical-detail-state')).toContainText('immutable retained result');
  await expect(page.getByTestId('topology-context-unavailable')).toContainText('no edge or forwarding path is highlighted');
  await page.screenshot({ path: path.join(evidenceDir, 'unavailable-historical-detail.png'), fullPage: true });
});


test('timestamp presentation preserves nanosecond identity and separates clock domains', async ({ page }) => {
  test.setTimeout(45000);
  await login(page, operatorUser, operatorPass);
  const largeNs = '9007199254740993123';
  const largeEndNs = '9007199254740994123';
  await page.route('**/api/devices/*/operational-episodes**', async (route) => {
    const url = new URL(route.request().url());
    if (url.searchParams.get('episode_id') !== 'ep-oi7-2') return route.continue();
    const response = await route.fetch();
    const body = await response.json();
    if (body.episodes?.[0]) {
      body.episodes[0].opening_event_time_ns = largeNs;
      body.episodes[0].closing_event_time_ns = null;
    }
    await route.fulfill({ response, json: body });
  });
  await page.route('**/api/devices/*/failure-investigations**', async (route) => {
    const url = new URL(route.request().url());
    if (!url.searchParams.get('investigation_id')) return route.continue();
    const response = await route.fetch();
    const body = await response.json();
    const inv = body.results?.[0]?.investigation;
    if (inv?.native_route_shadow_evidence) {
      inv.native_route_shadow_evidence.capture_started_at_ns = largeNs;
      inv.native_route_shadow_evidence.capture_completed_at_ns = largeEndNs;
    }
    await route.fulfill({ response, json: body });
  });

  await page.getByTestId('stable-id-input').fill(secondInvestigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-id')).toHaveText(secondInvestigationId, { timeout: 10000 });
  await expect(page.getByTestId('investigation-overview')).toContainText(largeNs, { timeout: 10000 });
  await expect(page.getByTestId('investigation-overview')).toContainText('open / not witnessed');
  await expect(page.getByTestId('logical-path-section')).toContainText(largeNs);
  await expect(page.getByTestId('logical-path-section')).toContainText(largeEndNs);
  await expect(page.getByTestId('evidence-timeline')).toContainText('Episode source event-time domain');
  await expect(page.getByTestId('evidence-timeline')).toContainText('Native route local acquisition domain');
  await expect(page.getByTestId('evidence-timeline')).toContainText('no cross-domain ordering is claimed');
  await page.screenshot({ path: path.join(evidenceDir, 'timestamp-precision-clock-domains.png'), fullPage: true });
});

test('actual revocation invalidates displayed stale investigation detail on refresh', async ({ page }) => {
  test.setTimeout(45000);
  expect(adminApiKey.length).toBeGreaterThan(20);
  await login(page, operatorUser, operatorPass);
  await page.getByTestId('stable-id-input').fill(secondInvestigationId);
  await page.getByTestId('open-stable-id').click();
  await expect(page.getByTestId('investigation-id')).toHaveText(secondInvestigationId, { timeout: 10000 });

  // This uses the genuine authenticated production identity-administration API;
  // it is not browser interception. The fixture binding is revoked only after
  // all positive browser scenarios have run (this test is intentionally last).
  const revoked = await page.evaluate(async (key) => {
    const headers = { authorization: `Bearer ${key}` };
    const listResponse = await fetch('/api/identity/bindings?include_revoked=false', { headers });
    if (!listResponse.ok) return { error: `list ${listResponse.status}` };
    const list = await listResponse.json();
    const binding = (list.bindings ?? []).find((row) => row.protocol === 'collector' && row.exporter_id === 'collector-a' && row.scope === 'lab');
    if (!binding?.binding_id) return { error: 'binding not found' };
    const revokeResponse = await fetch(`/api/identity/bindings/${encodeURIComponent(binding.binding_id)}/revoke`, {
      method: 'POST',
      headers,
    });
    return { status: revokeResponse.status, body: await revokeResponse.json().catch(() => ({})) };
  }, adminApiKey);
  expect(revoked.status, JSON.stringify(revoked)).toBe(200);

  await page.getByTestId('refresh-retained').click();
  await expect(page.getByTestId('retained-lookup-message')).toContainText('no longer visible under current authorization', { timeout: 10000 });
  await expect(page.getByTestId('investigation-detail')).toHaveCount(0);
  await page.screenshot({ path: path.join(evidenceDir, 'revoked-scope-stale-invalidated.png'), fullPage: true });
});
