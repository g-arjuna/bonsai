<script>
  import { onDestroy } from 'svelte';
  import { absoluteTime, relativeTime } from '$lib/timeutil.js';

  let { address, refreshToken = 0, expectedCanonicalDevice = '' } = $props();
  let seenRefreshToken = 0;

  let assessment = $state(null);
  let loading = $state(false);
  let error = $state('');
  let requestedFor = $state('');
  let generation = 0;
  let activeController = null;

  function errorText(status, text) {
    if (status === 401 || status === 403) return 'Native assessment evidence is denied for this scope or role.';
    if (status === 404) return 'Device or native evidence assessment is unavailable.';
    if (text) return text.slice(0, 240);
    return 'Native assessment request failed.';
  }

  function isPlainObject(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
  }

  function validEnvelope(value) {
    const completeness = new Set([
      'complete_scoped_population', 'positive_empty_population', 'partially_usable_population',
      'malformed_population', 'resource_truncated_population', 'unsupported_population',
      'unavailable_population', 'unknown_population'
    ]);
    return isPlainObject(value)
      && value.schema === 'bonsai-native-evidence-envelope-v1'
      && typeof value.canonical_device === 'string'
      && typeof value.vendor === 'string'
      && typeof value.evidence_family === 'string'
      && typeof value.originating_capture_id === 'string'
      && (value.collector_id === undefined || value.collector_id === null || typeof value.collector_id === 'string')
      && typeof value.capture_digest === 'string'
      && typeof value.usable === 'boolean'
      && value.shadow_only === true
      && completeness.has(value.population_completeness)
      && (value.provenance_limitations === undefined || Array.isArray(value.provenance_limitations))
      && (value.resource_limitations === undefined || Array.isArray(value.resource_limitations));
  }

  function validAssessmentRows(value) {
    return Array.isArray(value.interfaces)
      && Array.isArray(value.network_instance_attachments)
      && Array.isArray(value.limitations)
      && typeof value.assessment_disposition === 'string'
      && typeof value.truncated === 'boolean'
      && isPlainObject(value.input_coverage)
      && value.interfaces.every((row) => isPlainObject(row)
        && typeof row.interface === 'string'
        && typeof row.canonical_interface === 'string'
        && typeof row.fact_id === 'string'
        && typeof row.capture_id === 'string')
      && value.network_instance_attachments.every((row) => isPlainObject(row)
        && typeof row.interface === 'string'
        && typeof row.subinterface_index === 'number'
        && typeof row.network_instance === 'string'
        && typeof row.disposition === 'string');
  }

  function validLifecycle(value) {
    if (!isPlainObject(value)) return false;
    if (!(value.latest_attempt === undefined || value.latest_attempt === null || isPlainObject(value.latest_attempt))) return false;
    if (!(value.never_acquired === undefined || typeof value.never_acquired === 'boolean')) return false;
    if (value.family_lifecycle !== undefined) {
      if (!Array.isArray(value.family_lifecycle)) return false;
      if (!value.family_lifecycle.every((family) => isPlainObject(family)
        && (family.feature === undefined || typeof family.feature === 'string')
        && (family.fact_kind === undefined || typeof family.fact_kind === 'string')
        && (family.lifecycle === undefined || typeof family.lifecycle === 'string'))) return false;
    }
    return true;
  }

  function validOmissionCounters(value) {
    return isPlainObject(value)
      && ['interfaces', 'network_instance_attachments', 'lldp_assessments']
        .every((key) => typeof value[key] === 'number' && Number.isFinite(value[key]) && value[key] >= 0);
  }

  function validResourceBounds(value) {
    return ['max_input_facts', 'max_inventory_candidates', 'max_concurrent_assessments', 'assessment_deadline_seconds', 'max_output_bytes']
      .every((key) => typeof value[key] === 'number' && Number.isFinite(value[key]) && value[key] > 0);
  }

  function validPayload(value, targetAddress) {
    const states = new Set(['complete_scoped_assessment', 'incomplete_bounded_scan', 'evidence_unavailable', 'unsupported_feature']);
    if (!isPlainObject(value)
      || value.schema !== 'bonsai-native-interface-assessment-v1'
      || !states.has(value.state)
      || typeof value.canonical_device !== 'string'
      || typeof value.device_address !== 'string'
      || typeof value.vendor !== 'string' || !value.vendor
      || value.promotion !== 'shadow_only'
      || value.authoritative_projection !== 'none'
      || typeof value.evidence_available !== 'boolean'
      || !isPlainObject(value.authorization_scope)
      || !isPlainObject(value.feature_states)
      || !Array.isArray(value.envelopes)
      || !isPlainObject(value.assessment)
      || !validLifecycle(value.acquisition_lifecycle)
      || !isPlainObject(value.resource_bounds)
      || !validResourceBounds(value.resource_bounds)
      || !validOmissionCounters(value.output_omissions)) return false;
    if (expectedCanonicalDevice && value.canonical_device !== expectedCanonicalDevice) return false;
    if (!expectedCanonicalDevice && value.device_address !== targetAddress) return false;
    return validAssessmentRows(value.assessment)
      && isPlainObject(value.assessment.interface_relationships)
      && value.envelopes.every(validEnvelope)
      && (value.assessment.lldp_adjacency === null
        || value.assessment.lldp_adjacency === undefined
        || (isPlainObject(value.assessment.lldp_adjacency)
          && Array.isArray(value.assessment.lldp_adjacency.assessments)
          && isPlainObject(value.assessment.lldp_adjacency.report)));
  }


  async function load(targetAddress) {
    const requestGeneration = ++generation;
    loading = true;
    error = '';
    assessment = null;
    activeController?.abort();
    const controller = new AbortController();
    activeController = controller;
    try {
      const response = await fetch('/api/devices/' + encodeURIComponent(targetAddress) + '/native-interfaces/assessment', { signal: controller.signal });
      const text = await response.text();
      if (requestGeneration !== generation || targetAddress !== address) return;
      if (!response.ok) {
        error = errorText(response.status, text);
        return;
      }
      let payload;
      try { payload = JSON.parse(text); } catch {
        error = 'Native assessment returned malformed JSON; no evidence state was inferred.';
        return;
      }
      if (!validPayload(payload, targetAddress)) {
        error = 'Native assessment returned a malformed success response; no evidence state was inferred.';
        return;
      }
      assessment = payload;
    } catch (err) {
      if (err?.name !== 'AbortError' && requestGeneration === generation && targetAddress === address) {
        error = 'Native assessment request failed.';
      }
    } finally {
      if (requestGeneration === generation && targetAddress === address) loading = false;
    }
  }

  onDestroy(() => {
    generation += 1;
    activeController?.abort();
  });

  $effect(() => {
    if (!address) {
      generation += 1;
      activeController?.abort();
      activeController = null;
      requestedFor = '';
      assessment = null;
      loading = false;
      error = '';
      return;
    }
    if (requestedFor !== address) {
      requestedFor = address;
      seenRefreshToken = refreshToken;
      load(address);
      return;
    }
    if (refreshToken !== seenRefreshToken) {
      seenRefreshToken = refreshToken;
      load(address);
    }
  });

  function inputCoverageStats(coverage) {
    const groups = ['interface', 'network_instance', 'lldp', 'other'];
    return {
      admitted: groups.reduce((total, key) => total + (coverage?.[key]?.admitted_facts ?? coverage?.[key]?.admitted ?? 0), 0),
      omitted: groups.reduce((total, key) => total + (coverage?.[key]?.omitted_relevant_facts ?? coverage?.[key]?.omitted ?? 0), 0),
    };
  }

  function nsTime(value) {
    if (!value) return '';
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return '';
    return relativeTime(numeric);
  }


  function featureStateText(state) {
    if (state && typeof state === 'object' && !Array.isArray(state)) {
      return Object.entries(state)
        .map(([key, value]) => `${key.replaceAll('_', ' ')}: ${String(value).replaceAll('_', ' ')}`)
        .join('; ');
    }
    return String(state).replaceAll('_', ' ');
  }

  function envelopeLine(envelope) {
    const parts = [envelope.evidence_family, envelope.latest_usable_evidence];
    if (envelope.population_completeness) parts.push(envelope.population_completeness);
    if (envelope.clock_qualification?.alignment) parts.push(String(envelope.clock_qualification.alignment).replaceAll('_', ' '));
    return parts.filter(Boolean).join(' · ');
  }

  function interfaceRows(assessmentValue) {
    return assessmentValue?.interfaces || [];
  }

  function relationships(report) {
    const rows = [];
    for (const scope of report?.scopes || []) {
      for (const rel of scope.parent_relationships || []) rows.push({ ...rel, relationship_class: 'parent' });
      for (const rel of scope.bridge_memberships || []) rows.push({ ...rel, relationship_class: 'bridge membership' });
      for (const rel of scope.unresolved_relationships || []) rows.push({ ...rel, relationship_class: 'unresolved' });
      for (const rel of scope.vrf_attachments || []) rows.push({ ...rel, relationship_class: 'VRF/master evidence', target: rel.network_instance, target_resolution: rel.evidence_axis });
      for (const lag of scope.lag_assessments || []) rows.push({ relationship_class: 'LAG aggregate', interface: lag.aggregate, target: (lag.members || []).map((m) => m.interface).join(', ') || 'no positively established members', target_resolution: lag.membership_status, verdict: lag.verdict });
    }
    return rows;
  }

  function adjacencyRows(assessmentValue) {
    return assessmentValue?.lldp_adjacency?.assessments || [];
  }

  function attachments(assessmentValue) {
    return assessmentValue?.network_instance_attachments || [];
  }
</script>

<section class="assessment-panel" aria-label="Cross-NOS retained evidence assessment">
  <div class="assessment-head">
    <div>
      <h4 class="assessment-title">Cross-NOS evidence assessment</h4>
      <div class="assessment-subtitle">validated retained shadow evidence · deterministic backend assessment · no authoritative projection</div>
    </div>
    {#if loading}<span class="chip info">loading</span>{/if}
  </div>

  {#if loading}
    <div class="state">Loading native interface and adjacency assessment…</div>
  {:else if error}
    <div class="state warn">{error}</div>
  {:else if assessment}
    {@const result = assessment.assessment}
    {@const report = result.interface_relationships}
    <div class="summary">
      <span class="chip {result.truncated || assessment.state !== 'complete_scoped_assessment' ? 'warn' : 'info'}">{assessment.state?.replaceAll('_', ' ') || result.assessment_disposition?.replaceAll('_', ' ') || 'assessment'}</span>
      <span class="chip info">{assessment.vendor}</span>
      <span class="chip info">{assessment.profile}</span>
      <span class="chip warn">shadow only</span>
      {#if assessment.namespace}<span class="muted">namespace {assessment.namespace}</span>{/if}
    </div>

    {#if assessment.authorization_scope?.restricted_key}
      <div class="state note">Restricted-key authorization is enforced using the original authorized target scope; unauthorized inventory is not used as hidden enrichment.</div>
    {/if}

    <div class="feature-grid" aria-label="Native feature availability">
      {#each Object.entries(assessment.feature_states || {}) as [feature, state]}
        <div class="feature-card">
          <div class="feature-name">{feature.replaceAll('_', ' ')}</div>
          <div class="feature-state">{featureStateText(state)}</div>
        </div>
      {/each}
    </div>

    {#if assessment.acquisition_lifecycle}
      <details class="block">
        <summary>Acquisition lifecycle</summary>
        <div class="state note">
          Latest attempt: {assessment.acquisition_lifecycle.latest_attempt_outcome || assessment.acquisition_lifecycle.latest_attempt?.outcome || 'none recorded'}
          · latest usable retained evidence: {assessment.acquisition_lifecycle.latest_usable_evidence_available ? 'available' : 'unavailable'}
          · attempt and retained-evidence identities are independent
        </div>
        {#if assessment.acquisition_lifecycle.family_lifecycle?.length}
          <div class="table-wrap"><table>
            <thead><tr><th>Family</th><th>Latest attempt</th><th>Retained evidence</th><th>Population</th></tr></thead>
            <tbody>
              {#each assessment.acquisition_lifecycle.family_lifecycle as family}
                <tr>
                  <td><code>{family.fact_kind || family.feature}</code></td>
                  <td>{family.acquisition_outcome || family.latest_attempt?.outcome || 'unknown'}</td>
                  <td>{family.lifecycle?.replaceAll('_', ' ') || (family.retained ? 'retained evidence' : 'attempt without retained evidence')}</td>
                  <td>{family.positive_empty_population === true ? 'positive empty' : (family.facts_retained ?? family.retained?.facts_retained ?? 'unknown') + ' retained'}</td>
                </tr>
              {/each}
            </tbody>
          </table></div>
        {/if}
      </details>
    {/if}

    {#if result.input_coverage}
      {@const inputStats = inputCoverageStats(result.input_coverage)}
      <div class="state note">
        Bounded input: {inputStats.admitted} admitted
        {#if inputStats.omitted} · {inputStats.omitted} relevant facts omitted from analytical input{/if}
        {#if result.input_coverage.relevant_fact_omissions?.length} · relevant omissions: {result.input_coverage.relevant_fact_omissions.join(', ')}{/if}
        {#if result.input_coverage.inventory_identity_scan_complete === false} · authorized inventory scan incomplete{/if}
      </div>
    {/if}

    {#if assessment.envelopes?.length}
      <details open class="block">
        <summary>Retained evidence provenance ({assessment.envelopes.length})</summary>
        <div class="table-wrap"><table>
          <thead><tr><th>Family</th><th>Evidence state</th><th>Capture</th><th>Completion</th></tr></thead>
          <tbody>
            {#each assessment.envelopes as envelope}
              <tr>
                <td><code>{envelope.evidence_family}</code></td>
                <td>{envelopeLine(envelope)}</td>
                <td><code>{envelope.originating_capture_id}</code></td>
                <td title={absoluteTime(envelope.local_acquisition_completed_ns)}>{nsTime(envelope.local_acquisition_completed_ns) || 'unknown'}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      </details>
    {:else}
      <div class="state">No usable retained native evidence is available for assessment. Missing evidence is not an empty network population.</div>
    {/if}

    {#if interfaceRows(result).length}
      <details open class="block">
        <summary>Structured interfaces ({interfaceRows(result).length})</summary>
        <div class="table-wrap"><table>
          <thead><tr><th>Interface</th><th>Identity</th><th>State</th><th>Addresses</th><th>Relationships</th></tr></thead>
          <tbody>
            {#each interfaceRows(result) as row}
              <tr>
                <td><code>{row.native_name || row.interface}</code>{#if row.native_name && row.native_name !== row.canonical_interface}<span class="muted"> → {row.canonical_interface}</span>{/if}</td>
                <td>{row.identity_kind || 'unrefined'}{row.subinterface_index != null ? ' · subif ' + row.subinterface_index : ''}<br><span class="muted">{row.evidence_disposition?.replaceAll('_', ' ')}</span></td>
                <td>{row.administrative_state || 'unknown'} / {row.operational_state || 'unknown'}<br><span class="muted">{row.interface_type || 'type unknown'}</span></td>
                <td>{[...(row.ipv4_addresses || []), ...(row.ipv6_addresses || [])].join(', ') || '—'}</td>
                <td>{row.parent_interface ? 'parent ' + row.parent_interface : ''}{row.member_of ? (row.parent_interface ? '; ' : '') + 'member of ' + row.member_of : ''}{!row.parent_interface && !row.member_of ? '—' : ''}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      </details>
    {/if}

    {#if relationships(report).length}
      <details class="block">
        <summary>Interface relationships ({relationships(report).length})</summary>
        <div class="table-wrap"><table>
          <thead><tr><th>Kind</th><th>Subject</th><th>Target</th><th>Assessment</th></tr></thead>
          <tbody>
            {#each relationships(report) as rel}
              <tr>
                <td>{rel.relationship_class || rel.kind?.replaceAll('_', ' ') || 'relationship'}</td>
                <td><code>{rel.interface || rel.source_interface || rel.child_interface || '—'}</code></td>
                <td><code>{rel.target || rel.target_interface || rel.parent_interface || 'unresolved'}</code></td>
                <td>{String(rel.verdict || rel.target_resolution || rel.disposition || rel.resolution || 'assessed').replaceAll('_', ' ')}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      </details>
    {/if}

    {#if attachments(result).length}
      <details open class="block">
        <summary>Configured network-instance attachment ({attachments(result).length})</summary>
        <div class="table-wrap"><table>
          <thead><tr><th>Interface</th><th>Network instance</th><th>Disposition</th><th>Qualification</th></tr></thead>
          <tbody>
            {#each attachments(result) as row}
              <tr>
                <td><code>{row.interface}{row.subinterface_index != null ? '.' + row.subinterface_index : ''}</code></td>
                <td><code>{row.network_instance}</code></td>
                <td>{row.disposition.replaceAll('_', ' ')}</td>
                <td>{row.detail}</td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      </details>
    {:else if assessment.feature_states?.network_instance_attachment !== 'unsupported_no_structured_network_instance_population'}
      <div class="state">No configured network-instance attachment evidence is positively established in the retained population.</div>
    {/if}

    {#if result.lldp_adjacency}
      <details open class="block">
        <summary>LLDP adjacency evidence ({adjacencyRows(result).length})</summary>
        <div class="state note">Production qualification: one-sided retained local LLDP evidence with authorized inventory corroboration. Exact remote interface/chassis resolution and reciprocal evidence remain unavailable unless independently validated source evidence is present; missing reciprocal evidence is not positively established absence.</div>
        {#if adjacencyRows(result).length}
          <div class="table-wrap"><table>
            <thead><tr><th>Local interface</th><th>Remote identity</th><th>Resolution</th><th>Reciprocal/freshness</th></tr></thead>
            <tbody>
              {#each adjacencyRows(result) as row}
                <tr>
                  <td><code>{row.local_interface}</code></td>
                  <td>
                    {#if row.remote_system_name}<strong>{row.remote_system_name}</strong><br>{/if}
                    <span class="muted">chassis {row.remote_chassis_id_subtype || 'unknown'}:{row.remote_chassis_id || 'absent'}</span><br>
                    <span class="muted">port {row.remote_port_id_subtype || 'unknown'}:{row.remote_port_id || 'absent'}</span>
                  </td>
                  <td>{row.remote_device_resolution?.status?.replaceAll('_', ' ') || 'unresolved'}<br><span class="muted">{row.remote_device_resolution?.reason || ''}</span></td>
                  <td>{row.reverse_evidence?.replaceAll('_', ' ')} · {row.freshness?.replaceAll('_', ' ')}</td>
                </tr>
              {/each}
            </tbody>
          </table></div>
        {:else}
          <div class="state">No retained LLDP neighbor facts are available in the scoped population. Absence is qualified by capture completeness and freshness rather than treated as withdrawal.</div>
        {/if}
      </details>
    {:else}
      <div class="state">Native LLDP evidence is unsupported or not yet acquired for this device.</div>
    {/if}

    {#if result.limitations?.length}
      <div class="limitations">
        {#each result.limitations as limitation}<div>{limitation}</div>{/each}
      </div>
    {/if}
  {/if}
</section>

<style>
  .assessment-panel {
    margin: 14px 12px 20px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: rgba(255,255,255,0.02);
    padding: 12px;
  }
  .assessment-head { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; margin-bottom:10px; }
  .assessment-title { font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.08em; color:var(--muted); margin:0; }
  .assessment-subtitle { font-size:11px; color:var(--muted); margin-top:2px; }
  .summary { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:10px; }
  .chip { display:inline-block; padding:2px 7px; border-radius:999px; border:1px solid var(--border); font-size:10px; text-transform:uppercase; letter-spacing:.04em; }
  .chip.info { color:var(--blue, #58a6ff); border-color:rgba(88,166,255,.35); background:rgba(88,166,255,.08); }
  .chip.warn { color:var(--yellow, #f5a623); border-color:rgba(245,166,35,.35); background:rgba(245,166,35,.08); }
  .muted { color:var(--muted); font-size:11px; }
  .state { padding:10px; color:var(--muted); font-size:12px; border-top:1px solid var(--border); }
  .state.warn { color:var(--yellow, #f5a623); }
  .state.note { color:var(--muted); background:rgba(88,166,255,.05); }
  .feature-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:8px; margin:10px 0; }
  .feature-card { border:1px solid var(--border); border-radius:5px; padding:7px; background:rgba(0,0,0,.12); }
  .feature-name { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }
  .feature-state { font-size:12px; margin-top:3px; }
  .block { border-top:1px solid var(--border); padding-top:8px; margin-top:8px; }
  .block summary { cursor:pointer; font-size:12px; font-weight:600; margin-bottom:8px; }
  .table-wrap { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th { text-align:left; padding:4px 7px; color:var(--muted); font-size:10px; text-transform:uppercase; letter-spacing:.06em; border-bottom:1px solid var(--border); }
  td { padding:6px 7px; border-bottom:1px solid rgba(255,255,255,.04); vertical-align:top; }
  code { font-size:11px; }
  .limitations { margin-top:10px; padding:8px; border-left:2px solid var(--yellow, #f5a623); color:var(--muted); font-size:11px; display:grid; gap:4px; }
</style>
