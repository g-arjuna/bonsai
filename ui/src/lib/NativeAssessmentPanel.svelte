<script>
  import { absoluteTime, relativeTime } from '$lib/timeutil.js';

  let { address, refreshToken = 0 } = $props();
  let seenRefreshToken = 0;

  let assessment = $state(null);
  let loading = $state(false);
  let error = $state('');
  let requestedFor = $state('');
  let generation = 0;

  function errorText(status, text) {
    if (status === 401 || status === 403) return 'Native assessment evidence is denied for this scope or role.';
    if (status === 404) return 'Device or native evidence assessment is unavailable.';
    if (text) return text.slice(0, 240);
    return 'Native assessment request failed.';
  }

  function validPayload(value) {
    return value
      && typeof value === 'object'
      && typeof value.canonical_device === 'string'
      && value.assessment
      && typeof value.assessment === 'object'
      && value.assessment.interface_relationships
      && typeof value.assessment.interface_relationships === 'object';
  }

  async function load(targetAddress) {
    const requestGeneration = ++generation;
    loading = true;
    error = '';
    assessment = null;
    try {
      const response = await fetch('/api/devices/' + encodeURIComponent(targetAddress) + '/native-interfaces/assessment');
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
      if (!validPayload(payload)) {
        error = 'Native assessment returned a malformed success response; no evidence state was inferred.';
        return;
      }
      if (payload.canonical_device !== targetAddress && payload.device_address !== targetAddress) {
        // Canonical identity can intentionally differ from the inventory address;
        // the typed backend contract remains authoritative. No client-side
        // identity correction is attempted.
      }
      assessment = payload;
    } catch {
      if (requestGeneration === generation && targetAddress === address) {
        error = 'Native assessment request failed.';
      }
    } finally {
      if (requestGeneration === generation && targetAddress === address) loading = false;
    }
  }

  $effect(() => {
    if (!address) return;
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
