<script>
  import { onMount, onDestroy } from 'svelte';
  import { navigate } from '$lib/router.svelte.js';

  let { initialDevice = null } = $props();

  class HttpError extends Error {
    constructor(status, body, fallback) {
      super(body?.description || body?.message || body?.error || fallback || `HTTP ${status}`);
      this.status = status;
      this.code = body?.error || '';
      this.body = body;
    }
  }

  let devices = $state([]);
  let devicesLoading = $state(true);
  let devicesError = $state('');
  let deviceAddress = $state('');
  let me = $state(null);

  let episodes = $state([]);
  let episodesLoading = $state(false);
  let episodesError = $state(null);
  let episodeScan = $state(null);
  let selectedEpisode = $state(null);

  let reconciliation = $state(null);
  let reconciliationPending = $state(null);
  let reconciliationLoading = $state(false);
  let reconciliationError = $state(null);

  let investigations = $state([]);
  let investigationsLoading = $state(false);
  let investigationsError = $state(null);
  let investigationScan = $state(null);
  let selectedInvestigation = $state(null);
  let selectedPublishedAt = $state(null);

  let createForm = $state({ destination: '', vrf: 'default' });
  let creating = $state(false);
  let createError = $state(null);
  let createNotice = $state('');
  let retainedIdInput = $state('');
  let retainedLookupMessage = $state('');

  let generation = 0;
  let scopeController = null;
  let createController = null;

  const selectedInvestigationData = $derived(selectedInvestigation?.investigation ?? selectedInvestigation);
  const canCreateInvestigation = $derived(me?.role === 'operator' || me?.role === 'admin');
  const timelineItems = $derived(buildTimeline());
  const evidenceOutcomeEntries = $derived(
    Object.entries(selectedInvestigationData?.evidence_class_outcomes ?? {})
      .filter(([key]) => key !== 'outcome_vocabulary')
  );

  function displayAddr(a) {
    return a ? String(a).replace(/:\d+$/, '') : '';
  }

  function fmtNs(value) {
    if (value === null || value === undefined || value === '') return 'not recorded';
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return 'not recorded';
    const ms = n / 1e6;
    if (ms < 86_400_000) return `${n.toLocaleString()} ns · fixture/logical time`;
    return `${new Date(ms).toLocaleString()} · ${n.toLocaleString()} ns`;
  }

  function shortId(value, keep = 18) {
    const text = String(value ?? '');
    return text.length > keep ? `${text.slice(0, keep)}…` : text;
  }

  function humanize(value) {
    return String(value ?? 'unknown').replaceAll('_', ' ');
  }

  async function parseResponse(response, fallback) {
    const text = await response.text();
    let body = {};
    if (text) {
      try { body = JSON.parse(text); } catch { body = { message: text }; }
    }
    if (!response.ok) throw new HttpError(response.status, body, fallback);
    return body;
  }

  async function fetchJson(url, options = {}, fallback = 'request failed') {
    const response = await fetch(url, options);
    return parseResponse(response, fallback);
  }

  function errorKind(error) {
    if (!error) return '';
    if (error.status === 401 || error.status === 403) return 'authorization';
    if (error.status === 404) return 'unavailable';
    if (error.status === 503) return 'backend';
    if (error.status === 504) return 'timeout';
    if (error.name === 'AbortError') return 'cancelled';
    return 'error';
  }

  function errorMessage(error) {
    if (!error) return '';
    if (error.name === 'AbortError') return 'Request cancelled because the selected subject changed.';
    if (error.status === 401 || error.status === 403) {
      return `Access denied by the server${error.code ? `: ${humanize(error.code)}` : ''}. Authorization is enforced by the API, not by this screen.`;
    }
    if (error.status === 404) return error.message || 'The requested evidence is unavailable.';
    if (error.status === 503) return `Backend evidence access is unavailable or bounded capacity is exhausted${error.code ? `: ${humanize(error.code)}` : ''}.`;
    if (error.status === 504) return 'The bounded backend analysis deadline expired. The analysis may still have completed; use “Refresh retained results” before retrying.';
    return error.message || 'Request failed.';
  }

  function resetRequestScope() {
    generation += 1;
    scopeController?.abort();
    createController?.abort();
    scopeController = new AbortController();
    return { gen: generation, signal: scopeController.signal };
  }

  function stale(gen) {
    return gen !== generation;
  }

  function resetSubjectState() {
    episodes = [];
    episodeScan = null;
    selectedEpisode = null;
    reconciliation = null;
    reconciliationPending = null;
    reconciliationError = null;
    investigations = [];
    investigationScan = null;
    selectedInvestigation = null;
    selectedPublishedAt = null;
    createError = null;
    createNotice = '';
    retainedLookupMessage = '';
    createForm = { destination: '', vrf: 'default' };
  }

  async function loadDevices() {
    devicesLoading = true;
    devicesError = '';
    try {
      const data = await fetchJson('/api/onboarding/devices', {}, 'failed to load inventory devices');
      devices = data.devices ?? [];
      if (!deviceAddress && devices.length) deviceAddress = devices[0].address;
      if (deviceAddress) await selectDevice(deviceAddress);
    } catch (error) {
      devicesError = errorMessage(error);
    } finally {
      devicesLoading = false;
    }
  }

  async function loadMe() {
    try {
      me = await fetchJson('/api/auth/me', {}, 'failed to load session identity');
    } catch {
      me = null;
    }
  }

  async function selectDevice(address) {
    deviceAddress = address;
    const { gen, signal } = resetRequestScope();
    resetSubjectState();
    if (!address) return;
    await Promise.all([
      loadEpisodes(address, gen, signal),
      loadInvestigations(address, gen, signal),
    ]);
  }

  async function loadEpisodes(address = deviceAddress, gen = generation, signal = scopeController?.signal) {
    if (!address) return;
    episodesLoading = true;
    episodesError = null;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/operational-episodes?limit=100`,
        { signal },
        'failed to load operational episodes'
      );
      if (stale(gen)) return;
      episodes = data.episodes ?? [];
      episodeScan = data;
    } catch (error) {
      if (stale(gen) || error.name === 'AbortError') return;
      episodesError = error;
      episodes = [];
      episodeScan = null;
    } finally {
      if (!stale(gen)) episodesLoading = false;
    }
  }

  async function loadInvestigations(address = deviceAddress, gen = generation, signal = scopeController?.signal) {
    if (!address) return;
    investigationsLoading = true;
    investigationsError = null;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/failure-investigations?limit=100`,
        { signal },
        'failed to load retained evidence investigations'
      );
      if (stale(gen)) return;
      investigations = data.results ?? [];
      investigationScan = data;
    } catch (error) {
      if (stale(gen) || error.name === 'AbortError') return;
      investigationsError = error;
      investigations = [];
      investigationScan = null;
    } finally {
      if (!stale(gen)) investigationsLoading = false;
    }
  }

  async function selectEpisode(episode) {
    if (!episode || creating) return;
    selectedEpisode = episode;
    reconciliation = null;
    reconciliationPending = null;
    reconciliationError = null;
    reconciliationLoading = true;
    const gen = generation;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(deviceAddress)}/oi5-reconciliation?episode_id=${encodeURIComponent(episode.episode_id)}&limit=10`,
        { signal: scopeController?.signal },
        'failed to load temporal reconciliation evidence'
      );
      if (stale(gen) || selectedEpisode?.episode_id !== episode.episode_id) return;
      reconciliation = (data.results ?? []).find(r => r.episode_id === episode.episode_id) ?? null;
      reconciliationPending = (data.pending ?? []).find(r => r.episode_id === episode.episode_id) ?? null;
    } catch (error) {
      if (stale(gen) || error.name === 'AbortError') return;
      reconciliationError = error;
    } finally {
      if (!stale(gen)) reconciliationLoading = false;
    }
  }

  async function createInvestigation() {
    if (!canCreateInvestigation || creating || !selectedEpisode || !createForm.destination.trim()) return;
    creating = true;
    createError = null;
    createNotice = '';
    retainedLookupMessage = '';
    createController?.abort();
    createController = new AbortController();
    const gen = generation;
    const episodeId = selectedEpisode.episode_id;
    const address = deviceAddress;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/failure-investigations`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            episode_id: episodeId,
            destination: createForm.destination.trim(),
            vrf: createForm.vrf.trim() || 'default',
          }),
          signal: createController.signal,
        },
        'failed to create evidence investigation'
      );
      if (stale(gen) || deviceAddress !== address) return;
      if (data.response_truncated && !data.investigation) {
        createNotice = 'The result was persisted, but the creation response was truncated. Retrieving the retained result by its stable identity.';
        await openInvestigationId(data.investigation_id, { silentNotFound: true });
      } else if (data.investigation) {
        selectedInvestigation = { investigation: data.investigation, detection_id: data.investigation.investigation_id };
        selectedPublishedAt = 'published in creation response';
        retainedIdInput = data.investigation.investigation_id;
        createNotice = 'Investigation completed and persisted with a stable evidence identity.';
      }
      await loadInvestigations(address, gen, scopeController?.signal);
    } catch (error) {
      if (stale(gen) || error.name === 'AbortError') return;
      createError = error;
      if (error.status === 504) {
        await loadInvestigations(address, gen, scopeController?.signal);
      }
    } finally {
      if (!stale(gen)) creating = false;
    }
  }

  function openInvestigation(row) {
    selectedInvestigation = row;
    selectedPublishedAt = row.published_at_ns ?? null;
    retainedIdInput = row.investigation?.investigation_id ?? row.detection_id ?? '';
    retainedLookupMessage = '';
  }

  async function openInvestigationId(id = retainedIdInput, options = {}) {
    const wanted = String(id ?? '').trim();
    if (!wanted || !deviceAddress) return;
    retainedLookupMessage = '';
    const gen = generation;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(deviceAddress)}/failure-investigations?investigation_id=${encodeURIComponent(wanted)}&limit=1`,
        { signal: scopeController?.signal },
        'failed to reopen retained investigation'
      );
      if (stale(gen)) return;
      const row = (data.results ?? []).find(r =>
        (r.investigation?.investigation_id ?? r.detection_id) === wanted
      ) ?? data.results?.[0];
      if (row) {
        openInvestigation(row);
        retainedLookupMessage = 'Retained result reopened by stable evidence identity.';
      } else if (!options.silentNotFound) {
        selectedInvestigation = null;
        retainedLookupMessage = data.scan_complete
          ? 'No authorized retained result exactly matches that identity on this device. Absence here is not proof that unauthorized or evicted evidence never existed.'
          : 'The retained scan is incomplete; an empty exact-identity response does not establish absence.';
      }
    } catch (error) {
      if (stale(gen) || error.name === 'AbortError') return;
      retainedLookupMessage = errorMessage(error);
    }
  }

  async function refreshRetained() {
    const gen = generation;
    await loadInvestigations(deviceAddress, gen, scopeController?.signal);
  }

  function outcomePresentation(outcome) {
    if (outcome === 'completed_bounded_temporal_evidence_chain') {
      return { icon: '◆', cls: 'complete', label: 'Evidence chain complete within stated bounds' };
    }
    if (outcome === 'completed_incomplete_evidence_chain') {
      return { icon: '◇', cls: 'incomplete', label: 'Evidence incomplete — no causal verdict' };
    }
    return { icon: '◇', cls: 'unknown', label: humanize(outcome || 'unknown outcome') };
  }

  function outcomeClass(value) {
    if (value === 'present_and_validated') return 'ok';
    if (value?.startsWith?.('not_applicable')) return 'neutral';
    if (value === 'missing' || value === 'evicted') return 'warn';
    if (value?.includes?.('contradictory') || value?.includes?.('malformed') || value?.includes?.('failed')) return 'bad';
    if (value?.includes?.('truncated') || value?.includes?.('temporally_unqualified') || value?.includes?.('unavailable')) return 'warn';
    return 'neutral';
  }

  function buildTimeline() {
    const items = [];
    const ep = selectedEpisode;
    const inv = selectedInvestigationData;
    if (ep) {
      items.push({
        kind: 'Interface transition',
        time: ep.opening_event_time_ns,
        domain: ep.time_quality || 'episode event-time domain',
        qualification: ep.qualification,
        detail: `${ep.interface_name} opening transition${ep.closing_event_time_ns ? `; closing boundary ${fmtNs(ep.closing_event_time_ns)}` : '; no closing transition retained'}`,
      });
      for (const ref of ep.supporting_evidence ?? []) {
        if (ref.kind === 'MetricInterval' || ref.kind === 'metric_interval' || String(ref.semantic_type ?? '').includes('metric')) {
          items.push({
            kind: 'Metric interval',
            time: ref.event_time_ns,
            domain: 'finalized historical counter interval',
            qualification: ref.relationship || 'supporting evidence',
            detail: ref.semantic_type || ref.evidence_id,
          });
        }
      }
    }
    if (reconciliation?.topology_comparison) {
      const topo = reconciliation.topology_comparison;
      for (const [label, capture, time] of [
        ['Before topology capture', topo.before_capture_id, topo.before_observation_completed_at_ns],
        ['After topology capture', topo.after_capture_id, topo.after_observation_completed_at_ns],
      ]) {
        items.push({
          kind: label,
          time,
          domain: 'topology acquisition completion time',
          qualification: topo.qualification,
          detail: capture ? `capture ${capture}` : 'capture identity unavailable',
        });
      }
    }
    const native = inv?.native_route_shadow_evidence;
    if (native?.capture_started_at_ns || native?.capture_completed_at_ns) {
      items.push({
        kind: 'Native route acquisition',
        time: native.capture_completed_at_ns ?? native.capture_started_at_ns,
        domain: native.capture_time_domain || 'local acquisition clock',
        qualification: native.capture_time_qualification,
        detail: `capture interval ${fmtNs(native.capture_started_at_ns)} → ${fmtNs(native.capture_completed_at_ns)}`,
      });
    }
    return items.sort((a, b) => Number(a.time ?? 0) - Number(b.time ?? 0));
  }

  function episodeWindow(ep) {
    if (!ep) return '';
    return `${fmtNs(ep.opening_event_time_ns)} → ${ep.closing_event_time_ns ? fmtNs(ep.closing_event_time_ns) : 'open / not witnessed'}`;
  }

  function episodeForInvestigation(inv) {
    return episodes.find(ep => ep.episode_id === inv?.episode_id) ?? null;
  }

  function topologyContextPath(inv) {
    const ep = episodeForInvestigation(inv);
    if (!inv?.device_address || !inv?.interface_name || !ep?.exact_topology_link_available) return null;
    return `/topology/${encodeURIComponent(inv.device_address)}/${encodeURIComponent(inv.interface_name)}`;
  }

  function investigationTitle(row) {
    const inv = row.investigation ?? {};
    return `${inv.interface_name ?? 'interface'} → ${inv.request?.destination ?? 'destination'} / ${inv.request?.vrf ?? 'default'}`;
  }

  let lastInitialDevice = null;
  $effect(() => {
    if (initialDevice && initialDevice !== lastInitialDevice) {
      lastInitialDevice = initialDevice;
      deviceAddress = initialDevice;
      selectDevice(initialDevice);
    }
  });

  onMount(() => {
    loadMe();
    loadDevices();
  });

  onDestroy(() => {
    generation += 1;
    scopeController?.abort();
    createController?.abort();
  });
</script>

<div class="workbench" data-testid="evidence-workbench">
  <header class="workbench-header">
    <div>
      <h2>Evidence investigation workbench</h2>
      <p>
        Deterministic, retained operational evidence for one interface episode.
        <strong>No AI provider is required.</strong>
        Analysis remains backend-owned; this view presents qualification and uncertainty rather than a network-health verdict.
      </p>
    </div>
    <div class="session-card" data-testid="session-role">
      <span class="session-label">server-enforced access</span>
      <strong>{me?.role ?? 'role unavailable'}</strong>
      {#if me?.username}<span>{me.username}</span>{/if}
    </div>
  </header>

  <section class="selection-bar panel">
    <label>
      Device
      <select data-testid="device-select" bind:value={deviceAddress} onchange={(event) => selectDevice(event.currentTarget.value)} disabled={devicesLoading}>
        {#if !devices.length}<option value="">No inventory devices available</option>{/if}
        {#each devices as device}
          <option value={device.address}>{device.hostname || displayAddr(device.address)} ({displayAddr(device.address)})</option>
        {/each}
      </select>
    </label>
    {#if devicesLoading}<span class="muted">Loading inventory…</span>{/if}
    {#if devicesError}<span class="notice error">{devicesError}</span>{/if}
  </section>

  <div class="workbench-grid">
    <section class="panel subject-panel" aria-labelledby="episodes-heading">
      <div class="panel-heading">
        <h3 id="episodes-heading">Operational interface episodes</h3>
        <button class="ghost" onclick={() => loadEpisodes()} disabled={!deviceAddress || episodesLoading}>Refresh</button>
      </div>
      {#if episodeScan}
        <div class="scan-note" data-testid="episode-scan-note">
          {episodeScan.scan_complete ? 'Episode scan complete.' : 'Episode scan incomplete.'}
          {episodeScan.empty_result_semantics ? humanize(episodeScan.empty_result_semantics) : ''}
        </div>
      {/if}
      {#if episodesLoading}
        <div class="empty">Loading episodes…</div>
      {:else if episodesError}
        <div class="notice error" role="alert">{errorMessage(episodesError)}</div>
      {:else if !episodes.length}
        <div class="empty" data-testid="episodes-empty">
          No retained operational episodes are visible for this device and authorization scope.
          This is not evidence that no episode occurred.
        </div>
      {:else}
        <div class="episode-list" data-testid="episode-list">
          {#each episodes as ep (ep.episode_id)}
            <button class="episode-row" class:selected={selectedEpisode?.episode_id === ep.episode_id} onclick={() => selectEpisode(ep)}>
              <span class="episode-title"><strong>{ep.interface_name}</strong> · {humanize(ep.finalization)}</span>
              <span class="episode-id">{shortId(ep.episode_id, 28)}</span>
              <span class="episode-meta">{ep.qualification ? humanize(ep.qualification) : 'qualification unavailable'}</span>
              <span class="episode-meta">{fmtNs(ep.opening_event_time_ns)}</span>
            </button>
          {/each}
        </div>
      {/if}
    </section>

    <section class="panel episode-panel" aria-labelledby="episode-detail-heading">
      <h3 id="episode-detail-heading">Selected episode and temporal evidence</h3>
      {#if !selectedEpisode}
        <div class="empty" data-testid="episode-unselected">Select an exact episode to inspect its evidence qualification.</div>
      {:else}
        <dl class="fact-grid" data-testid="episode-detail">
          <div><dt>Episode</dt><dd><code>{selectedEpisode.episode_id}</code></dd></div>
          <div><dt>Interface</dt><dd>{selectedEpisode.interface_name}</dd></div>
          <div><dt>Window</dt><dd>{episodeWindow(selectedEpisode)}</dd></div>
          <div><dt>Coverage</dt><dd>{humanize(selectedEpisode.coverage)}{selectedEpisode.coverage_reasons?.length ? ` — ${selectedEpisode.coverage_reasons.map(humanize).join('; ')}` : ''}</dd></div>
          <div><dt>Time quality</dt><dd>{humanize(selectedEpisode.time_quality)}</dd></div>
          <div><dt>Evidence revision</dt><dd>{selectedEpisode.episode_evidence_revision_status ? humanize(selectedEpisode.episode_evidence_revision_status) : 'revision unavailable'} <code>{shortId(selectedEpisode.episode_evidence_revision, 16)}</code></dd></div>
          <div><dt>Causal boundary</dt><dd>{humanize(selectedEpisode.causal_conclusion)}</dd></div>
        </dl>

        <div class="subsection" data-testid="reconciliation-summary">
          <h4>Temporal reconciliation</h4>
          {#if reconciliationLoading}
            <div class="empty">Loading reconciliation evidence…</div>
          {:else if reconciliationError}
            <div class="notice error">{errorMessage(reconciliationError)}</div>
          {:else if reconciliation}
            <div class="status-line info">Result {reconciliation.reconciliation_id} · {humanize(reconciliation.status)}</div>
            <dl class="fact-grid compact">
              <div><dt>Temporal relationship</dt><dd>{humanize(reconciliation.temporal_relationship)}</dd></div>
              <div><dt>Dependency</dt><dd>{humanize(reconciliation.dependency?.qualification)}</dd></div>
              <div><dt>Topology comparison</dt><dd>{humanize(reconciliation.topology_comparison?.qualification)}</dd></div>
              <div><dt>Logical path consequence</dt><dd>{humanize(reconciliation.logical_path_comparison?.qualification)}</dd></div>
              <div><dt>Causal qualification</dt><dd>{humanize(reconciliation.causal_qualification)}</dd></div>
            </dl>
            {#if reconciliation.missing_prerequisites?.length}
              <div class="notice warn">Missing prerequisites: {reconciliation.missing_prerequisites.map(humanize).join('; ')}</div>
            {/if}
          {:else if reconciliationPending}
            <div class="notice warn">Reconciliation is {humanize(reconciliationPending.status)}. No finalized immutable result is available yet.</div>
          {:else}
            <div class="empty">No finalized or pending temporal reconciliation evidence is visible for this episode.</div>
          {/if}
        </div>
      {/if}
    </section>

    <section class="panel create-panel" aria-labelledby="create-heading">
      <h3 id="create-heading">Create deterministic investigation</h3>
      <p class="muted">Join the selected episode with retained metrics, temporal topology evidence and native route shadow evidence. Creation requires Operator authorization.</p>
      <form onsubmit={(event) => { event.preventDefault(); createInvestigation(); }}>
        <label>
          Destination address
          <input data-testid="destination-input" bind:value={createForm.destination} placeholder="192.0.2.10 or 2001:db8::10" autocomplete="off" />
        </label>
        <label>
          Routing instance
          <input data-testid="vrf-input" bind:value={createForm.vrf} placeholder="default" autocomplete="off" />
        </label>
        <button class="primary" data-testid="create-investigation" type="submit" disabled={!canCreateInvestigation || creating || !selectedEpisode || !createForm.destination.trim()}>
          {creating ? 'Analyzing bounded evidence…' : 'Create deterministic investigation'}
        </button>
      </form>
      {#if me && !canCreateInvestigation}
        <div class="notice warn" data-testid="create-authorization-note">Investigation creation requires an Operator role. Your current server-enforced role is {me.role}; retained authorized evidence remains readable.</div>
      {/if}
      {#if createNotice}
        <div class="notice info" data-testid="create-notice">{createNotice}</div>
      {/if}
      {#if createError}
        <div class="notice {errorKind(createError) === 'authorization' ? 'error' : errorKind(createError) === 'timeout' ? 'warn' : 'error'}" data-testid="create-error" role="alert">
          {errorMessage(createError)}
          {#if createError.status === 504}
            <button class="ghost inline" onclick={refreshRetained}>Refresh retained results</button>
          {/if}
        </div>
      {/if}
    </section>

    <section class="panel retained-panel" aria-labelledby="retained-heading">
      <div class="panel-heading">
        <h3 id="retained-heading">Retained investigations</h3>
        <button class="ghost" data-testid="refresh-retained" onclick={refreshRetained} disabled={!deviceAddress || investigationsLoading}>Refresh retained results</button>
      </div>
      {#if investigationScan}
        <div class="scan-note" data-testid="investigation-scan-note">
          {investigationScan.scan_complete ? 'Retained scan complete.' : 'Retained scan incomplete — empty output does not establish absence.'}
          {investigationScan.response_truncated ? ' Response truncated by the backend byte ceiling.' : ''}
        </div>
      {/if}
      <div class="reopen-row">
        <input data-testid="stable-id-input" bind:value={retainedIdInput} placeholder="Open retained investigation identity" autocomplete="off" />
        <button class="ghost" data-testid="open-stable-id" onclick={() => openInvestigationId()} disabled={!retainedIdInput.trim()}>Open</button>
      </div>
      {#if retainedLookupMessage}
        <div class="notice info" data-testid="retained-lookup-message">{retainedLookupMessage}</div>
      {/if}
      {#if investigationsLoading}
        <div class="empty">Loading retained investigations…</div>
      {:else if investigationsError}
        <div class="notice error" role="alert">{errorMessage(investigationsError)}</div>
      {:else if !investigations.length}
        <div class="empty" data-testid="retained-empty">
          No authorized retained investigation exactly matches the current filters.
          {#if investigationScan && !investigationScan.scan_complete}The bounded scan is incomplete.{/if}
        </div>
      {:else}
        <div class="retained-list" data-testid="retained-list">
          {#each investigations as row ((row.investigation?.investigation_id ?? row.detection_id))}
            {@const inv = row.investigation ?? {}}
            <button class="retained-row" class:selected={(selectedInvestigationData?.investigation_id ?? selectedInvestigation?.detection_id) === (inv.investigation_id ?? row.detection_id)} onclick={() => openInvestigation(row)}>
              <span class="retained-title">{investigationTitle(row)}</span>
              <span class="episode-id">{shortId(inv.investigation_id ?? row.detection_id, 30)}</span>
              <span class="episode-meta">{outcomePresentation(inv.outcome).label}</span>
            </button>
          {/each}
        </div>
      {/if}
    </section>

    <section class="panel detail-panel" aria-labelledby="investigation-heading">
      {#if !selectedInvestigationData}
        <div class="empty large" data-testid="investigation-unselected">
          Create or reopen a retained investigation to inspect evidence, counterevidence and safe next diagnostic actions.
        </div>
      {:else}
        {@const inv = selectedInvestigationData}
        {@const outcome = outcomePresentation(inv.outcome)}
        <div class="detail-header" data-testid="investigation-detail">
          <div>
            <h3 id="investigation-heading">Investigation result</h3>
            <div class="identity-line"><code data-testid="investigation-id">{inv.investigation_id}</code></div>
          </div>
          <div class="outcome-card {outcome.cls}" data-testid="investigation-outcome">
            <span class="outcome-icon" aria-hidden="true">{outcome.icon}</span>
            <strong>{outcome.label}</strong>
            <span>{humanize(inv.causal_qualification)}</span>
          </div>
        </div>

        <div class="notice boundary" data-testid="evidence-boundary">
          Evidence boundary: {humanize(inv.evidence_boundary)}
        </div>

        <section class="nonclaims" data-testid="evidence-nonclaims" aria-label="Explicit non-claims">
          <span><strong>Root cause:</strong> not established</span>
          <span><strong>Installed forwarding:</strong> not independently verified</span>
          <span><strong>Measured reachability:</strong> not measured</span>
          <span><strong>Temporal correlation:</strong> not causal attribution</span>
          {#if inv.native_route_shadow_evidence?.synthetic_control_evidence || String(selectedEpisode?.time_quality ?? '').includes('synthetic')}
            <span><strong>Operational qualification:</strong> synthetic/fixture evidence is not live-network proof</span>
          {/if}
        </section>

        <dl class="fact-grid overview" data-testid="investigation-overview">
          <div><dt>Canonical device</dt><dd><code>{inv.device_identity}</code></dd></div>
          <div><dt>Management address</dt><dd>{inv.device_address}</dd></div>
          <div><dt>Interface</dt><dd>{inv.interface_name}</dd></div>
          <div><dt>Destination</dt><dd>{inv.request?.destination}</dd></div>
          <div><dt>Network instance</dt><dd>{inv.request?.vrf}</dd></div>
          <div><dt>Address family</dt><dd>{inv.request?.afi_safi}</dd></div>
          <div><dt>Episode window</dt><dd>{episodeWindow(selectedEpisode)}</dd></div>
          <div><dt>Published</dt><dd>{selectedPublishedAt ? fmtNs(selectedPublishedAt) : 'retained publication time unavailable'}</dd></div>
        </dl>

        {#if topologyContextPath(inv)}
          <div class="context-row" data-testid="topology-context-row">
            <button class="ghost" data-testid="topology-context-link" onclick={() => navigate(topologyContextPath(inv))}>
              Open exact topology evidence
            </button>
            <span class="muted">Exact retained device/interface adjacency only; no forwarding path is inferred.</span>
          </div>
        {:else}
          <div class="context-row muted" data-testid="topology-context-unavailable">
            Exact topology linkage is unavailable or the episode evidence is no longer retained; no edge or forwarding path is highlighted.
          </div>
        {/if}

        <section class="subsection" aria-labelledby="class-outcomes-heading">
          <h4 id="class-outcomes-heading">Evidence class outcomes</h4>
          <div class="outcome-table" data-testid="evidence-class-outcomes">
            {#each evidenceOutcomeEntries as [name, value]}
              <div class="outcome-row">
                <span>{humanize(name)}</span>
                <span class="pill {outcomeClass(value)}">{humanize(value)}</span>
              </div>
            {/each}
          </div>
        </section>

        <section class="subsection" aria-labelledby="timeline-heading">
          <h4 id="timeline-heading">Evidence timeline — qualified domains</h4>
          {#if timelineItems.length}
            <ol class="timeline" data-testid="evidence-timeline">
              {#each timelineItems as item}
                <li>
                  <div class="timeline-kind">{item.kind}</div>
                  <div class="timeline-time">{fmtNs(item.time)}</div>
                  <div class="timeline-detail">{item.detail}</div>
                  <div class="timeline-domain">{humanize(item.domain)} · {humanize(item.qualification)}</div>
                </li>
              {/each}
            </ol>
          {:else}
            <div class="empty">No timestamped evidence is available. Missing timestamps are not treated as ordering proof.</div>
          {/if}
          <p class="muted small">Different clock domains are shown with their qualifications; this is not a fabricated precise causal ordering.</p>
        </section>

        <section class="subsection two-col">
          <details open data-testid="supporting-evidence">
            <summary>Supporting evidence ({inv.supporting_evidence?.length ?? 0})</summary>
            {#if inv.supporting_evidence?.length}
              {#each inv.supporting_evidence as ev}
                <div class="evidence-card">
                  <strong>{humanize(ev.class)}</strong>
                  <span>{humanize(ev.join_qualification)}</span>
                  <code>{ev.detection_id ?? ev.observation_identity ?? ev.capture_id ?? ev.evidence_id ?? ''}</code>
                </div>
              {/each}
            {:else}<div class="empty">No supporting evidence validated.</div>{/if}
          </details>
          <details open data-testid="counterevidence">
            <summary>Counterevidence and contradictions ({inv.counterevidence?.length ?? 0})</summary>
            {#if inv.counterevidence?.length}
              {#each inv.counterevidence as ev}
                <div class="evidence-card contradictory">
                  <strong>{humanize(ev.class)}</strong>
                  <span>{humanize(ev.join_qualification)}</span>
                  <code>{ev.detection_id ?? ''}</code>
                </div>
              {/each}
            {:else}<div class="empty">No contradictory evidence was validated within the bounded inputs.</div>{/if}
          </details>
        </section>

        <section class="subsection two-col">
          <div data-testid="missing-prerequisites">
            <h4>Missing prerequisites</h4>
            {#if inv.explicit_uncertainty?.missing_prerequisites?.length}
              <ul class="plain-list">
                {#each inv.explicit_uncertainty.missing_prerequisites as item}<li>{humanize(item)}</li>{/each}
              </ul>
            {:else}<div class="empty">No missing prerequisites reported inside the bounded scenario.</div>{/if}
          </div>
          <div data-testid="coverage-limitations">
            <h4>Coverage limitations</h4>
            {#if inv.explicit_uncertainty?.coverage_limitations?.length}
              <ul class="plain-list">
                {#each inv.explicit_uncertainty.coverage_limitations as item}<li>{humanize(item)}</li>{/each}
              </ul>
            {:else}<div class="empty">No additional coverage limitations reported.</div>{/if}
          </div>
        </section>

        <section class="subsection" data-testid="next-checks">
          <h4>Next safe diagnostic actions</h4>
          <ul class="plain-list">
            {#each inv.next_checks ?? [] as check}<li>{humanize(check)}</li>{/each}
          </ul>
          <p class="muted small">Read-only diagnostic guidance supplied by the backend result contract. No remediation or device write is available here.</p>
        </section>

        <details class="raw-evidence" data-testid="raw-evidence">
          <summary>Raw typed evidence document</summary>
          <pre>{JSON.stringify(inv, null, 2)}</pre>
        </details>
      {/if}
    </section>
  </div>
</div>

<style>
  .workbench {
    min-height: 100%;
    padding: 18px;
    color: var(--text-primary);
    overflow-y: auto;
  }
  .workbench-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    margin-bottom: 14px;
  }
  .workbench-header h2 {
    margin: 0 0 5px;
    font-size: var(--text-heading-1);
    letter-spacing: -0.01em;
  }
  .workbench-header p {
    margin: 0;
    color: var(--text-secondary);
    max-width: 860px;
    font-size: var(--text-small);
    line-height: 1.45;
  }
  .session-card {
    min-width: 170px;
    padding: 9px 11px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: var(--text-xs);
    color: var(--text-secondary);
  }
  .session-card strong { color: var(--text-primary); }
  .session-label {
    text-transform: uppercase;
    letter-spacing: var(--tracking-caps);
    font-size: 10px;
    color: var(--text-tertiary);
  }
  .panel {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
    padding: var(--card-pad);
    box-shadow: var(--shadow-sm);
  }
  .panel h3, .panel h4 {
    margin: 0 0 9px;
    font-size: var(--text-small);
  }
  .panel h4 {
    color: var(--text-secondary);
    text-transform: uppercase;
    letter-spacing: var(--tracking-caps);
    font-size: 11px;
  }
  .panel-heading {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .selection-bar {
    display: flex;
    align-items: end;
    gap: 12px;
    margin-bottom: 12px;
    padding: 10px 12px;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 5px;
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }
  input, select {
    min-height: 30px;
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    color: var(--text-primary);
    padding: 5px 8px;
    font-size: var(--text-small);
  }
  input:focus, select:focus, button:focus-visible {
    outline: none;
    border-color: var(--border-focus);
    box-shadow: var(--shadow-focus);
  }
  .selection-bar select { min-width: 320px; }
  .workbench-grid {
    display: grid;
    grid-template-columns: minmax(300px, 0.9fr) minmax(360px, 1.1fr);
    gap: 12px;
    align-items: start;
  }
  .detail-panel { grid-column: 1 / -1; }
  .create-panel form {
    display: grid;
    grid-template-columns: minmax(180px, 1fr) minmax(130px, 0.7fr) auto;
    gap: 9px;
    align-items: end;
  }
  button {
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    background: var(--bg-elevated);
    color: var(--text-primary);
    padding: 5px 9px;
    cursor: pointer;
    font-size: var(--text-xs);
  }
  button:disabled { opacity: 0.48; cursor: not-allowed; }
  button.primary {
    background: var(--accent-muted);
    border-color: var(--accent-muted);
    color: var(--text-on-accent);
    font-weight: 700;
  }
  button.primary:hover:not(:disabled) { background: var(--accent-hover); }
  button.ghost { background: transparent; color: var(--text-secondary); }
  button.ghost:hover:not(:disabled) { color: var(--text-primary); background: var(--bg-hover); }
  button.inline { margin-left: 8px; }
  .episode-list, .retained-list {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    overflow: hidden;
  }
  .episode-row, .retained-row {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 3px 9px;
    width: 100%;
    text-align: left;
    border: 0;
    border-bottom: 1px solid var(--border-subtle);
    border-radius: 0;
    background: transparent;
    padding: 9px 10px;
  }
  .episode-row:last-child, .retained-row:last-child { border-bottom: 0; }
  .episode-row:hover, .retained-row:hover { background: var(--bg-hover); }
  .episode-row.selected, .retained-row.selected {
    background: var(--accent-subtle);
    box-shadow: inset 3px 0 0 var(--accent-primary);
  }
  .episode-title, .retained-title { font-size: var(--text-small); }
  .episode-id {
    font-family: var(--font-mono);
    color: var(--text-tertiary);
    font-size: 11px;
    text-align: right;
  }
  .episode-meta {
    grid-column: 1 / -1;
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }
  .fact-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px 12px;
    margin: 0;
  }
  .fact-grid div {
    min-width: 0;
    padding: 7px 8px;
    background: var(--bg-glass);
    border-radius: var(--radius-sm);
  }
  .fact-grid dt {
    color: var(--text-tertiary);
    text-transform: uppercase;
    letter-spacing: var(--tracking-caps);
    font-size: 10px;
    margin-bottom: 3px;
  }
  .fact-grid dd {
    margin: 0;
    font-size: var(--text-xs);
    overflow-wrap: anywhere;
  }
  .fact-grid.compact { margin-top: 8px; }
  .nonclaims {
    display: grid;
    grid-template-columns: repeat(4, minmax(150px, 1fr));
    gap: 7px;
    margin-top: 8px;
  }
  .nonclaims span {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    background: var(--bg-glass);
    color: var(--text-secondary);
    padding: 7px 8px;
    font-size: var(--text-xs);
  }
  .nonclaims strong { color: var(--text-primary); }
  .subsection {
    margin-top: 13px;
    padding-top: 11px;
    border-top: 1px solid var(--border-subtle);
  }
  .notice {
    margin-top: 8px;
    padding: 8px 9px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-default);
    font-size: var(--text-xs);
    line-height: 1.4;
  }
  .notice.error { color: var(--state-failed); background: var(--state-failed-bg); border-color: var(--state-failed-border); }
  .notice.warn { color: var(--state-degraded); background: var(--state-degraded-bg); border-color: var(--state-degraded-border); }
  .notice.info { color: var(--state-info); background: var(--state-info-bg); border-color: var(--state-info-border); }
  .notice.boundary { color: var(--text-secondary); background: var(--state-neutral-bg); }
  .scan-note {
    margin: 4px 0 8px;
    color: var(--text-tertiary);
    font-size: 11px;
  }
  .empty {
    color: var(--text-secondary);
    padding: 10px 2px;
    font-size: var(--text-small);
  }
  .empty.large {
    text-align: center;
    padding: 44px 16px;
    color: var(--text-tertiary);
  }
  .muted { color: var(--text-secondary); font-size: var(--text-xs); }
  .small { font-size: 11px; }
  .reopen-row {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 6px;
    margin-bottom: 8px;
  }
  .detail-header {
    display: flex;
    justify-content: space-between;
    gap: 14px;
    align-items: flex-start;
  }
  .identity-line code {
    font-family: var(--font-mono);
    color: var(--text-secondary);
    font-size: 11px;
    overflow-wrap: anywhere;
  }
  .outcome-card {
    min-width: 260px;
    max-width: 390px;
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 2px 8px;
    align-items: center;
    border-radius: var(--radius-md);
    padding: 10px;
    font-size: var(--text-xs);
  }
  .outcome-card strong { font-size: var(--text-small); }
  .outcome-card span:last-child { grid-column: 2; color: inherit; opacity: 0.85; }
  .outcome-icon { font-size: 20px; grid-row: span 2; }
  .outcome-card.complete { color: var(--state-info); background: var(--state-info-bg); border: 1px solid var(--state-info-border); }
  .outcome-card.incomplete { color: var(--state-degraded); background: var(--state-degraded-bg); border: 1px solid var(--state-degraded-border); }
  .outcome-card.unknown { color: var(--state-neutral); background: var(--state-neutral-bg); border: 1px solid var(--border-default); }
  .context-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 10px;
  }
  .outcome-table {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }
  .outcome-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 6px 8px;
    background: var(--bg-glass);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: var(--text-xs);
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border-radius: var(--radius-pill);
    padding: 2px 7px;
    font-size: 11px;
    border: 1px solid var(--border-default);
    color: var(--text-primary);
    white-space: nowrap;
  }
  .pill::before {
    content: '';
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
  }
  .pill.ok { color: var(--state-healthy); background: var(--state-healthy-bg); border-color: var(--state-healthy-border); }
  .pill.warn { color: var(--state-degraded); background: var(--state-degraded-bg); border-color: var(--state-degraded-border); }
  .pill.bad { color: var(--state-failed); background: var(--state-failed-bg); border-color: var(--state-failed-border); }
  .pill.neutral { color: var(--state-neutral); background: var(--state-neutral-bg); }
  .timeline {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .timeline li {
    display: grid;
    grid-template-columns: 170px 220px 1fr;
    gap: 3px 10px;
    padding: 8px;
    border-left: 2px solid var(--accent-muted);
    background: var(--bg-glass);
    border-radius: var(--radius-sm);
  }
  .timeline-kind { font-weight: 700; font-size: var(--text-xs); }
  .timeline-time { font-family: var(--font-mono); color: var(--text-secondary); font-size: 11px; }
  .timeline-detail { font-size: var(--text-xs); overflow-wrap: anywhere; }
  .timeline-domain { grid-column: 1 / -1; color: var(--text-tertiary); font-size: 11px; }
  .two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }
  details {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 8px;
    background: var(--bg-glass);
  }
  summary {
    cursor: pointer;
    color: var(--text-primary);
    font-size: var(--text-small);
    font-weight: 700;
  }
  .evidence-card {
    margin-top: 7px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 7px;
    border-left: 2px solid var(--state-info);
    background: var(--state-info-bg);
    font-size: var(--text-xs);
  }
  .evidence-card.contradictory { border-left-color: var(--state-failed); background: var(--state-failed-bg); }
  .evidence-card code { color: var(--text-secondary); overflow-wrap: anywhere; }
  .plain-list {
    margin: 7px 0 0;
    padding-left: 18px;
    color: var(--text-secondary);
    font-size: var(--text-xs);
    line-height: 1.5;
  }
  .raw-evidence { margin-top: 12px; }
  .raw-evidence pre {
    max-height: 360px;
    overflow: auto;
    font-size: 11px;
    color: var(--text-secondary);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .status-line { margin: 4px 0 8px; font-size: var(--text-xs); }
  .status-line.info { color: var(--state-info); }
  code { font-family: var(--font-mono); }

  @media (max-width: 980px) {
    .workbench { padding: 12px; }
    .workbench-header, .detail-header { flex-direction: column; }
    .session-card, .outcome-card { width: 100%; max-width: none; }
    .workbench-grid, .two-col, .outcome-table, .fact-grid, .nonclaims { grid-template-columns: 1fr; }
    .create-panel form { grid-template-columns: 1fr; }
    .selection-bar { align-items: stretch; flex-direction: column; }
    .selection-bar select { min-width: 0; width: 100%; }
    .timeline li { grid-template-columns: 1fr; }
  }
</style>
