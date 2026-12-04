<script>
  import { onMount, onDestroy } from 'svelte';
  import { navigate } from '$lib/router.svelte.js';

  let { initialDevice = null } = $props();

  const OI6_SCHEMA = 'oi6-deterministic-failure-investigation-v1';

  class HttpError extends Error {
    constructor(status, body, fallback) {
      super(body?.description || body?.message || body?.error || fallback || `HTTP ${status}`);
      this.status = status;
      this.code = body?.error || '';
      this.body = body;
    }
  }

  function responseContractError(message, code = 'malformed_success_response') {
    const error = new Error(message);
    error.name = 'ResponseContractError';
    error.code = code;
    return error;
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
  let reconciliationScan = $state(null);
  let reconciliationLoading = $state(false);
  let reconciliationError = $state(null);

  let investigations = $state([]);
  let investigationsLoading = $state(false);
  let investigationsError = $state(null);
  let investigationScan = $state(null);
  let selectedInvestigation = $state(null);
  let selectedPublishedAt = $state(null);
  let selectedInvestigationEpisode = $state(null);
  let selectedInvestigationReconciliation = $state(null);
  let investigationEvidenceState = $state(null);

  let createForm = $state({ destination: '', vrf: 'default' });
  let creating = $state(false);
  let createError = $state(null);
  let createNotice = $state('');
  let retainedIdInput = $state('');
  let retainedLookupMessage = $state('');

  let generation = 0;
  let scopeController = null;
  let createController = null;
  let reconciliationController = null;
  let episodesRequestSeq = 0;
  let investigationsRequestSeq = 0;
  let reconciliationRequestSeq = 0;
  let lookupRequestSeq = 0;
  let detailContextSeq = 0;

  const selectedInvestigationData = $derived(selectedInvestigation?.investigation ?? null);
  const canCreateInvestigation = $derived(me?.role === 'operator' || me?.role === 'admin');
  const investigationEpisode = $derived(investigationEpisodeFor(selectedInvestigationData));
  const investigationReconciliation = $derived(investigationReconciliationFor(selectedInvestigationData));
  const timelineGroups = $derived(buildTimelineGroups());
  const evidenceOutcomeEntries = $derived(
    Object.entries(selectedInvestigationData?.evidence_class_outcomes ?? {})
      .filter(([key]) => key !== 'outcome_vocabulary')
  );

  function displayAddr(a) {
    return a ? String(a).replace(/:\d+$/, '') : '';
  }

  function timestampText(value) {
    if (value === null || value === undefined || value === '') return null;
    if (typeof value === 'number') {
      if (!Number.isSafeInteger(value) || value <= 0) return null;
      return String(value);
    }
    const text = String(value);
    return /^\d+$/.test(text) && text !== '0' ? text : null;
  }

  function fmtNs(value) {
    const exact = timestampText(value);
    if (!exact) return 'not recorded';
    const ns = BigInt(exact);
    const wallClockThreshold = 946_684_800_000_000_000n;
    if (ns >= wallClockThreshold) {
      const ms = Number(ns / 1_000_000n);
      if (Number.isSafeInteger(ms)) {
        return `${new Date(ms).toLocaleString()} (millisecond-rounded wall clock) · ${exact} ns`;
      }
      return `${exact} ns · exact nanosecond identity outside representable wall-clock range`;
    }
    return `${exact} ns · unqualified logical/source time, not wall-clock aligned`;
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
      try {
        body = JSON.parse(text);
      } catch {
        if (response.ok) throw responseContractError(`${fallback}: successful response was not valid JSON`);
        body = { message: text };
      }
    }
    if (!response.ok) throw new HttpError(response.status, body, fallback);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw responseContractError(`${fallback}: successful response was not a JSON object`);
    }
    return body;
  }

  async function fetchJson(url, options = {}, fallback = 'request failed') {
    const response = await fetch(url, options);
    return parseResponse(response, fallback);
  }

  function requireArray(data, key, label) {
    if (!Array.isArray(data?.[key])) {
      throw responseContractError(`${label}: missing or invalid '${key}' array in successful response`);
    }
    return data[key];
  }

  function requireString(value, key, label) {
    if (typeof value?.[key] !== 'string' || !value[key]) {
      throw responseContractError(`${label}: missing or invalid '${key}'`);
    }
    return value[key];
  }

  function validateEpisodeDocument(episode, label = 'operational episode response') {
    if (!episode || typeof episode !== 'object' || Array.isArray(episode)) {
      throw responseContractError(`${label}: episode is not an object`);
    }
    for (const key of ['episode_id', 'canonical_subject', 'device_address', 'interface_name']) requireString(episode, key, label);
    return episode;
  }

  function validateReconciliationDocument(row, label = 'temporal reconciliation response') {
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      throw responseContractError(`${label}: reconciliation is not an object`);
    }
    for (const key of ['reconciliation_id', 'episode_id', 'canonical_subject', 'interface_name']) requireString(row, key, label);
    return row;
  }

  function validateInvestigationDocument(inv, label = 'investigation response') {
    if (!inv || typeof inv !== 'object' || Array.isArray(inv)) {
      throw responseContractError(`${label}: investigation is not an object`);
    }
    if (inv.schema_version !== OI6_SCHEMA) {
      throw responseContractError(`${label}: unsupported investigation schema '${inv.schema_version ?? 'missing'}'`, 'unsupported_schema_version');
    }
    for (const key of ['investigation_id', 'episode_id', 'canonical_subject', 'device_identity', 'device_address', 'interface_name']) requireString(inv, key, label);
    if (!inv.request || typeof inv.request !== 'object') throw responseContractError(`${label}: missing request object`);
    if (!Array.isArray(inv.supporting_evidence) || !Array.isArray(inv.counterevidence)) {
      throw responseContractError(`${label}: missing evidence arrays`);
    }
    return inv;
  }

  function validateInvestigationRows(data, label = 'retained investigations response') {
    const rows = requireArray(data, 'results', label);
    return rows.map((row) => {
      if (!row || typeof row !== 'object') throw responseContractError(`${label}: result row is not an object`);
      const inv = validateInvestigationDocument(row.investigation, label);
      if ((row.detection_id ?? inv.investigation_id) !== inv.investigation_id) {
        throw responseContractError(`${label}: row identity does not match immutable investigation identity`, 'response_identity_mismatch');
      }
      return { ...row, investigation: inv };
    });
  }

  function errorKind(error) {
    if (!error) return '';
    if (error.status === 401 || error.status === 403) return 'authorization';
    if (error.status === 404) return 'unavailable';
    if (error.status === 503) return 'backend';
    if (error.status === 504) return 'timeout';
    if (error.name === 'AbortError') return 'cancelled';
    if (error.name === 'ResponseContractError') return 'contract';
    return 'error';
  }

  function errorMessage(error) {
    if (!error) return '';
    if (error.name === 'AbortError') return 'Request cancelled because the selected subject changed. Client cancellation does not prove bounded backend work stopped.';
    if (error.name === 'ResponseContractError') return `The backend returned an invalid successful response; it was not converted into empty evidence. ${error.message}`;
    if (error.status === 401 || error.status === 403) {
      return `Access denied by the server${error.code ? `: ${humanize(error.code)}` : ''}. Authorization is enforced by the API, not by this screen.`;
    }
    if (error.status === 404) return error.message || 'The requested evidence is unavailable.';
    if (error.status === 503) return `Backend evidence access is unavailable or bounded capacity is exhausted${error.code ? `: ${humanize(error.code)}` : ''}.`;
    if (error.status === 504) return 'The bounded backend analysis deadline expired. Client timeout does not prove the backend worker was cancelled; use “Refresh retained results” before retrying.';
    return error.message || 'Request failed.';
  }

  function resetRequestScope() {
    generation += 1;
    scopeController?.abort();
    createController?.abort();
    reconciliationController?.abort();
    scopeController = new AbortController();
    createController = null;
    reconciliationController = null;
    creating = false;
    episodesRequestSeq += 1;
    investigationsRequestSeq += 1;
    reconciliationRequestSeq += 1;
    lookupRequestSeq += 1;
    detailContextSeq += 1;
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
    reconciliationScan = null;
    reconciliationLoading = false;
    reconciliationError = null;
    investigations = [];
    investigationScan = null;
    selectedInvestigation = null;
    selectedPublishedAt = null;
    selectedInvestigationEpisode = null;
    selectedInvestigationReconciliation = null;
    investigationEvidenceState = null;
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
      devices = requireArray(data, 'devices', 'inventory devices response');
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
    const requestSeq = ++episodesRequestSeq;
    episodesLoading = true;
    episodesError = null;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/operational-episodes?limit=100`,
        { signal },
        'failed to load operational episodes'
      );
      if (stale(gen) || requestSeq !== episodesRequestSeq) return;
      const rows = requireArray(data, 'episodes', 'operational episode response');
      episodes = rows.map((row) => validateEpisodeDocument(row));
      episodeScan = data;
    } catch (error) {
      if (stale(gen) || requestSeq !== episodesRequestSeq || error.name === 'AbortError') return;
      episodesError = error;
      episodes = [];
      episodeScan = null;
    } finally {
      if (!stale(gen) && requestSeq === episodesRequestSeq) episodesLoading = false;
    }
  }

  async function loadInvestigations(address = deviceAddress, gen = generation, signal = scopeController?.signal) {
    if (!address) return;
    const requestSeq = ++investigationsRequestSeq;
    investigationsLoading = true;
    investigationsError = null;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/failure-investigations?limit=100`,
        { signal },
        'failed to load retained evidence investigations'
      );
      if (stale(gen) || requestSeq !== investigationsRequestSeq) return;
      investigations = validateInvestigationRows(data);
      investigationScan = data;
    } catch (error) {
      if (stale(gen) || requestSeq !== investigationsRequestSeq || error.name === 'AbortError') return;
      investigationsError = error;
      investigations = [];
      investigationScan = null;
    } finally {
      if (!stale(gen) && requestSeq === investigationsRequestSeq) investigationsLoading = false;
    }
  }

  async function selectEpisode(episode) {
    if (!episode) return;
    validateEpisodeDocument(episode);
    selectedEpisode = episode;
    reconciliation = null;
    reconciliationPending = null;
    reconciliationScan = null;
    reconciliationError = null;
    reconciliationLoading = true;
    reconciliationController?.abort();
    reconciliationController = new AbortController();
    const requestSeq = ++reconciliationRequestSeq;
    const gen = generation;
    const address = deviceAddress;
    const controller = reconciliationController;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/oi5-reconciliation?episode_id=${encodeURIComponent(episode.episode_id)}&limit=10`,
        { signal: controller.signal },
        'failed to load temporal reconciliation evidence'
      );
      if (stale(gen) || requestSeq !== reconciliationRequestSeq || selectedEpisode?.episode_id !== episode.episode_id) return;
      const results = requireArray(data, 'results', 'temporal reconciliation response').map((row) => validateReconciliationDocument(row));
      const pending = requireArray(data, 'pending', 'temporal reconciliation response');
      reconciliation = results.find((row) => row.episode_id === episode.episode_id) ?? null;
      reconciliationPending = pending.find((row) => row?.episode_id === episode.episode_id) ?? null;
      reconciliationScan = data;
    } catch (error) {
      if (stale(gen) || requestSeq !== reconciliationRequestSeq || error.name === 'AbortError') return;
      reconciliationError = error;
      reconciliationScan = null;
    } finally {
      if (!stale(gen) && requestSeq === reconciliationRequestSeq) reconciliationLoading = false;
    }
  }

  async function createInvestigation() {
    if (!canCreateInvestigation || creating || !selectedEpisode || !createForm.destination.trim()) return;
    createController?.abort();
    const controller = new AbortController();
    createController = controller;
    creating = true;
    createError = null;
    createNotice = '';
    retainedLookupMessage = '';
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
          signal: controller.signal,
        },
        'failed to create evidence investigation'
      );
      if (stale(gen) || controller !== createController || deviceAddress !== address || selectedEpisode?.episode_id !== episodeId) return;
      if (data.response_truncated && !data.investigation) {
        requireString(data, 'investigation_id', 'truncated investigation creation response');
        createNotice = 'The result was persisted, but the creation response was truncated. Retrieving the retained result by its stable identity.';
        await openInvestigationId(data.investigation_id, { silentNotFound: true });
      } else if (data.investigation) {
        const inv = validateInvestigationDocument(data.investigation, 'investigation creation response');
        openInvestigation({ investigation: inv, detection_id: inv.investigation_id, published_at_ns: 'published in creation response' });
        retainedIdInput = inv.investigation_id;
        createNotice = 'Investigation completed and persisted with a stable evidence identity.';
      } else {
        throw responseContractError('investigation creation response omitted the investigation without a truncated stable identity');
      }
      await loadInvestigations(address, gen, scopeController?.signal);
    } catch (error) {
      if (stale(gen) || controller !== createController || error.name === 'AbortError') return;
      createError = error;
      if (error.status === 504) await loadInvestigations(address, gen, scopeController?.signal);
    } finally {
      if (!stale(gen) && controller === createController) creating = false;
    }
  }

  function openInvestigation(row) {
    const inv = validateInvestigationDocument(row?.investigation, 'retained investigation row');
    selectedInvestigation = { ...row, investigation: inv };
    selectedPublishedAt = row.published_at_ns ?? null;
    retainedIdInput = inv.investigation_id;
    retainedLookupMessage = '';
    lookupRequestSeq += 1;
    loadInvestigationEvidenceContext(inv);
  }

  async function openInvestigationId(id = retainedIdInput, options = {}) {
    const wanted = String(id ?? '').trim();
    if (!wanted || !deviceAddress) return;
    retainedLookupMessage = '';
    const requestSeq = ++lookupRequestSeq;
    const gen = generation;
    const address = deviceAddress;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/failure-investigations?investigation_id=${encodeURIComponent(wanted)}&limit=1`,
        { signal: scopeController?.signal },
        'failed to reopen retained investigation'
      );
      if (stale(gen) || requestSeq !== lookupRequestSeq || deviceAddress !== address) return;
      const rows = validateInvestigationRows(data, 'exact retained investigation response');
      const row = rows[0] ?? null;
      if (row && row.investigation.investigation_id !== wanted) {
        throw responseContractError('exact retained investigation response returned a nonmatching stable identity', 'response_identity_mismatch');
      }
      if (row) {
        openInvestigation(row);
        retainedLookupMessage = 'Retained result reopened by stable evidence identity.';
      } else if (!options.silentNotFound) {
        selectedInvestigation = null;
        selectedInvestigationEpisode = null;
        selectedInvestigationReconciliation = null;
        investigationEvidenceState = null;
        retainedLookupMessage = data.scan_complete
          ? 'No authorized retained result exactly matches that identity on this device. Absence here is not proof that unauthorized or evicted evidence never existed.'
          : 'The retained scan is incomplete; an empty exact-identity response does not establish absence.';
      }
    } catch (error) {
      if (stale(gen) || requestSeq !== lookupRequestSeq || error.name === 'AbortError') return;
      if ((error.status === 401 || error.status === 403) && selectedInvestigationData?.investigation_id === wanted) {
        selectedInvestigation = null;
        selectedInvestigationEpisode = null;
        selectedInvestigationReconciliation = null;
        investigationEvidenceState = null;
      }
      retainedLookupMessage = errorMessage(error);
    }
  }

  async function loadInvestigationEvidenceContext(inv) {
    const requestSeq = ++detailContextSeq;
    const gen = generation;
    const address = deviceAddress;
    selectedInvestigationEpisode = null;
    selectedInvestigationReconciliation = null;
    investigationEvidenceState = { status: 'loading', message: 'Resolving exact historical episode and reconciliation context…' };
    const stillCurrent = () => !stale(gen)
      && requestSeq === detailContextSeq
      && deviceAddress === address
      && selectedInvestigationData?.investigation_id === inv.investigation_id;
    let episode = null;
    let reconciliationDetail = null;
    const unavailable = [];
    try {
      const episodeData = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/operational-episodes?episode_id=${encodeURIComponent(inv.episode_id)}&limit=1`,
        { signal: scopeController?.signal },
        'failed to resolve exact historical episode context'
      );
      const rows = requireArray(episodeData, 'episodes', 'exact episode context response').map((row) => validateEpisodeDocument(row, 'exact episode context response'));
      const exact = rows[0] ?? null;
      if (!exact) {
        unavailable.push('exact historical episode detail is unavailable, evicted or no longer authorized');
      } else if (exact.episode_id !== inv.episode_id
        || exact.canonical_subject !== inv.canonical_subject
        || exact.interface_name !== inv.interface_name
        || exact.device_address !== inv.device_address) {
        unavailable.push('exact episode context is incompatible with the immutable investigation subject');
      } else {
        episode = exact;
      }
    } catch (error) {
      unavailable.push(errorKind(error) === 'authorization'
        ? 'exact historical episode detail is not currently authorized'
        : 'exact historical episode detail could not be resolved without substituting unrelated evidence');
    }

    const embeddedRecon = inv.temporal_topology_reconciliation;
    if (embeddedRecon?.present && embeddedRecon.reconciliation_id) {
      try {
        const reconData = await fetchJson(
          `/api/devices/${encodeURIComponent(address)}/oi5-reconciliation?reconciliation_id=${encodeURIComponent(embeddedRecon.reconciliation_id)}&episode_id=${encodeURIComponent(inv.episode_id)}&limit=1`,
          { signal: scopeController?.signal },
          'failed to resolve exact historical reconciliation context'
        );
        const rows = requireArray(reconData, 'results', 'exact reconciliation context response').map((row) => validateReconciliationDocument(row, 'exact reconciliation context response'));
        const exact = rows[0] ?? null;
        if (!exact) {
          unavailable.push('exact historical reconciliation detail is unavailable, evicted or no longer authorized');
        } else if (exact.reconciliation_id !== embeddedRecon.reconciliation_id
          || exact.episode_id !== inv.episode_id
          || exact.canonical_subject !== inv.canonical_subject
          || exact.interface_name !== inv.interface_name
          || (embeddedRecon.detection_id && exact.detection_id && exact.detection_id !== embeddedRecon.detection_id)
          || (episode?.episode_evidence_revision && exact.episode_evidence_revision && episode.episode_evidence_revision !== exact.episode_evidence_revision)) {
          unavailable.push('exact reconciliation context is incompatible with the immutable investigation evidence identity');
        } else {
          reconciliationDetail = exact;
        }
      } catch (error) {
        unavailable.push(errorKind(error) === 'authorization'
          ? 'exact historical reconciliation detail is not currently authorized'
          : 'exact historical reconciliation detail could not be resolved without substituting unrelated evidence');
      }
    }

    if (!stillCurrent()) return;
    selectedInvestigationEpisode = episode;
    selectedInvestigationReconciliation = reconciliationDetail;
    investigationEvidenceState = unavailable.length
      ? { status: 'unavailable_historical_detail', message: `${unavailable.join('; ')}. The immutable retained result below remains valid historical evidence; missing detail is not reconstructed.` }
      : { status: 'ready', message: 'Exact historical detail is bound to the retained investigation identity.' };
  }

  async function refreshRetained() {
    const gen = generation;
    const address = deviceAddress;
    const selectedId = selectedInvestigationData?.investigation_id;
    await loadInvestigations(address, gen, scopeController?.signal);
    if (!selectedId || stale(gen) || deviceAddress !== address) return;
    const requestSeq = ++lookupRequestSeq;
    try {
      const data = await fetchJson(
        `/api/devices/${encodeURIComponent(address)}/failure-investigations?investigation_id=${encodeURIComponent(selectedId)}&limit=1`,
        { signal: scopeController?.signal },
        'failed to revalidate displayed investigation authorization'
      );
      if (stale(gen) || requestSeq !== lookupRequestSeq || deviceAddress !== address) return;
      const rows = validateInvestigationRows(data, 'displayed investigation revalidation response');
      const exact = rows.find((row) => row.investigation.investigation_id === selectedId);
      if (!exact && selectedInvestigationData?.investigation_id === selectedId) {
        selectedInvestigation = null;
        selectedInvestigationEpisode = null;
        selectedInvestigationReconciliation = null;
        investigationEvidenceState = null;
        retainedLookupMessage = 'The previously displayed investigation is no longer visible under current authorization or retention; stale detail was invalidated.';
      }
    } catch (error) {
      if (!stale(gen) && requestSeq === lookupRequestSeq && (error.status === 401 || error.status === 403) && selectedInvestigationData?.investigation_id === selectedId) {
        selectedInvestigation = null;
        selectedInvestigationEpisode = null;
        selectedInvestigationReconciliation = null;
        investigationEvidenceState = null;
        retainedLookupMessage = errorMessage(error);
      }
    }
  }

  function investigationEpisodeFor(inv) {
    if (!inv) return null;
    if (selectedInvestigationEpisode?.episode_id === inv.episode_id) return selectedInvestigationEpisode;
    return {
      episode_id: inv.episode_id,
      canonical_subject: inv.canonical_subject,
      device_address: inv.device_address,
      interface_name: inv.interface_name,
      opening_event_time_ns: inv.interface_observations?.opening_event_time_ns,
      closing_event_time_ns: inv.interface_observations?.closing_event_time_ns,
      time_quality: inv.episode?.time_quality,
      qualification: inv.episode?.qualification,
      finalization: inv.episode?.finalization,
      coverage: inv.episode?.coverage,
      coverage_reasons: inv.episode?.coverage_reasons,
      causal_conclusion: inv.episode?.causal_conclusion,
      episode_evidence_revision_status: 'immutable_summary_only_exact_detail_unavailable',
      supporting_evidence: [],
    };
  }

  function investigationReconciliationFor(inv) {
    if (!inv) return null;
    if (selectedInvestigationReconciliation?.episode_id === inv.episode_id) return selectedInvestigationReconciliation;
    return inv.temporal_topology_reconciliation?.present ? inv.temporal_topology_reconciliation : null;
  }

  function outcomePresentation(outcome) {
    if (outcome === 'completed_bounded_temporal_evidence_chain') return { icon: '◆', cls: 'complete', label: 'Evidence chain complete within stated bounds' };
    if (outcome === 'completed_incomplete_evidence_chain') return { icon: '◇', cls: 'incomplete', label: 'Evidence incomplete — no causal verdict' };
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

  function buildTimelineGroups() {
    const groups = [];
    const inv = selectedInvestigationData;
    const ep = investigationEpisode;
    const recon = investigationReconciliation;
    const add = (key, title, domain, ordering, item) => {
      let group = groups.find((g) => g.key === key);
      if (!group) {
        group = { key, title, domain, ordering, items: [] };
        groups.push(group);
      }
      group.items.push(item);
    };
    if (inv && ep) {
      add('episode', 'Episode source event-time domain', ep.time_quality || 'source event time qualification unknown', ep.time_quality?.includes('shared_logical_clock') ? 'ordering qualified only inside this shared logical clock domain' : 'listed in evidence order; cross-item precise ordering is not claimed', {
        kind: 'Interface opening transition', time: ep.opening_event_time_ns,
        detail: `${ep.interface_name} opening transition`,
        qualification: ep.qualification || 'qualification unavailable',
      });
      if (ep.closing_event_time_ns) {
        add('episode', 'Episode source event-time domain', ep.time_quality || 'source event time qualification unknown', ep.time_quality?.includes('shared_logical_clock') ? 'ordering qualified only inside this shared logical clock domain' : 'listed in evidence order; cross-item precise ordering is not claimed', {
          kind: 'Interface closing transition', time: ep.closing_event_time_ns,
          detail: `${ep.interface_name} closing boundary`,
          qualification: ep.qualification || 'qualification unavailable',
        });
      }
      for (const ref of ep.supporting_evidence ?? []) {
        if (ref.kind === 'MetricInterval' || ref.kind === 'metric_interval' || String(ref.semantic_type ?? '').includes('metric')) {
          add('episode', 'Episode source event-time domain', ep.time_quality || 'source event time qualification unknown', 'metric interval association uses backend temporal qualification; numerical proximity is not independent ordering proof', {
            kind: 'Metric interval', time: ref.event_time_ns,
            detail: ref.semantic_type || ref.evidence_id,
            qualification: ref.relationship || 'supporting evidence',
          });
        }
      }
    }
    const topo = recon?.topology_comparison;
    if (topo) {
      for (const [label, capture, time] of [
        ['Before topology capture', topo.before_capture_id, topo.before_observation_completed_at_ns],
        ['After topology capture', topo.after_capture_id, topo.after_observation_completed_at_ns],
      ]) {
        add('topology', 'Topology acquisition completion domain', 'local topology acquisition completion time, not episode source event time', 'separate acquisitions shown without inferring precise remote-event alignment', {
          kind: label, time,
          detail: capture ? `capture ${capture}` : 'capture identity unavailable',
          qualification: topo.qualification || recon?.time_qualification || 'time qualification unavailable',
        });
      }
    }
    const native = inv?.native_route_shadow_evidence;
    if (native?.capture_started_at_ns || native?.capture_completed_at_ns) {
      add('native', 'Native route local acquisition domain', native.capture_time_domain || 'local acquisition clock, not remote event time', 'capture start precedes completion within this single acquisition interval; no cross-domain ordering is claimed', {
        kind: 'Native route capture start', time: native.capture_started_at_ns,
        detail: 'native route shadow acquisition started',
        qualification: native.capture_time_qualification || 'time qualification unavailable',
      });
      add('native', 'Native route local acquisition domain', native.capture_time_domain || 'local acquisition clock, not remote event time', 'capture start precedes completion within this single acquisition interval; no cross-domain ordering is claimed', {
        kind: 'Native route capture completion', time: native.capture_completed_at_ns,
        detail: 'native route shadow acquisition completed',
        qualification: native.capture_time_qualification || 'time qualification unavailable',
      });
    }
    return groups;
  }

  function episodeWindow(ep) {
    if (!ep) return 'historical episode detail unavailable';
    return `${fmtNs(ep.opening_event_time_ns)} → ${ep.closing_event_time_ns ? fmtNs(ep.closing_event_time_ns) : 'open / not witnessed'}`;
  }

  function topologyContextPath(inv) {
    const ep = investigationEpisode;
    if (!inv?.device_address || !inv?.interface_name || !ep?.exact_topology_link_available) return null;
    return `/topology/${encodeURIComponent(inv.device_address)}/${encodeURIComponent(inv.interface_name)}`;
  }

  function investigationTitle(row) {
    const inv = row.investigation ?? {};
    return `${inv.interface_name ?? 'interface'} → ${inv.request?.destination ?? 'destination'} / ${inv.request?.vrf ?? 'default'}`;
  }

  function resolutionBranches(native) {
    return Array.isArray(native?.resolution?.branches) ? native.resolution.branches : [];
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
    reconciliationController?.abort();
    episodesRequestSeq += 1;
    investigationsRequestSeq += 1;
    reconciliationRequestSeq += 1;
    lookupRequestSeq += 1;
    detailContextSeq += 1;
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
            <div class="empty" data-testid="reconciliation-empty">
              {#if reconciliationScan && !reconciliationScan.scan_complete}
                The exact bounded reconciliation scan is incomplete; this empty response does not establish absence.
              {:else if reconciliationScan?.response_truncated}
                The authorized reconciliation response was truncated before a finalized result could be displayed.
              {:else}
                No finalized or pending temporal reconciliation evidence exactly matches this episode under current authorization.
              {/if}
            </div>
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

        {#if investigationEvidenceState}
          <div class="notice {investigationEvidenceState.status === 'ready' ? 'info' : investigationEvidenceState.status === 'loading' ? 'info' : 'warn'}" data-testid="historical-detail-state">
            {investigationEvidenceState.message}
          </div>
        {/if}

        <section class="nonclaims" data-testid="evidence-nonclaims" aria-label="Explicit non-claims">
          <span><strong>Root cause:</strong> not established</span>
          <span><strong>Installed forwarding:</strong> not independently verified</span>
          <span><strong>Measured reachability:</strong> not measured</span>
          <span><strong>Temporal correlation:</strong> not causal attribution</span>
          {#if inv.native_route_shadow_evidence?.synthetic_control_evidence || String(investigationEpisode?.time_quality ?? inv.episode?.time_quality ?? '').includes('synthetic')}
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
          <div><dt>Episode window</dt><dd>{episodeWindow(investigationEpisode)}</dd></div>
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
          {#if timelineGroups.length}
            <div class="timeline-groups" data-testid="evidence-timeline">
              {#each timelineGroups as group}
                <section class="timeline-group">
                  <h5>{group.title}</h5>
                  <p class="muted small">{humanize(group.domain)} — {group.ordering}</p>
                  <ol class="timeline">
                    {#each group.items as item}
                      <li>
                        <div class="timeline-kind">{item.kind}</div>
                        <div class="timeline-time">{fmtNs(item.time)}</div>
                        <div class="timeline-detail">{item.detail}</div>
                        <div class="timeline-domain">{humanize(item.qualification)}</div>
                      </li>
                    {/each}
                  </ol>
                </section>
              {/each}
            </div>
          {:else}
            <div class="empty">No timestamped evidence is available. Missing timestamps are not treated as ordering proof.</div>
          {/if}
          <p class="muted small">Clock domains are deliberately separated. Numerically nearby timestamps are not represented as precise cross-domain ordering, and timestamp magnitude is not used to infer fixture provenance.</p>
        </section>

        <section class="subsection" aria-labelledby="logical-path-heading" data-testid="logical-path-section">
          <h4 id="logical-path-heading">Logical path consequence and native route resolution</h4>
          <dl class="fact-grid compact">
            <div><dt>Logical path consequence</dt><dd>{humanize(investigationReconciliation?.logical_path_comparison?.qualification ?? inv.temporal_topology_reconciliation?.logical_path_comparison_qualification)}</dd></div>
            <div><dt>Native resolution state</dt><dd>{humanize(inv.native_route_shadow_evidence?.resolution?.resolution_state)}</dd></div>
            <div><dt>Route population</dt><dd>{humanize(inv.native_route_shadow_evidence?.route_population_completeness)}</dd></div>
            <div><dt>Capture interval</dt><dd>{fmtNs(inv.native_route_shadow_evidence?.capture_started_at_ns)} → {fmtNs(inv.native_route_shadow_evidence?.capture_completed_at_ns)}</dd></div>
            <div><dt>Capture time qualification</dt><dd>{humanize(inv.native_route_shadow_evidence?.capture_time_qualification)} · {humanize(inv.native_route_shadow_evidence?.capture_time_domain)}</dd></div>
          </dl>
          {#if resolutionBranches(inv.native_route_shadow_evidence).length}
            <div class="branch-list" data-testid="resolution-branches">
              {#each resolutionBranches(inv.native_route_shadow_evidence) as branch}
                <div class="evidence-card">
                  <strong>{branch.terminal_interface ? `terminal interface ${branch.terminal_interface}` : branch.terminal_action ? `terminal action ${humanize(branch.terminal_action)}` : 'unresolved branch'}</strong>
                  <span>{humanize(branch.resolution_state)} {branch.depth !== undefined ? `· recursion depth ${branch.depth}` : ''}</span>
                  <span>{branch.branch_path?.length ? `next-hop evidence chain ${branch.branch_path.join(' → ')}` : 'no next-hop evidence chain retained'}</span>
                  {#if branch.terminal_interface}<span>terminal interface {branch.terminal_interface}</span>{/if}
                  {#if branch.unresolved_reason}<span>{humanize(branch.unresolved_reason)}</span>{/if}
                </div>
              {/each}
            </div>
          {:else}
            <div class="empty">No resolved next-hop or terminal-interface branch was validated in the bounded shadow evidence.</div>
          {/if}
          <p class="muted small">Native route output is retained control-plane shadow evidence. It is not proof of installed forwarding state, programmed hardware forwarding or measured reachability.</p>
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
