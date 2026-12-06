<script>
  import { onMount, onDestroy } from 'svelte';
  import { relativeTime, absoluteTime, shortTime } from '$lib/timeutil.js';
  import { navigate } from '$lib/router.svelte.js';
  import { selectionKey } from '$lib/pathkey.js';
  import SchemaCollectionWorkspace from './SchemaCollectionWorkspace.svelte';
  import NativeAssessmentPanel from './NativeAssessmentPanel.svelte';

  function displayAddr(a) { return a ? a.replace(/:\d+$/, '') : a; }

  let { address, initialTab = null, onclose } = $props();

  let device = $state(null);
  let loading = $state(true);
  let error = $state(null);
  let activeTab = $state('interfaces');
  $effect(() => {
    if (initialTab && TABS.includes(initialTab)) activeTab = initialTab;
  });

  let enrichmentProps = $state([]);
  let enrichmentLoading = $state(false);
  let enrichmentConflicts = $state([]);
  let conflictsLoading = $state(false);
  let cmdbData = $state(null);
  let cmdbLoading = $state(false);
  let configHistory = $state({ snapshots: [], changes: [] });
  let configLoading = $state(false);
  let readiness = $state(null);
  let readinessLoading = $state(false);
  let recommendations = $state(null);
  let recommendationsLoading = $state(false);
  let recommendationDraft = $state([]);
  let recommendationDirty = $state(false);
  let recommendationSaveBusy = $state(false);
  let recommendationSaveMessage = $state('');
  let customPath = $state('');
  let customOrigin = $state('');
  let customMode = $state('SAMPLE');
  let customSampleSeconds = $state('10');
  let reparseBusy = $state(false);
  let reparseMessage = $state('');
  let telemetryData = $state(null);
  let telemetryLoading = $state(false);

  let flowsData = $state(null);
  let flowsLoading = $state(false);
  let me = $state(null);
  let nativeIfaceApplicable = $state(false);
  let nativeIfaceEvidence = $state(null);
  let nativeIfaceAcquisition = $state(null);
  let nativeIfaceLoading = $state(false);
  let nativeIfaceError = $state('');
  let nativeIfaceBusy = $state(false);
  let nativeIfaceMessage = $state('');
  let nativeIfaceRequestedFor = $state('');
  let xrdIfaceApplicable = $state(false);
  let xrdIfaceEvidenceResponse = $state(null);
  let xrdIfaceLoading = $state(false);
  let xrdIfaceError = $state('');
  let xrdIfaceBusy = $state(false);
  let xrdIfaceMessage = $state('');
  let xrdIfaceRequestedFor = $state('');
  let srlIfaceApplicable = $state(false);
  let srlIfaceEvidenceResponse = $state(null);
  let srlIfaceLoading = $state(false);
  let srlIfaceError = $state('');
  let srlIfaceBusy = $state(false);
  let srlIfaceMessage = $state('');
  let srlIfaceRequestedFor = $state('');
  let eosIfaceApplicable = $state(false);
  let eosIfaceEvidenceResponse = $state(null);
  let eosIfaceLoading = $state(false);
  let eosIfaceError = $state('');
  let eosIfaceBusy = $state(false);
  let eosIfaceMessage = $state('');
  let eosIfaceRequestedFor = $state('');
  let nativeAssessmentRefresh = $state(0);
  // Monotonic fences for asynchronous device/native-evidence requests. They
  // are not rendered state; incrementing one makes every older response stale.
  let deviceGeneration = 0;
  let nativeIfaceGeneration = 0;
  let xrdIfaceLoadGeneration = 0;
  let xrdIfaceCollectGeneration = 0;
  let srlIfaceLoadGeneration = 0;
  let srlIfaceCollectGeneration = 0;
  let eosIfaceLoadGeneration = 0;
  let eosIfaceCollectGeneration = 0;

  const TABS = ['interfaces', 'peers', 'paths', 'schema', 'recommendations', 'events', 'detections', 'readiness', 'config', 'enrichment', 'cmdb', 'telemetry', 'flows', 'audit'];

  async function reloadDevice() {
    if (!address) return;
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(address));
      if (r.ok) device = await r.json();
    } catch { /* keep stale device view */ }
  }

  $effect(() => {
    if (address) {
      loading = true;
      error = null;
      device = null;
      const requestedAddress = address;
      const generation = ++deviceGeneration;
      enrichmentProps = [];
      enrichmentConflicts = [];
      cmdbData = null;
      flowsData = null;
      nativeIfaceGeneration += 1;
      nativeIfaceApplicable = false;
      nativeIfaceEvidence = null;
      nativeIfaceAcquisition = null;
      nativeIfaceError = '';
      nativeIfaceMessage = '';
      nativeIfaceRequestedFor = '';
      xrdIfaceApplicable = false;
      xrdIfaceEvidenceResponse = null;
      xrdIfaceError = '';
      xrdIfaceMessage = '';
      xrdIfaceRequestedFor = '';
      xrdIfaceLoading = false;
      xrdIfaceBusy = false;
      xrdIfaceLoadGeneration += 1;
      xrdIfaceCollectGeneration += 1;
      srlIfaceApplicable = false;
      srlIfaceEvidenceResponse = null;
      srlIfaceError = '';
      srlIfaceMessage = '';
      srlIfaceRequestedFor = '';
      srlIfaceLoading = false;
      srlIfaceBusy = false;
      srlIfaceLoadGeneration += 1;
      srlIfaceCollectGeneration += 1;
      eosIfaceApplicable = false;
      eosIfaceEvidenceResponse = null;
      eosIfaceError = '';
      eosIfaceMessage = '';
      eosIfaceRequestedFor = '';
      eosIfaceLoading = false;
      eosIfaceBusy = false;
      eosIfaceLoadGeneration += 1;
      eosIfaceCollectGeneration += 1;
      nativeIfaceLoading = false;
      nativeIfaceBusy = false;
      configHistory = { snapshots: [], changes: [] };
      readiness = null;
      recommendations = null;
      recommendationDraft = [];
      recommendationDirty = false;
      recommendationSaveMessage = '';
      customPath = '';
      customOrigin = '';
      customMode = 'SAMPLE';
      customSampleSeconds = '10';
      reparseMessage = '';
      fetch('/api/devices/' + encodeURIComponent(requestedAddress))
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => {
          if (generation !== deviceGeneration || requestedAddress !== address) return;
          device = d;
          const vendor = (d?.vendor || '').toLowerCase();
          const platform = (d?.inventory_platform || d?.platform || '').toLowerCase();
          nativeIfaceApplicable = vendor.includes('frr') || platform.includes('frr');
          const build = (d?.software_build || '').toLowerCase();
          xrdIfaceApplicable = vendor.includes('xrd') || platform.includes('xrd') || build.includes('xrd-control-plane');
          srlIfaceApplicable = vendor.includes('srlinux') || vendor.includes('nokia_srlinux') || platform.includes('srlinux') || build.includes('srlinux');
          eosIfaceApplicable = vendor.includes('eos') || vendor.includes('arista') || platform.includes('eos') || platform.includes('arista') || platform.includes('ceos');
          loading = false;
        })
        .catch(e => {
          if (generation !== deviceGeneration || requestedAddress !== address) return;
          error = e.message;
          loading = false;
        });
    }
  });

  $effect(() => {
    if (activeTab === 'enrichment' && address && !enrichmentLoading && enrichmentProps.length === 0) {
      enrichmentLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/enrichment')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => { enrichmentProps = d.properties || []; enrichmentLoading = false; })
        .catch(() => { enrichmentLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'recommendations' && address && !recommendationsLoading && !recommendations) {
      recommendationsLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/recommendations')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => {
          recommendations = d.report;
          const current = Array.isArray(device?.selected_paths) && device.selected_paths.length > 0
            ? device.selected_paths
            : (d.report?.recommended_paths || []).map(path => ({
                path: path.path,
                origin: path.origin,
                mode: path.mode,
                sample_interval_ns: path.sample_interval_ns,
                rationale: path.rationale,
                optional: !!path.optional
              }));
          recommendationDraft = dedupeSelectedPaths(current);
          recommendationDirty = false;
          recommendationSaveMessage = '';
          recommendationsLoading = false;
        })
        .catch(() => { recommendationsLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'readiness' && address && !readinessLoading && !readiness) {
      readinessLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/gnmi-readiness')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => { readiness = d.report; readinessLoading = false; })
        .catch(() => { readinessLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'config' && address && !configLoading && configHistory.snapshots.length === 0 && configHistory.changes.length === 0) {
      configLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/config-history')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => {
          configHistory = {
            snapshots: d.snapshots || [],
            changes: d.changes || []
          };
          configLoading = false;
        })
        .catch(() => { configLoading = false; });
    }
  });

  function isStandaloneFrrDevice() {
    return nativeIfaceApplicable || !!nativeIfaceEvidence;
  }

  function nativeIfaceFacts() {
    return nativeIfaceEvidence?.facts || [];
  }

  function nativeFactsByKind(kind) {
    return nativeIfaceFacts().filter(f => f.fact_kind === kind);
  }

  function nativeFeatureFamilies() {
    return nativeIfaceEvidence?.normalization_report?.feature_families || [];
  }

  function nativeL2Facts() {
    return nativeIfaceFacts().filter(f => ['arpnd.neighbor', 'mac.forwarding', 'vlan.bridge_domain'].includes(f.fact_kind));
  }

  function l2FactSummary(fact) {
    const fields = fact?.payload?.fields || {};
    if (fact?.fact_kind === 'arpnd.neighbor') {
      return `${observedText(fields.ip_address)} → ${observedText(fields.mac_address)} on ${observedText(fields.outgoing_interface)}`;
    }
    if (fact?.fact_kind === 'mac.forwarding') {
      return `${observedText(fields.mac_address)} on ${observedText(fields.outgoing_interface)} vlan ${observedText(fields.vlan_id)}`;
    }
    if (fact?.fact_kind === 'vlan.bridge_domain') {
      const members = Array.isArray(fields.members) ? fields.members.length : 0;
      return `vlan ${observedText(fields.vlan_id)} in ${observedText(fields.bridge_domain)} · ${members} source-reported members`;
    }
    return fact?.payload?.state || 'typed evidence';
  }


  function nativeFamilyStatus(family) {
    const retained = family?.retained || null;
    const latest = family?.latest_attempt || {};
    if (family?.support_state === 'unsupported') return 'unsupported';
    if (retained?.evidence_state === 'stale_last_usable') return 'stale last usable';
    if (retained?.positive_empty_population) return 'positive empty';
    if (retained?.retention_truncated) return 'retention truncated';
    if (retained?.evidence_state === 'partial_current' || latest.normalization_outcome === 'partial_usable') return 'partial';
    if (retained?.evidence_state === 'current') return 'current';
    if (latest.outcome === 'not_attempted') return 'not acquired';
    if (latest.outcome && latest.outcome !== 'complete') return 'failed';
    return 'not acquired';
  }

  function nativeFamilyTime(family) {
    return family?.retained?.observed_at || 'no retained observation';
  }

  function nativeFamilyAttemptTime(family) {
    return family?.latest_attempt?.completed_at || 'no completed attempt';
  }

  function ifaceField(fact, key) {
    return fact?.payload?.fields?.[key];
  }

  function observedValue(field, fallback = 'unknown') {
    if (field == null) return fallback;
    if (typeof field !== 'object' || Array.isArray(field)) return field;
    if (field.state === 'known') return field.value ?? fallback;
    return field.state || fallback;
  }

  function observedText(field, fallback = 'unknown') {
    const value = observedValue(field, fallback);
    if (Array.isArray(value)) return value.join(', ') || 'none observed';
    if (value && typeof value === 'object') return JSON.stringify(value);
    return String(value ?? fallback);
  }

  function ifaceDisplayName(fact) {
    return fact?.subject?.entity || fact?.payload?.fields?.interface_name || 'unknown';
  }

  function ifaceAddressSummary(fields) {
    return `v4 ${observedText(fields?.ip_addresses, 'unknown')}; v6 ${observedText(fields?.ipv6_addresses, 'unknown')}`;
  }

  function nativeCoverage() {
    const report = nativeIfaceEvidence?.normalization_report || {};
    const observed = report.entities_accepted ?? report.entities_observed ?? 0;
    const expected = report.expected_interface_total;
    const decoded = report.records_decoded ?? 0;
    const validated = nativeIfaceEvidence?.usable_entity_facts ?? nativeIfaceEvidence?.facts_validated ?? 0;
    return { observed, expected, decoded, validated };
  }

  function nativeInterpretation() {
    const outcome = nativeIfaceEvidence?.interpretation_outcome || 'unknown';
    return {
      outcome,
      label: outcome.replaceAll('_', ' '),
      degraded: !['complete_usable', 'partial_usable', 'genuine_complete_empty'].includes(outcome),
      partial: outcome === 'partial_usable'
    };
  }

  function nativeErrorText(text, fallback) {
    if (!text) return fallback;
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object') {
        const code = parsed.reason_code || parsed.error;
        const description = parsed.description;
        if (code && description) return `${description} (${code})`;
        if (description) return description;
        return fallback;
      }
    } catch { /* plain-text compatibility */ }
    return text;
  }

  async function refreshNativeAcquisitionState(requestedAddress, generation) {
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/frr');
      if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
      if (!r.ok) {
        await r.text();
        if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
        if (r.status === 401 || r.status === 403) {
          nativeIfaceEvidence = null;
          nativeIfaceAcquisition = null;
        }
        return;
      }
      const d = await r.json();
      if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
      nativeIfaceAcquisition = d.acquisition || null;
      if (d.evidence) {
        nativeIfaceEvidence = { ...(d.evidence || {}), freshness: d.freshness, age_seconds: d.age_seconds, stale_after_seconds: d.stale_after_seconds, interpretation_outcome: d.interpretation_outcome || d.evidence?.interpretation_outcome };
      }
    } catch { /* retain the explicit collection failure already displayed */ }
  }

  async function loadNativeInterfaces(force = false) {
    if (!address) return;
    if (!force && nativeIfaceRequestedFor === address) return;
    const requestedAddress = address;
    const generation = ++nativeIfaceGeneration;
    nativeIfaceRequestedFor = requestedAddress;
    nativeIfaceLoading = true;
    nativeIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/frr');
      if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
      if (r.status === 404) {
        nativeIfaceEvidence = null;
        nativeIfaceError = 'No native interface shadow evidence yet. An operator can collect a bounded snapshot.';
      } else if (r.status === 401 || r.status === 403) {
        nativeIfaceEvidence = null;
        nativeIfaceAcquisition = null;
        nativeIfaceError = 'Native interface evidence is denied for this scope or role.';
      } else if (!r.ok) {
        const text = await r.text();
        if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
        nativeIfaceEvidence = null;
        nativeIfaceError = nativeErrorText(text, 'Native interface evidence request failed.');
      } else {
        const d = await r.json();
        if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
        nativeIfaceAcquisition = d.acquisition || null;
        if (!d.evidence) {
          nativeIfaceEvidence = null;
          if (d.state === 'acquisition_failed' || d.state === 'interpretation_degraded') {
            nativeIfaceError = `Latest native acquisition failed (${d.acquisition?.last_failure_class || d.latest_attempt?.failure_class || 'unknown'}); no usable shadow evidence is retained.`;
          } else {
            nativeIfaceError = 'No native interface shadow evidence yet. An operator can collect a bounded snapshot.';
          }
        } else {
          nativeIfaceEvidence = { ...(d.evidence || {}), freshness: d.freshness, age_seconds: d.age_seconds, stale_after_seconds: d.stale_after_seconds, interpretation_outcome: d.interpretation_outcome || d.evidence?.interpretation_outcome };
          if (d.acquisition?.last_attempt_outcome === 'failed' || d.acquisition?.last_attempt_outcome === 'degraded') {
            nativeIfaceError = `Latest native acquisition failed (${d.acquisition?.last_failure_class || 'unknown'}); showing the last usable shadow observation, not a refreshed result.`;
          }
        }
      }
    } catch {
      if (generation === nativeIfaceGeneration && requestedAddress === address) {
        nativeIfaceError = 'Native interface evidence request failed.';
      }
    } finally {
      if (generation === nativeIfaceGeneration && requestedAddress === address) {
        nativeIfaceLoading = false;
      }
    }
  }

  async function collectNativeInterfaces() {
    if (!address || nativeIfaceBusy) return;
    const requestedAddress = address;
    const generation = ++nativeIfaceGeneration;
    nativeIfaceBusy = true;
    nativeIfaceMessage = '';
    nativeIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/frr/collect', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}'
      });
      const text = await r.text();
      if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
      if (!r.ok) {
        if (r.status === 401 || r.status === 403) {
          nativeIfaceEvidence = null;
          nativeIfaceAcquisition = null;
        }
        nativeIfaceError = nativeErrorText(text, 'Native interface collection failed.');
        await refreshNativeAcquisitionState(requestedAddress, generation);
      } else {
        const d = JSON.parse(text);
        if (generation !== nativeIfaceGeneration || requestedAddress !== address) return;
        const result = d.result || {};
        const outcome = (d.outcome || 'success').replaceAll('_', ' ');
        nativeIfaceMessage = `Capture ${outcome}: ${result.usable_entity_facts ?? result.facts_validated}/${result.facts_emitted} usable/validated facts (${result.qualification}, shadow only).`;
        nativeIfaceEvidence = null;
        nativeIfaceRequestedFor = '';
        nativeIfaceBusy = false;
        void loadNativeInterfaces(true);
        nativeAssessmentRefresh += 1;
      }
    } catch {
      if (generation === nativeIfaceGeneration && requestedAddress === address) {
        nativeIfaceError = 'Native interface collection request failed.';
        await refreshNativeAcquisitionState(requestedAddress, generation);
      }
    } finally {
      if (generation === nativeIfaceGeneration && requestedAddress === address) {
        nativeIfaceBusy = false;
      }
    }
  }

  $effect(() => {
    if (activeTab === 'interfaces' && device && isStandaloneFrrDevice() && nativeIfaceRequestedFor !== address) {
      loadNativeInterfaces();
    }
  });

  function xrdCapture() {
    return xrdIfaceEvidenceResponse?.evidence?.latest_capture || null;
  }

  function xrdFacts() {
    return (xrdCapture()?.typed_facts || []).filter(f => f?.subject?.entity);
  }

  function xrdObserved(field, fallback = 'unknown') {
    if (!field || typeof field !== 'object') return fallback;
    if (field.value !== null && field.value !== undefined) {
      return Array.isArray(field.value) ? (field.value.join(', ') || 'none observed') : String(field.value);
    }
    return field.state || fallback;
  }

  function xrdPayload(fact) {
    return fact?.payload?.fields || fact?.payload || {};
  }

  function xrdIfaceName(fact) {
    return fact?.subject?.entity || xrdPayload(fact)?.interface_name?.value || 'unknown';
  }

  function xrdSpeed(field) {
    const speed = field?.value;
    if (speed && typeof speed === 'object') return `${speed.value ?? 'unknown'} ${speed.unit === 'megabits_per_second' ? 'Mb/s' : (speed.unit || '')}`;
    return xrdObserved(field);
  }

  async function loadXrdInterfaces(force = false) {
    if (!address || (!force && xrdIfaceRequestedFor === address)) return;
    const requestedAddress = address;
    const generation = ++xrdIfaceLoadGeneration;
    xrdIfaceRequestedFor = requestedAddress;
    xrdIfaceLoading = true;
    xrdIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/xrd-openconfig');
      if (generation !== xrdIfaceLoadGeneration || requestedAddress !== address) return;
      const text = await r.text();
      // Response-body processing is asynchronous too: a device switch while
      // the body is being read must make this entire response stale, not merely
      // the initial fetch headers.
      if (generation !== xrdIfaceLoadGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      if (r.status === 401 || r.status === 403) {
        xrdIfaceEvidenceResponse = null;
        xrdIfaceError = 'XRd OpenConfig interface evidence is denied for this scope or role.';
      } else if (!r.ok) {
        xrdIfaceEvidenceResponse = null;
        xrdIfaceError = nativeErrorText(text, 'XRd interface evidence request failed.');
      } else if (!validXrdRetrievalResponse(d)) {
        xrdIfaceEvidenceResponse = null;
        xrdIfaceError = 'XRd interface evidence returned a malformed or mismatched success response; no empty evidence state was inferred.';
      } else {
        xrdIfaceEvidenceResponse = d;
        if (!d.evidence) xrdIfaceError = d.state === 'no_usable_retained_evidence'
          ? 'No usable retained XRd evidence; the latest attempt remains explicit below.'
          : 'No retained XRd interface evidence yet. Missing evidence is not an empty interface population.';
      }
    } catch {
      if (generation === xrdIfaceLoadGeneration && requestedAddress === address) {
        xrdIfaceError = 'XRd interface evidence request failed.';
      }
    } finally {
      if (generation === xrdIfaceLoadGeneration && requestedAddress === address) xrdIfaceLoading = false;
    }
  }

  function canonicalXrdDeviceId() {
    if (device?.external_id) return device.external_id;
    return String(address || '').replace(/:\d+$/, '').toLowerCase();
  }

  function isPlainObject(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value);
  }

  function validXrdCaptureRetrieval(capture, usable) {
    const outcomes = new Set([
      'admission_rejected', 'unsupported_profile', 'missing_schema_prerequisites',
      'authorization_denied', 'connecting', 'acquiring', 'initial_sync_received',
      'completed_within_scope', 'partial', 'truncated', 'malformed', 'timed_out',
      'cancelled', 'transport_failed', 'persistence_failed'
    ]);
    if (!isPlainObject(capture)
      || capture.device_id !== canonicalXrdDeviceId()
      || typeof capture.capture_id !== 'string' || !capture.capture_id
      || typeof capture.collector_id !== 'string' || !capture.collector_id
      || capture.profile !== 'xrd-openconfig-interfaces-subscribe-once'
      || capture.acquisition_contract !== 'xrd_openconfig_gnmi_subscribe_once_interfaces'
      || capture.subscription_path !== '/openconfig-interfaces:interfaces/interface[name=*]'
      || capture.shadow_only !== true
      || !outcomes.has(capture.outcome)
      || !Array.isArray(capture.typed_facts)
      || typeof capture.started_at_ns !== 'number'
      || typeof capture.completed_at_ns !== 'number'
      || capture.started_at_ns <= 0
      || capture.completed_at_ns < capture.started_at_ns) return false;
    if (capture.failure_detail !== null && capture.failure_detail !== undefined
      && (typeof capture.failure_detail !== 'string' || [...capture.failure_detail].length > 512)) return false;
    if (capture.outcome !== 'completed_within_scope') return !usable;
    return capture.exact_artifact === true
      && typeof capture.capture_sha256 === 'string'
      && /^[0-9a-fA-F]{64}$/.test(capture.capture_sha256)
      && typeof capture.sync_at === 'string'
      && typeof capture.transport_completed_at_ns === 'number'
      && isPlainObject(capture.normalization)
      && isPlainObject(capture.completeness)
      && capture.completeness.scoped_synchronization === 'established'
      && capture.completeness.latest_usable_evidence === 'usable_within_shadow_scope';
  }

  function validXrdStoredRecord(record, idKey, captureKey) {
    return isPlainObject(record)
      && typeof record[idKey] === 'string'
      && record.device_id === canonicalXrdDeviceId()
      && record.network_namespace === 'default'
      && typeof record.updated_at_ns === 'number'
      && validXrdCaptureRetrieval(record[captureKey], false);
  }

  function validXrdRetrievalResponse(d) {
    if (!isPlainObject(d)
      || !['available', 'no_usable_retained_evidence', 'evidence_unavailable'].includes(d.state)
      || !isPlainObject(d.support)
      || !isPlainObject(d.current_eligibility)
      || typeof d.current_eligibility.state !== 'string'
      || d.promotion !== 'shadow_only'
      || d.authoritative_projection !== 'none') return false;
    if (d.latest_attempt !== null && !validXrdStoredRecord(d.latest_attempt, 'attempt_id', 'capture')) return false;
    if (d.state === 'evidence_unavailable') return d.evidence === null && d.latest_attempt === null;
    if (d.state === 'no_usable_retained_evidence') return d.evidence === null && d.latest_attempt !== null;
    return isPlainObject(d.evidence)
      && validXrdStoredRecord(d.evidence, 'observation_id', 'latest_capture')
      && validXrdCaptureRetrieval(d.evidence.latest_capture, true);
  }

  function validXrdCollectionResponse(d) {
    const outcomes = new Set([
      'admission_rejected', 'unsupported_profile', 'missing_schema_prerequisites',
      'authorization_denied', 'connecting', 'acquiring', 'initial_sync_received',
      'completed_within_scope', 'partial', 'truncated', 'malformed', 'timed_out',
      'cancelled', 'transport_failed', 'persistence_failed'
    ]);
    return !!d
      && typeof d === 'object'
      && d.state === 'completed_within_scope'
      && !!d.capture
      && typeof d.capture === 'object'
      && outcomes.has(d.capture.outcome)
      && d.capture.outcome === 'completed_within_scope'
      && Array.isArray(d.capture.typed_facts)
      && d.capture.shadow_only === true
      && d.capture.device_id === canonicalXrdDeviceId();
  }

  function xrdCollectionEligibility() {
    return xrdIfaceEvidenceResponse?.current_eligibility?.state || 'unknown';
  }

  function xrdCollectionAvailable() {
    return !!me
      && ['operator', 'admin'].includes(me.role)
      && xrdCollectionEligibility() === 'eligible'
      && !xrdIfaceBusy;
  }

  async function collectXrdInterfaces() {
    if (!address || xrdIfaceBusy) return;
    const requestedAddress = address;
    const generation = ++xrdIfaceCollectGeneration;
    xrdIfaceBusy = true;
    xrdIfaceMessage = '';
    xrdIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/xrd-openconfig/collect', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}'
      });
      const text = await r.text();
      if (generation !== xrdIfaceCollectGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      let outcomeError = '';
      let outcomeMessage = '';
      if (!r.ok) {
        outcomeError = nativeErrorText(text, 'XRd interface collection did not complete.');
        if (d?.capture) outcomeMessage = `Capture ${String(d.capture.outcome || 'failed').replaceAll('_', ' ')}; partial or failed evidence is not presented as complete.`;
      } else if (!validXrdCollectionResponse(d)) {
        outcomeError = 'XRd interface collection returned a malformed or mismatched success response; no empty or partial evidence was inferred.';
      } else {
        outcomeMessage = `Capture completed within scope: ${d.capture.typed_facts.length} typed interface facts retained (shadow only).`;
      }
      xrdIfaceError = outcomeError;
      xrdIfaceMessage = outcomeMessage;
      xrdIfaceRequestedFor = '';
      await loadXrdInterfaces(true);
      nativeAssessmentRefresh += 1;
      if (generation === xrdIfaceCollectGeneration && requestedAddress === address) {
        const refreshError = xrdIfaceEvidenceResponse === null ? xrdIfaceError : '';
        xrdIfaceError = outcomeError || refreshError;
        xrdIfaceMessage = outcomeError || refreshError ? '' : outcomeMessage;
      }
    } catch {
      if (generation === xrdIfaceCollectGeneration && requestedAddress === address) xrdIfaceError = 'XRd interface collection request failed.';
    } finally {
      if (generation === xrdIfaceCollectGeneration && requestedAddress === address) xrdIfaceBusy = false;
    }
  }

  function canonicalDeviceIdentity() {
    if (device?.external_id) return device.external_id;
    const raw = String(address || '').trim();
    if (raw.startsWith('[')) {
      const end = raw.indexOf(']');
      if (end > 0) return raw.slice(1, end).toLowerCase();
    }
    const colonCount = (raw.match(/:/g) || []).length;
    if (colonCount === 1) return raw.split(':')[0].toLowerCase();
    return raw.toLowerCase();
  }

  function srlEvidence() {
    return srlIfaceEvidenceResponse?.evidence || null;
  }

  function srlInterfaceFacts() {
    return srlEvidence()?.interface_family?.typed_facts || [];
  }

  function srlNetworkFacts() {
    return srlEvidence()?.network_instance_family?.typed_facts || [];
  }

  function srlPayload(fact) {
    return fact?.payload?.fields || {};
  }

  function srlIfaceName(fact) {
    const identity = fact?.subject?.interface_identity;
    return identity?.vendor_native_name || srlPayload(fact)?.interface_name || fact?.subject?.entity || 'unknown';
  }

  function canonicalSrlDeviceId() {
    return canonicalDeviceIdentity();
  }

  function optionalExactNs(value) {
    return value === null || value === undefined || exactNs(value);
  }

  function validSrlFact(fact, family, expectedName) {
    if (!isPlainObject(fact)
      || fact.schema_version !== 1
      || typeof fact.fact_id !== 'string' || !fact.fact_id
      || typeof fact.fact_kind !== 'string'
      || !isPlainObject(fact.subject)
      || !isPlainObject(fact.source)
      || !isPlainObject(fact.payload)
      || fact.trust !== 'device_asserted'
      || fact.authority !== null && fact.authority !== undefined
      || fact.lifecycle !== 'active') return false;
    const interfaceKind = expectedName === 'interfaces';
    if (interfaceKind && fact.fact_kind !== 'interface.state') return false;
    if (!interfaceKind && !['network_instance.state', 'network_instance.attachment'].includes(fact.fact_kind)) return false;
    if (fact.subject.device_id !== canonicalSrlDeviceId()
      || fact.subject.network_namespace !== 'default'
      || fact.subject.scope !== null && fact.subject.scope !== undefined
      || fact.source.collector_id !== family.collector_id
      || fact.source.capture_id !== family.capture_id
      || fact.source.source_kind !== 'gnmi_srlinux_native'
      || !(typeof fact.source.session_epoch === 'number' || exactNs(fact.source.session_epoch))
      || fact.payload.produced_by !== 'native_srlinux'
      || fact.payload.parser_revision !== 'srlinux-native-interface-normalizer-2026-03-31-r1'
      || fact.payload.mapping_revision !== 'srlinux-native-interface-map-2026-03-31-r1') return false;
    if (!Array.isArray(fact.evidence)
      || !fact.evidence.some((ev) => isPlainObject(ev) && ev.sha256 === family.capture_sha256)) return false;
    const fields = fact.payload.fields;
    if (!isPlainObject(fields)) return false;
    if (interfaceKind) {
      return fact.subject.namespace === 'interface'
        && fact.subject.plane === 'operational'
        && typeof fact.subject.entity === 'string';
    }
    if (fact.fact_kind === 'network_instance.state') {
      return fact.subject.namespace === 'network_instance'
        && fact.subject.plane === 'operational'
        && fact.subject.entity === fields.network_instance_name
        && fact.subject.interface_identity === undefined;
    }
    const identity = fact.subject.interface_identity;
    return fact.subject.namespace === 'interface'
      && fact.subject.plane === 'configured'
      && fact.subject.vrf === fields.network_instance_name
      && fact.subject.entity === fields.interface_name
      && isPlainObject(identity)
      && identity.kind === 'subinterface'
      && identity.parent_entity === fields.interface_name
      && identity.subinterface_index === fields.subinterface_index
      && (identity.vendor_native_name === undefined || identity.vendor_native_name === fields.vendor_native_name);
  }

  function validSrlFamily(family, expectedName, usableRequired) {
    if (!isPlainObject(family)
      || family.family !== expectedName
      || typeof family.capture_id !== 'string' || !family.capture_id
      || typeof family.outcome !== 'string' || !family.outcome
      || !exactNs(family.started_at_ns)
      || !exactNs(family.completed_at_ns)
      || !optionalExactNs(family.sync_at_ns)
      || !optionalExactNs(family.transport_completed_at_ns)
      || typeof family.device_id !== 'string'
      || family.network_namespace !== 'default'
      || typeof family.collector_id !== 'string' || !family.collector_id
      || typeof family.batch_capture_id !== 'string' || !family.batch_capture_id
      || family.capture_id !== `${family.batch_capture_id}-${expectedName}`
      || family.device_id !== canonicalSrlDeviceId()
      || !exactNs(family.inventory_revision_ns)
      || !Array.isArray(family.typed_facts)
      || !isPlainObject(family.completeness)) return false;
    if (!family.typed_facts.every((fact) => validSrlFact(fact, family, expectedName))) return false;
    const expected = expectedName === 'interfaces'
      ? ['srlinux_native_interfaces_gnmi_once_v1', '/srl_nokia-interfaces:interface[name=*]']
      : ['srlinux_native_network_instances_gnmi_once_v1', '/srl_nokia-network-instance:network-instance[name=*]'];
    if (family.acquisition_contract !== expected[0] || family.subscription_path !== expected[1]) return false;
    if (family.capture_sha256 !== undefined && (typeof family.capture_sha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(family.capture_sha256))) return false;
    if (!usableRequired) return true;
    return family.usable === true
      && family.outcome === 'completed_within_scope'
      && family.completeness.scoped_synchronization === 'established'
      && ['complete_within_scope', 'positive_empty'].includes(family.completeness.population_completeness)
      && ['usable_within_shadow_scope', 'usable_positive_empty_shadow_scope'].includes(family.completeness.latest_usable_evidence);
  }

  function validSrlCapture(capture, usableRequired) {
    return isPlainObject(capture)
      && capture.device_id === canonicalSrlDeviceId()
      && typeof capture.capture_id === 'string' && capture.capture_id
      && typeof capture.collector_id === 'string' && capture.collector_id
      && capture.profile === 'srlinux-native-interface-network-instance-once-v1'
      && capture.exact_artifact === true
      && capture.shadow_only === true
      && typeof capture.outcome === 'string' && capture.outcome
      && exactNs(capture.started_at_ns)
      && exactNs(capture.completed_at_ns)
      && exactNs(capture.inventory_revision_ns)
      && validSrlFamily(capture.interface_family, 'interfaces', usableRequired)
      && validSrlFamily(capture.network_instance_family, 'network-instances', usableRequired);
  }

  function validSrlStoredObservation(record) {
    return isPlainObject(record)
      && typeof record.observation_id === 'string'
      && record.device_id === canonicalSrlDeviceId()
      && record.network_namespace === 'default'
      && exactNs(record.updated_at_ns)
      && optionalExactNs(record.ingested_at_ns)
      && optionalExactNs(record.last_replayed_at_ns)
      && Array.isArray(record.retained_batch_identities)
      && typeof record.mixed_generation === 'boolean'
      && (isPlainObject(record.interface_family) || isPlainObject(record.network_instance_family))
      && (record.interface_family == null || validSrlFamily(record.interface_family, 'interfaces', true))
      && (record.network_instance_family == null || validSrlFamily(record.network_instance_family, 'network-instances', true));
  }

  function validSrlStoredAttempt(record) {
    return isPlainObject(record)
      && typeof record.attempt_id === 'string'
      && record.device_id === canonicalSrlDeviceId()
      && record.network_namespace === 'default'
      && exactNs(record.updated_at_ns)
      && optionalExactNs(record.ingested_at_ns)
      && optionalExactNs(record.last_replayed_at_ns)
      && validSrlCapture(record.capture, false);
  }

  function validSrlResponse(d) {
    if (!isPlainObject(d)
      || !['available', 'no_usable_retained_evidence', 'evidence_unavailable'].includes(d.state)
      || !isPlainObject(d.support)
      || !isPlainObject(d.current_eligibility)
      || typeof d.current_eligibility.state !== 'string'
      || d.promotion !== 'shadow_only'
      || d.authoritative_projection !== 'none') return false;
    if (d.latest_attempt !== null && d.latest_attempt !== undefined && !validSrlStoredAttempt(d.latest_attempt)) return false;
    if (d.state === 'evidence_unavailable') return d.evidence === null && (d.latest_attempt === null || d.latest_attempt === undefined);
    if (d.state === 'no_usable_retained_evidence') return d.evidence === null && validSrlStoredAttempt(d.latest_attempt);
    return validSrlStoredObservation(d.evidence);
  }

  function validSrlCollectionResponse(d) {
    return isPlainObject(d)
      && d.state === 'completed_within_scope'
      && validSrlCapture(d.capture, true)
      && d.capture.outcome === 'completed_within_scope'
      && d.promotion === 'shadow_only'
      && d.authoritative_projection === 'none';
  }

  async function loadSrlInterfaces(force = false) {
    if (!address || (!force && srlIfaceRequestedFor === address)) return;
    const requestedAddress = address;
    const generation = ++srlIfaceLoadGeneration;
    srlIfaceRequestedFor = requestedAddress;
    srlIfaceLoading = true;
    srlIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/srlinux-native');
      if (generation !== srlIfaceLoadGeneration || requestedAddress !== address) return;
      const text = await r.text();
      if (generation !== srlIfaceLoadGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      if (r.status === 401 || r.status === 403) {
        srlIfaceEvidenceResponse = null;
        srlIfaceError = 'SR Linux native interface evidence is denied for this scope or role.';
      } else if (!r.ok) {
        srlIfaceEvidenceResponse = null;
        srlIfaceError = nativeErrorText(text, 'SR Linux interface evidence request failed.');
      } else if (!validSrlResponse(d)) {
        srlIfaceEvidenceResponse = null;
        srlIfaceError = 'SR Linux interface evidence returned a malformed or mismatched success response; no empty evidence state was inferred.';
      } else {
        srlIfaceEvidenceResponse = d;
        if (!d.evidence) srlIfaceError = d.state === 'no_usable_retained_evidence'
          ? 'No usable retained SR Linux evidence; the latest attempt remains explicit below.'
          : 'No retained SR Linux interface evidence yet. Missing evidence is not an empty interface population.';
      }
    } catch {
      if (generation === srlIfaceLoadGeneration && requestedAddress === address) srlIfaceError = 'SR Linux interface evidence request failed.';
    } finally {
      if (generation === srlIfaceLoadGeneration && requestedAddress === address) srlIfaceLoading = false;
    }
  }

  function srlCollectionAvailable() {
    return !!me && ['operator', 'admin'].includes(me.role)
      && srlIfaceEvidenceResponse?.current_eligibility?.state === 'eligible'
      && !srlIfaceBusy;
  }

  async function collectSrlInterfaces() {
    if (!address || srlIfaceBusy) return;
    const requestedAddress = address;
    const generation = ++srlIfaceCollectGeneration;
    srlIfaceBusy = true;
    srlIfaceMessage = '';
    srlIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/srlinux-native/collect', { method: 'POST' });
      if (generation !== srlIfaceCollectGeneration || requestedAddress !== address) return;
      const text = await r.text();
      if (generation !== srlIfaceCollectGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      if (r.status === 401 || r.status === 403) srlIfaceEvidenceResponse = null;
      const outcome = d?.capture?.outcome || 'request_failed';
      let outcomeError = '';
      let outcomeMessage = '';
      if (!r.ok) {
        outcomeError = nativeErrorText(text, 'SR Linux interface collection did not complete.');
        if (d?.capture) outcomeMessage = `SR Linux acquisition ${String(outcome).replaceAll('_', ' ')}; partial or failed evidence is not presented as complete.`;
      } else if (!validSrlCollectionResponse(d)) {
        outcomeError = 'SR Linux interface collection returned a malformed or mismatched success response; no empty or partial evidence was inferred.';
      } else {
        const interfaceCount = d.capture.interface_family.typed_facts.length;
        const networkCount = d.capture.network_instance_family.typed_facts.length;
        outcomeMessage = `Capture completed within scope: ${interfaceCount} interface facts and ${networkCount} network-instance facts retained (shadow only).`;
      }
      srlIfaceRequestedFor = '';
      await loadSrlInterfaces(true);
      nativeAssessmentRefresh += 1;
      if (generation === srlIfaceCollectGeneration && requestedAddress === address) {
        const refreshError = srlIfaceEvidenceResponse === null ? srlIfaceError : '';
        srlIfaceError = outcomeError || refreshError;
        srlIfaceMessage = refreshError ? '' : outcomeMessage;
      }
    } catch {
      if (generation === srlIfaceCollectGeneration && requestedAddress === address) srlIfaceError = 'SR Linux interface collection request failed.';
    } finally {
      if (generation === srlIfaceCollectGeneration && requestedAddress === address) srlIfaceBusy = false;
    }
  }

  function eosEvidence() {
    return eosIfaceEvidenceResponse?.evidence || null;
  }

  function eosFacts() {
    return eosEvidence()?.facts || [];
  }

  function eosFamilies() {
    return eosEvidence()?.families || [];
  }

  function eosFactsByKind(kind) {
    return eosFacts().filter(f => f.fact_kind === kind);
  }

  function eosFactSummary(fact) {
    const fields = fact?.payload?.fields || {};
    const parts = [];
    for (const key of ['system_name', 'port_id', 'neighbor_address', 'mac_address', 'vlan_id', 'interface', 'local_interface', 'vrf']) {
      const observed = fields[key]?.value ?? fields[key];
      if (observed !== undefined && observed !== null && observed !== '') parts.push(`${key} ${Array.isArray(observed) ? observed.join(', ') : observed}`);
    }
    return parts.length ? parts.join(' · ') : (fact?.payload?.state || 'structured typed fact');
  }

  function exactNs(value) {
    if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return BigInt(value);
    if (typeof value === 'string' && /^[0-9]+$/.test(value)) return BigInt(value);
    return null;
  }

  function validNs(value) {
    return exactNs(value) !== null;
  }

  function nsDisplayValue(value) {
    const exact = exactNs(value);
    return exact === null ? null : Number(exact);
  }

  function validEosFamilyLifecycle(family, feature, factKind, commandKey, requireIdentity = true) {
    return isPlainObject(family)
      && family.feature === feature
      && family.fact_kind === factKind
      && family.command_key === commandKey
      && (!requireIdentity || (typeof family.capture_id === 'string' && family.capture_id.length > 0))
      && validNs(family.observed_at_ns)
      && exactNs(family.observed_at_ns) > 0n
      && typeof family.facts_emitted === 'number'
      && typeof family.facts_retained === 'number'
      && family.facts_retained <= family.facts_emitted
      && typeof family.retention_basis === 'string'
      && typeof family.output_digest_semantics === 'string';
  }

  function validEosLifecycleFamilies(families) {
    const contract = [
      ['lldp.eos_json', 'lldp.neighbor', 'lldp'],
      ['arpnd.eos_json', 'arpnd.neighbor', 'arpnd'],
      ['mac.eos_table', 'mac.forwarding', 'mac'],
      ['vlan.eos_json', 'vlan.bridge_domain', 'vlan'],
    ];
    return Array.isArray(families)
      && (families.length === 0 || families.length === 4)
      && (families.length === 0 || contract.every(([feature, factKind, commandKey], index) => validEosFamilyLifecycle(families[index], feature, factKind, commandKey)));
  }

  function validEosLatestAttempt(attempt) {
    return isPlainObject(attempt)
      && typeof attempt.attempt_id === 'string' && attempt.attempt_id.length > 0
      && attempt.device_id === canonicalDeviceIdentity()
      && attempt.network_namespace === 'default'
      && ['success', 'partial_success', 'degraded', 'failed'].includes(attempt.outcome)
      && validNs(attempt.started_at_ns)
      && validNs(attempt.finished_at_ns)
      && exactNs(attempt.finished_at_ns) >= exactNs(attempt.started_at_ns)
      && validEosLifecycleFamilies(attempt.families);
  }

  function validEosAcquisitionState(state) {
    return isPlainObject(state)
      && state.device_id === canonicalDeviceIdentity()
      && state.network_namespace === 'default'
      && validNs(state.updated_at_ns)
      && validNs(state.last_attempt_started_at_ns)
      && validNs(state.last_attempt_finished_at_ns)
      && exactNs(state.last_attempt_finished_at_ns) >= exactNs(state.last_attempt_started_at_ns)
      && ['none', 'success', 'partial_success', 'degraded', 'failed'].includes(state.last_attempt_outcome)
      && validEosLifecycleFamilies(state.families);
  }

  function validEosObservation(evidence) {
    if (!isPlainObject(evidence)
      || evidence.device_id !== canonicalDeviceIdentity()
      || evidence.profile !== 'eos-cli-gnmi-l2-shadow-v1'
      || evidence.acquisition_contract !== 'eos_gnmi_cli_l2_read_only_v1'
      || evidence.transport !== 'gnmi_cli_origin_get'
      || evidence.platform !== 'arista.eos'
      || evidence.network_namespace !== 'default'
      || evidence.shadow_only !== true
      || evidence.atomic_snapshot !== false
      || typeof evidence.capture_id !== 'string' || !evidence.capture_id
      || !Array.isArray(evidence.commands) || evidence.commands.length !== 5
      || !Array.isArray(evidence.families) || evidence.families.length !== 4
      || !Array.isArray(evidence.facts)
      || !validNs(evidence.started_at_ns)
      || !validNs(evidence.completed_at_ns)
      || exactNs(evidence.completed_at_ns) < exactNs(evidence.started_at_ns)) return false;
    const commandContract = [
      ['version', 'show version'],
      ['lldp', 'show lldp neighbors detail'],
      ['arpnd', 'show arp vrf all'],
      ['mac', 'show mac-address-table unicast'],
      ['vlan', 'show vlan brief'],
    ];
    if (!commandContract.every(([key, command], index) => {
      const capture = evidence.commands[index];
      return isPlainObject(capture)
        && capture.command_key === key
        && capture.command === command
        && capture.gnmi_path === `cli:/${command}`
        && validNs(capture.started_at_ns)
        && validNs(capture.completed_at_ns)
        && exactNs(capture.completed_at_ns) >= exactNs(capture.started_at_ns);
    })) return false;
    const familyContract = [
      ['lldp.eos_json', 'lldp.neighbor', 'lldp'],
      ['arpnd.eos_json', 'arpnd.neighbor', 'arpnd'],
      ['mac.eos_table', 'mac.forwarding', 'mac'],
      ['vlan.eos_json', 'vlan.bridge_domain', 'vlan'],
    ];
    return familyContract.every(([feature, factKind, commandKey], index) => validEosFamilyLifecycle(evidence.families[index], feature, factKind, commandKey));
  }

  function validEosRetrievalResponse(d) {
    if (!isPlainObject(d)
      || !['available', 'no_usable_retained_evidence', 'evidence_unavailable'].includes(d.state)
      || !isPlainObject(d.support)
      || !isPlainObject(d.current_eligibility)
      || typeof d.current_eligibility.state !== 'string'
      || d.promotion !== 'shadow_only'
      || d.authoritative_projection !== 'none') return false;
    if (d.latest_attempt !== null && !validEosLatestAttempt(d.latest_attempt)) return false;
    if (d.acquisition !== null && !validEosAcquisitionState(d.acquisition)) return false;
    if (d.state === 'evidence_unavailable') return d.evidence === null;
    if (d.state === 'no_usable_retained_evidence') return d.evidence === null;
    return validEosObservation(d.evidence);
  }

  function validEosCollectionResponse(d) {
    return isPlainObject(d)
      && d.state === 'completed'
      && ['success', 'partial_success'].includes(d.outcome)
      && typeof d.observation_id === 'string' && d.observation_id.length > 0
      && typeof d.capture_id === 'string' && d.capture_id.length > 0
      && d.device_id === canonicalDeviceIdentity()
      && Array.isArray(d.families)
      && isPlainObject(d.current_eligibility)
      && d.authoritative_projection === 'none';
  }

  async function loadEosInterfaces(force = false) {
    if (!address || (!force && eosIfaceRequestedFor === address)) return;
    const requestedAddress = address;
    const generation = ++eosIfaceLoadGeneration;
    eosIfaceRequestedFor = requestedAddress;
    eosIfaceLoading = true;
    eosIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/eos-l2');
      if (generation !== eosIfaceLoadGeneration || requestedAddress !== address) return;
      const text = await r.text();
      if (generation !== eosIfaceLoadGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      if (r.status === 401 || r.status === 403) {
        eosIfaceEvidenceResponse = null;
        eosIfaceError = 'EOS L2 evidence is denied for this scope or role.';
      } else if (!r.ok) {
        eosIfaceEvidenceResponse = null;
        eosIfaceError = nativeErrorText(text, 'EOS L2 evidence request failed.');
      } else if (!validEosRetrievalResponse(d)) {
        eosIfaceEvidenceResponse = null;
        eosIfaceError = 'EOS L2 evidence returned a malformed or mismatched success response; no empty evidence state was inferred.';
      } else {
        eosIfaceEvidenceResponse = d;
        if (!d.evidence) eosIfaceError = d.state === 'no_usable_retained_evidence'
          ? 'No usable retained EOS L2 evidence; the latest attempt remains explicit below.'
          : 'No retained EOS L2 evidence yet. Missing evidence is not an empty topology or forwarding population.';
      }
    } catch {
      if (generation === eosIfaceLoadGeneration && requestedAddress === address) eosIfaceError = 'EOS L2 evidence request failed.';
    } finally {
      if (generation === eosIfaceLoadGeneration && requestedAddress === address) eosIfaceLoading = false;
    }
  }

  function eosLatestAttemptFamily(feature) {
    return (eosIfaceEvidenceResponse?.latest_attempt?.families || []).find((family) => family?.feature === feature) || null;
  }

  function eosFamilyObservedLabel(family) {
    const suffix = family?.freshness === 'stale' ? ' (stale)' : '';
    const observedNs = nsDisplayValue(family?.observed_at_ns);
    if (observedNs !== null) return relativeTime(observedNs) + suffix;
    return (family?.observed_at || 'no retained observation') + suffix;
  }

  function eosCollectionAvailable() {
    return !!me
      && ['operator', 'admin'].includes(me.role)
      && eosIfaceEvidenceResponse?.current_eligibility?.state === 'eligible'
      && !eosIfaceBusy;
  }

  async function collectEosInterfaces() {
    if (!address || eosIfaceBusy) return;
    const requestedAddress = address;
    const generation = ++eosIfaceCollectGeneration;
    eosIfaceBusy = true;
    eosIfaceMessage = '';
    eosIfaceError = '';
    try {
      const r = await fetch('/api/devices/' + encodeURIComponent(requestedAddress) + '/native-interfaces/eos-l2/collect', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}'
      });
      const text = await r.text();
      if (generation !== eosIfaceCollectGeneration || requestedAddress !== address) return;
      let d = null;
      try { d = JSON.parse(text); } catch { d = null; }
      let outcomeError = '';
      let outcomeMessage = '';
      if (!r.ok) {
        if (r.status === 401 || r.status === 403) eosIfaceEvidenceResponse = null;
        outcomeError = nativeErrorText(text, 'EOS L2 collection did not complete.');
      } else if (!validEosCollectionResponse(d)) {
        outcomeError = 'EOS L2 collection returned a malformed or mismatched success response; no empty or partial evidence was inferred.';
      } else {
        outcomeMessage = `Capture ${String(d.outcome).replaceAll('_', ' ')}: ${d.facts_retained}/${d.facts_emitted} typed facts retained (experimental EOS shadow only).`;
      }
      eosIfaceRequestedFor = '';
      await loadEosInterfaces(true);
      nativeAssessmentRefresh += 1;
      if (generation === eosIfaceCollectGeneration && requestedAddress === address) {
        const refreshError = eosIfaceEvidenceResponse === null ? eosIfaceError : '';
        eosIfaceError = outcomeError || refreshError;
        eosIfaceMessage = outcomeError || refreshError ? '' : outcomeMessage;
      }
    } catch {
      if (generation === eosIfaceCollectGeneration && requestedAddress === address) eosIfaceError = 'EOS L2 collection request failed.';
    } finally {
      if (generation === eosIfaceCollectGeneration && requestedAddress === address) eosIfaceBusy = false;
    }
  }

  $effect(() => {
    if (activeTab === 'interfaces' && device && eosIfaceApplicable && eosIfaceRequestedFor !== address) {
      loadEosInterfaces();
    }
  });

  $effect(() => {
    if (activeTab === 'interfaces' && device && srlIfaceApplicable && srlIfaceRequestedFor !== address) {
      loadSrlInterfaces();
    }
    if (activeTab === 'interfaces' && device && xrdIfaceApplicable && xrdIfaceRequestedFor !== address) {
      loadXrdInterfaces();
    }
  });

  onDestroy(() => {
    deviceGeneration += 1;
    nativeIfaceGeneration += 1;
    xrdIfaceLoadGeneration += 1;
    xrdIfaceCollectGeneration += 1;
    srlIfaceLoadGeneration += 1;
    srlIfaceCollectGeneration += 1;
    eosIfaceLoadGeneration += 1;
    eosIfaceCollectGeneration += 1;
  });

  onMount(async () => {
    try {
      const r = await fetch('/api/auth/me');
      if (r.ok) me = await r.json();
    } catch { /* server remains the authorization boundary */ }
  });

  // Group enrichment properties by source_name
  function groupedEnrichment() {
    const groups = {};
    for (const p of enrichmentProps) {
      (groups[p.source_name] ||= []).push(p);
    }
    return Object.entries(groups);
  }

  // Build a set of conflicting property keys for badge display
  function conflictKeySet() {
    const keys = new Set();
    for (const c of enrichmentConflicts) {
      keys.add(c.key);
    }
    return keys;
  }

  $effect(() => {
    if (activeTab === 'enrichment' && address && !conflictsLoading && enrichmentConflicts.length === 0) {
      conflictsLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/enrichment/conflicts')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => { enrichmentConflicts = d.conflicts || []; conflictsLoading = false; })
        .catch(() => { conflictsLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'cmdb' && address && !cmdbLoading && !cmdbData) {
      cmdbLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/cmdb')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => { cmdbData = d; cmdbLoading = false; })
        .catch(() => { cmdbLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'flows' && address && !flowsLoading && !flowsData) {
      flowsLoading = true;
      fetch('/api/devices/' + encodeURIComponent(address) + '/flows')
        .then(r => r.ok ? r.json() : r.text().then(t => { throw new Error(t); }))
        .then(d => { flowsData = d; flowsLoading = false; })
        .catch(() => { flowsLoading = false; });
    }
  });

  $effect(() => {
    if (activeTab === 'telemetry' && address && !telemetryLoading && !telemetryData) {
      telemetryLoading = true;
      Promise.all([
        fetch('/api/devices/' + encodeURIComponent(address) + '/sensors').then(r => r.ok ? r.json() : []),
        fetch('/api/devices/' + encodeURIComponent(address) + '/optics').then(r => r.ok ? r.json() : []),
      ]).then(([sensors, optics]) => {
        telemetryData = { sensors, optics };
        telemetryLoading = false;
      }).catch(() => { telemetryLoading = false; });
    }
  });

  function healthClass(h) {
    if (h === 'healthy') return 'healthy';
    if (h === 'critical') return 'critical';
    return 'warn';
  }

  function fmtBytes(n) {
    if (!n) return '—';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  // Canonical selection identity compatible with the backend's exact
  // semantics: origin + mode + interval + instantiated path. Selections
  // differing only in origin or interval must never collapse.
  function pathKey(path) {
    return selectionKey(path);
  }

  function dedupeSelectedPaths(paths) {
    const seen = new Set();
    const result = [];
    for (const path of paths || []) {
      const normalized = {
        path: path.path || '',
        origin: path.origin || '',
        provenance: path.provenance || '',
        mode: path.mode || 'SAMPLE',
        sample_interval_ns: Number(path.sample_interval_ns || 0),
        rationale: path.rationale || '',
        optional: !!path.optional
      };
      const key = pathKey(normalized);
      if (!normalized.path || seen.has(key)) continue;
      seen.add(key);
      result.push(normalized);
    }
    return result;
  }

  function recommendationChecked(path) {
    const key = pathKey(path);
    return recommendationDraft.some(entry => pathKey(entry) === key);
  }

  function toggleRecommendation(path, checked) {
    const key = pathKey(path);
    if (checked) {
      recommendationDraft = dedupeSelectedPaths([
        ...recommendationDraft,
        {
          path: path.path,
          origin: path.origin || '',
          provenance: path.provenance || '',
          mode: path.mode || 'SAMPLE',
          sample_interval_ns: Number(path.sample_interval_ns || 0),
          rationale: path.rationale || '',
          optional: !!path.optional
        }
      ]);
    } else {
      recommendationDraft = recommendationDraft.filter(entry => pathKey(entry) !== key);
    }
    recommendationDirty = true;
    recommendationSaveMessage = '';
  }

  function removeDraftPath(path) {
    const key = pathKey(path);
    recommendationDraft = recommendationDraft.filter(entry => pathKey(entry) !== key);
    recommendationDirty = true;
    recommendationSaveMessage = '';
  }

  function addCustomDraftPath() {
    const trimmed = customPath.trim();
    if (!trimmed) return;
    recommendationDraft = dedupeSelectedPaths([
      ...recommendationDraft,
      {
        path: trimmed,
        // `origin` is the gNMI model origin only — an operator-specified
        // value or empty (device default). How the path was selected is
        // provenance, never the wire origin.
        origin: customOrigin.trim(),
        provenance: 'manual_override',
        mode: customMode,
        sample_interval_ns: Number(customSampleSeconds || '0') * 1_000_000_000,
        rationale: 'Added manually from recommendations panel.',
        optional: false
      }
    ]);
    recommendationDirty = true;
    recommendationSaveMessage = '';
    customPath = '';
    customOrigin = '';
  }

  async function saveRecommendationDraft() {
    if (!address || recommendationSaveBusy) return;
    recommendationSaveBusy = true;
    recommendationSaveMessage = '';
    try {
      const response = await fetch('/api/devices/' + encodeURIComponent(address) + '/selected-paths', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ selected_paths: recommendationDraft })
      });
      const payload = await response.json();
      if (!response.ok || payload.success === false) {
        throw new Error(payload.error || 'Failed to save selected paths');
      }
      recommendationDraft = dedupeSelectedPaths(payload.selected_paths || recommendationDraft);
      recommendationDirty = false;
      recommendationSaveMessage = 'Selected paths saved';
      if (device) {
        device = { ...device, selected_paths: recommendationDraft };
      }
    } catch (error) {
      recommendationSaveMessage = error.message || 'Failed to save selected paths';
    } finally {
      recommendationSaveBusy = false;
    }
  }

  async function triggerReparse() {
    if (!address || reparseBusy) return;
    reparseBusy = true;
    reparseMessage = '';
    try {
      const response = await fetch('/api/devices/' + encodeURIComponent(address) + '/reparse', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ reason: 'Device drawer manual re-parse' })
      });
      const payload = await response.json();
      reparseMessage = payload.message || 'Re-parse requested';
      if (payload.success) {
        configHistory = { snapshots: [], changes: [] };
      }
    } catch {
      reparseMessage = 'Failed to queue re-parse';
    } finally {
      reparseBusy = false;
    }
  }
</script>

<button
  class="drawer-backdrop"
  onclick={onclose}
  aria-label="Close drawer backdrop"
></button>

<aside class="drawer">
  <div class="drawer-header">
    {#if loading}
      <div class="drawer-title-skeleton"></div>
    {:else if device}
      <div class="drawer-title">
        <span class="badge {healthClass(device.health)}" style="margin-right:8px;">{device.health}</span>
        <strong>{device.hostname || displayAddr(device.address)}</strong>
        {#if device.hostname && device.hostname !== device.address}
          <span class="muted" style="font-size:12px; margin-left:6px;">{displayAddr(device.address)}</span>
        {/if}
      </div>
      <div class="drawer-meta">
        {#if device.vendor}<span class="meta-chip">{device.vendor}</span>{/if}
        {#if device.role}<span class="meta-chip">{device.role}</span>{/if}
        {#if device.site}<span class="meta-chip">📍 {device.site}</span>{/if}
        {#if device.collector_id}<span class="meta-chip">⇄ {device.collector_id}</span>{/if}
      </div>
    {:else if error}
      <div class="drawer-title muted">Error loading device</div>
    {/if}
    {#if device}
      <button class="ghost investigate-entry" data-testid="device-evidence-investigation" onclick={() => navigate(`/investigations/device/${encodeURIComponent(device.address)}`)}>
        Evidence investigation
      </button>
    {/if}
    <button class="drawer-close ghost" onclick={onclose} aria-label="Close drawer">✕</button>
  </div>

  {#if error}
    <div class="notice error" style="margin: 12px 16px;">{error}</div>
  {:else if loading}
    <div class="drawer-loading">
      {#each [1, 2, 3] as _}
        <div class="skeleton-line"></div>
      {/each}
    </div>
  {:else if device}
    <div class="drawer-tabs">
      {#each TABS as tab}
        <button class:active={activeTab === tab} onclick={() => (activeTab = tab)}>
          {tab}
        </button>
      {/each}
    </div>

    <div class="drawer-body">
      {#if activeTab === 'interfaces'}
        {#if device.interfaces.length === 0}
          <div class="empty">No interfaces recorded yet.</div>
        {:else}
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>In errors</th>
                <th>Out errors</th>
                <th>In octets</th>
                <th>Out octets</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {#each device.interfaces as iface}
                <tr>
                  <td><code>{iface.name}</code></td>
                  <td class="{iface.in_errors > 0 ? 'text-warn' : ''}">{iface.in_errors}</td>
                  <td class="{iface.out_errors > 0 ? 'text-warn' : ''}">{iface.out_errors}</td>
                  <td>{fmtBytes(iface.in_octets)}</td>
                  <td>{fmtBytes(iface.out_octets)}</td>
                  <td title={absoluteTime(iface.updated_at_ns)}>{relativeTime(iface.updated_at_ns)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}

        <NativeAssessmentPanel {address} refreshToken={nativeAssessmentRefresh} expectedCanonicalDevice={canonicalDeviceIdentity()} />

        {#if isStandaloneFrrDevice()}
          <section class="native-iface-panel" aria-label="Native FRR interface evidence">
            <div class="native-iface-head">
              <div>
                <h4 class="section-head" style="margin:0;">Native state evidence</h4>
                <div class="muted" style="font-size:11px;">Standalone FRR · shadow-only · no authoritative projection</div>
              </div>
              {#if me && ['operator', 'admin'].includes(me.role)}
                <button class="ghost" onclick={collectNativeInterfaces} disabled={nativeIfaceBusy}>
                  {nativeIfaceBusy ? 'Collecting…' : 'Collect snapshot'}
                </button>
              {:else}
                <span class="meta-chip">operator role required</span>
              {/if}
            </div>
            {#if nativeIfaceMessage}
              <div class="native-note success">{nativeIfaceMessage}</div>
            {/if}
            {#if nativeIfaceLoading}
              <div class="loading">Loading native interface evidence…</div>
            {:else if nativeIfaceEvidence}
              {@const cov = nativeCoverage()}
              {@const interpretation = nativeInterpretation()}
              {#if nativeIfaceError}
                <div class="native-note warn">{nativeIfaceError}</div>
              {/if}
              <div class="native-summary">
                <span class="badge {nativeIfaceEvidence.freshness === 'stale' ? 'warn' : 'info'}">{nativeIfaceEvidence.freshness || 'snapshot'}</span>
                <span class="badge {interpretation.degraded || interpretation.partial ? 'warn' : 'info'}">interpretation {interpretation.label}</span>
                <span class="badge info">shadow only</span>
                <span class="muted">{nativeIfaceEvidence.release_raw}{nativeIfaceEvidence.release_build ? ' · declared build ' + nativeIfaceEvidence.release_build : ''}</span>
                <span class="muted">{cov.observed} interfaces observed</span>
                <span class="muted">expected population {cov.expected ?? 'unknown'}</span>
                <span class="muted">{cov.validated} validated entity facts</span>
                <span class="muted" title={nativeIfaceEvidence.captured_at}>{nativeIfaceEvidence.age_seconds != null ? Math.floor(nativeIfaceEvidence.age_seconds / 60) + 'm old' : nativeIfaceEvidence.captured_at}</span>
              </div>
              {#if nativeIfaceAcquisition?.last_attempt_outcome === 'failed' || nativeIfaceAcquisition?.last_attempt_outcome === 'degraded'}
                <div class="native-note warn">Latest acquisition did not produce usable evidence ({nativeIfaceAcquisition.last_failure_class || nativeIfaceAcquisition.last_interpretation_outcome || 'unknown'}); showing the last usable shadow observation, not a refreshed result.</div>
              {/if}
              {#if nativeIfaceEvidence.freshness === 'stale'}
                <div class="native-note warn">Evidence is stale; collect a new authorized snapshot before relying on it.</div>
              {/if}
              <div class="audit-grid" style="margin:8px 0 10px;">
                <span class="muted">Acquisition</span><span><code>{nativeIfaceEvidence.acquisition_contract}</code> over {nativeIfaceEvidence.transport}</span>
                <span class="muted">Profile</span><span>{nativeIfaceEvidence.profile_id}</span>
                <span class="muted">Revisions</span><span><code>{nativeIfaceEvidence.normalizer_revision}</code> / <code>{nativeIfaceEvidence.mapping_revision || '—'}</code></span>
                <span class="muted">Output digest</span><span><code>{nativeIfaceEvidence.interface_output_sha256?.slice(0, 16)}…</code> ({nativeIfaceEvidence.interface_output_bytes} bytes)</span>
                <span class="muted">SSH host key</span><span>{nativeIfaceEvidence.host_key_verified ? 'verified against pinned known-hosts policy' : 'verification state unknown'}</span>
              </div>
              {#if nativeFeatureFamilies().length > 0}
                <div class="audit-grid" style="margin:0 0 10px;">
                  {#each nativeFeatureFamilies() as family}
                    <span class="muted"><code>{family.feature}</code></span><span><strong>{nativeFamilyStatus(family)}</strong> · {family.facts_emitted ?? family.latest_attempt?.facts_emitted ?? 0} emitted / {family.facts_retained ?? family.retained?.facts_retained ?? 0} retained · coverage {family.coverage?.population_coverage || family.retained?.coverage?.population_coverage || 'unknown'}{family.coverage?.positive_empty_population || family.retained?.positive_empty_population ? ' · positive empty population' : ''} · retained <time title={nativeFamilyTime(family)}>{nativeFamilyTime(family)}</time> · latest attempt {family.latest_attempt?.outcome || 'not attempted'} <time title={nativeFamilyAttemptTime(family)}>{nativeFamilyAttemptTime(family)}</time></span>
                  {/each}
                </div>
              {/if}
              {#if nativeIfaceFacts().length === 0}
                <div class="empty">No typed interface facts retained. This is explicit evidence absence, not an empty interface table.</div>
              {:else}
                <table>
                  <thead><tr><th>Interface</th><th>State</th><th>Type</th><th>Addresses</th><th>Evidence</th></tr></thead>
                  <tbody>
                    {#each nativeFactsByKind('interface.state') as fact}
                      {@const fields = fact.payload?.fields || {}}
                      <tr>
                        <td><code>{ifaceDisplayName(fact)}</code><div class="muted" style="font-size:10px;">{fact.subject?.network_namespace || 'default'}</div></td>
                        <td>{observedText(fields.operational_state, fact.payload?.state || 'unknown')}<div class="muted" style="font-size:10px;">admin {observedText(fields.administrative_state, 'unknown')}</div></td>
                        <td>{observedText(fields.interface_type)}<div class="muted" style="font-size:10px;">ifindex {observedText(fields.ifindex)}</div></td>
                        <td style="max-width:150px; overflow-wrap:anywhere;">{ifaceAddressSummary(fields)}</td>
                        <td title={fact.fact_id}><code>{String(fact.fact_id || '').slice(0, 12)}…</code><div class="muted" style="font-size:10px;">{fact.quality?.completeness || 'unknown'} · {fact.lifecycle || 'active'}</div></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
                {#each nativeFactsByKind('interface.state').filter(f => f.quality?.notes?.length).slice(0, 4) as fact}
                  <div class="muted" style="font-size:11px; margin-top:4px;"><code>{ifaceDisplayName(fact)}</code>: {fact.quality.notes.join('; ')}</div>
                {/each}
                {@const l2facts = nativeL2Facts()}
                {#if l2facts.length > 0}
                  <h4 class="section-head" style="margin-top:12px;">L2 neighbor/bridge evidence</h4>
                  <table>
                    <thead><tr><th>Family</th><th>Entity</th><th>Observed evidence</th><th>Evidence</th></tr></thead>
                    <tbody>
                      {#each l2facts.slice(0, 24) as fact}
                        <tr>
                          <td><code>{fact.fact_kind}</code></td>
                          <td><code>{fact.subject?.entity || fact.payload?.state || 'population'}</code></td>
                          <td style="max-width:220px; overflow-wrap:anywhere;">{l2FactSummary(fact)}</td>
                          <td title={fact.fact_id}><code>{String(fact.fact_id || '').slice(0, 12)}…</code><div class="muted" style="font-size:10px;">{fact.quality?.completeness || 'unknown'} · {fact.lifecycle || 'active'}</div></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                  {#if l2facts.length > 24}
                    <div class="native-note warn">L2 fact display is bounded to 24 of {l2facts.length} retained neighbor/bridge facts.</div>
                  {/if}
                {/if}
                {#if nativeIfaceEvidence.fact_retention_truncated}
                  <div class="native-note warn">Fact display is retention-bounded: {nativeIfaceEvidence.facts_retained}/{nativeIfaceEvidence.facts_emitted} retained.</div>
                {/if}
              {/if}
            {:else if nativeIfaceError}
              <div class="native-note warn">{nativeIfaceError}</div>
            {/if}
          </section>
        {/if}

        {#if xrdIfaceApplicable}
          {@const support = xrdIfaceEvidenceResponse?.support || {}}
          {@const capture = xrdCapture()}
          {@const latestAttempt = xrdIfaceEvidenceResponse?.latest_attempt?.capture || null}
          <section class="native-iface-panel" aria-label="XRd OpenConfig interface evidence">
            <div class="native-iface-head">
              <div>
                <h4 class="section-head" style="margin:0;">XRd OpenConfig interface evidence</h4>
                <div class="muted" style="font-size:11px;">model-driven Subscribe ONCE · exact XRd 24.4.2 artifact · shadow-only · no authoritative projection</div>
              </div>
              {#if support.exact_inventory_artifact === false}
                <span class="meta-chip">unsupported exact artifact</span>
              {:else if !me || !['operator', 'admin'].includes(me.role)}
                <span class="meta-chip">operator role required</span>
              {:else if xrdCollectionEligibility() !== 'eligible'}
                <span class="meta-chip">{String(xrdCollectionEligibility()).replaceAll('_', ' ')}</span>
              {:else}
                <button class="ghost" onclick={collectXrdInterfaces} disabled={!xrdCollectionAvailable()}>
                  {xrdIfaceBusy ? 'Collecting…' : 'Collect XRd snapshot'}
                </button>
              {/if}
            </div>
            {#if xrdIfaceMessage}<div class="native-note success">{xrdIfaceMessage}</div>{/if}
            {#if xrdIfaceLoading}
              <div class="loading">Loading XRd interface evidence…</div>
            {:else}
              {#if xrdIfaceError}<div class="native-note warn">{xrdIfaceError}</div>{/if}
              <div class="native-summary">
                <span class="badge info">shadow only</span>
                <span class="badge {support.exact_inventory_artifact ? 'info' : 'warn'}">{support.exact_inventory_artifact ? 'exact inventory artifact' : 'exact artifact unavailable'}</span>
                {#if xrdIfaceEvidenceResponse?.freshness}<span class="badge {xrdIfaceEvidenceResponse.freshness === 'stale' ? 'warn' : 'info'}">{xrdIfaceEvidenceResponse.freshness}</span>{/if}
                {#if capture}<span class="muted">{capture.response_count} responses · {capture.update_count} updates · {capture.capture_bytes} bytes</span>{/if}
              </div>
              <div class="audit-grid" style="margin:8px 0 10px;">
                <span class="muted">Profile</span><span><code>{support.profile || 'xrd-openconfig-interfaces-subscribe-once'}</code></span>
                <span class="muted">Path</span><span><code>{support.subscription_path || '/openconfig-interfaces:interfaces/interface[name=*]'}</code></span>
                <span class="muted">Artifact</span><span><code>{support.inventory_software_build || 'not declared'}</code>{support.exact_artifact_required ? ` · requires ${support.exact_artifact_required}` : ''}</span>
                <span class="muted">Capture</span><span>{capture ? `${capture.outcome} · started ${capture.started_at} · completed ${capture.completed_at}` : 'no usable retained capture'}</span>
                <span class="muted">Latest attempt</span><span>{latestAttempt ? `${latestAttempt.outcome} · ${latestAttempt.completed_at}${latestAttempt.failure_detail ? ' · ' + latestAttempt.failure_detail : ''}` : 'not attempted'}</span>
                <span class="muted">Current eligibility</span><span>{xrdIfaceEvidenceResponse?.current_eligibility?.state || 'unknown'} · retained evidence is historical shadow evidence; freshness does not prove current authority</span>
                <span class="muted">Completeness</span><span>{capture?.completeness ? `transport ${capture.completeness.transport_completion} · sync ${capture.completeness.scoped_synchronization} · normalization ${capture.completeness.normalization_outcome} · population ${capture.completeness.population_completeness} · fields ${capture.completeness.field_coverage}` : 'no usable completeness evidence'}</span>
              </div>
              {#if support.exact_inventory_artifact === false}
                <div class="native-note warn">This XRd target does not carry the exact approved immutable artifact. The acquisition action is withheld rather than inferring release qualification from a platform or version string.</div>
              {/if}
              {#if latestAttempt && latestAttempt.outcome !== 'completed_within_scope'}
                <div class="native-note warn">Latest acquisition is {String(latestAttempt.outcome).replaceAll('_', ' ')}; it is not complete current evidence.</div>
              {/if}
              {#if !capture}
                <div class="empty">No usable XRd typed interface facts retained. Missing evidence remains distinct from a positively established empty interface population.</div>
              {:else if xrdFacts().length === 0}
                {#if capture?.normalization?.payload_state === 'empty'}
                  <div class="empty">Scoped acquisition synchronized and positively established an empty interface population for the approved path.</div>
                {:else}
                  <div class="empty">Capture retained but no usable typed interface facts decoded. Population remains unknown or incomplete; this is not proof of an empty interface population.</div>
                {/if}
              {:else}
                <table>
                  <thead><tr><th>Interface</th><th>State</th><th>Type/index</th><th>MTU/speed/MAC</th><th>Addressing evidence</th><th>Fact</th></tr></thead>
                  <tbody>
                    {#each xrdFacts().slice(0, 64) as fact}
                      {@const p = xrdPayload(fact)}
                      <tr>
                        <td><code>{xrdIfaceName(fact)}</code><div class="muted" style="font-size:10px;">{fact.subject?.network_namespace || 'default'}</div></td>
                        <td>oper {xrdObserved(p.operational_state)}<div class="muted" style="font-size:10px;">admin {xrdObserved(p.administrative_state)}</div></td>
                        <td>{xrdObserved(p.interface_type)}<div class="muted" style="font-size:10px;">ifindex {xrdObserved(p.ifindex)}</div></td>
                        <td>mtu {xrdObserved(p.mtu)}<div class="muted" style="font-size:10px;">{xrdSpeed(p.speed)} · MAC {xrdObserved(p.mac_address)}</div></td>
                        <td style="max-width:150px; overflow-wrap:anywhere;">v4 {xrdObserved(p.ip_addresses, 'unknown')}<div class="muted" style="font-size:10px;">v6 {xrdObserved(p.ipv6_addresses, 'unknown')} · addressing does not establish VRF attachment</div></td>
                        <td title={fact.fact_id}><code>{String(fact.fact_id || '').slice(0, 12)}…</code><div class="muted" style="font-size:10px;">{fact.quality?.completeness || 'unknown'} · shadow</div></td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
                {#if xrdFacts().length > 64}<div class="native-note warn">Presentation limited to 64 of {xrdFacts().length} retained typed facts; this is a display limit, not the interface population size.</div>{/if}
              {/if}
            {/if}
          </section>
        {/if}

        {#if srlIfaceApplicable}
          {@const support = srlIfaceEvidenceResponse?.support || {}}
          {@const eligibility = srlIfaceEvidenceResponse?.current_eligibility || {}}
          {@const evidence = srlEvidence()}
          {@const ifaceFamily = evidence?.interface_family || null}
          {@const niFamily = evidence?.network_instance_family || null}
          {@const latestAttempt = srlIfaceEvidenceResponse?.latest_attempt?.capture || null}
          <section class="native-iface-panel" aria-label="SR Linux native interface and network-instance evidence">
            <div class="native-iface-head">
              <div>
                <h4 class="section-head" style="margin:0;">SR Linux interfaces and network instances</h4>
                <div class="muted" style="font-size:11px;">native srl_nokia model-driven read-only snapshot · structured subinterfaces · configured attachment evidence only · shadow-only</div>
              </div>
              {#if support.exact_inventory_artifact === false}
                <span class="meta-chip">unsupported exact artifact</span>
              {:else if !me || !['operator', 'admin'].includes(me.role)}
                <span class="meta-chip">operator role required</span>
              {:else if eligibility.state !== 'eligible'}
                <span class="meta-chip">{String(eligibility.state || 'not eligible').replaceAll('_', ' ')}</span>
              {:else}
                <button class="ghost" onclick={collectSrlInterfaces} disabled={!srlCollectionAvailable()}>
                  {srlIfaceBusy ? 'Collecting…' : 'Collect SR Linux snapshot'}
                </button>
              {/if}
            </div>
            {#if srlIfaceMessage}<div class="native-note success">{srlIfaceMessage}</div>{/if}
            {#if srlIfaceLoading}
              <div class="loading">Loading SR Linux native evidence…</div>
            {:else}
              {#if srlIfaceError}<div class="native-note warn">{srlIfaceError}</div>{/if}
              <div class="native-summary">
                <span class="badge info">shadow only</span>
                <span class="badge {support.exact_inventory_artifact ? 'info' : 'warn'}">{support.exact_inventory_artifact ? 'exact inventory artifact' : 'exact artifact unavailable'}</span>
                {#if srlIfaceEvidenceResponse?.freshness}<span class="badge {srlIfaceEvidenceResponse.freshness === 'stale' ? 'warn' : 'info'}">{srlIfaceEvidenceResponse.freshness}</span>{/if}
              </div>
              <div class="audit-grid" style="margin:8px 0 10px;">
                <span class="muted">Profile</span><span><code>{support.profile || 'srlinux-native-interface-network-instance-once-v1'}</code></span>
                <span class="muted">Artifact</span><span><code>{support.inventory_software_build || 'not declared'}</code>{support.exact_artifact_required ? ` · requires ${support.exact_artifact_required}` : ''}</span>
                <span class="muted">Interface family</span><span>{ifaceFamily ? `${ifaceFamily.outcome} · sync ${ifaceFamily.completeness?.scoped_synchronization || 'unknown'} · population ${ifaceFamily.completeness?.population_completeness || 'unknown'} · completed ns ${ifaceFamily.completed_at_ns}` : 'no usable retained family evidence'}</span>
                <span class="muted">Network-instance family</span><span>{niFamily ? `${niFamily.outcome} · sync ${niFamily.completeness?.scoped_synchronization || 'unknown'} · population ${niFamily.completeness?.population_completeness || 'unknown'} · completed ns ${niFamily.completed_at_ns}` : 'no usable retained family evidence'}</span>
                <span class="muted">Latest attempt</span><span>{latestAttempt ? `${latestAttempt.outcome} · ${latestAttempt.completed_at}${latestAttempt.failure_detail ? ' · ' + latestAttempt.failure_detail : ''}` : 'not attempted'}</span>
                <span class="muted">Current eligibility</span><span>{eligibility.state || 'unknown'} · {eligibility.reason || 'eligibility unavailable'}</span>
                <span class="muted">Snapshot semantics</span><span>independent family acquisitions; mixed generations are not an atomic device snapshot{#if evidence?.mixed_generation} · currently mixed-generation, freshness bounded by oldest family{/if}</span>
              </div>
              {#if support.exact_inventory_artifact === false}
                <div class="native-note warn">This SR Linux target does not carry the exact approved immutable artifact. The acquisition action is withheld rather than inferring release qualification from a platform or version string.</div>
              {/if}
              {#if latestAttempt && latestAttempt.outcome !== 'completed_within_scope'}
                <div class="native-note warn">Latest acquisition is {String(latestAttempt.outcome).replaceAll('_', ' ')}; it is not complete current evidence.</div>
              {/if}
              {#if !evidence}
                <div class="empty">No usable SR Linux typed evidence retained. Missing evidence is not an empty interface or network-instance population.</div>
              {:else}
                {#if srlInterfaceFacts().length === 0}
                  {#if ifaceFamily?.completeness?.population_completeness === 'positive_empty'}
                    <div class="empty">Scoped interface acquisition synchronized and positively established an empty interface population for the approved native path.</div>
                  {:else}
                    <div class="empty">No usable interface facts retained in the interface family. This is not proof of an empty interface population.</div>
                  {/if}
                {:else}
                  <table>
                    <thead><tr><th>Interface</th><th>State</th><th>Identity/type</th><th>MTU/MAC</th><th>Addressing</th><th>Fact</th></tr></thead>
                    <tbody>
                      {#each srlInterfaceFacts().slice(0, 64) as fact}
                        {@const p = srlPayload(fact)}
                        {@const identity = fact.subject?.interface_identity || {}}
                        <tr>
                          <td><code>{srlIfaceName(fact)}</code><div class="muted" style="font-size:10px;">{identity.kind || 'interface'}{identity.subinterface_index !== undefined ? ` · index ${identity.subinterface_index}` : ''}{identity.parent_entity ? ` · parent ${identity.parent_entity}` : ''}</div></td>
                          <td>oper {xrdObserved(p.operational_state)}<div class="muted" style="font-size:10px;">admin {xrdObserved(p.administrative_state)}</div></td>
                          <td>{xrdObserved(p.interface_type)}<div class="muted" style="font-size:10px;">ifindex {xrdObserved(p.ifindex)}</div></td>
                          <td>mtu {xrdObserved(p.mtu)}<div class="muted" style="font-size:10px;">MAC {xrdObserved(p.mac_address)}</div></td>
                          <td style="max-width:150px; overflow-wrap:anywhere;">v4 {xrdObserved(p.ip_addresses, 'unknown')}<div class="muted" style="font-size:10px;">v6 {xrdObserved(p.ipv6_addresses, 'unknown')}</div></td>
                          <td title={fact.fact_id}><code>{String(fact.fact_id || '').slice(0, 12)}…</code><div class="muted" style="font-size:10px;">shadow · source keyed</div></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                  {#if srlInterfaceFacts().length > 64}<div class="native-note warn">Presentation limited to 64 of {srlInterfaceFacts().length} retained interface facts; this is a display limit, not the population size.</div>{/if}
                {/if}
                <h4 class="section-head" style="margin-top:10px;">Network instances and configured attachment evidence</h4>
                {#if srlNetworkFacts().length === 0}
                  {#if niFamily?.completeness?.population_completeness === 'positive_empty'}
                    <div class="empty">Scoped network-instance acquisition synchronized and positively established an empty network-instance population for the approved native path.</div>
                  {:else}
                    <div class="empty">No usable network-instance facts retained. Missing or failed acquisition is not confirmed absence of network instances.</div>
                  {/if}
                {:else}
                  <table>
                    <thead><tr><th>Network instance / attachment</th><th>Evidence</th><th>Qualification</th></tr></thead>
                    <tbody>
                      {#each srlNetworkFacts().slice(0, 48) as fact}
                        {@const p = srlPayload(fact)}
                        <tr>
                          <td><code>{fact.subject?.vrf || fact.subject?.entity || p.network_instance_name || 'unknown'}</code>{#if fact.fact_kind === 'network_instance.attachment'}<div class="muted" style="font-size:10px;">{p.vendor_native_name || `${p.interface_name}.${p.subinterface_index}`}</div>{/if}</td>
                          <td>{fact.fact_kind === 'network_instance.attachment' ? `configured attachment via ${p.attachment_source}; oper ${p.operational_state?.value || p.operational_state?.state || 'not observed'}` : `type ${p.instance_type?.value || p.instance_type?.state || 'unknown'} · admin ${p.administrative_state?.value || p.administrative_state?.state || 'unknown'} · oper ${p.operational_state?.value || p.operational_state?.state || 'unknown'}`}</td>
                          <td>shadow only · no forwarding, reachability, RD or authoritative topology claim</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                  {#if srlNetworkFacts().length > 48}<div class="native-note warn">Presentation limited to 48 of {srlNetworkFacts().length} retained network-instance facts; this is a display limit, not the population size.</div>{/if}
                {/if}
                <div class="native-note warn">Network-instance attachment is configured source evidence only. It is not operational membership proof, installed forwarding, reachability or authoritative topology.</div>
              {/if}
            {/if}
          </section>
        {/if}

        {#if eosIfaceApplicable}
          {@const evidence = eosEvidence()}
          {@const support = eosIfaceEvidenceResponse?.support || {}}
          {@const eligibility = eosIfaceEvidenceResponse?.current_eligibility || {}}
          <section class="native-iface-panel" aria-label="EOS L2 shadow evidence">
            <div class="native-iface-head">
              <div>
                <h4 class="section-head" style="margin:0;">EOS/cEOS L2 shadow evidence</h4>
                <div class="muted" style="font-size:11px;">fixed read-only gNMI CLI-origin GET · experimental fixture-backed format support · no topology, reachability or forwarding promotion</div>
              </div>
              {#if !me || !['operator', 'admin'].includes(me.role)}
                <span class="meta-chip">operator role required</span>
              {:else if eligibility.state !== 'eligible'}
                <span class="meta-chip">{String(eligibility.state || 'not eligible').replaceAll('_', ' ')}</span>
              {:else}
                <button class="ghost" onclick={collectEosInterfaces} disabled={!eosCollectionAvailable()}>
                  {eosIfaceBusy ? 'Collecting…' : 'Collect EOS L2 snapshot'}
                </button>
              {/if}
            </div>
            {#if eosIfaceMessage}<div class="native-note success">{eosIfaceMessage}</div>{/if}
            {#if eosIfaceLoading}
              <div class="loading">Loading EOS L2 evidence…</div>
            {:else}
              {#if eosIfaceError}<div class="native-note warn">{eosIfaceError}</div>{/if}
              <div class="native-summary">
                <span class="badge info">shadow only</span>
                <span class="badge warn">experimental EOS qualification</span>
                {#if eosIfaceEvidenceResponse?.freshness}<span class="badge {eosIfaceEvidenceResponse.freshness === 'stale' ? 'warn' : 'info'}">{eosIfaceEvidenceResponse.freshness}</span>{/if}
                {#if evidence}<span class="muted">{evidence.release_raw} · {evidence.facts_retained}/{evidence.facts_emitted} facts retained</span>{/if}
              </div>
              <div class="audit-grid" style="margin:8px 0 10px;">
                <span class="muted">Profile</span><span><code>{support.profile || 'eos-cli-gnmi-l2-shadow-v1'}</code></span>
                <span class="muted">Transport</span><span>gNMI GET using fixed EOS <code>cli</code> origin; not a generic command executor</span>
                <span class="muted">Current eligibility</span><span>{eligibility.state || 'unknown'} · {eligibility.reason || 'eligibility unavailable'}</span>
                <span class="muted">Snapshot semantics</span><span>five independent bounded GET operations; not atomic across the device</span>
                <span class="muted">Latest attempt</span><span>{eosIfaceEvidenceResponse?.latest_attempt ? `${eosIfaceEvidenceResponse.latest_attempt.outcome} · ${eosIfaceEvidenceResponse.latest_attempt.failure_class || eosIfaceEvidenceResponse.latest_attempt.interpretation_outcome || 'no failure class'}` : 'not attempted'}</span>
                <span class="muted">Retained population</span><span>{evidence ? `${String(evidence.interpretation_outcome || 'unknown').replaceAll('_', ' ')} · latest batch ${String(evidence.normalization_report?.latest_batch_interpretation_outcome || evidence.interpretation_outcome || 'unknown').replaceAll('_', ' ')}` : 'no usable retained population'}</span>
              </div>
              {#if evidence}
                <div class="audit-grid" style="margin:0 0 10px;">
                  {#each eosFamilies() as family}
                    {@const attemptFamily = eosLatestAttemptFamily(family.feature)}
                    <span class="muted"><code>{family.feature}</code></span>
                    <span><strong>{String(family.normalization_outcome || 'unknown').replaceAll('_', ' ')}</strong> · retained acquisition {family.acquisition_outcome || 'unknown'} · {family.facts_retained}/{family.facts_emitted} facts · positive empty {family.positive_empty_population ? 'yes' : 'no'} · {String(family.retention_basis || 'retention basis unavailable').replaceAll('_', ' ')}{family.facts_omitted_by_retention ? ` · ${family.facts_omitted_by_retention} facts omitted by bounded retention` : ''} · observed {eosFamilyObservedLabel(family)}{#if attemptFamily}<br><span class="muted" style="font-size:10px;">latest attempt: {String(attemptFamily.normalization_outcome || attemptFamily.acquisition_outcome || 'unknown').replaceAll('_', ' ')} · acquisition {attemptFamily.acquisition_outcome || 'unknown'} · {attemptFamily.facts_retained ?? 0}/{attemptFamily.facts_emitted ?? 0} facts</span>{/if}</span>
                  {/each}
                </div>
                {#if eosIfaceEvidenceResponse?.retained_evidence?.mixed_family_capture_generations}
                  <div class="native-note warn">Families were retained from different capture generations because independent family failure preserved prior usable evidence. Use each family's observed time; the batch is not an atomic snapshot.</div>
                {/if}
                {#if eosFacts().length === 0}
                  <div class="empty">No typed EOS L2 facts retained. This is explicit evidence absence, not a proven empty topology or forwarding table.</div>
                {:else}
                  <table>
                    <thead><tr><th>Family</th><th>Entity</th><th>Observed evidence</th><th>Fact</th></tr></thead>
                    <tbody>
                      {#each eosFacts().slice(0, 48) as fact}
                        <tr>
                          <td><code>{fact.fact_kind}</code></td>
                          <td><code>{fact.subject?.entity || fact.payload?.state || 'population'}</code><div class="muted" style="font-size:10px;">{fact.subject?.network_namespace || 'default'}</div></td>
                          <td style="max-width:240px; overflow-wrap:anywhere;">{eosFactSummary(fact)}</td>
                          <td title={fact.fact_id}><code>{String(fact.fact_id || '').slice(0, 12)}…</code><div class="muted" style="font-size:10px;">{fact.quality?.completeness || 'unknown'} · shadow</div></td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                  {#if eosFacts().length > 48}<div class="native-note warn">Presentation limited to 48 of {eosFacts().length} retained typed facts; this is a display limit, not the source population size.</div>{/if}
                {/if}
                <div class="native-note warn">LLDP adjacency, neighbor, MAC and VLAN records remain retained shadow observations. They are not verified physical topology, measured reachability or independent installed forwarding proof.</div>
              {:else if !eosIfaceError}
                <div class="empty">No usable EOS L2 evidence retained.</div>
              {/if}
            {/if}
          </section>
        {/if}

      {:else if activeTab === 'peers'}
        {#if device.bgp_neighbors.length === 0 && device.lldp_neighbors.length === 0}
          <div class="empty">No peers recorded yet.</div>
        {:else}
          {#if device.bgp_neighbors.length > 0}
            <h4 class="section-head">BGP</h4>
            <table>
              <thead><tr><th>Peer</th><th>AS</th><th>State</th></tr></thead>
              <tbody>
                {#each device.bgp_neighbors as n}
                  <tr>
                    <td><code>{n.peer}</code></td>
                    <td>{n.peer_as || '—'}</td>
                    <td>
                      <span class="badge {n.state === 'established' ? 'healthy' : 'critical'}">{n.state || 'unknown'}</span>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
          {#if device.lldp_neighbors.length > 0}
            <h4 class="section-head" style="margin-top:16px;">LLDP</h4>
            <table>
              <thead><tr><th>Local port</th><th>Neighbor</th><th>Port ID</th><th>Evidence</th></tr></thead>
              <tbody>
                {#each device.lldp_neighbors as n}
                  <tr>
                    <td><code>{n.local_if}</code></td>
                    <td>{n.system_name || n.chassis_id || '—'}</td>
                    <td><code>{n.port_id || '—'}</code></td>
                    <td>
                      <span class="badge {(n.lifecycle || 'active') === 'active' ? 'healthy' : 'critical'}">{n.lifecycle || 'active'}</span>
                      {#if n.ordering_state && n.ordering_state !== 'ordered'}
                        <span class="badge warn" title="Lifecycle ordering uncertainty">ordering uncertain</span>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
            <p class="muted" style="font-size:11px; margin-top:6px;">
              Retained lifecycle evidence{#if device.lldp_evidence_omitted_by_limit}, bounded: additional rows omitted by the 500-row device drawer limit{/if}.
              Withdrawn rows are historical evidence, not current adjacency proof.
            </p>
          {/if}
        {/if}

      {:else if activeTab === 'schema'}
        <SchemaCollectionWorkspace {device} onchanged={reloadDevice} />

      {:else if activeTab === 'paths'}
        {#if device.acquisition}
          <div class="section">
            <h4 class="section-head">Acquisition Plan</h4>
            <div class="audit-grid">
              <span class="muted">Intent</span>
              <span><span class="badge {device.acquisition === 'explicit' ? 'healthy' : device.acquisition === 'disabled' ? 'warn' : ''}">{device.acquisition}</span></span>
              <span class="muted">Plan state</span>
              <span><span class="badge {device.acquisition_plan_state === 'submitted' ? 'healthy' : device.acquisition_plan_state === 'rejected' ? 'critical' : 'warn'}">{device.acquisition_plan_state || 'unknown'}</span></span>
              {#if device.acquisition_plan_id}
                <span class="muted">Plan ID</span>
                <span><code style="font-size:11px;">{device.acquisition_plan_id}</code></span>
              {/if}
              {#if device.acquisition_plan_detail}
                <span class="muted">Detail</span>
                <span style="font-size:12px;">{device.acquisition_plan_detail}</span>
              {/if}
            </div>
            <p class="muted" style="font-size:11px; margin-top:6px;">
              {#if device.acquisition === 'automatic'}Capability/profile-derived collection — selected paths are honoured when present.
              {:else if device.acquisition === 'explicit'}Explicit selection is the complete desired set; no automatic defaults are added.
              {:else}Acquisition disabled — no Subscribe request is sent to this device.{/if}
            </p>
          </div>
        {/if}
        {#if device.resolution_audit && device.resolution_audit.length > 0}
          <div class="section">
            <h4 class="section-head">Subscription Resolution Audit</h4>
            <ul style="list-style: none; padding: 0; margin-bottom: 20px;">
              {#each device.resolution_audit as auditLine}
                <li style="font-size:12px; font-family:monospace; margin-bottom:4px; color:var(--fg-muted, #888);">&gt; {auditLine}</li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if device.subscription_statuses.length === 0}
          <div class="empty">No subscription paths.</div>
        {:else}
          <table>
            <thead><tr><th>Path</th><th>Mode</th><th>Status</th><th>Last seen</th></tr></thead>
            <tbody>
              {#each device.subscription_statuses as s}
                <tr>
                  <td><code style="font-size:11px; overflow-wrap:anywhere;">{s.path}</code></td>
                  <td>{s.mode}</td>
                  <td><span class="badge {s.status === 'observed' ? 'healthy' : 'warn'}">{s.status}</span></td>
                  <td title={absoluteTime(s.last_observed_at_ns)}>{relativeTime(s.last_observed_at_ns)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}

      {:else if activeTab === 'recommendations'}
        {#if recommendationsLoading}
          <div class="empty">Building recommendations…</div>
        {:else if !recommendations}
          <div class="empty">No recommendation data yet.</div>
        {:else}
          <div class="section">
            <h4 class="section-head">Recommended Subscriptions</h4>
            <div class="audit-grid">
              <span class="muted">Status</span>
              <span>{recommendations.status}</span>
              <span class="muted">Role</span>
              <span>{recommendations.role || '—'}</span>
              <span class="muted">Environment</span>
              <span>{recommendations.environment || '—'}</span>
              <span class="muted">Vendor</span>
              <span>{recommendations.vendor || '—'}</span>
            </div>

            {#if recommendations.matched_rules?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Matched Rules</h4>
              <div class="chip-row">
                {#each recommendations.matched_rules as rule}
                  <span class="meta-chip">{rule}</span>
                {/each}
              </div>
            {/if}

            {#if recommendations.recommended_profiles?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Profiles</h4>
              <table>
                <thead><tr><th>Profile</th><th>Rule</th><th>Paths</th><th>Confidence</th></tr></thead>
                <tbody>
                  {#each recommendations.recommended_profiles as profile}
                    <tr>
                      <td>{profile.profile_name}</td>
                      <td>{profile.rule_name}</td>
                      <td>{profile.path_count}</td>
                      <td>{Math.round((profile.confidence || 0) * 100)}%</td>
                    </tr>
                    <tr>
                      <td colspan="4" class="muted" style="font-size:12px;">{profile.rationale}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}

            {#if recommendations.recommended_paths?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Paths</h4>
              <table>
                <thead><tr><th>Use</th><th>Path</th><th>Profile</th><th>Mode</th><th>Rationale</th></tr></thead>
                <tbody>
                  {#each recommendations.recommended_paths as path}
                    <tr>
                      <td>
                        <input
                          type="checkbox"
                          checked={recommendationChecked(path)}
                          onchange={(event) => toggleRecommendation(path, event.currentTarget.checked)}
                        />
                      </td>
                      <td><code style="font-size:11px; overflow-wrap:anywhere;">{path.path}</code></td>
                      <td>{path.profile_name}</td>
                      <td>{path.mode}</td>
                      <td class="muted" style="font-size:12px;">{path.rationale}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {:else}
              <div class="empty">No recommended paths available yet.</div>
            {/if}

            <h4 class="section-head" style="margin-top:16px;">Approved Set</h4>
            {#if recommendationDraft.length === 0}
              <div class="empty">No paths selected yet.</div>
            {:else}
              <table>
                <thead><tr><th>Path</th><th>Mode</th><th>Interval</th><th></th></tr></thead>
                <tbody>
                  {#each recommendationDraft as path}
                    <tr>
                      <td><code style="font-size:11px; overflow-wrap:anywhere;">{path.path}</code></td>
                      <td>{path.mode}</td>
                      <td>{path.sample_interval_ns > 0 ? Math.round(path.sample_interval_ns / 1000000000) + 's' : '—'}</td>
                      <td><button class="ghost" onclick={() => removeDraftPath(path)}>Remove</button></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}

            <div class="section" style="margin-top:16px;">
              <h4 class="section-head">Add Custom Path</h4>
              <div class="audit-grid">
                <span class="muted">Path</span>
                <input bind:value={customPath} placeholder="network-instances/network-instance/..." />
                <span class="muted">gNMI origin</span>
                <input bind:value={customOrigin} placeholder="openconfig (or blank for device default)" />
                <span class="muted">Mode</span>
                <select bind:value={customMode}>
                  <option value="SAMPLE">SAMPLE</option>
                  <option value="ON_CHANGE">ON_CHANGE</option>
                </select>
                <span class="muted">Sample seconds</span>
                <input bind:value={customSampleSeconds} type="number" min="0" step="1" />
              </div>
              <button class="ghost" style="margin-top:10px;" onclick={addCustomDraftPath}>Add path</button>
            </div>

            <div class="section" style="display:flex; gap:10px; align-items:center; margin-top:16px;">
              <button onclick={saveRecommendationDraft} disabled={recommendationSaveBusy}>
                {recommendationSaveBusy ? 'Saving…' : 'Apply selected set'}
              </button>
              {#if recommendationSaveMessage}
                <span class="muted">{recommendationSaveMessage}</span>
              {/if}
            </div>

            {#if recommendations.blockers?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Blockers</h4>
              <ul class="plain-list">
                {#each recommendations.blockers as blocker}
                  <li>{blocker}</li>
                {/each}
              </ul>
            {/if}

            {#if recommendations.gaps?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Gaps</h4>
              <ul class="plain-list">
                {#each recommendations.gaps as gap}
                  <li>{gap}</li>
                {/each}
              </ul>
            {/if}

            {#if recommendations.warnings?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Notes</h4>
              <ul class="plain-list">
                {#each recommendations.warnings as warning}
                  <li>{warning}</li>
                {/each}
              </ul>
            {/if}

            {#if recommendations.override_audit?.length > 0}
              <h4 class="section-head" style="margin-top:16px;">Override Audit</h4>
              <ul class="plain-list">
                {#each recommendations.override_audit as line}
                  <li>{line}</li>
                {/each}
              </ul>
            {/if}
          </div>
        {/if}

      {:else if activeTab === 'events'}
        {#if device.recent_state_changes.length === 0}
          <div class="empty">No state changes recorded yet.</div>
        {:else}
          <div class="event-list">
            {#each device.recent_state_changes as ev}
              <div class="event-row">
                <span class="ts" title={absoluteTime(ev.occurred_at_ns)}>{relativeTime(ev.occurred_at_ns)}</span>
                <div class="body">
                  <span class="evt-type">{ev.event_type.replace(/_/g, ' ')}</span>
                  {#if ev.detail}
                    <span class="muted" style="font-size:12px; display:block; margin-top:2px;">{ev.detail}</span>
                  {/if}
                </div>
              </div>
            {/each}
          </div>
        {/if}

      {:else if activeTab === 'detections'}
        {#if device.recent_detections.length === 0}
          <div class="empty">No detections for this device.</div>
        {:else}
          <div class="event-list">
            {#each device.recent_detections as det}
              <button class="det-btn" onclick={() => det.id && navigate('/trace/' + encodeURIComponent(det.id))}>
                <span class="badge {det.severity === 'critical' ? 'critical' : det.severity === 'high' ? 'warn' : 'info'}">{det.severity}</span>
                <span class="det-rule">{det.rule_id || 'detection'}</span>
                <span class="muted det-ts" title={absoluteTime(det.fired_at_ns)}>{relativeTime(det.fired_at_ns)}</span>
                {#if det.remediation_status}
                  <span class="badge {det.remediation_status === 'succeeded' ? 'healthy' : 'warn'}">{det.remediation_status}</span>
                {/if}
              </button>
            {/each}
          </div>
        {/if}

      {:else if activeTab === 'readiness'}
        {#if readinessLoading}
          <div class="drawer-loading">
            {#each [1, 2] as _}<div class="skeleton-line"></div>{/each}
          </div>
        {:else if !readiness}
          <div class="empty">No readiness data yet.</div>
        {:else}
          <div class="audit-grid">
            <span class="muted">Service</span>
            <span>{readiness.service_status}</span>
            <span class="muted">TLS</span>
            <span>{readiness.tls_status}</span>
            <span class="muted">Encodings</span>
            <span>{(readiness.encoding_support || []).join(', ') || '—'}</span>
          </div>
          {#if readiness.blockers?.length}
            <h4 class="section-head" style="margin-top:16px;">Blockers</h4>
            <ul class="plain-list">
              {#each readiness.blockers as blocker}
                <li>{blocker}</li>
              {/each}
            </ul>
          {/if}
          {#if readiness.recommended_actions?.length}
            <h4 class="section-head" style="margin-top:16px;">Recommended Actions</h4>
            <ul class="plain-list">
              {#each readiness.recommended_actions as action}
                <li>{action}</li>
              {/each}
            </ul>
          {/if}
          {#if readiness.known_issues?.length}
            <h4 class="section-head" style="margin-top:16px;">Known Issues</h4>
            <ul class="plain-list">
              {#each readiness.known_issues as issue}
                <li>{issue}</li>
              {/each}
            </ul>
          {/if}
        {/if}

      {:else if activeTab === 'config'}
        <div class="section" style="display:flex; gap:10px; align-items:center; margin-bottom:16px;">
          <button class="ghost" onclick={triggerReparse} disabled={reparseBusy}>
            {reparseBusy ? 'Queueing…' : 'Re-parse now'}
          </button>
          {#if reparseMessage}
            <span class="muted" style="font-size:12px;">{reparseMessage}</span>
          {/if}
        </div>

        {#if configLoading}
          <div class="drawer-loading">
            {#each [1, 2] as _}<div class="skeleton-line"></div>{/each}
          </div>
        {:else}
          <h4 class="section-head">Snapshots</h4>
          {#if configHistory.snapshots.length === 0}
            <div class="empty">No config snapshots recorded yet.</div>
          {:else}
            <table>
              <thead><tr><th>Trigger</th><th>Summary</th><th>Size</th><th>Captured</th></tr></thead>
              <tbody>
                {#each configHistory.snapshots as snapshot}
                  <tr>
                    <td><code style="font-size:12px;">{snapshot.trigger}</code></td>
                    <td>{snapshot.summary}<div class="muted" style="font-size:11px;">{snapshot.confidence || '—'} / {snapshot.parser || '—'}</div></td>
                    <td>{fmtBytes(snapshot.bytes_len)}</td>
                    <td title={absoluteTime(snapshot.captured_at_ns)}>{relativeTime(snapshot.captured_at_ns)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}

          <h4 class="section-head" style="margin-top:16px;">Changes</h4>
          {#if configHistory.changes.length === 0}
            <div class="empty">No config changes recorded yet.</div>
          {:else}
            <table>
              <thead><tr><th>Trigger</th><th>Summary</th><th>Delta</th><th>Changed</th></tr></thead>
              <tbody>
                {#each configHistory.changes as change}
                  <tr>
                    <td><code style="font-size:12px;">{change.trigger}</code></td>
                    <td>{change.summary}<div class="muted" style="font-size:11px;">{change.confidence || '—'} / {change.parser || '—'}</div></td>
                    <td>+{change.added_lines} / -{change.removed_lines}</td>
                    <td title={absoluteTime(change.changed_at_ns)}>{relativeTime(change.changed_at_ns)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
        {/if}

      {:else if activeTab === 'enrichment'}
        {#if enrichmentLoading}
          <div class="drawer-loading">
            {#each [1, 2] as _}<div class="skeleton-line"></div>{/each}
          </div>
        {:else if enrichmentProps.length === 0}
          <div class="empty">No enrichment data for this device. Run an enricher from the Enrichment workspace.</div>
        {:else}
          {@const ckeys = conflictKeySet()}
          {#if ckeys.size > 0}
            <div class="conflict-banner" style="margin:0 12px 12px; padding:8px 12px; border-radius:6px; background:rgba(255,180,50,0.12); border:1px solid rgba(255,180,50,0.3); font-size:12px;">
              <strong style="color:var(--state-degraded-border, #f5a623);">{ckeys.size} conflicting propert{ckeys.size === 1 ? 'y' : 'ies'}</strong>
              — multiple sources disagree. Winner shown with higher confidence.
            </div>
          {/if}
          {#each groupedEnrichment() as [source, props]}
            <h4 class="section-head">{source}</h4>
            <table>
              <thead><tr><th>Property</th><th>Value</th><th>Updated</th></tr></thead>
              <tbody>
                {#each props as p}
                  <tr class={ckeys.has(p.key) ? 'conflict-row' : ''}>
                    <td>
                      <code style="font-size:12px;">{p.key}</code>
                      {#if ckeys.has(p.key)}
                        <span class="conflict-badge" title="Value conflicts with another source">conflict</span>
                      {/if}
                    </td>
                    <td style="max-width:180px; overflow-wrap:anywhere;">
                      {p.value}
                      <div class="muted" style="font-size:11px;">
                        {p.confidence || '—'} / {p.parser || '—'}
                      </div>
                    </td>
                    <td title={absoluteTime(p.updated_at_ns)} style="white-space:nowrap;">{relativeTime(p.updated_at_ns)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/each}
          {#if enrichmentConflicts.length > 0}
            <h4 class="section-head" style="margin-top:20px;">Conflict Details</h4>
            {#each enrichmentConflicts as conflict}
              <div style="margin:0 12px 10px; padding:8px 10px; border-radius:6px; border:1px solid var(--border); background:var(--bg2); font-size:12px;">
                <strong><code>{conflict.key}</code></strong>
                <div style="margin-top:4px; display:grid; gap:3px;">
                  {#each conflict.sources as src}
                    <div style="display:flex; align-items:center; gap:6px;">
                      <span class="conflict-pip {src.is_winner ? 'winner' : 'loser'}"></span>
                      <span style="font-weight:600;">{src.source_name}</span>
                      <code style="font-size:11px; color:var(--fg-muted);">{src.value}</code>
                      <span class="muted" style="margin-left:auto;">{src.confidence}</span>
                    </div>
                  {/each}
                </div>
              </div>
            {/each}
          {/if}
        {/if}

      {:else if activeTab === 'cmdb'}
        {#if cmdbLoading}
          <div class="drawer-loading">
            {#each [1, 2, 3] as _}<div class="skeleton-line"></div>{/each}
          </div>
        {:else if !cmdbData}
          <div class="empty">No CMDB data available.</div>
        {:else}
          {#if cmdbData.services.length > 0}
            <h4 class="section-head">Business Services</h4>
            <table>
              <thead><tr><th>Service</th><th>Relationship</th></tr></thead>
              <tbody>
                {#each cmdbData.services as svc}
                  <tr>
                    <td><strong>{svc.app_name}</strong><div class="muted" style="font-size:11px;">{svc.app_id}</div></td>
                    <td><span class="meta-chip">{svc.rel_type.replace('_', ' ')}</span></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}
            <div class="empty" style="margin-bottom:12px;">No business service bindings.</div>
          {/if}

          {#if cmdbData.ci_relationships.length > 0}
            <h4 class="section-head" style="margin-top:16px;">CI Hierarchy</h4>
            <table>
              <thead><tr><th>Direction</th><th>Peer</th><th>Type</th><th>Source</th></tr></thead>
              <tbody>
                {#each cmdbData.ci_relationships as rel}
                  <tr>
                    <td>
                      <span class="meta-chip" style="font-size:10px;">{rel.direction === 'parent' ? 'parent' : 'child'}</span>
                    </td>
                    <td><code style="font-size:12px;">{rel.peer_hostname}</code></td>
                    <td style="font-size:12px;">{rel.rel_type}</td>
                    <td class="muted" style="font-size:11px;">{rel.source_name}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}
            <div class="empty" style="margin-bottom:12px;">No parent/child CI relationships.</div>
          {/if}

          {#if cmdbData.location}
            <h4 class="section-head" style="margin-top:16px;">Location</h4>
            <div class="audit-grid" style="padding:0 12px;">
              <span class="muted">Name</span>
              <span>{cmdbData.location.location_name}</span>
              {#if cmdbData.location.full_address}
                <span class="muted">Address</span>
                <span>{cmdbData.location.full_address}</span>
              {/if}
              {#if cmdbData.location.parent_name}
                <span class="muted">Parent</span>
                <span>{cmdbData.location.parent_name}</span>
              {/if}
            </div>
          {:else}
            <div class="empty">No CMDB location assigned.</div>
          {/if}
        {/if}

      {:else if activeTab === 'telemetry'}
        {#if telemetryLoading}
          <div class="loading">Loading telemetry…</div>
        {:else if !telemetryData}
          <div class="empty">No telemetry data loaded.</div>
        {:else}
          <section class="telem-section">
            <h4>Sensor Readings</h4>
            {#if !telemetryData.sensors || telemetryData.sensors.length === 0}
              <div class="empty">No sensor readings available.</div>
            {:else}
              <table class="telem-table">
                <thead>
                  <tr><th>Component</th><th>Type</th><th>Temp °C</th><th>Power W</th><th>Fan RPM</th><th>Updated</th></tr>
                </thead>
                <tbody>
                  {#each telemetryData.sensors as s}
                    <tr class={s.temperature_c >= 85 ? 'crit' : s.temperature_c >= 75 ? 'warn' : ''}>
                      <td>{s.component_name || '—'}</td>
                      <td>{s.sensor_type || '—'}</td>
                      <td>{s.temperature_c != null ? s.temperature_c.toFixed(1) : '—'}</td>
                      <td>{s.power_w != null ? s.power_w.toFixed(1) : '—'}</td>
                      <td>{s.fan_rpm != null ? s.fan_rpm : '—'}</td>
                      <td class="muted">{s.updated_at ? relativeTime(s.updated_at) : '—'}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          </section>
          <section class="telem-section">
            <h4>Optical Interfaces</h4>
            {#if !telemetryData.optics || telemetryData.optics.length === 0}
              <div class="empty">No optics telemetry available.</div>
            {:else}
              <table class="telem-table">
                <thead>
                  <tr><th>Interface</th><th>RX dBm</th><th>TX dBm</th><th>Bias mA</th><th>Temp °C</th><th>Updated</th></tr>
                </thead>
                <tbody>
                  {#each telemetryData.optics as o}
                    <tr class={o.rx_power_dbm != null && o.rx_power_dbm < -20 ? 'warn' : ''}>
                      <td>{o.if_name || '—'}</td>
                      <td class={o.rx_power_dbm != null && o.rx_power_dbm < -20 ? 'critical' : ''}>{o.rx_power_dbm != null ? o.rx_power_dbm.toFixed(2) : '—'}</td>
                      <td>{o.tx_power_dbm != null ? o.tx_power_dbm.toFixed(2) : '—'}</td>
                      <td>{o.laser_bias_ma != null ? o.laser_bias_ma.toFixed(2) : '—'}</td>
                      <td>{o.temperature_c != null ? o.temperature_c.toFixed(1) : '—'}</td>
                      <td class="muted">{o.updated_at ? relativeTime(o.updated_at) : '—'}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          </section>
        {/if}

      {:else if activeTab === 'flows'}
        {#if flowsLoading}
          <div class="loading">Loading flows…</div>
        {:else if !flowsData}
          <div class="empty">No flow data yet. Click the tab again to retry.</div>
        {:else if flowsData.total_flows === 0}
          <div class="empty">No active flows in the last {flowsData.window_secs}s. This device may not be exporting NetFlow/sFlow.</div>
        {:else}
          <div class="flow-summary">
            <span>Flows: <strong>{flowsData.total_flows}</strong></span>
            <span>Total bps: <strong>{flowsData.total_bytes_per_sec?.toFixed(0)}</strong></span>
            <span>Total pps: <strong>{flowsData.total_packets_per_sec?.toFixed(0)}</strong></span>
            <span class="muted">(last {flowsData.window_secs}s)</span>
          </div>
          <table>
            <thead>
              <tr><th>Src</th><th>Dst</th><th>Port</th><th>Proto</th><th>bps</th><th>pps</th></tr>
            </thead>
            <tbody>
              {#each flowsData.top_flows as f}
                <tr>
                  <td><code>{f.src_address}</code></td>
                  <td><code>{f.dst_address}</code></td>
                  <td>{f.dst_port}</td>
                  <td>{f.protocol}</td>
                  <td>{f.bytes_per_sec?.toFixed(0)}</td>
                  <td>{f.packets_per_sec?.toFixed(0)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}

      {:else if activeTab === 'audit'}
        <div class="audit-grid">
          <span class="muted">Created</span>
          <span title={absoluteTime(device.created_at_ns)}>{device.created_at_ns ? relativeTime(device.created_at_ns) : '—'}</span>

          <span class="muted">Created by</span>
          <span>{device.created_by || 'unknown'}</span>

          <span class="muted">Last updated</span>
          <span title={absoluteTime(device.updated_at_ns)}>{device.updated_at_ns ? relativeTime(device.updated_at_ns) : '—'}</span>

          <span class="muted">Updated by</span>
          <span>{device.updated_by || 'unknown'}</span>

          <span class="muted">Last action</span>
          <code>{device.last_operator_action || 'unknown'}</code>
        </div>
      {/if}
    </div>
  {/if}
</aside>

<style>
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.4);
    z-index: 100;
    border: 0;
    padding: 0;
    width: 100%;
    cursor: pointer;
  }

  .drawer {
    position: fixed;
    top: 0;
    right: 0;
    width: 520px;
    max-width: 90vw;
    height: 100vh;
    background: var(--bg);
    border-left: 1px solid var(--border);
    z-index: 101;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .investigate-entry {
    margin-left: auto;
    margin-right: 6px;
    white-space: nowrap;
  }

  .drawer-header {
    padding: 16px;
    border-bottom: 1px solid var(--border);
    position: relative;
    padding-right: 44px;
  }

  .drawer-title {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px;
    font-size: 15px;
  }

  .drawer-title-skeleton {
    height: 22px;
    width: 200px;
    background: var(--bg2);
    border-radius: 4px;
    animation: pulse 1.5s infinite;
  }

  .flow-summary { display: flex; gap: 18px; font-size: 0.82rem; margin-bottom: 10px; flex-wrap: wrap; }
  .native-iface-panel { margin: 14px 0 18px; padding: 10px; border: 1px solid var(--border); border-radius: 7px; background: rgba(255,255,255,0.025); }
  .native-iface-head { display:flex; align-items:flex-start; justify-content:space-between; gap:10px; margin-bottom:8px; }
  .native-summary { display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:11px; margin-bottom:8px; }
  .native-note { margin:8px 0; padding:7px 9px; border-radius:5px; font-size:12px; border:1px solid var(--border); overflow-wrap:anywhere; }
  .native-note.warn { background:rgba(255,180,50,0.10); border-color:rgba(255,180,50,0.35); }
  .native-note.success { background:rgba(50,200,100,0.08); border-color:rgba(50,200,100,0.28); }
  .audit-grid {
    display: grid;
    grid-template-columns: 110px 1fr;
    gap: 10px 12px;
    font-size: 13px;
  }

  .drawer-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
  }

  .meta-chip {
    font-size: 11px;
    padding: 2px 7px;
    background: rgba(255,255,255,0.05);
    border: 1px solid var(--border);
    border-radius: 99px;
    color: var(--muted);
  }

  .drawer-close {
    position: absolute;
    top: 14px;
    right: 14px;
    padding: 4px 8px;
    font-size: 14px;
  }

  .drawer-loading {
    padding: 16px;
    display: grid;
    gap: 8px;
  }

  .skeleton-line {
    height: 16px;
    background: var(--bg2);
    border-radius: 4px;
    animation: pulse 1.5s infinite;
  }
  .skeleton-line:nth-child(2) { width: 80%; }
  .skeleton-line:nth-child(3) { width: 60%; }

  @keyframes pulse { 0%, 100% { opacity: 0.6; } 50% { opacity: 0.3; } }

  .drawer-tabs {
    display: flex;
    gap: 2px;
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
    background: var(--bg2);
    overflow-x: auto;
  }

  .drawer-tabs button {
    background: transparent;
    border: none;
    color: var(--muted);
    padding: 5px 10px;
    border-radius: 4px;
    font-size: 12px;
    text-transform: capitalize;
    cursor: pointer;
  }

  .drawer-tabs button.active {
    background: rgba(88,166,255,0.15);
    color: var(--text);
  }

  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 12px 0;
  }

  .drawer-body table { margin: 0 12px; width: calc(100% - 24px); }

  .section-head {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    color: var(--muted);
    letter-spacing: 0.1em;
    padding: 0 12px;
    margin-bottom: 6px;
  }

  .event-list { padding: 0 12px; }

  .event-row {
    display: flex;
    gap: 10px;
    padding: 7px 0;
    border-bottom: 1px solid var(--border);
  }

  .ts { color: var(--muted); font-size: 11px; min-width: 60px; }
  .evt-type { text-transform: capitalize; font-size: 13px; }

  .det-btn {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 7px 0;
    border: none;
    border-bottom: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    cursor: pointer;
    text-align: left;
    font-size: 13px;
    font-family: inherit;
  }
  .det-btn:hover { background: rgba(255,255,255,0.03); }

  .det-rule { flex: 1; }
  .det-ts { font-size: 11px; }
  .text-warn { color: var(--yellow); }
  .empty { padding: 24px 16px; color: var(--muted); text-align: center; }

  .conflict-row { background: rgba(255,180,50,0.06); }
  .conflict-badge {
    display: inline-block;
    font-size: 9px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 1px 5px;
    margin-left: 6px;
    border-radius: 3px;
    background: rgba(255,180,50,0.18);
    color: var(--state-degraded-border, #f5a623);
    border: 1px solid rgba(255,180,50,0.3);
    vertical-align: middle;
  }
  .conflict-pip {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .conflict-pip.winner { background: var(--state-healthy-border, #3fb950); }
  .conflict-pip.loser  { background: var(--state-degraded-border, #f5a623); opacity: 0.6; }

  .telem-section { margin-bottom: 20px; }
  .telem-section h4 { font-size: 12px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.06em; color: var(--muted); margin: 0 0 8px; padding: 0 16px; }
  .telem-table { width: 100%; border-collapse: collapse; font-size: 12px; }
  .telem-table th { text-align: left; padding: 4px 8px; font-size: 11px; font-weight: 600;
    color: var(--muted); border-bottom: 1px solid var(--border); }
  .telem-table td { padding: 5px 8px; border-bottom: 1px solid rgba(255,255,255,0.04); }
  .telem-table tr.warn  { background: rgba(245,166,35,0.08); }
  .telem-table tr.crit  { background: rgba(248,81,73,0.10); }
  .telem-table td.critical { color: var(--state-critical-text, #f85149); font-weight: 600; }
</style>
