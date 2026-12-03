"""BN-026 protocol-extension coverage matrix structural validation."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "bn026" / "igp-protocol-extension-coverage.v1.json"
REQUIRED_NOS = {
    "frr",
    "sr_linux",
    "sr_os",
    "ios_xr",
    "ios_xe",
    "nx_os",
    "eos",
    "junos",
    "routeros",
    "ocnos",
    "sonic",
    "cumulus",
}
REQUIRED_DIMENSIONS = {
    "exact_release_or_build",
    "hardware_or_software_applicability",
    "raw_evidence_availability",
    "normalization_support",
    "semantic_interpretation",
    "analytical_support",
    "operational_qualification",
}


def load_matrix():
    return json.loads(MATRIX.read_text())


def test_matrix_is_machine_readable_per_feature_coverage():
    matrix = load_matrix()
    assert matrix["schema"] == "bonsai.bn026.igp-protocol-extension-coverage.v1"
    assert matrix["owner_backlog"] == "BN-026"
    entries = matrix["entries"]
    assert len(entries) >= 50
    assert len({(e["domain"], e["protocol_version"], e["extension"]) for e in entries}) == len(entries)
    for entry in entries:
        assert entry["acquisition_sources"]
        assert REQUIRED_NOS == set(entry["nos"])
        for nos in entry["nos"].values():
            assert REQUIRED_DIMENSIONS <= set(nos)
            assert nos["operational_qualification"]


def test_matrix_distinguishes_unknown_from_unsupported_and_tracks_required_domains():
    matrix = load_matrix()
    assert "unknown" in matrix["support_states"]
    assert "unsupported" in matrix["support_states"]
    assert matrix["unknown_vs_unsupported"]
    domains = {entry["domain"] for entry in matrix["entries"]}
    assert {
        "ospf",
        "isis",
        "protocol_lifecycle",
        "traffic_engineering",
        "sr_mpls",
        "srv6",
        "fast_reroute",
        "advanced_algorithms",
        "transport_correlation",
        "external_sources",
    } <= domains
    extensions = {(entry["domain"], entry["extension"]) for entry in matrix["entries"]}
    assert ("ospf", "base OSPFv3 LSA model") in extensions
    assert ("isis", "IPv6 reachability and interface addresses") in extensions
    assert ("sr_mpls", "Prefix-SID") in extensions
    assert ("srv6", "locators") in extensions
    assert ("fast_reroute", "TI-LFA") in extensions
    assert ("advanced_algorithms", "Flex-Algo") in extensions


def test_frr_first_source_does_not_imply_extension_support():
    matrix = load_matrix()
    unsupported_or_unknown = 0
    for entry in matrix["entries"]:
        frr = entry["nos"]["frr"]
        if entry["extension"] not in {
            "base router/network/stub/external LSAs and neighbor state",
            "level-1/level-2 adjacency and LSP base identity",
            "IPv4 reachability",
            "IPv6 reachability and interface addresses",
            "single-topology and multi-topology operation",
            "wide metrics",
            "pseudonodes and LSP fragments",
        }:
            assert "normalized initial subset" not in frr["normalization_support"]
            unsupported_or_unknown += 1
    assert unsupported_or_unknown >= 40
