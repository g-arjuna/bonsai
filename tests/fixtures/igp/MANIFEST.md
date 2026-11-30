# IGP fixture provenance

The JSON documents in this directory are **synthetic integration controls**.
They are hand-authored from pinned FRRouting JSON output implementations; they are not genuine live device captures and must not be represented as operational network evidence.

Fixture contract: `frr_igp_operational_synthetic_control_v2`.
Intended parser: `frr_igp_operational_normalizer` revision `2026-11-30.operational-ospfv3-te-sr-v7`.

## Pinned upstream source contract

- Upstream repository: `https://github.com/FRRouting/frr.git`
- Exact tag: `frr-10.6.1`
- Tag commit: `71da51baee6fb2a02b24262defc46591c86e8a81`
- Relevant implementations inspected: `ospfd/ospf_vty.c` (OSPF neighbor/database JSON emission), `isisd/isisd.c` (IS-IS area/database command shape), `isisd/isis_adjacency.c` (`isis_adj_print_json`), `isisd/isis_lsp.c` (`lsp_print_json`), `isisd/isis_tlvs.c` (reachability/prefix JSON emission).
- Source blob SHA-256, `ospfd/ospf_vty.c`: `3534293cb347e8dc08da03e27ede6f71cc83ffd5f1709813e71b71fbaf297c6d`
- Source blob SHA-256, `isisd/isis_vty_fabricd.c`: `049cfa3622f1872aea56049e561a6d3a928c90b12fdfcb79a12a5eb750e57d06`
- Source blob SHA-256, `isisd/isisd.c`: `c6de39a25dda0732b2a53f7d3f801a2a4fb5f35b8d923e8f1f7930db86a6cc95`
- Source blob SHA-256, `isisd/isis_adjacency.c`: `7a50d2a2d8887642a5f152ce0d35eb7fac67dc199706b90753ed67b5be6a4fdf`
- Source blob SHA-256, `isisd/isis_lsp.c`: `5f79acbc7a8a4f3b3b2e9774faeebf9c96f78c93c70028269e8bbca456cabf45`
- Source blob SHA-256, `isisd/isis_tlvs.c`: `cfb82faa2830f51f48c2611dafd879e6e229290e2382378a9dc152f1efa6442b`
- License/redistribution: upstream FRRouting is GPL-2.0-or-later. These files do not copy upstream fixture bodies; they are independently authored minimal control documents shaped from inspected field names and container structure.

## Fixture authorship and digests

- `frr_isis_lsdb.synthetic.json`: synthetic hand-authored control; SHA-256 `3b502e545094d8337d5f6954f9de82f2a75acc22ebfbec3288955887ba97fbda`
- `frr_isis_neighbors.synthetic.json`: synthetic hand-authored control; SHA-256 `5e241ffb85e8d8bdeda599b7514a5051cc185326d12fbd42a130ca29cef4bba1`
- `frr_ospf_lsdb.synthetic.json`: synthetic hand-authored control; SHA-256 `054812a54303fb97b531bb7b9f941d05d9908c3f7dc212a348207f183f4289cf`
- `frr_ospf_neighbors.synthetic.json`: synthetic hand-authored control; SHA-256 `8b884df6c60309ae11dd86933c8efeb9641c96923b1237548354b8bd81801dc1`

## Known source-shape divergences and limitations

- The documents are deliberately small controls, not full production LSDB populations.
- Dynamic hostname rendering, pseudonode diversity, multi-VRF output, OSPFv3, opaque LSA semantics and complete TLV interpretation remain outside the controls.
- FRR's pinned IS-IS neighbor JSON writer reuses one circuit object while iterating broadcast adjacencies; multi-adjacency broadcast circuits can therefore collapse or duplicate keys upstream. The controls cover the unambiguous one-adjacency shape and the Rust parser rejects duplicate JSON keys rather than guessing.
- FRR's pinned all-VRF IS-IS database writer repeatedly writes the root `areas` key once per IS-IS instance. The controls do not present that ambiguous rendering as complete multi-instance evidence; IS-IS network-instance identity remains unresolved unless independently established.
- FRR IS-IS all-VRF output does not establish network-instance identity from the area tag; the Rust normalizer therefore treats that tag as IS-IS instance/area-tag evidence rather than VRF evidence.

Live FRR capture was unavailable in the current environment because the containerlab control-plane daemons were not running. Genuine empty or inactive protocol populations therefore could not be collected during this increment.
