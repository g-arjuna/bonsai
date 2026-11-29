# Exact upstream source references inspected

Pinned source family: FRRouting exact upstream tag `frr-10.6.1` (matching the pinned `10.6.1_git` lab artifact family; exact live qualification remains unexecuted).

References inspected during implementation:

- `ospf6d/ospf6d.c` lines around 392: `show ipv6 ospf6 [vrf <NAME|all>] database [<detail|dump|internal>] [json]`; lines around 230-292 construct the three scoped LSDB arrays.
- `ospf6d/ospf6d.h` lines around 80-91: omitted VRF selects `VRF_DEFAULT_NAME`.
- `ospf6d/ospf6_neighbor.c` lines around 134 and 1191: neighbor object key is router-id `%` interface.
- `ospf6d/ospf6_lsa.c` lines around 681-750 and 725-781: numeric LSA header fields plus type-specific detail handler output.
- `ospf6d/ospf6_intra.c`: Router/Network/Link/Intra-Area-Prefix detail JSON fields.
- `ospf6d/ospf6_abr.c` lines around 1607-1688: Inter-Area-Prefix and Inter-Area-Router detail JSON fields.
- `ospf6d/ospf6_asbr.c` lines around 2492-2510: AS-External detail JSON fields.
- `isisd/isis_tlvs.c` lines around 2940-2962, 3607-3625 and 4215-4233: item-level `mtId` display tokens and `mtName`/`mt-name` labels.
- `isisd/isis_tlvs.c` line around 3459: LSP-level numeric `mtid` in MT Router Info.
- `isisd/isis_mt.h` lines around 16-24: numeric topology IDs 0 standard/IPv4 unicast and 2 IPv6 unicast.
