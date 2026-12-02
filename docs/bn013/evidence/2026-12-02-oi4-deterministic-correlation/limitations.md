# OI-4 remaining limitations

- Canonical L0–L3: NOT_EXECUTED for this draft candidate, by directive. Focused semantic/resource and production-path regressions are the review evidence.
- L4/live qualification: NOT_EXECUTED. The mock-gNMI integration is production-path code, not live device qualification.
- Correlation state is volatile. Restart-safe association state and end-to-end exactly-once correlation are not claimed. Duplicate identity bookkeeping is bounded; very delayed replay after that bounded bookkeeping has been evicted can be reconsidered as new evidence, so exactly-once replay is not claimed.
- Production finalization is bounded idle finalization, not proof that all expected sources reported. A watermark closes local association under configured policy only.
- No cross-source clock synchronization is invented. Source timestamps remain `source_reported_unverified`; ordering uncertainty outside exact canonical event-time overlap remains unresolved.
- Syslog/SNMP facts remain unauthenticated candidate evidence. They are never wildcard-promoted and do not currently provide positive exact corroboration.
- The legacy `correlation_buffer` remains as compatibility notification coalescing. It is not authoritative evidence correlation.
- The selected family is narrow: canonical physical interface lifecycle plus qualified typed interface metric intervals. IGP/LSDB/SPF/BMP dependency reconciliation is OI-5 scope.
- DetectionEvent is a compatibility/read surface. Full incident lifecycle, operator workbench and investigation semantics remain BN-013/OI-7.
