# Canonical runner epilogue note

The canonical gate itself completed with exit 0 and the complete raw output
records `rc=0`, `/usr/bin/time` `Exit status: 0`, `ALL REQUESTED GATES PASSED`,
and wall time 2921 s.

The temporary local runner had a bookkeeping defect after that successful gate:
it used `exit "$rc"` inside the braced command-capture block, so the shell
exited before executing its own epilogue that would normally write
`canonical-gate-l0-l3.exitcode` and stop the sampling loop. This did not affect
the gate, which had already exited and whose output was complete. The orphaned
sampler was stopped after completion, and the exitcode file was transcribed as
`0` directly from the raw gate result. This note exists so that the manual
bookkeeping step is explicit rather than silently implied.
