# Whitespace normalization note

An initial publication check of `git diff --check origin/main...HEAD` failed
before the final evidence commit. The output is preserved in
`git-diff-check.initial-failure.log` and `.exitcode`.

Corrections applied before final evidence publication:

- CR characters were removed from four newly appended `docs/build-times/runs.csv`
  line endings. No field, measurement or row content changed.
- Terminal empty lines were removed from two preserved failure logs and the
  OI-6 contract Markdown file. No non-whitespace output, test result, timestamp
  or semantic contract text was removed or altered.
- Trailing spaces were stripped from generated host-memory sampler lines and
  from copies of the initial whitespace-check failure output. No timestamp,
  memory value, sample, file name or diagnostic text was removed or altered.

This is publication whitespace normalization only. It is not a source, test,
fixture or runtime-configuration correction and does not invalidate the frozen
canonical implementation `41da155c7534e8f4f673856e32a2095de349f8c2`. The final
pre-commit staged-whitespace result for `git diff --cached --check origin/main`
is recorded in `git-diff-check.log` and `.exitcode`; the empty log is the correct
pass output.
