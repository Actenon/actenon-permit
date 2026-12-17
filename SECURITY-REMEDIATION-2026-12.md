# Security remediation: Permit findings F2–F6

This remediation addresses F2–F6 from the 2026-12-16 Actenon red-team
assessment. The vulnerable source was verified at
`dafde7584f45bbfece501a23999e11b09ca7275c` (Permit 2.0.0rc1), which remains
the current `main` tip.

## Findings and fixes

- **F2 — credential in provider errors:** broker exceptions are sanitized
  before leaving broker custody; the original secret-bearing exception is not
  retained as the sanitized exception's context.
- **F3 — incomplete redaction:** redaction now traverses mapping keys as well
  as values and handles nested list, tuple, set, and frozenset contents while
  preserving hashability.
- **F4 — replay store ignored:** the configured SQLite replay store uses
  atomic uniqueness claims shared across middleware instances. Unknown store
  names fail closed, memory mode is reported and warned about, and the
  effective store is inspectable.
- **F5 — unauthenticated management routes:** intent and tool-list management
  routes require the admin guard; direct mounts without configured admin
  credentials fail closed. Existing execution-route proof and grant checks
  remain in place.
- **F6 — trailing-slash alias:** protected route matching normalizes trailing
  slashes on both the registered pattern and incoming path.

Focused regressions cover secret-bearing exceptions and nested data,
cross-instance replay, route authentication, and trailing-slash refusal.
Running the cross-instance replay regression against the pinned vulnerable
source reproduced F4: the second middleware instance accepted the same proof
with HTTP 200 instead of refusing it.

## Validation

- Pinned baseline suite: 912 passed, 3 skipped.
- Remediated suite: 929 passed, 3 skipped, with `SKIP_LLM_TESTS=1`.
- Targeted Ruff checks passed.
- The test environment used the exact locked Git revisions for the Permit
  kernel and protocol dependencies.
