# Tasks — squelch open issues

Priority-ordered track of all open issues. Each has a `/spike` (investigate) and `/land` (implement) phase.

| # | Priority | Issue | Spike | Land |
|---|----------|-------|-------|------|
| **8** | P0 | [README/browser-form-privacy](https://github.com/gerchowl/squelch/issues/8) — URL disclosed on open, README says review | already done | **✅ landed** |
| **6** | P0 | [browser-500-budget](https://github.com/gerchowl/squelch/issues/6) — GitHub 500 on mid-range URL lengths | **✅ landed** | **✅ landed** |
| **7** | P1 | [gh-cli-bugs](https://github.com/gerchowl/squelch/issues/7) — argv overflow, error classification, no labels | **✅ landed** | **✅ landed** |
| **5** | P2 | [host-rule-oscillation](https://github.com/gerchowl/squelch/issues/5) — six constants, five rounds, no convergence | [spike #5](#-spike-5-host-rule) | [land #5](#-land-5-host-rule) |
| **9** | P3 | [panic-hook](https://github.com/gerchowl/squelch/issues/9) — no crash → reporter entry point | [spike #9](#-spike-9-panic-hook) | [land #9](#-land-9-panic-hook) |
| **10** | P3 | [adr-origin](https://github.com/gerchowl/squelch/issues/10) — no decision records, flock lineage undocumented | already done | [land #10](#-land-10-adocs) |

---

## /spike #7 — gh-cli bugs

**Goal:** Confirm the three bugs, verify fix approach.

Steps:
1. Check `gh` version installed — test `--body-file -` on current version
2. Capture `gh` stderr on auth failure, forbidden, not-found — map to error kinds
3. Check if labels can safely be applied (what if label doesn't exist?)
4. Estimate blast radius

---

## /land #7 — gh-cli bugs

**Goal:** Fix argv overflow, add error classification, apply labels.

Steps:
1. Switch `--body` to `--body-file -` (pipe body over stdin)
2. Add `GhFailed { kind, stderr }` error variant with classification logic
3. Apply `--label` from `Form::labels` (handle non-existent label gracefully)
4. Apply `Form::title_prefix` to `gh` command
5. Run integration test

---

## /spike #5 — host rule

**Goal:** Measure the current rule's FP/FN rate across a corpus, validate the hybrid approach feasibility.

Steps:
1. Audit the six constants in `src/redact.rs` — what each matches, what each misses
2. Write a differential corpus test (Java/Kotlin/Python module paths vs real FQDNs)
3. Measure FP/FN rates for the current rule
4. Prototype a `scrub_value(field, value)` signature — check public API breakage
5. Estimate the rewrite effort

---

## /land #5 — host rule

**Goal:** Replace oscillating suffix-matching with context-anchored + field-provenance approach.

Steps:
1. Apply the corpus test first (from the spike) as a regression gate
2. Keep private-suffix rule for `.arpa`, `.corp`, `.intranet`, `.lan`
3. Add context-anchored rule (after `resolve `, `connect to`, `://`, `@`, `host=`, `Host: `)
4. Delete the public-TLD FQDN branch
5. Plumb field provenance into scrub (if feasible without breaking public API)
6. Run full test suite

---

## /spike #9 — panic hook

**Goal:** Confirm the API surface is feasible without new dependencies.

Steps:
1. Draft the `install()` signature — `std::panic::set_hook` + `take_hook` chaining
2. Verify no new dependencies (just `std`)
3. Check thread vs main-thread panic behavior
4. Draft the `Redactor` integration for panic payloads

---

## /land #9 — panic hook

**Goal:** Ship `squelch::panic` module with `install()`.

Steps:
1. Create `src/panic.rs` — `install(f)` that chains hooks, redacts payload, never sends
2. Add `panic` feature flag to `Cargo.toml`
3. Write demo-app subcommand that panics, asserts report composed+scrubbed+not-sent
4. Add doctests, document thread/abort caveats

---

## /land #10 — doc records

**Goal:** Create `docs/adr/` with origin ADR + backfill from issues #1–#5.

Steps:
1. Create `docs/adr/` directory
2. Write ADR-0001: "squelch is flock ADR-0010 extracted" — what inherited, what changed, link to source
3. Backfill ADRs from the issue comments: MSRV 1.86, no git-hook, host-rule prior, browser refusal
4. Leave `docs/testing.md` for the *how*; ADRs cover the *why*
5. Update README to point at ADRs
