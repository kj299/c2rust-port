# LESSONS — append-only log

Every port appends here (via `PROMPTS/90-retrospective.md`). This is how the kit
compounds: each entry names a lesson, the codebase that taught it, and the
`PLAYBOOK.md`/harness section it amended. **Append only — never rewrite history.**

Format per entry:

    ## NNN. <one-line lesson>
    - **Date:** YYYY-MM-DD
    - **Codebase:** <project> (<language/domain>)
    - **What happened:** <the failure or insight, grounded in evidence>
    - **Kit change:** <the concrete PLAYBOOK/harness/template edit made>
    - **Section amended:** <file · section>

**A lesson that amends kit code must be pinned in that code's smoke test** —
the citation `LESSONS #N` goes next to the pinned self-test check / changed
logic, and `make check-kit` enforces the linkage mechanically
(`harnesses/doc-check/check_lessons_pinned.py`): a new entry naming a harness
fails the build until the harness cites it, and a later rewrite that drops the
pin fails until the lesson is re-pinned. That is what keeps this file a set of
controls instead of a set of memories (LESSONS #13).

---

## 001. The kit's own dry-run against lsof's failure inventory

- **Date:** 2026-07-05
- **Codebase:** winlsof (C `lsof` → Rust, Windows) — Phase 3 self-validation
- **What happened:** Walking `PLAYBOOK.md` end-to-end against the
  `RETROSPECTIVE-lsof.md` §6 failure inventory surfaced five failures the
  playbook, as first drafted, would *not* have prevented. Each was fixed in the
  playbook and is recorded below. This is entry #1 because the first thing the
  kit did was find its own gaps.

  1. **The hang wasn't spiked because it wasn't *recognized* as hazardous.**
     The "spike the scary module first" rule can only fire on a hazard someone
     wrote down. The 7-commit `NtQueryObject` hang had no such note.
     → **Kit change:** Phase 0 now requires *classifying the FFI/syscall surface
     by failure mode* (blocks-indefinitely? needs-privilege? version-variant?),
     which is what arms the spike-first rule.
     → *Section amended:* PLAYBOOK · Phase 0 "Do".

  2. **Hangs are invisible to the safety gates.** A deadlock/blocking call is a
     liveness bug, not UB — Miri/ASan/TSan don't flag it, and "compiles + matches
     oracle" hides it. The playbook's gate set had no liveness check.
     → **Kit change:** documented that the differential harness's per-case
     timeout (`diff_run.py` → `<<TIMEOUT>>`) IS the liveness backstop, and a
     timeout is a design smell to be *designed out*, not wrapped.
     → *Section amended:* PLAYBOOK · Phase 4 gate 2.

  3. **The research-grade spike-and-gate ritual — winlsof's biggest win — was
     underweighted.** The draft only spiked *hazardous modules*, not *capabilities
     that might be impossible*. Those need effort/confidence ratings, a written
     decision gate, and a pivot check (winlsof's ETW pivot: couldn't get the real
     FD, but shipped raw/ICMP/AF_UNIX coverage instead).
     → **Kit change:** added the explicit spike-and-gate sub-process.
     → *Section amended:* PLAYBOOK · Phase 4 (research-grade capability).

  4. **The test harness's host fought back and the playbook didn't warn of it.**
     Six commits went to PowerShell-5.1 / Windows-1252 breakage *in the harness*.
     → **Kit change:** Phase 2 now has a "harden the harness for its host" step
     (write kit harnesses in a portable language — Python + POSIX sh, done — and
     pin the tool's default output encoding to the target's default shell).
     → *Section amended:* PLAYBOOK · Phase 2 "Do".

  5. **Environment friction (toolchain / synced build dir) ate time with no code
     cause.** MSVC-vs-GNU linker mismatch; OneDrive locking `target\`.
     → **Kit change:** Phase 3 gained an "environment preflight" exit criterion.
     → *Section amended:* PLAYBOOK · Phase 3.

- **Validation the kit already pays off:** running the new
  `unsafe-audit/audit_unsafe.py` against the shipped winlsof backend reported
  **131 real `unsafe` blocks, 51 undocumented** — empirically confirming the
  retrospective's inferred "144-vs-91" gap (the tool correctly excludes the
  comment/string matches that inflated the raw grep). The hard-fail gate would
  have prevented every one of those 51 from merging undocumented.
- **Still not prevented (the next port's target):** the kit cannot force the
  *design insight* that ended the hang (avoid the blocking call via a type-index
  pre-probe). It can make the hang *visible* early (classification + timeout
  gate) and buy time to find the insight, but inventing the safe design remains
  human/agent work. A future kit lesson may add a "hazardous-API pattern library"
  of known avoid-the-call recipes.

---

## 002. A noisy Phase-0 scanner is worse than none — it gets ignored

- **Date:** 2026-07-05
- **Codebase:** winlsof — dry-run pass 1 (kit run against lsof's *actual* C tree)
- **What happened:** Running `c-flaw-scan/scan_c_flaws.py` against real lsof
  (`lib/ src/`) returned **1044 hits, of which 828 were false "format-string"
  positives.** The check flagged arg 0 of every printf-family call, but the
  format string is not arg 0 for `fprintf`/`sprintf`/`snprintf`/`syslog`/`err`
  (it follows the stream / buffer / size / priority). So every
  `fprintf(stderr, "literal", ...)` — the overwhelmingly common, *safe* case —
  was flagged. A Phase-0 tool that cries wolf 828 times gets muted, and the
  ~215 real candidates (97 TOCTOU, 94 integer-overflow, 24 unbounded-copy) drown
  in the noise. That is the exact opposite of the tool's purpose: to *bootstrap
  the flaw inventory*. This is itself a lsof-class failure — a control so noisy
  it is ignored is a broken control (the retrospective's own "a skipped control
  is a broken control").
- **Kit change:** rewrote the format-string check to locate the *format-position*
  argument per function (a small arg-list parser + per-function format index)
  and flag only when that argument is a **non-literal**. Result on the same lsof
  tree: format-string **828 → 8** (all 8 genuine non-literal formats), total
  **1044 → 224**. Pinned with a self-test that asserts `fprintf(stderr, var, ...)`
  flags but `fprintf(stderr, "literal", ...)` and `snprintf(buf, n, "%d", ...)`
  do not.
- **Section amended:** harnesses/c-flaw-scan/scan_c_flaws.py (`FORMAT_FUNCS`,
  `_call_args`, `_scan_format_strings`); the general principle — *tune every
  Phase-0 scanner for signal-to-noise against the real target before trusting
  it* — belongs to PLAYBOOK · Phase 0.

---

## 003. A "delegated" control that nothing enforces is not a control

- **Date:** 2026-07-05
- **Codebase:** winlsof — dry-run pass 2 (kit run against lsof/winlsof's real code)
- **What happened:** The unsafe-audit harness documents that it covers `unsafe {}`
  blocks + `unsafe impl`, and *delegates* `unsafe fn` `# Safety`-doc coverage to
  "clippy's `missing_safety_doc`." But grepping the shipped winlsof backend found
  **11 `unsafe fn` / `unsafe extern fn` definitions** (ETW callbacks and TDH
  property parsers — real FFI-facing unsafe surface), and **neither the CI
  template nor the skeleton enabled that clippy lint** (it is allow-by-default).
  So the delegation was fiction: no tool, anywhere, checked that any `unsafe fn`
  had a safety contract. A control you point at another tool that you never turn
  on is worse than an acknowledged gap — it reads as covered.
- **Kit change:** wired the clippy half for real. `[workspace.lints]` in the
  skeleton now sets `clippy::missing_safety_doc` + `undocumented_unsafe_blocks`
  (plus `cast_possible_truncation` and `arithmetic_side_effects` — the C-idiom
  footguns), each crate opts in via `[lints] workspace = true`, and the CI
  clippy step passes `-D clippy::missing_safety_doc -D
  clippy::undocumented_unsafe_blocks` as belt-and-suspenders for repos that copy
  the CI without the lints table. Documented the two-layer split (harness =
  toolchain-free block gate; clippy = `unsafe fn` docs + block cross-check) in
  the harness docstring and SECURITY-CHECKLIST. Skeleton still builds offline.
- **Section amended:** skeleton/Cargo.toml (`[workspace.lints]`) + each crate's
  `[lints]`; harnesses/ci/porting-ci.template.yml (clippy step);
  SECURITY-CHECKLIST · per-module; audit_unsafe.py docstring.

---

## 004. Differential fidelity is stdout AND exit code, not stdout alone

- **Date:** 2026-07-05
- **Codebase:** winlsof — dry-run pass 3 (kit run against lsof's real behavior)
- **What happened:** `diff_run.py` *captured* both binaries' exit codes but its
  verdict was computed from normalized stdout only — the codes were reported and
  ignored. So a rewrite with identical output and a wrong exit status passed as
  MATCH. That is a real fidelity hole: lsof exits 1 on "no matching open files"
  and shell scripts branch on it (`lsof -t … || echo none`); winlsof itself had a
  documented exit-code-capture bug (commit `3a56937`). A harness that blesses the
  wrong status defeats the point of a differential.
- **Kit change:** the verdict is now `stdout_match AND exit_match`; an exit-only
  difference DIVERGEs with a note naming both codes; `--ignore-exit` opts out for
  tools without stable statuses. Pinned with a self-test (same stdout + different
  exit → DIVERGE; `--ignore-exit` → MATCH). PLAYBOOK Phase 4 gate 2 updated.
- **Section amended:** harnesses/differential/diff_run.py (`compare`, CLI,
  self-test); PLAYBOOK · Phase 4 gate 2.

## 005. Path-scope CI, or unrelated changes make PRs look "unstable"

- **Date:** 2026-07-05
- **Codebase:** winlsof / lsof — the repo's own CI, found while landing the kit
- **What happened:** The kit's PR merged from GitHub `mergeable_state: "unstable"`.
  Nothing was failing — all checks went green — but the C project's `build.yml`
  (a full autotools `configure`/`make`/`make check`/`distcheck` on ubuntu-24.04 +
  ubuntu-22.04 + macOS) triggered on **every push/PR with no path filter**, so a
  *docs-and-scripts-only* `porting-kit/` change (and every `winlsof/` change,
  which already has its own path-scoped CI) kicked off three heavyweight C builds
  and left the PR "unstable" until they drained. Wasted CI, and a merge state that
  reads as broken when it isn't. `mergeable_state: "unstable"` means *pending or
  failing non-required checks* — not necessarily failure.
- **Kit change:** added `paths-ignore: ['porting-kit/**', 'winlsof/**']` to the
  C workflow's `push` and `pull_request` triggers (mirroring the path-scoping the
  Rust CI already used), and taught the kit's CI template to scope each
  language/subtree's workflow to its own paths. In a gradual port — where C and
  Rust coexist in one repo — an unscoped `on: [push]` runs the heavy build on
  changes it cannot affect; scope it.
- **Section amended:** harnesses/ci/porting-ci.template.yml (`on:` triggers);
  the `porting-kit-audit` skill (CI-hygiene gate). General rule for PLAYBOOK ·
  Phase 3 (skeleton/CI): scope every workflow to the paths it actually builds.

## Meta — three dry-run passes, three distinct classes of gap

Running the kit against lsof's *actual* code three times (LESSONS #2–#4) found
three different failure classes, none of which the paper Phase-3 pass (#1) caught
— because #1 was a walk of the retrospective's narrative, and these only appear
when you *execute the harnesses against the real codebase*:
- **#2 — too noisy to trust:** a scanner with 828 false positives is muted.
- **#3 — claimed but unwired:** an unsafe-fn doc gate delegated to a lint nobody
  enabled.
- **#4 — checks less than it captures:** a differential that reads exit codes but
  judges on stdout alone.
The lesson about the lessons: **a dry-run that doesn't run the tools against the
real target is theater.** All three gaps were in the *harnesses* (the kit's own
code), not the playbook prose — evidence that a kit is only as good as its tools
are exercised. `PROMPTS/90-retrospective.md` already says "run against the real
code"; these passes prove that half is where the findings live, and it is now
the emphasized half.

---

## 006. Gates fail open on "nothing ran" — self-test the degenerate case, not just detection

- **Date:** 2026-07-19
- **Codebase:** the Porting Kit itself (full-repo code review + fix pass; PR #1
  of the lifted `c2rust-port` repo, 26 findings, all fixed)
- **What happened:** All six High findings were safety gates that *passed when
  nothing meaningful ran* — and `make check-kit` was green through every one of
  them. Both binaries timing out produced identical `<<TIMEOUT>>` sentinels and
  a `MATCH` verdict (a faithfully re-ported hang — the kit's founding bug class
  — sailed through the liveness backstop PLAYBOOK explicitly promised would
  fail it). `golden.py` enshrined a hung oracle's `<<TIMEOUT>>` as golden truth
  and dropped the exit-code half of the verdict on exactly the
  oracle-substitution path it exists for. The scanner's skip-`*`-lines
  heuristic silently never scanned `*out = malloc(a * b);`. The CI template's
  fuzz job looped over an empty `cargo fuzz list` and reported green with zero
  targets, and its sanitizer job could never succeed (no `rust-src` for
  `-Zbuild-std`) — an always-red gate that would have been deleted, not fixed.
  The pattern: every self-test proved its tool *detects* the bad case it was
  built for; none proved the tool *refuses to pass* when its inputs degenerate
  (a hang on both sides, an empty target list, a missing component). Detection
  was tested; fail-closed was not.
- **Kit change:** every hole fixed with the degenerate case pinned in the same
  change: rust-side/both-side timeouts are a non-ledgerable `TIMEOUT` verdict;
  capture refuses a timed-out golden; `.rc` sidecars restore exit-code
  fidelity; real comment masking replaces the `*`-prefix skip; the fuzz CI job
  fails on an empty target list; sanitizers install `rust-src`. The general
  rule — **a gate that finds nothing to check must fail, not pass; add the
  degenerate-input case to its self-test in the same change** — is now in the
  playbook, and the retrospective prompt's step 0 requires probing each gate's
  fail-closed behavior, not just its signal-to-noise.
- **Section amended:** PLAYBOOK · cross-cutting controls ("Gates fail closed");
  PROMPTS/90 · step 0; harnesses/differential/diff_run.py,
  harnesses/golden/golden.py, harnesses/c-flaw-scan/scan_c_flaws.py,
  harnesses/ci/porting-ci.template.yml (+ their self-tests).

---

## 007. Documented commands are code — phantom flags and paste-broken examples drift silently

- **Date:** 2026-07-19
- **Codebase:** the Porting Kit itself (same review pass)
- **What happened:** The operative docs promised behavior the tools did not
  have, and nothing could catch it: `diff_run.py`'s own docstring advertised a
  `--update-ledger` flag that was never implemented; the scanner's header
  listed an `unchecked-malloc` (CWE-690) category with no corresponding check;
  `progress.py`'s usage line showed `set MODULE GATE --file F` — an order its
  argparse rejected with exit 2; CLAUDE.md's canonical smoke-test command
  (`make -C porting-kit check-kit`) failed in the kit's own repo; and the gate
  chain said "all six" while listing five. The kit already knew this failure
  class for *skills* (`check_skills.py` hard-fails dangling paths) but had no
  equivalent for the docs' *flag/CLI claims* — the paste-able surface agents
  actually execute.
- **Kit change:** every drifted claim fixed, and the class got a mechanical
  gate: `harnesses/doc-check/check_doc_flags.py` (wired into `make check-kit`)
  attributes each `--flag` in the operative docs to the nearest preceding
  harness name on the line and hard-fails if the flag is absent from that
  script's source — it would have caught `--update-ledger` on day one.
  Corollary lived immediately: the OPERATING-GUIDE backlog stopped naming
  precise flags for unimplemented features (the phantom pattern at birth).
- **Section amended:** harnesses/doc-check/check_doc_flags.py (new); Makefile ·
  check-kit; README · harness table; OPERATING-GUIDE · backlog #3/#9;
  progress.py CLI + docstring; scan_c_flaws.py docstring; diff_run.py usage;
  CLAUDE.md · gates + smoke-test command (and every SKILL.md integrity footer).

---

## 008. An acceptance list that matches by name becomes a permanent mute button

- **Date:** 2026-07-19
- **Codebase:** the Porting Kit itself (same review pass)
- **What happened:** The divergence ledger suppressed by *case name alone*:
  once `json-format` was ledgered for an intentional fix-of-C-defect, any
  future, unrelated regression in that case — wrong values, new crash output —
  reported `DIVERGE(ledgered)` and exited 0, forever. The most-exercised cases
  are the most likely to be ledgered, so the differential gate was weakest
  exactly where behavior changes most. This generalizes: any allow-list entry
  that names a *thing* rather than an *instance* (a case, a file, a finding
  id) rots from "we accepted this divergence" into "we no longer look at this
  case."
- **Kit change:** ledger entries can pin the accepted divergence's fingerprint
  — `- [x] <case> [sha256:<12-hex>]: <why>` — hashed over the normalized diff
  text. A pinned case re-fails with an explicit "the divergence changed;
  re-triage" when the diff no longer matches; unpinned (legacy) entries still
  suppress but the tool prints the exact pin to add. Pin-accept and
  stale-pin-refail are self-tested.
- **Section amended:** harnesses/differential/diff_run.py (`load_ledger`,
  `compare`, output hint, self-test); skeleton/DIVERGENCES.md · format.

---

## 009. A template must pass the gates it ships — or every copy starts red

- **Date:** 2026-07-20
- **Codebase:** the Porting Kit itself (installing real CI for the kit repo; PR #3)
- **What happened:** Wiring meaningful CI meant running the kit's own gates, and
  the shipped **skeleton did not pass them**. It was not `cargo fmt`-clean, and its
  example parser/CLI used `i + 1` on loop indices — which trips the workspace's own
  `clippy::arithmetic_side_effects` lint under `-D warnings`. Both `cargo fmt
  --check` and `cargo clippy --all-targets -- -D warnings` are in the kit's CI
  template, so a fresh copy of the skeleton started **red** under the kit's own CI:
  a starting-point that fails the gates it configures. Nothing caught it because
  `make check-kit` is toolchain-free and never built or linted the skeleton — the
  one artifact every port begins by copying was the one artifact no gate checked.
  Same family as #6/#7: the kit's own artifacts must satisfy the kit's own rules.
- **Kit change:** (a) fixed the skeleton to a clean exemplar — fmt-clean, and
  `i.saturating_add(1)` (the checked/saturating idiom the playbook prescribes, so
  the skeleton now *models* its own lint instead of violating it); (b) added
  `harnesses/skeleton-check/check_skeleton.sh` to `make check-kit` — it runs the
  real fmt/clippy/build/test when a Rust toolchain is present and SKIPs cleanly
  otherwise, so a skeleton regression is caught locally even where CI can't run,
  without breaking check-kit's python3+bash-only minimum; (c) Phase 3 exit criteria
  now require the workspace/skeleton to pass the gates it configures.
- **Section amended:** skeleton/crates/{core,cli}; harnesses/skeleton-check/
  check_skeleton.sh (new) + Makefile · check-kit; README · harness table;
  PLAYBOOK · Phase 3 exit criteria.

---

## 010. CI runs in the target's GitHub, not yours — and "it didn't start" isn't "it failed"

- **Date:** 2026-07-20
- **Codebase:** the Porting Kit itself (same CI-install pass)
- **What happened:** The first kit-repo CI workflow concluded `startup_failure`
  with **zero jobs** — twice, then again after simplification. Diagnosis: it used
  third-party actions (`dtolnay/rust-toolchain`, `actions/setup-python`), and a
  repo whose Actions policy allows only first-party `actions/*` **fails the whole
  run at compile time**, before any step. Two traps, both new: (1) a workflow that
  leans on third-party actions is **not portable** to a policy-restricted repo — the
  action is a dependency the target environment can block; (2) `startup_failure`
  *reads* like a red test result but is infra/policy — merging on it would be wrong
  in both directions (don't merge red code; don't treat unrunnable-CI as failing
  code). Even a `checkout`-only workflow startup-failed here, so this repo's Actions
  are blocked outright. The kit's own `porting-ci.template.yml` uses third-party
  actions and would hit this in such a repo. Meta-mirror of #2–#4: a CI config only
  proves itself when run in the **actual target repo's** GitHub — a green run in a
  different environment teaches nothing about a restricted one.
- **Kit change:** the kit-repo CI (`.github/workflows/check-kit.yml`) uses only
  `actions/checkout` + the runner's preinstalled make/python3/rustup via `run:`
  steps, so no third-party `uses:` can fail startup; documented the failure mode and
  this `checkout`-only fallback in the CI template header and OPERATING-GUIDE §5 #5.
  (When CI genuinely can't run in a repo, the toolchain-optional `make check-kit` +
  skeleton gate from #9 is the standing local gate.)
- **Section amended:** .github/workflows/check-kit.yml (new); harnesses/ci/
  porting-ci.template.yml (portability caveat); OPERATING-GUIDE · §5 #5.

---

## 011. A process-driving harness must be hermetic — control stdin, don't inherit it

- **Date:** 2026-07-20
- **Codebase:** the Porting Kit itself (found while validating the perf gate, #P0)
- **What happened:** `run_one` — the shared runner behind the differential, golden,
  diff-fuzz, perf, and cando harnesses — passed no stdin for a case without a
  `stdin` key, so the child **inherited the parent's stdin**. A stdin-reading binary
  (the skeleton `port` reads stdin unconditionally) then blocked forever on an
  interactive/TTY parent: a differential/perf run that hangs or passes depending on
  *who launched it*. Latent since the differential shipped; it only surfaced when
  the new perf gate ran a real stdin-reading binary from an interactive shell. This
  is the hostile-host rule (#1) extended from encoding/quoting to the process-launch
  surface — inherited fds/stdin/env are ambient state a test harness must not depend
  on.
- **Kit change:** `run_one` now feeds `subprocess.DEVNULL` when a case provides no
  stdin (deterministic EOF, hermetic), pinned in the diff_run self-test; all five
  consumers stay green. Generalized in the playbook: a harness that spawns processes
  controls stdin/env/cwd explicitly and inherits nothing.
- **Section amended:** harnesses/differential/diff_run.py (`run_one` + self-test);
  PLAYBOOK · Phase 2 "harden the harness for its host".

---

## 012. Two streams on one trunk build the same thing twice — reconciliation is a real cost line

- **Date:** 2026-07-22
- **Codebase:** the Porting Kit itself (project retrospective, snapshot → v1.0)
- **What happened:** Two agent sessions worked the same backlog concurrently from
  different base commits. Both independently implemented the P0 library
  differential and the P0 performance gate; PR #3 merged first, so the parallel
  stack (#5–#8) collided and had to be **replayed** onto the moved `main` by a
  dedicated reconcile PR (#9) that adjudicated winners (kept `cando` + `perf`,
  dropped the duplicate `perf-gate/`, landed `lib_diff` as a complement) and
  closed four PRs unmerged. Aftercost: the replay re-committed everything, so
  `git cherry`/patch-id later reported the superseded branches as "unmerged" —
  merged-or-not became manual forensics before the branches could be safely
  deleted. Honest upside: the two library differentials differed by *approach*
  (driver-subprocess vs ctypes) and were kept as deliberate complements — the
  kit's own "two candidate translations, let the suite pick" advice, arrived at
  by accident.
- **Kit change:** none mechanical (this is process, not tooling): parallel
  streams on one trunk need either serialization or an explicit file-ownership
  partition agreed up front; a reconcile that replays commits must record its
  keep/drop decisions in the PR/commit message (PR #9 did — that record is what
  later made branch cleanup safe); and duplication, when it happens, should be
  triaged for *diversity value* before one copy is discarded. Recorded in the
  project retrospective's plan as standing discipline.
- **Section amended:** RETROSPECTIVE-kit-v1.md · §3/§5 (the durable statement);
  no harness/playbook change.

---

## 013. A recorded lesson is not a control — new code recurred two logged lessons

- **Date:** 2026-07-22
- **Codebase:** the Porting Kit itself (project retrospective, step 0 against
  `examples/adler32`)
- **What happened:** The v1.0 exit test — written *after* LESSONS #6 and #8 were
  logged — shipped with both lessons violated: it **failed open** (`set -uo`
  without `-e`, and a `cargo test … | grep … || true` that swallowed test
  failures, so any gate failure still printed the success banner and exited 0),
  and its generated ledger used **name-only, unpinned** entries (`lib_diff`
  printed the pin-me warning on every run, unheeded). Neither recurrence was
  caught by reading; both surfaced only when this retrospective *executed* the
  example and probed its degenerate case (ledger emptied → must abort). Writing
  a lesson down does not apply it to the next artifact; only gates and
  checklists do.
- **Kit change:** the exit test now fails closed (`set -euo pipefail`,
  capture-then-check on `cargo test`; probed: unledgered divergence → exit 1, no
  banner), its ledger entries are fingerprint-pinned, and it runs as a third job
  in `.github/workflows/check-kit.yml` so it cannot rot unexecuted.
  `PROMPTS/90-retrospective.md` (and the retrospective skill) now instruct:
  review every NEW or changed kit artifact against the LESSONS list before
  merge — each entry is a checklist item, not history. And the lesson↔smoke-test
  linkage itself is now mechanical: `check_lessons_pinned.py` (in `make
  check-kit`) hard-fails any lesson whose `Section amended` names a harness
  that no longer cites `LESSONS #N` — its first real run found six aged links
  (lessons numbered at retro time, after their code landed), all re-pinned.
- **Section amended:** examples/adler32/run.sh (fail-closed + pinned ledger);
  .github/workflows/check-kit.yml (exit-test job);
  harnesses/doc-check/check_lessons_pinned.py (new) + Makefile · check-kit;
  LESSONS.md · format header; PROMPTS/90 · step 3;
  skills/porting-kit-retrospective.

---

## 014. An allow-list must ASSERT the accepted state, not merely SUPPRESS it

- **Date:** 2026-07-24
- **Codebase:** the Porting Kit itself (comprehensive multi-lens audit → v1.x)
- **What happened:** A six-lens adversarial audit found the deepest hole in the
  whole kit, in the v1.0 exit test itself: **a ledgered divergence is pure
  suppression — it never asserts the divergence still occurs.** A ledger entry
  says "this case intentionally differs from C because we fixed a C bug," yet
  `compare_one` evaluated `MATCH` *before* `name in known`, so if a ledgered case
  *stopped* diverging it was silently downgraded to `MATCH` and passed. Reverting
  the adler32 overflow fix with `wrapping_add` (C-identical output — what a dev
  "matching C" writes) made the flagship exit test go **green, full success
  banner, exit 0**, in BOTH library differentials. The port's entire reason to
  exist could be deleted and every gate stayed green. This is distinct from #8
  (which pins a *changed* divergence): #8 caught a divergence that *mutated*; this
  is a divergence that *vanished*. The fingerprint pin never fires on a vanish,
  because there is no divergence left to fingerprint. Generalizes: any allow-list
  entry (a ledgered divergence, a suppressed lint, an ignored advisory, an
  expected-failure test) that only *suppresses* rots into a blind spot — it must
  also *assert* that the condition it accepts is still present, or accepting a
  thing becomes not-looking-at it.
- **Kit change:** a ledgered case that now MATCHes is a new **`LEDGER-STALE`**
  verdict — a hard failure (never passes, never ledgerable), in the shared
  `compare_one` (diff_run + cando + diff-fuzz) and independently in `lib_diff`'s
  `compare_call` (it has its own comparison path — the fix had to be applied
  twice, which is itself why the audit checked *both* differentials). Pinned in
  three self-tests and proven end-to-end: reverting the adler32 fix now fails the
  exit test. **Same audit, recurrences of #6 (fail-closed) fixed and cited in
  place, not minted as new lessons:** an empty/mis-keyed matrix made every
  differential exit 0 over a wrong binary (now refused); invalid-UTF-8 stdout
  collapsed to `MATCH` via `decode(replace)` → U+FFFD (now `backslashreplace`,
  bytes stay distinct); the fuzzer latin-1-decoded then utf-8-re-encoded its bytes,
  never feeding the high bytes it targets (now `stdin_bytes`, verbatim); a
  `SAFETY:` substring inside a string literal passed the unsafe gate (now checked
  in a real comment span); and `scan_c_flaws` had no `memcpy`/`memmove` check and
  missed pre-computed overflow (`t=n*w; malloc(t)`) and a UAF across a nested
  block — a Phase-0 scanner reporting "0 flaws" on vulnerable C (all added). And
  the pass tripped one more, in the gate that enforces *this very field*: the
  lessons-pinned check (LESSONS #13) silently skipped any `Section amended` path a
  markdown line-wrap split after a `/` (`harnesses/cando/`⏎`cando_diff.py`) —
  matching neither half — so `audit_unsafe.py` here went unchecked until it too
  was flagged. The extractor now rejoins wrapped paths (pinned self-test); the gate
  meant to make pinning fail-closed had itself been failing open.
- **Section amended:** harnesses/differential/diff_run.py (`compare_one`
  LEDGER-STALE + `run_one` byte fidelity + `load_matrix` empty-guard);
  harnesses/library-differential/lib_diff.py (`compare_call`);
  harnesses/cando/cando_diff.py; harnesses/diff-fuzz/diff_fuzz.py;
  harnesses/unsafe-audit/audit_unsafe.py;
  harnesses/c-flaw-scan/scan_c_flaws.py;
  harnesses/doc-check/check_lessons_pinned.py (rejoin wrapped paths + self-test);
  and RETROSPECTIVE-kit-audit.md (the finding inventory + the v1.x backlog of
  what was NOT fixed).

---

## 015. An inherited environment constraint is a dated observation, not a fact

- **Date:** 2026-07-25
- **Codebase:** the Porting Kit itself (v1.x backlog burn-down)
- **What happened:** The comprehensive audit (LESSONS #14) shipped a **false claim
  about the present**, and it was one this session inherited rather than checked.
  Earlier sessions established that GitHub Actions was policy-blocked in this repo
  (every run a `startup_failure`, zero jobs — LESSONS #10), and that fact was
  reasonably carried forward: `RETROSPECTIVE-kit-v1.md` §5 and then
  `RETROSPECTIVE-kit-audit.md` §5/§6 both asserted the workflows "have never
  executed." Within the hour of the audit merging, the very PR carrying it went
  **green on all three CI jobs** — Actions had been enabled at some point and
  nobody re-checked. The audit's own headline discipline is "execution beats
  reading," and it had just published an unexecuted claim about execution. The
  generalization is the uncomfortable half: a *negative* environment finding ("X
  doesn't work here," "the API is unavailable," "that tool isn't installed") is
  the kind of fact most likely to be inherited across sessions and least likely to
  be re-tested, because re-testing looks redundant and the claim is usually still
  true. It ages silently, and unlike a wrong lint or a bad pin, **no gate watches
  prose**. It also biases the backlog: an item filed as "blocked by the
  environment" stops being attempted, so the constraint outlives itself.
- **Kit change:** no new harness — this is a *documentation-integrity* lesson and
  the honest move is a convention, not machinery I'd be pretending enforces it.
  (1) Environment claims in kit docs are now written **dated and scoped** ("as of
  YYYY-MM-DD, in this repo") rather than as standing facts. (2) Superseded claims
  are corrected by an in-place **dated correction note**, never a silent rewrite —
  `RETROSPECTIVE-kit-v1.md` gains a status note and `RETROSPECTIVE-kit-audit.md`
  §5 keeps its wrong sentence visible above the correction, so the failure mode
  stays legible instead of being erased. (3) `PROMPTS/90-retrospective.md` step 0
  now says: before repeating any inherited "this doesn't work here" claim,
  **re-run the thing** — the cost is one command and the failure mode is publishing
  a falsehood in the document that exists to be trusted.
- **Section amended:** RETROSPECTIVE-kit-v1.md · status note;
  RETROSPECTIVE-kit-audit.md · §5 correction + §6 burn-down;
  PROMPTS/90-retrospective.md · step 0.

---

## 016. A multi-defect fixture pins only the union — mutate the gates to prove them

- **Date:** 2026-07-25
- **Codebase:** the Porting Kit itself (gate-mutation verification, the standing
  `RETROSPECTIVE-kit-v1.md` §5 item 2)
- **What happened:** Every fail-open this kit has ever shipped — the both-hang
  MATCH, LEDGER-STALE, the wrapped-path skip, the fenced-block harvest — was a
  gate that *passed while checking nothing*, and every one was found by a human
  probing by hand. The gate-mutation harness makes that probe mechanical:
  neutralize each gate's crown verdict in a scratch copy (`is_match = True`,
  `return []`, `if False:`) and require its own self-test to go red. **Its first
  sweep found a survivor.** `check_skills.py`'s missing-path detection could be
  deleted outright with the suite staying green, because its "bad skill" fixture
  bundled TWO defects — a name mismatch and a missing path — into one
  `exit == 1` assertion: the name mismatch alone drove the exit code, so the
  path check was pinned by nothing. The general form: **a fixture that carries N
  defects pins only their union — any N−1 of the checks can silently die.** The
  sweep also showed diff-fuzz's self-test *crashing* (unguarded `findings[0]`)
  instead of failing when findings vanish; crash-red is indistinguishable from
  harness-broken-red, so the mutation harness treats a Traceback as a hard
  error, not a catch.
- **Kit change:** `harnesses/gate-mutation/mutate_gates.py` — a 14-gate mutation
  table wired into `make check-kit` (self-test + full sweep). Fail-closed at
  every joint: a stale or ambiguous table entry, a syntax-breaking mutation, a
  Traceback under mutation, or a red baseline are all hard errors, so the sweep
  can neither rot silently nor claim fake coverage. The survivor was fixed by
  splitting the bundled fixture (one fixture per defect, each pinned
  independently) and the diff-fuzz self-test now fails cleanly on zero findings.
  14/14 mutations caught; the gate set is self-verifying.
- **Section amended:** harnesses/gate-mutation/mutate_gates.py (new);
  skills/check_skills.py (one fixture per defect);
  harnesses/diff-fuzz/diff_fuzz.py (guarded `findings[0]`);
  Makefile · check-kit; README · harness table;
  RETROSPECTIVE-kit-audit.md · §6 burn-down.

---

## 017. The C is a SPEC, and only the oracle knows what it says

- **Date:** 2026-07-25
- **Codebase:** cJSON v1.7.18 (C JSON parser → Rust) — the kit's first FOREIGN port
- **What happened:** Every non-trivial behavior I got *wrong* on the first try, I
  got wrong by **reasoning about what the C must do** instead of **running it**.
  Four instances, all caught by executing the oracle, none findable by reading:
  1. **`print(DBL_MAX)` is lossy.** I wrote the unit test asserting the reasoned
     answer (15 digits can't round-trip DBL_MAX → the 17-digit fallback fires).
     The oracle refuted it: the `%1.15g` form `1.79769313486232e+308` reparses as
     **inf**, and cJSON's `compare_double(inf, d)` = `|inf−inf| ≤ inf·ε` =
     `nan ≤ inf` = **true**, so the C *accepts* the failed round-trip and keeps
     the lossy form — and `print → reparse → print` yields `null`.
  2. **`cJSON_Compare` says a value ≠ its own duplicate** for an inf/nan number
     (same `compare_double` quirk) and for any object with **duplicate keys** (the
     O(n²) first-match lookup can't resolve the second key). Surfaced by the
     `dup-eq` matrix's C-baseline validation, which *refused my vectors* because
     they asserted `"true"`.
  3. **`cJSON_Minify` doesn't track escape parity** — a `\` before a `"` escapes
     that quote even when the backslash is itself escaped, so `"\\" "` keeps its
     space. My "correct" escape-tracking implementation dropped it. Found by
     differential fuzzing, not by reading `minify_string`.
  4. **`parse_hex4` returns 0 on INVALID hex**, so `"\uZZZZ"` parses as a NUL
     byte rather than failing; and the printer then truncates at that NUL.
  The through-line: a mature C library's observable behavior is a **thicket of
  accreted quirks**, several of which look like bugs and some of which *are* — and
  a port that "cleans them up" silently is not safer, it is *differently wrong*.
  Faithfulness is a decision to make per-quirk with the C's actual bytes in hand.
- **Kit change:** `PROMPTS/40-port-module.md` and the module skill now open with
  **probe-then-port**: before writing a module, run the oracle on its edge cases
  and paste the observed bytes into the module's doc comment; write unit-test
  expectations from that transcript, never from reasoning about the C source. The
  kit already said "execution beats reading" for *harness* validation (LESSONS
  #13/#15); this extends it to the **translation act itself**. `PLAYBOOK.md` Phase
  4 gains the same line as an entry criterion.
- **Section amended:** PROMPTS/10-module-port.md · step 0; PLAYBOOK · Phase 4
  entry criteria; skills/porting-kit-module/SKILL.md; RETROSPECTIVE-cjson.md · §2.

---

## 018. A gate that has nothing to check is not a passing gate

- **Date:** 2026-07-25
- **Codebase:** cJSON port — the `unsafe-audit` and `sanitized` gates
- **What happened:** For six of the port's seven increments, `audit_unsafe.py`
  reported **"unsafe blocks: 0, documented: 0, undocumented: 0" and exited 0** —
  and I read that as the gate passing. It wasn't: the safe core is
  `#![forbid(unsafe_code)]`, so there was **nothing for that gate to audit**, and
  its green was structurally uninformative right up until the FFI crate landed
  (33 blocks, all documented — the first run where the gate said anything). The
  same shape, worse: I asserted "miri/asan need toolchains this environment
  lacks" across five increments and left `sanitized` unset — **an inherited
  environment claim I never re-tested**, which is precisely LESSONS #15, written
  by me, in this same session. The retrospective's step-0 probe took one command:
  `rustup toolchain install nightly --component miri` **succeeded**, miri ran
  clean over the port, and the gate I'd written off as impossible was available
  the whole time. The generalization is sharper than "re-verify claims": a gate
  reporting **0 of 0** and a gate **not installed** are the same failure — a
  *believed-covered* control that inspected nothing — and both render as green.
- **Kit change:** `audit_unsafe.py` now reports `NOTHING-TO-AUDIT` when it finds
  zero blocks across the scanned paths (still exit 0, but never silently
  green-looking) and its `--json` carries `"blocks_found": 0`, so
  `progress.py ingest` can refuse to advance `unsafe_audited` on a vacuous
  report. The port's `check.sh` models the discipline for a gate that cannot run
  here: miri is toolchain-OPTIONAL and **`sanitized` advances only when miri
  actually ran** (never on a SKIP), with nightly+miri added to the CI job so it
  runs for real. Verified fail-closed both ways: clean code passes; an injected
  out-of-bounds read makes miri exit nonzero.
- **Section amended:** harnesses/unsafe-audit/audit_unsafe.py (NOTHING-TO-AUDIT +
  `blocks_found`); harnesses/progress/progress.py (`_clean_unsafe` refuses a
  0-block report); ports/cjson/check.sh; .github/workflows/check-kit.yml;
  RETROSPECTIVE-cjson.md · §3.

---

## 019. Scope each increment's differential to what it can decide

- **Date:** 2026-07-25
- **Codebase:** cJSON port — the module-tagged corpus
- **What happened:** The kit's loop says "every module is diffed against the
  oracle the moment it lands," but a 7-module port has a period where the Rust
  **cannot parse most of the corpus** — module 2 lands and 60 of 79 vectors
  involve strings, arrays, or objects that don't exist yet. Running the full
  matrix would fail them all for "not ported yet," which is **schedule, not
  divergence** — noise that trains you to ignore red, the LESSONS #2 failure mode
  in a new place. Tagging each vector with the modules whose behavior determines
  it (`mods: ["scalar"|"string"|"tree"|"minify"]`) and emitting
  `matrix-ported.json` = "every case my ported modules fully decide" made each
  increment's differential **meaningful and 100% green**, growing 25 → 44 → 69 →
  79 as modules landed. The corpus is written ONCE against the C (all 86 vectors
  validated up front); only the *filter* moves.
- **Kit change:** `PLAYBOOK.md` Phase 2 now prescribes tagging corpus vectors by
  the module(s) that decide them and running each increment against the
  ported-subset filter, with the full matrix as the cutover gate;
  `PROMPTS/20-oracle.md` and the oracle skill carry the recipe.
  `ports/cjson/oracle/gen_corpus.py` is the worked reference implementation.
- **Section amended:** PLAYBOOK · Phase 2 "Do"; PROMPTS/00-new-port-kickoff.md;
  skills/porting-kit-oracle/SKILL.md; ports/cjson/oracle/gen_corpus.py (the worked
  reference); RETROSPECTIVE-cjson.md · §4.

---

## 020. A harness meets its real bugs only on a real port

- **Date:** 2026-07-25
- **Codebase:** cJSON port — `lib_diff.py`
- **What happened:** `lib_diff` had a full self-test suite, survived the
  gate-mutation sweep, and had driven the adler32 example end-to-end. It still
  **crashed** the first time a real port used it: the cJSON FFI vectors include
  `cJSON_Version`, a `cstr`-returning function, and `--json` died in
  `json.dumps` because `c_ret`/`rust_ret` held raw `bytes`. Nothing in the kit's
  own tests had ever exercised a bytes-valued return *through the JSON report* —
  the self-tests checked verdicts, the mutation sweep checked the verdict logic,
  and the example's vectors all returned integers. Coverage of the *decision* is
  not coverage of the *plumbing around it*, and the gap only shows when a foreign
  port picks a combination the kit's authors never wrote down.
- **Kit change:** fixed (`_jsonable` backslashreplace-decodes bytes, keeping the
  report serializable AND byte-faithful per LESSONS #14) and pinned in the
  self-test. Standing discipline added to `PROMPTS/90-retrospective.md`: a port
  that *uses* a kit harness in a new shape must send the resulting harness fix
  back to the kit in the same session — this is the compounding loop's actual
  mechanism, and it only fires when the kit is exercised by code it did not
  author.
- **Section amended:** harnesses/library-differential/lib_diff.py (`_jsonable` +
  self-test); PROMPTS/90-retrospective.md · report-back discipline;
  RETROSPECTIVE-cjson.md · §5.

---

## 021. Generate test expectations from the oracle — a convention is not a control

- **Date:** 2026-07-25
- **Codebase:** the kit itself (post-cJSON), closing RETROSPECTIVE-cjson.md §6
- **What happened:** LESSONS #17 established probe-then-port as a *convention*:
  run the C on the module's edge cases, paste the transcript, write expectations
  from it. But every §2 mistake on the cJSON port had already shown what happens
  without enforcement — wrong unit tests written from reasoning happily agreed
  with wrong Rust until a gate outside the tests disagreed — and LESSONS #13 is
  explicit that conventions decay: two logged lessons recurred in code written
  after them. Nothing stopped the *next* port's author from hand-writing an
  expectation that contradicts the C, or from quietly editing a pasted
  transcript to match their code.
- **Kit change:** `harnesses/probe/probe.py` mechanizes the convention end to
  end: `run` executes the probes against the C oracle and pins the observed
  (rc, stdout) byte-faithfully under a fingerprint; `gen` **generates** the Rust
  `#[test]` expectations from the transcript (one hand-written glue fn maps
  driver modes to the crate's API — the expectations themselves are never
  hand-written, so one that contradicts the C cannot exist); `verify` fails
  closed on oracle drift (every probe re-run, behavior re-compared — never
  hash-trusted), on a tampered transcript (fingerprint), and on a hand-edited
  or stale generated file (byte-compare against a fresh regeneration).
  Fail-closed per the kit's characteristic bug: zero probes, a hanging oracle,
  and a missing artifact are all failures, never passes. Wired: `make check-kit`
  self-test, a gate-mutation entry (neutralized drift-verdict → self-test red),
  and the worked integration — the cJSON port's eight §2 quirks are now pinned
  in `ports/cjson/oracle/probes-quirks.json`, generated into
  `crates/core/tests/probes_quirks.rs`, and verified in `ports/cjson/check.sh`
  step 1b.
- **Section amended:** harnesses/probe/probe.py (the harness + self-test);
  harnesses/gate-mutation/mutate_gates.py (probe entry); ports/cjson/check.sh
  (step 1b); PLAYBOOK · Phase 4 entry criteria; PROMPTS/10-module-port.md ·
  step 0; skills/porting-kit-module/SKILL.md · step 0.

---

## 022. A gate that can never pass is as broken as one that can never fail

- **Date:** 2026-08-22
- **Codebase:** the kit itself — `harnesses/sanitizers/run_sanitizers.sh`,
  `harnesses/gate-mutation/mutate_gates.py`
- **What happened:** `run_sanitizers.sh ubsan` ran
  `RUSTFLAGS=-Zsanitizer=undefined`. **rustc has no `undefined` sanitizer** —
  Rust's UB detector is miri — so the mode exited 1 on every codebase in the
  world, and `all` (which included it) was **permanently red no matter how clean
  the code**. The kit's whole doctrine is fail-closed, but a gate that cannot go
  green teaches its users to skip it, and a skipped control is a broken control.
  It survived: PR #1's 26-finding review, a whole foreign port, and **every
  gate-mutation sweep**. Three reasons, each its own hole: (1) `--check`
  validated bash *syntax* and printed `self-test: OK` — the identical root cause
  as the original never-runnable sanitizer job (LESSONS #6), recurring inside the
  very harness that lesson was about; (2) `mutate_gates._run` hardcoded
  `sys.executable`, so **no bash harness could be in the mutation table at all**
  while the sweep kept printing "15 gate(s) mutated, 0 survivor(s)" — a summary
  that reads as the whole gate set and silently covered only the python half;
  (3) the cJSON port **hand-rolled its own `cargo +nightly miri test`** instead
  of calling the harness, so in the kit's entire life this harness had never once
  executed against real code. Found by running it — `--check` says OK, the actual
  mode says rc=1.
- **Kit change:** modes now map through `is_valid_san` against the sanitizer list
  rustc accepts, `--check` pins that validator with a **negative fixture** (it
  must reject `undefined`, the exact value that shipped) and cross-checks the
  list against a live nightly rustc; `ubsan` delegates to miri with an
  explanation; `all` = miri + asan; `run_sanitizers.sh` takes `-- <cargo args>`
  so a port can scope it instead of duplicating it. `mutate_gates._run` dispatches
  by extension, making **bash gates sweep-able for the first time**, and the
  sanitizer gate is in the table. `ports/cjson/check.sh` now calls the harness
  (and adds asan, per LESSONS #15 re-probing — see below).
- **Section amended:** harnesses/sanitizers/run_sanitizers.sh (validator +
  negative fixture); harnesses/gate-mutation/mutate_gates.py (`_run` dispatch +
  sanitizers entry); ports/cjson/check.sh (calls the harness, adds asan);
  RETROSPECTIVE-probe-harness.md · §2.

---

## 023. Verifying the artifacts that exist says nothing about the one that is missing

- **Date:** 2026-08-22
- **Codebase:** the kit itself — `harnesses/probe/probe.py` (one day old)
- **What happened:** `probe.py` was built to fail closed everywhere: zero probes
  in a file is an error, a hanging oracle is an error, a tampered transcript or
  hand-edited generated test is an error. All true — and all irrelevant to the
  question nobody asked: *which probes files exist at all?* That was a hand-edited
  line in the port's `check.sh` naming one file. A module could land with **no
  probes whatsoever** and every gate stayed green, because `run`/`gen`/`verify`
  only ever see the files they are handed. The kit's characteristic 0-of-0
  (LESSONS #6/#14/#18/#20), displaced one level up into the *wiring* — committed
  by me in the same change that mechanized the lesson about conventions decaying.
  A gate hardened against everything inside its input is still trusting whoever
  chose the input.
- **Kit change:** `probe.py coverage` takes the module list from the port's own
  `progress.json` (so it cannot drift from the list the gates track) and fails
  naming any module with no probes file; an empty module list is itself a failure.
  Probes files carry `modules: [...]` tags, reusing the corpus tagging idiom of
  LESSONS #19. Wired into `ports/cjson/check.sh`. Writing the missing probes for
  the two uncovered cJSON modules immediately pinned **four behaviors reasoning
  would have gotten wrong** — cJSON accepts a leading UTF-8 BOM, accepts trailing
  garbage after a complete value (`[1] xyz` → `[1]`), treats an **embedded NUL as
  whitespace** (`buffer_skip_whitespace` tests `<= 32`), and prints an empty
  object as `{\n}` while an empty array prints `[]`. The port already matched all
  four (the differential and fuzzer had driven it there); they are now *named*, so
  a future "cleanup" of NUL-as-whitespace breaks a test instead of drop-in parity.
- **Section amended:** harnesses/probe/probe.py (`cmd_coverage` + self-test);
  ports/cjson/check.sh (step 1b coverage); PLAYBOOK · Phase 4 entry criteria;
  PROMPTS/10-module-port.md · step 0; RETROSPECTIVE-probe-harness.md · §3.

---

## 024. The one rung with no evidence is the one that outlived its proof

- **Date:** 2026-08-22
- **Codebase:** the kit itself — `harnesses/progress/progress.py`,
  `harnesses/sanitizers/run_sanitizers.sh`, `ports/cjson/check.sh`
- **What happened:** five of the six gate rungs advance by ingesting a harness's
  provenance-stamped `--json` report, and `progress.py` verifies that stamp
  against HEAD — a report from an older commit is refused as STALE. `sanitized`
  had no such report: the port's `check.sh` set it directly with `progress.py
  set`, carefully only when miri had actually run. That care was real but
  insufficient, because **nothing ever un-set it** and `progress.json` is
  committed. The claim therefore outlived the run that earned it: this session
  opened in a fresh container with **no miri installed at all**, and the cJSON
  port still read 7/7 fully gated, `sanitized` ticked. Every other rung would
  have gone stale-and-refused in that container; the hand-set one could not.
- **Kit change:** `run_sanitizers.sh --json FILE` emits a stamped report of what
  **actually ran** (`modes_run`, `rc`), using the kit's own
  `diff_run.provenance_stamp` rather than a bash reimplementation, so one change
  to how the kit proves provenance upgrades every gate at once. `progress.py`
  gains `--sanitize-json` and `_clean_sanitize`, which advances `fuzzed →
  sanitized` only when a checker genuinely ran (`modes_run` non-empty — a SKIP is
  not a clean run, LESSONS #18/#22) and exited 0. `ports/cjson/check.sh` no longer
  hand-sets the rung, and its committed `progress.json` was reset to `ported` and
  re-earned: all 7 modules climbed all four evidence rungs in one ingest. Probed
  both ways in the live port — a report from another commit is refused as STALE,
  and a correctly-stamped report where nothing ran advances nothing.
  **And the same trap one level up:** once the committed table sits at the top
  rung, the ingest advances nothing on every later run, so a rung that quietly
  stopped being provable looks identical to one that still is — the CI job's
  `ingest: advanced nothing` was hiding exactly that. `check.sh` now **replays**
  the ingest into a scratch copy seeded at `ported` and fails unless every module
  re-earns every rung from the reports that run just produced. Probed: blanking
  one module's sanitizer report leaves it stuck at `fuzzed` and the gate goes red.
- **Section amended:** harnesses/progress/progress.py (`_clean_sanitize` +
  self-test); harnesses/sanitizers/run_sanitizers.sh (`--json`);
  ports/cjson/check.sh (report-driven `sanitized`); RETROSPECTIVE-probe-harness.md · §6.

---

## 025. A hand-maintained coverage table reports on itself

- **Date:** 2026-08-22
- **Codebase:** the kit itself — `harnesses/gate-mutation/mutate_gates.py` and the
  three bash harnesses it could not see
- **What happened:** the gate-mutation sweep prints *"N gate(s) mutated, 0
  survivor(s)"*, which reads as a statement about the gate set. It is a statement
  about **the hand-written table**. Nothing required a harness to be in it, so
  the count was silently partial — and because `_run` assumed python, the missing
  ones were precisely the bash harnesses, one of which (LESSONS #22) was shipping
  a mode that could never pass. Fixing the interpreter made them *sweepable*, not
  *swept*: adding entries for the remaining three immediately produced **three
  survivors**. All three self-tests only ever exercised the happy path — an
  always-present template, an always-present config, an always-present skeleton
  dir — so neutralizing each verdict changed nothing they observed. Proves
  detection, never refusal: LESSONS #6's root cause, alive in three more places.
- **Kit change:** `coverage_gaps()` walks `harnesses/` and `skills/` for anything
  exposing a self-test and fails the sweep naming any harness with no mutation
  entry; exemptions must be written down with a reason in `COVERAGE_EXEMPT` (one
  entry: the mutator itself). The three bash gates had their crown verdict
  extracted into a predicate (`valid_target`, `have_deny_template`,
  `skel_present`) and their self-tests given **negative fixtures** — a missing or
  unexpanded target, an empty config dir, an empty skeleton dir — so each now
  goes red under mutation. Sweep: 19 gates, 0 survivors, 0 table gaps.
- **Section amended:** harnesses/gate-mutation/mutate_gates.py (`coverage_gaps` +
  self-test); harnesses/fuzz/gen_fuzz_target.sh; harnesses/supply-chain/run_supply_chain.sh;
  harnesses/skeleton-check/check_skeleton.sh; RETROSPECTIVE-probe-harness.md · §6.

---

## 026. A gate judges only the surface the driver exposes

- **Date:** 2026-08-29
- **Codebase:** cJSON port, module 8 (`ffi-builder`) — found while porting the
  builder/query surface
- **What happened:** `cJSON_GetArraySize` counts a node's CHILDREN whatever the
  node is — the C walks `child`/`next`, so an *object* reports its member count.
  The port's version said "array length, else 0", written from reasoning about
  the function's name — and it shipped through **all six gates** and sat on
  `main` at cutover, fully ticked, with the divergence live. Nothing caught it
  because no differential driver mode ever *called* the accessor: the driver
  exposed parse/print/minify/dup pipelines, so "the differential is 79/79 green"
  was a statement about those pipelines, not about the API the module claims.
  The probe harness caught it the moment module 8's `query` mode put the
  accessor on the observable surface (`{"a":{"b":1}}` → C says `size=1`).
  This is the kit's characteristic bug at a **sixth altitude**: after the
  verdict (#6), the input (#14/#18/#20), the wiring (#23), the tool inventory
  (#22), and inherited state (#24) — now the *observable surface itself*. A
  gate hardened against everything it can see says nothing about what it was
  never shown.
- **Kit change:** module 8's `build`/`query` driver modes put the builder,
  query, predicate, and struct-field surface on the compared contract, each
  side implemented ONCE (`crates/core/src/modes.rs`, `oracle/cjson_modes.c`)
  so the executable and ABI tests cannot drift; the fix is pinned by the
  generated `probe_query_object` test (reverting it goes red — verified).
  Discipline, wired into the prompts: PLAYBOOK Phase 4 and PROMPTS/10 step 0
  now require the module's driver modes to cover **every public entry point
  the module claims** before the module may advance — an accessor the driver
  cannot reach is ungated, whatever the matrix says. And the lessons-pinned
  gate itself grew with this entry: its extension list knew only `.py/.sh/.yml`,
  so a lesson amending a port's Rust or C — like this one — was checked by
  nothing (the extension-list twin of the `ports/` prefix gap, LESSONS #19);
  `.rs/.c/.h` are now extracted and enforced, with negative fixtures.
- **Section amended:** ports/cjson/rust/crates/core/src/dom.rs
  (`get_array_size`); ports/cjson/rust/crates/core/src/modes.rs;
  ports/cjson/oracle/cjson_modes.c; harnesses/doc-check/check_lessons_pinned.py
  (extension list + self-test); PLAYBOOK · Phase 4 entry criteria;
  PROMPTS/10-module-port.md · step 0.

---

## 027. A shared driver's new branch corrupted the modes it didn't own

- **Date:** 2026-08-29
- **Codebase:** cJSON port, module 9 (`cJSON_Utils`) — found wiring the
  pointer/patch/merge/sort driver modes
- **What happened:** The differential driver is ONE binary dispatching every
  mode. The new cJSON_Utils block split stdin on the first newline and wrote
  `*nl = '\0'` to NUL-terminate the first field — but it did so *before*
  checking whether the mode was actually a utils mode, and only the `sort`
  branch restored the byte. So for every FALL-THROUGH mode
  (minify/print/roundtrip/dup), any newline-bearing input reached the C library
  truncated at the first newline: `print "a\nb"` made the *oracle* emit `"a"`
  (the string value NUL-terminated mid-buffer) while the correct Rust emitted
  `"a\nb"`. The oracle — the thing the port is measured against — was now wrong,
  and the port "diverged" by being *right*. The matrix differential never caught
  it (its vectors are newline-free compact JSON); nothing in the utils gates
  could see it (utils modes behaved correctly). It surfaced only when the
  PRE-EXISTING base modes were re-fuzzed after the shared driver changed: minify
  found 25 divergences, the first at iteration 1. This is the LESSONS #26 shape
  inverted — there a gate was blind to a NEW surface; here the newly-broken
  surface was the OLD modes, corrupted by a new sibling mutating shared state
  they depend on.
- **Kit change:** `driver.c` computes `is_utils` from the mode name BEFORE
  touching `input`, and only the utils branch splits — the fall-through modes
  always see pristine bytes; a revert re-fails the base-mode diff-fuzz. Wired
  into the prompt: after any change to the SHARED differential driver, re-run the
  diff-fuzz of the PRE-EXISTING modes, not just the new one — a shared harness is
  software whose new branch can break the old callers (the "test harness is
  software with a hostile host" habit, extended from encoding/quoting to
  cross-mode buffer state).
- **Section amended:** ports/cjson/oracle/driver.c (`is_utils`-before-mutate);
  PROMPTS/10-module-port.md · step 0 (shared-driver re-fuzz).

## 028. A predicate-defined intentional divergence can't be pinned — fuzz against a corrected oracle

- **Date:** 2026-08-29
- **Codebase:** cJSON port, module 9 (`cJSON_Utils`), JSON Patch
- **What happened:** The port intentionally FIXES a cJSON defect —
  `decode_pointer_inplace` writes `decoded_string[1] = '/'` where `[0]` is meant,
  so a Patch child key `a~1b` builds `a~/` instead of `a/b` (ledgered
  `utils-tilde-*`, CWE-707). The matrix differential handles that with three
  pinned rows. But differential FUZZING against the pristine oracle rediscovers
  the divergence for EVERY `~`-escaped child key — an unbounded class, not a
  finite set of fingerprints. Each witness looks like a fresh finding; the fuzzer
  is a whack-a-mole that never goes green, because the divergence is
  *predicate-defined* ("any input where a Patch key contains `~0`/`~1`") and a
  predicate has infinitely many witnesses.
- **Kit change:** the **corrected-fuzz-oracle** pattern. `make_fixed_utils.py`
  regenerates `cJSON_Utils.c` with ONLY the one-line decode fix (the pristine
  vendored source is never touched; the generated `.c` and its binary are
  gitignored), and `build_fixed.sh` builds `cjson_oracle_fixed`. `check.sh`
  fuzzes `patch` against THAT: both sides decode correctly, the intentional class
  collapses to no-divergence, and any finding is a REAL port bug — which is
  exactly how this port's invalid-escape decode, array-index terminator, and a
  NUL-key bug were caught. The other five utils modes have no intentional
  divergence and fuzz against pristine C. General rule, wired into the prompt:
  when the port diverges from the oracle by a *predicate* (a fix-of-defect over a
  whole input class), differential fuzzing needs a reference that shares the fix,
  or it cannot tell the intentional class from a real bug.
- **Section amended:** ports/cjson/oracle/make_fixed_utils.py;
  ports/cjson/oracle/build_fixed.sh; ports/cjson/check.sh (module-9 diff-fuzz);
  DIVERGENCES.md (`utils-tilde-*`); PROMPTS/10-module-port.md · step 2.

## 029. C-string (NUL-truncation) semantics must hold at EVERY boundary, not most

- **Date:** 2026-08-29
- **Codebase:** cJSON port, modules 6 (`dom`) + 9 (`cJSON_Utils`)
- **What happened:** cJSON stores keys and strings as C strings — every compare
  (`strcmp`, `case_insensitive_strcmp`, `compare_pointers`, `compare_strings`)
  and every print stops at the first NUL. The base port reproduced this for
  string VALUES (`dom::compare` via `strcmp_eq`) and for PRINTING keys — but
  object-KEY lookup (`get_object_item`) compared FULL bytes. So a key `a\0b` was
  distinct from `a` for lookup/compare yet identical when printed: an internal
  inconsistency, faithful in the visible half and divergent in the half no single
  vector happened to probe. It stayed latent on `main` from the dom module until
  fuzzing put NUL-bearing keys on the compared surface — `dup-eq` on
  `{"a\0":1,"a":2}` said a value equals its duplicate (Rust `true`) while C said
  `false`, and utils merge/genmerge/genpatch diverged wherever a NUL-collapsing
  key appeared. The dedicated `dup-eq` mode COULD have shown it, but the base
  fuzz never generated a NUL-collapsing dup key.
- **Kit change:** NUL-truncation now applies at every key boundary —
  `dom::get_object_item` (case-sensitive via `strcmp_eq`) and `dom::eq_ci`
  (case-insensitive, truncating too), and `utils::key_matches` /
  `utils::compare_keys` — so the port's key semantics ARE the C's C-string
  semantics everywhere, not just at print; pinned by the `dup-eq` differential
  and `utils::tests::keys_compare_nul_truncated`. A sibling defect fell out of
  the same fuzzing: RFC-7396 null-merge calls `cJSON_DeleteItemFromObject`, which
  removes only the FIRST matching key, but the port's `retain` removed ALL —
  corrected to remove-first (`merge_null_removes_only_the_first_duplicate`).
  Rule: when the source treats a datum as a C string, apply the NUL-truncation at
  compare AND lookup AND print, or a single un-truncated boundary is a divergence
  waiting for the one input that reaches it. **A later HIGH-BUDGET fuzz pass
  (25k iters × seeds, vs the gate's 2k) proved the "not most" thesis literally:
  it found THREE more un-truncated boundaries the key fix hadn't reached — a JSON
  Patch op's `op`/`path`/`from` (cJSON's `valuestring`, so `path:"\0"` is the
  root path and `/a/-\0` is `/a/-`), the GetPointer pointer itself (`/a\0/b` is
  the pointer `/a`), and the GENERATED pointer path in genpatch
  (`encode_string_as_pointer` is strlen-based, so a key `a\0` encodes to `a` and
  a nested diff addresses `/a/`, not a NUL-bearing `/a` that drops its tail on
  print). All the same rule, one boundary at a time; each fixed at its single
  chokepoint (`as_string`, the `ptr` branch, `encode_pointer_segment`) and pinned
  (`patch_path_is_nul_truncated`, `pointer_is_nul_truncated`,
  `genpatch_encodes_nul_truncated_key_paths`). The budget, not the technique, was
  the difference — a hardening pass earns its keep.**
- **Section amended:** ports/cjson/rust/crates/core/src/dom.rs (`get_object_item`,
  `eq_ci`); ports/cjson/rust/crates/core/src/utils.rs (`key_matches`,
  `compare_keys`, `merge_patch` delete-first, `as_string` op/path/from,
  the `ptr` pointer, `encode_pointer_segment`).

## 030. A property test encodes an ASSUMPTION — validate it against the oracle, not the spec

- **Date:** 2026-08-29
- **Codebase:** cJSON port, module 9 (`cJSON_Utils`), hardening pass
- **What happened:** Property-based tests are the right tool to check what the
  differential cannot — the differential only asserts Rust == C, never that
  either is *correct*, so invariants like "minify is idempotent" and the RFC
  round-trips (`patch(genpatch(a,b),a) ≈ b`, `merge(genmerge(a,b),a) ≈ b`) add
  real signal. But each property is an ASSUMPTION, and for a *faithful* port the
  invariant that must hold is the C's actual (quirky) behavior, not the spec's
  ideal. Two "obviously true" properties were false:
  (1) **sort idempotence** — `cJSONUtils_SortObject` permutes an ARRAY via a
  NULL-key mergesort, so `sort(sort(arr)) != sort(arr)`; it is idempotent only on
  distinct-key OBJECTS. (2) **RFC-7396 merge round-trip** — cJSON's `genmerge`
  SORTS keys case-insensitively but DIFFS them with a hardcoded case-sensitive
  `strcmp` (cJSON_Utils.c:1423), while `merge` applies case-insensitively, so the
  round-trip is genuinely ill-defined for a mixed-case key set like `{"Z","aa"}`
  — the C doesn't round-trip it either. Both failures were the TEST's bug, not
  the port's; but chasing them is what surfaced the genmerge case quirk (and, in
  the same pass, real port bugs — see #29). A property that bakes in the spec's
  ideal instead of the oracle's behavior fails on the port's faithful quirks and
  cries wolf.
- **Kit change:** the generator restricts each property to the domain where its
  invariant is actually well-defined — sort idempotence to top-level distinct-key
  objects, the merge round-trip to an all-lowercase key pool whose
  case-insensitive order equals its case-sensitive order — with a comment at each
  restriction naming the quirk that forces it. Reconstruction is checked by
  `dom::compare` (order-independent), not byte equality, so a legitimate
  key reordering is not a false failure. Discipline, wired into the prompt: when
  a property fails, first ask whether the C satisfies it — if not, the property
  is wrong (tighten its domain or weaken its claim to the C's real invariant),
  not the port. Faithful quirks the properties now encode are noted in
  DIVERGENCES.md (genmerge's case-sensitive diff under a case-insensitive sort).
- **Section amended:** ports/cjson/rust/crates/core/tests/properties.rs
  (domain restrictions + `dom::compare` reconstruction); PROMPTS/10-module-port.md
  (validate a failing property against the oracle before the port).

## 031. A declared control nothing invokes is indistinguishable from one that always passes

- **Date:** 2026-08-30
- **Codebase:** cJSON port — found by the closing retrospective's step 0 ("run
  every harness against the real target"), not by reading anything
- **What happened:** The kit had two strong guarantees and a hole between them.
  `mutate_gates.py` proves every gate **refuses** (neutralize its verdict and its
  self-test goes red — 19 gates, 0 survivors), and `probe.py coverage` proves
  every tracked module **is probed** (LESSONS #23). Neither asks the prior
  question: *is this control run against the port at all?* Running the harnesses
  by hand at cutover showed **three of the six script-backed controls in
  `CLAUDE.md`'s own gate table were never invoked by `ports/cjson/check.sh`** —
  `supply-chain`, `c-flaw-scan`, and `threat-model`, **two of them marked "hard
  fail"**. All three passed the mutation sweep, because a sweep measures a
  harness's *self-test*, not its *use*. The control table was prose; no gate read
  it. Two real consequences had been sitting there through a green cutover:
  (1) `cJSON_Utils.c` entered scope at **module 9** and the Phase-0 flaw scan was
  never re-run, so its **8 copy-sink sites were un-triaged** — the scanner said
  25, `FLAW-SCAN.md` said 17, and nothing compared the two; (2) the port's
  dependency tree had **never been audited** (`cargo-audit`/`cargo-deny` are not
  even installed). This is the kit's characteristic bug at a **seventh altitude**:
  after the verdict (#6), the input (#14/#18/#20), the wiring (#23), the tool
  inventory (#22), inherited state (#24), and the observable surface (#26) — now
  the *invocation itself*. Absence is the one thing reading a gate script cannot
  show you, and green CI actively hides it.
- **Kit change:** new harness `control-coverage/check_controls.py` — it parses the
  gate table in `CLAUDE.md` (table ROWS only, so prose can't smuggle a control in)
  and fails if a port's gate script never calls one, with written-down exemptions
  (`# control-coverage: exempt <path> -- <why>`), a 0-of-0 guard (LESSONS #18), a
  fail-closed error on a missing gate file, and negative fixtures in its
  self-test; its verdict lives in one predicate (`control_is_wired`) so the
  mutation sweep can neutralize it, and it is now the sweep's 20th entry (0
  survivors). **The table in `CLAUDE.md` is now executable**: adding a row obliges
  every port's gate to call it. All three missing controls are wired into
  `ports/cjson/check.sh`; the flaw scan now re-runs over **all** of `c/` every gate
  run (not once at Phase 0) so a newly-ported source cannot arrive un-triaged; and
  the 8 `cJSON_Utils.c` sinks are triaged in `FLAW-SCAN.md` (all exact-fit manual
  sizing, none a live bug, the class structurally absent from the Rust).
  supply-chain is wired toolchain-optional like the sanitizers — a missing
  `cargo-audit` prints a loud SKIP every run instead of being invisible, and no
  `|| true` softens the harness's verdict when the tools are present.
  **And the fix is made to compound:** the kit shipped no gate template at all,
  which is *why* each port assembled `check.sh` by hand and cJSON's came out
  three controls short. `skeleton/check.sh` is now a fail-closed template with
  every control already wired (its port-specific blocks `exit 2` until filled in,
  rather than skipping quietly), and `make check-kit` runs control-coverage
  against that template, so the thing every future port copies cannot drift out
  of compliance.
- **Section amended:** harnesses/control-coverage/check_controls.py (new);
  harnesses/gate-mutation/mutate_gates.py (20th entry);
  ports/cjson/check.sh (steps 0/0b/5b); skeleton/check.sh (new template);
  CLAUDE.md · gate table; ports/cjson/FLAW-SCAN.md · scope + the 8 utils sinks.

## 032. A self-scheduled check-in freezes your unverified claim into a premise

- **Date:** 2026-08-30
- **Codebase:** cJSON port, the PR #26 CI watch
- **What happened:** PR CI went red. I diagnosed it from real evidence — all four
  jobs dying in 2–4s, logs 404, unrelated jobs (`adler32`, `skeleton`) failing
  identically, and base `main` reproducing it — and concluded "**account-level
  GitHub Actions is disabled/blocked**". Then I did the damaging thing: I wrote
  that conclusion into the **prompt of my own scheduled check-in** ("Established
  blocker: … owner must re-enable Actions in Settings") and instructed future-me
  to compare new observations against it. Over ~6 check-ins across two days I
  re-read my own conclusion as an established premise, confirmed "nothing
  changed", and re-armed — never re-testing. I even declined the one permitted
  CI re-run on the explicit reasoning that it "would just re-confirm a block
  already established". That reasoning was the failure: the re-run is precisely
  the experiment that separates the hypotheses. The retrospective's step 0 forced
  it, and the claim was **wrong in its mechanism**: `rerun_failed_jobs` returned
  **201 Created**, the jobs re-ran as `run_attempt: 2`, and were scheduled onto
  `ubuntu-latest` runners — the Actions API accepts writes and runs are created,
  so Actions is *not* "disabled". The jobs fail at **startup** (~2s, logs 404) on
  every commit including base `main`: a startup-time policy/entitlement rejection
  (an allowed-actions policy refusing even first-party `actions/checkout`, or a
  billing/spending block). Same remedy, different fact — and the wrong fact was
  what I reported to the user, repeatedly.
  **LESSONS #15 already covers this** ("re-verify every inherited 'this doesn't
  work here' claim before you repeat it") and it did **not** fire. Why: #15 is
  addressed to someone *reading LESSONS.md at retrospective time*, while the
  claim lived in an automated loop that never reads it. A lesson wired only to a
  human's reading habit is not wired to anything.
- **Kit change:** `PROMPTS/90-retrospective.md` step 0 now states the rule the
  check-in loop broke: **a scheduled or handed-off prompt must carry the
  re-test command, never the conclusion** — write "run X and report the result",
  not "X is broken, confirm nothing changed" — and an environment claim repeated
  across sessions must carry the date it was last *executed*, not last asserted.
  A conclusion in a recurring prompt is a premise you will never re-derive.
  The stale claim itself is corrected in place with a dated note (never a silent
  rewrite) on PR #26.
- **Section amended:** PROMPTS/90-retrospective.md · step 0.

## 033. A fuzz budget is a regression floor, not evidence of sufficiency

- **Date:** 2026-08-30
- **Codebase:** cJSON port, module 9 (`cJSON_Utils`) — read off this port's own
  commit sequence, the artifact the retrospective says carries the most signal
- **What happened:** `9b999d2` landed module 9 and declared **"11/11 DONE"** with
  all six gates green — differential clean, diff-fuzz clean, miri/asan clean,
  unsafe-audit clean, every rung re-earned from that run's own reports. The two
  commits that follow it are `11f2a9a` and `4e28943`, and between them they fix
  **four real divergences from the C**: NUL-truncation of a Patch op's
  `op`/`path`/`from`, of the GetPointer pointer, and of a generated pointer path,
  plus `generate_merge_patch`'s hardcoded case-sensitive key diff. Every one was
  a genuine fidelity bug in already-"DONE" code, and **not one was reachable at
  the gate's budget**: `check.sh` fuzzes each mode for 2000 iterations, and all
  four needed ~25 000 across two seeds. The gate was not wrong; its *sufficiency*
  was simply never examined. The budget is a single constant applied uniformly to
  every mode, so `minify` (one document, no grammar) and `patch` (two documents,
  a pointer grammar, an op grammar, six modes, a case-sensitivity axis) get
  identical effort — and "DONE" ends up meaning "clean at whatever 2000 iterations
  happened to reach". Worse, the four bugs surfaced only because a hardening pass
  was requested; **no kit rule required one**, so on any other day the port ships
  with them and the ledger says six-of-six.
- **Kit change:** `PROMPTS/10-module-port.md` step 3 now states the rule: the
  gate's iteration count is a **regression floor** that keeps a fixed budget cheap
  in CI, *not* the evidence that a module is done. Before a module may be called
  DONE it must survive at least one **high-budget sweep — ≥10× the gate budget,
  ≥2 seeds, every mode** — with zero findings, and the budget must be argued from
  the module's actual input space (modes × framing × grammars), not inherited from
  the module before it. **Stated honestly: this is a discipline, not yet a gate.**
  Nothing mechanically refuses a `DONE` that never ran the sweep — making the
  sweep a recorded rung (like `sanitized`, which advances only from a stamped
  report) is the next port's target, and is exactly the shape LESSONS #24 used to
  stop `sanitized` being hand-set.
- **Section amended:** PROMPTS/10-module-port.md · step 3 (fuzz budget).

## 034. A rule that lives only in a playbook is not wired to anything

- **Date:** 2026-08-31
- **Codebase:** cJSON port, module 9 (`cJSON_Utils`) — found by asking the
  question LESSONS #26 already told me to ask, one increment too late
- **What happened:** LESSONS #26 ("a gate judges only the surface the driver
  exposes") ended by amending `PLAYBOOK` Phase 4 and `PROMPTS/10` step 0 to
  require that *"the module's driver modes cover **every public entry point the
  module claims**"*. That was written **while porting module 8**. Module 9 was
  then built, gated, hardened over two further passes, declared **11/11 DONE**,
  and retrospected — and it shipped with **two of `cJSON_Utils.h`'s 14 exported
  symbols never ported and never gated**: `cJSONUtils_FindPointerFromObjectTo`
  and `cJSONUtils_AddPatchToArray`. Six green gates, a 25k-iteration fuzz sweep,
  property tests and a full retrospective all ran over a surface that was ~14%
  absent, because *no check ever compared the header to the driver*. This is the
  exact shape of LESSONS #32 (a claim wired only to a reading habit): #26 was
  real, correct, recently written, written **by me**, and it still did not fire.
  Prose in a playbook is a hope, not a control.
  A second, smaller trap sits in measuring it: a bare identifier grep of the
  header also reported `cJSONUtils_AtomicApplyPatches` missing — it is a
  **commented-out suggestion** in a `/* */` block with no implementation and no
  `CJSON_PUBLIC`. A gate that invents work is as corrosive as one that hides it,
  so the checker strips C comments and requires the export macro.
- **Kit change:** new harness `api-coverage/check_api.py` — extracts exported
  symbols from the C header (comments stripped, export macro required, or
  `extern` fallback) and fails unless every one is **accounted for** in the
  port's `API-COVERAGE.md`: either `ported` (naming the mode/fn that gates it) or
  `out-of-scope` **with a written reason**; an unexplained exclusion, a stale row
  for a symbol the header no longer exports, and a 0-of-0 header all fail
  (LESSONS #18). Added to `CLAUDE.md`'s executable control table — so
  `control-coverage` now obliges every port's gate to call it — plus the port
  gate, the shipped `skeleton/check.sh`, `make check-kit`, and the mutation sweep
  (21 gates, 0 survivors). **The sweep immediately earned its place**: mutating
  the verdict made the reporting path raise `KeyError` instead of going cleanly
  red, which the sweep treats as a hard error — so the harness's own reporting
  bug was caught by the harness that exists to catch exactly that.
  Both missing entry points are now ported (`utils::find_pointer_from_object_to`,
  `utils::add_patch_to_array`), exposed as `findptr`/`addpatch` driver modes on
  both sides, and gated by 12 probes and 11 matrix cases — all matching the C
  first try.
- **Section amended:** harnesses/api-coverage/check_api.py (new);
  harnesses/gate-mutation/mutate_gates.py (21st entry);
  ports/cjson/check.sh · step 0b; skeleton/check.sh · step 0b;
  ports/cjson/oracle/cjson_utils_modes.c (findptr/addpatch shims);
  ports/cjson/rust/crates/core/src/utils.rs (the two ported entry points);
  CLAUDE.md · gate table; ports/cjson/API-COVERAGE.md (new manifest).

## 035. Scoping a checker narrowly moves the hole into the checker

- **Date:** 2026-09-02
- **Codebase:** cJSON port — found one increment after building the gate that
  was supposed to make this class impossible
- **What happened:** LESSONS #34 built `api-coverage` so that no public entry
  point could ship ungated, wired it into the port gate, the executable control
  table, `skeleton/check.sh` and the mutation sweep, and the port went green:
  *"api coverage: 14 exported symbol(s) — 14 ported"*. That line was true and
  deeply misleading. The gate was invoked with `--header c/cJSON_Utils.h` — the
  header of the module I had just finished — so it certified 14 of the port's
  **92** exported symbols. The base library's `cJSON.h` was never passed in, and
  **35 of its entry points were ungated**: the entire detach/delete/insert/
  replace mutation API, the parse/print options surface, the typed-array
  constructors, `cJSON_SetValuestring`.
  I did record the hole rather than paper over it — the manifest said in writing
  that `cJSON.h` was not wired in. That is why it got fixed. But it is also the
  point: **a known hole written next to a green check is read as the check.**
  The check prints a number; the number is what people carry away. `control-
  coverage` (LESSONS #31) asks whether a control *runs*; nothing asked whether it
  runs over *everything it claims to cover*, and a checker's scope argument is
  exactly as invisible as an unwired control was.
  The honest triage then exposed a second, more interesting failure — one the
  gate's own vocabulary was pushing me toward. It had two statuses: `ported` and
  `out-of-scope`. Of the 43 ungated base symbols, 8 are genuine refusals
  (`cJSON_InitHooks`' global mutable allocator hooks; the six borrowed-pointer
  `*Reference` constructors and `cJSON_AddItemToObjectCS`, whose contract is
  "the caller guarantees a lifetime the library cannot check" — the exact class
  `#![forbid(unsafe_code)]` exists to delete). The other 35 are simply **not done
  yet**. With only two statuses available, filing them `out-of-scope` would have
  laundered a TODO into a decision — the precise laundering this gate was built
  to stop — and filing them `ported` would have been a lie. A binary vocabulary
  in a gate does not eliminate the middle state; it just forces you to misfile
  it, and the misfiling is permanent because the reason column then reads as
  settled.
  Measuring it had the LESSONS #34 trap a third time: the first extraction
  reported **80** symbols, including `__declspec` and `__attribute__`, because
  `#define CJSON_PUBLIC(type) __declspec(dllexport) type CJSON_STDCALL` is a line
  the declaration pattern reads as a declaration. Same family as the
  commented-out `cJSONUtils_AtomicApplyPatches` false positive that the same
  checker already pinned — I had stripped comments and stopped, having fixed the
  instance instead of the class.
- **Kit change:** three, in the order they bind.
  1. `api-coverage` gains a third status, **`unported`** — not done yet, written
     reason required, distinct from `out-of-scope` (never will be). Honesty about
     a middle state is worth nothing if it becomes a parking lot, so it is
     governed by a **ratchet**: the manifest must state `api-coverage:
     max-unported = N` in plain text, more than N fails (the ungated surface
     grew), and *fewer than N also fails* (ratchet down, lock the progress in).
     An unstated ceiling is an infinite one and fails too. The count prints
     **loudly on every green run** — "this port does NOT cover its C library's
     public API — 35 of 92 entry points are ungated" — because a green gate over
     an incomplete API must never read as a complete one. `ratchet_holds()` is a
     second verdict predicate with its own mutation-sweep entry (22 gates, 0
     survivors), since it governs a different failure than
     `symbol_is_accounted()`.
  2. The extractor now strips **preprocessor directive lines** (with backslash
     continuations) as well as comments, and both false positives — the
     commented-out declaration and the export macro's own `#define` — are pinned
     as self-test cases.
  3. `skeleton/check.sh` and `skills/porting-kit-audit` now say to pass **every**
     public header in one invocation, and the audit skill says to quote the
     UNPORTED count rather than writing "api-coverage: PASS".
  The cJSON manifest now covers all 92 symbols: 49 ported, 8 out-of-scope with a
  written refusal each, 35 unported against a declared ceiling. The port's next
  module is chosen from that list instead of from memory.
- **The generalization:** a control has a **scope argument**, and the scope
  argument is unverified input. "Does the gate run?" (#31) and "does the gate
  refuse?" (#25) are both answerable by machine; "does the gate run over
  everything it implies it covers?" was answerable only by me remembering to
  check — the LESSONS #32 shape again, at the level above the one I had just
  mechanized. When you add a gate, write down what it does **not** cover in the
  same commit, as a number the gate itself prints, not as a paragraph beside it.
- **Section amended:** harnesses/api-coverage/check_api.py (`unported` status,
  `ratchet_holds()`, directive stripping, 8 new self-test cases);
  harnesses/gate-mutation/mutate_gates.py (22nd entry, `api-coverage-ratchet`);
  ports/cjson/check.sh · step 0b (both headers);
  skeleton/check.sh · step 0b; skills/porting-kit-audit/SKILL.md · step 0;
  ports/cjson/API-COVERAGE.md (full 92-symbol triage + declared ceiling).

## 036. The differential can only compare where the C has an answer

*(2026-09-05, cJSON module 11 `dom-construct` — the twelve constructor entry points.)*

- **What happened:** the module put `cJSON_CreateDoubleArray` on the compared
  contract with arbitrary f64 bits, and the first NaN element diverged.
  `cJSON_CreateNumber` saturates `valuedouble` into `valueint` behind two guards
  (`num >= INT_MAX`, `num <= (double)INT_MIN`). Every comparison with a NaN is
  false, so a NaN falls past both and reaches `item->valueint = (int)num` —
  **undefined behavior** (C17 6.3.1.4p1), and undefined in a way that differs by
  target rather than only in theory: x86-64's `cvttsd2si` answers INT_MIN,
  AArch64's `fcvtzs` answers 0. Rust's `as` is defined to saturate NaN to 0, so
  the port already answered 0 — the defined answer, and the one shipped cJSON
  itself gives on ARM.
- **Why six green gates missed it:** the cast is unreachable from *parsing*.
  `parse_number` has the identical line, but its character whitelist is
  `0-9 + - e E .`, so `strtod` there can return an infinity (both guards catch
  it) and never a NaN. Only the *construction* API reaches it, and no driver
  mode had ever constructed a number from attacker-supplied bits. LESSONS #26
  for the third module running.
- **The thing worth keeping:** a differential test compares two answers, so it
  is silent wherever the C has **no defined answer**. That silence has two
  shapes, and they need opposite handling.
  1. *The C answers, but only by accident of the target.* Put it on the contract
     and ledger the divergence — the port's answer is the defined one. Do NOT
     "fix" the port to match the platform you happen to be testing on: that
     writes one architecture's interpretation of undefined behavior into a port
     whose purpose is removing it.
  2. *The C cannot be asked at all.* The four typed-array constructors take
     `(const T *, int count)` with no way to reconcile the pair; a count past the
     buffer is an OOB read. The port takes a slice, so the mismatch is
     unrepresentable — but exercising it in the oracle would be UB, so **no
     differential can ever show that win**. The gate clamps the count and says
     so, because "the differential found nothing" must not be read as "the
     differential checked it".
- **The harness fought back, and that was information.** The four arrays first
  read one shared payload. That made whole classes of case unprobeable: an f64
  infinity is `7F F0 00 … 00`, whose high four bytes are an f32 NaN, and an
  `INT_MIN, INT_MAX` int pair *is* the f64 `0x7FFFFFFF80000000` — also a NaN. So
  every interesting value forced the ledgered divergence into a **sibling**
  array, through code it was not testing. The regions are now disjoint thirds,
  one per interpretation that can produce a NaN. The generator asserts no probe
  payload yields one, rather than relying on hand-checked bit patterns — the
  guard caught two of my own mistakes while I wrote the set.
- **Kit change:** three.
  1. `diff_run.py` matrix cases accept **`stdin_b64`**, resolved into
     `stdin_bytes` at load, and `diff_fuzz.py` seeds from it. A matrix could
     previously only spell stdin as a JSON/TOML string, which the runner UTF-8
     encodes — so the *fixed* matrix could not express an input the *fuzzer*
     generates constantly (any byte 0x80–0xFF outside a valid sequence). A fuzz
     finding on such an input had nowhere to be pinned, which is a hole straight
     through "fix-forward, then immediately pin the regression test". Four new
     self-test cases, including the end-to-end feed and the both-fields refusal.
  2. The corrected-reference mechanism (#28) generalizes from `cJSON_Utils.c` to
     the library proper: `oracle/make_fixed_core.py` alongside
     `make_fixed_utils.py`, one `build_fixed.sh` producing an oracle with *both*
     known defects fixed, used by every mode with a predicate-defined
     intentional divergence (`patch`, now `construct`).
  3. Both generators now assert the pristine pattern occurs **exactly once**
     instead of merely occurring. `str.replace(..., 1)` patches the first match,
     so N>1 would have left the others defective while the file still looked
     corrected — a silent-in-the-safe-direction failure in the one artifact whose
     job is to be trustworthy.
- **Also found, and deliberately NOT fixed here:** `add_item_to_array` /
  `add_item_to_object` never check that the parent is a container. Probed:
  `cJSON_AddTrueToObject` succeeds on an array, a number, a string, `true` and
  `null`, hanging a child off a scalar that `cJSON_GetArrayItem` then hands back.
  Two doc comments in `dom.rs` asserted a type check the C does not perform —
  the third and fourth in that file, after `get_array_size` and `get_array_item`
  shipped wrong for exactly that reason. The comments are corrected and the
  behavior is recorded (`DIVERGENCES.md scalar-parent-child`), but it is left
  **unledgered and ungated**: no mode builds a non-container parent, so nothing
  observes it, and a ledger entry asserting a divergence no run measures is
  LESSONS #31 wearing a different hat. It belongs to `add_item_to_*`, which
  other modules own. Its own increment, tracked as such.
- **The generalization:** *a doc comment stating a constraint is a claim, and an
  unreached claim never gets audited.* Every one of these four wrong comments
  read as documentation of verified behavior. The gate that would catch them
  does not exist yet; until it does, treat "the C surely checks X" as a probe to
  run, not a sentence to write.
- **Section amended:** harnesses/differential/diff_run.py (`stdin_b64` in
  `_validate_matrix`, 4 self-test cases); harnesses/diff-fuzz/diff_fuzz.py
  (`_seeds` reads `stdin_bytes`, 1 self-test case);
  ports/cjson/oracle/make_fixed_core.py (new);
  ports/cjson/oracle/make_fixed_utils.py (exactly-once assertion);
  ports/cjson/oracle/build_fixed.sh (both corrections);
  ports/cjson/check.sh (module-11 differential + fuzz, `build_fixed.sh` hoisted);
  ports/cjson/rust/crates/core/src/print.rs (the `Raw` arm, previously
  unimplemented on the reasoning that no mode could reach it);
  ports/cjson/rust/crates/core/src/dom.rs (12 constructors, 4 corrected doc
  comments); ports/cjson/DIVERGENCES.md (5 pinned NaN rows + 2 notes).

## 037. A flaw record that only contains what a regex can see is measuring the regex

*(2026-09-05, cJSON — spiking the mutation API before scheduling it.)*

- **What happened:** the spike found two live memory-safety defects in the
  vendored C, neither of which the Phase-0 flaw scan could ever have reported.
  `cJSON_DetachItemViaPointer` never checks that `item` is a child of `parent`.
  With an empty parent and a last-of-another-list item, it writes through NULL
  (ASan SEGV, cJSON.c:2231). With a non-empty parent it splices a pointer from
  one document's list into another's last-item cache — silently, returning
  success — and the damage surfaces on a **later, unrelated** call, where an
  append to document A lands in document B.
- **What FLAW-SCAN.md said before this:** *"The port is preserve-and-harden, not
  fix-a-live-bug."* That was an accurate reading **of what the scanner could
  see** — it greps for copy sinks, and none of this is a copy sink. It then
  survived, unqualified, as a statement about the library. Same shape as LESSONS
  #35 (a control's scope argument is unverified input) and LESSONS #32 (a claim
  outliving its evidence), landing this time on the Phase-0 artifact that the
  threat model and port plan are both built on.
- **The generalization:** *every finding-shaped document needs a stated reach.*
  "No flaws found" is meaningless without "by this method, over this code". The
  fix is not a better scanner — it is a sentence that survives being wrong:
  record what the method **cannot** see, next to what it did.
- **The other half: probing is a flaw-finding method, and the strongest one
  here.** All three live defects in this port (the NaN→`int` UB of #36, and
  these two) were found by *running the C*, not by reading it or scanning it —
  each surfaced the moment a module put the entry point on the compared contract
  or ran it under sanitizers. The scan is cheap and runs every gate; probing is
  where the findings actually came from. Phase 0's scan is a floor, not a survey.
- **Kit change:** two.
  1. `skeleton/FLAW-SCAN.md` gains a mandatory **"Live defects found by probing,
     not by the scanner"** section and a **reach statement** on the posture
     conclusion, so a port cannot inherit a bare "no live bugs" line. The cJSON
     record is corrected in place rather than appended to, because the old
     sentence was wrong, not merely incomplete.
  2. **Spike reproducers are committed** (`ports/cjson/spikes/`, `run.sh`
     rebuilds all three under ASan+UBSan). A spike document makes claims about a
     dependency's behavior; evidence that lives only in the session that produced
     it is evidence nobody can re-check (LESSONS #32 again). They are explicitly
     NOT gates — `check.sh` does not run them and two are expected to abort.
- **A decision deliberately left to a human:** these are live defects in a
  currently-shipping MIT library. They are characterized here only to keep them
  out of the port. Nothing was reported anywhere, and the spike says so in a
  numbered section rather than leaving silence to look like a choice.
- **Section amended:** ports/cjson/FLAW-SCAN.md (live-defect table + reach
  statement); ports/cjson/MUTATION-API-SPIKE.md (new);
  ports/cjson/spikes/ (new, 3 reproducers + run.sh);
  ports/cjson/API-COVERAGE.md (the mutation rows point at the spike);
  skeleton/FLAW-SCAN.md.

## 038. The hazard you READ instead of RAN is the one that is wrong

*(2026-09-07, cJSON — module `dom-mutate-set`, the two in-place setters.)*

- **What happened:** `MUTATION-API-SPIKE.md` opens its findings with *"Everything
  below was executed against the vendored v1.7.18 under ASan/UBSan, not inferred
  from reading."* That was true of H1–H3, the scary ones. H4–H6 — the small
  module's hazards — were **read**. H6 looked at
  `strcpy(object->valuestring, valuestring)` in `cJSON_SetValuestring`, checked
  that the destination is always at least as long as the source, concluded
  *"memory-safe as written"*, and moved on to interior NULs.

  Buffer length was the right answer to the wrong question. Nothing stops the
  source pointing **into** the destination:
  `cJSON_SetValuestring(item, item->valuestring + 2)` is a plausible in-place
  prefix strip, it passes the length test, and it is an overlapping copy —
  undefined per C17 7.24.2.3. ASan says so the first time you run it
  (`strcpy-param-overlap`, cJSON.c:418). Ten lines of C, one compile, one run.
- **Two things that should have made it louder.** First, that exact line was
  already one of the Phase-0 flaw scan's 17 copy-sink hits, and `FLAW-SCAN.md`
  had already triaged it as benign — by the same reading, about the same
  question. Second, the spike existed *specifically* to stop this: "spike the
  scary module before scheduling it" is the kit's most expensive habit, and the
  spike did find the aliasing bug in `DetachItemViaPointer`, because it ran it.
  It missed the aliasing bug in `SetValuestring`, three functions away, because
  it only read it.
- **Why mixing the two is worse than reading everything.** A document that says
  "executed, not inferred" lends the credibility of its executed claims to its
  read ones. A reader — including the author, three sessions later — cannot tell
  which is which, so the weakest claim inherits the strongest claim's authority.
  This is LESSONS #37's shape (a record's *reach* must be stated) applied to a
  spike instead of a scan, and LESSONS #35's (an unstated scope argument is the
  next place the hole moves to).
- **The rule:** *in any document that claims its findings were executed, label
  every claim as executed or read, per claim.* And for anything you are about to
  call benign, write the ten-line program that would prove it isn't, and run it.
  If you cannot think of such a program, that itself goes in the record — it is
  a much more useful sentence than "safe".
- **Kit change:** `skeleton/SPIKE.md` (new) — a hazard-log template whose table
  carries a mandatory per-hazard **Evidence** column (`ran: <reproducer>` or
  `read`) and a closing rule that a `read` row may not be called benign without
  saying what was not tried. `skills/porting-kit-module/SKILL.md`'s spike step
  now points at it and states the per-claim labelling rule. `PLAYBOOK.md`'s
  Phase-4 spike bullet likewise.
- **The same discipline, applied to the new gate.** The module's differential
  was fail-closed-verified by injection (LESSONS #6/#18), and one injection
  *stayed green*: deleting `set_valuestring`'s NUL truncation changed nothing
  across all 52 matrix rows. Not a hole — the C physically cannot store an
  interior NUL there and every reader on both sides truncates, so it is a
  canonicalization rather than an observable behavior. But the only way to learn
  which of a module's claims its gate actually holds is to try to break each one.
  The answer was a unit test plus a comment saying the differential cannot see
  this, not a bigger descriptor. Two other injections (dropping the type guard,
  making the number setter a no-op) went red with 48 divergences each.
- **What the module found on top of it:** `cJSON_SetNumberHelper` performs **no
  type check** — it writes `valueint`/`valuedouble` into any node, leaving a
  `cJSON_String` that carries a number (CWE-843, and both fields are public).
  The spike's H4/H5 caught the missing NULL check and the NaN cast in that same
  function and did not mention the type check, for the same reason: nobody ran
  it. Both are now ledgered, and the port's enum makes the confused state
  unrepresentable.
- **Section amended:** ports/cjson/MUTATION-API-SPIKE.md (H7, a status header,
  and §4/§5/§6 updated); ports/cjson/FLAW-SCAN.md (L4/L5, and the copy-sink
  triage's own miss called out); ports/cjson/spikes/setvaluestring_alias.c (new);
  ports/cjson/spikes/run.sh; ports/cjson/DIVERGENCES.md (10 pinned rows + 4
  structural eliminations); ports/cjson/oracle/make_fixed_core.py (a second
  patch site, and a patch LIST instead of one hardcoded pair);
  ports/cjson/oracle/cjson_modes.{c,h} + driver.c (the `set` mode);
  ports/cjson/rust/crates/core/src/dom.rs (`set_valuestring`, `set_number`,
  `value_double`, `get_object_item_mut`);
  ports/cjson/rust/crates/core/src/modes.rs (the `set` mode; `push_bytes` made
  NUL-truncating to match its C counterpart); ports/cjson/check.sh;
  ports/cjson/API-COVERAGE.md (ratchet 18 -> 16); skeleton/SPIKE.md (new);
  skills/porting-kit-module/SKILL.md; PLAYBOOK.md.

## 039. A value-comparing differential never touches the C's redundant state

*(2026-09-07, cJSON — module `dom-mutate-remove`, the six Detach/Delete entry points.)*

- **The structure.** cJSON's child list is doubly linked, and
  `parent->child->prev` does double duty as a **last-item cache** so
  `add_item_to_array` can append in O(1). It is denormalized state: nothing you
  can print depends on it, and every accessor answers correctly whether or not it
  is right.
- **What that does to a differential.** Every mode this port had was single-shot
  — one input, one operation, compare the bytes. Detach is precisely an operation
  that *rewrites* that cache, and a wrong rewrite changes no printed byte. The
  spike had already reproduced the shape (H1b): a corrupted cache returns
  success, prints an unchanged document, and cashes in on a **later, unrelated**
  call, where an append to document A lands in document B. A differential that
  compares only after the operation reports MATCH on exactly that.
- **The fix is not "compare harder", it is an op whose job is to CONSUME the
  cache.** The `seq` mode's input is a *program*, the descriptor is emitted after
  **every** step, and one of its seven ops — `app`, an append — exists for no
  other reason than that appending is the only operation that reads the last-item
  cache. Drop it and the mode compares the normalized view of the tree and
  nothing else, very thoroughly, forever.
- **The generalization:** *before designing a mode, ask what state the C keeps
  that no output depends on.* A last-item cache, a length stored beside a
  pointer, a memoized count, a free list, a dirty flag, a cached hash. For each,
  name the operation that consumes it and put that operation in the mode.
  Otherwise the gate is green over a field it never read — the LESSONS #26
  shape ("a gate judges only the surface the driver exposes") one level down,
  inside a data structure rather than across an API.
- **Corollary for any multi-step mode: emit the descriptor after every step, not
  only at the end.** A bug that corrupts state at step 2 and is masked by step 5
  is invisible to a final-state comparison — and masking is not hypothetical
  here: cJSON's own `cJSON_InsertItemInArray` carries an explicit
  *"return false if after_inserted is a corrupted array item"* guard, which is
  evidence this area has silently repaired itself before.
- **What it cost and what it bought.** The harness was the entire expense. The
  port itself needed no ledger entry at all — 48 matrix rows, 48 MATCH, the first
  module in four that diverges from shipped cJSON nowhere. That asymmetry is the
  argument for putting a new harness in the *scariest* module rather than the
  smallest one: `dom-mutate-place` now inherits it for free, which is exactly
  what MUTATION-API-SPIKE.md §4 predicted when it refused to bolt the sequence
  mode onto a cheaper increment.
- **Also worth keeping:** `cJSON_DetachItemFromArray` is **not array-only** — the
  index walk has no type check, so it takes the *n*-th member of an OBJECT and
  hands back a node still carrying that member's key. That is the fourth time a
  `dom.rs` doc comment has asserted a type check the C never performs
  (`get_array_size`, `get_array_item`, `add_item_to_array` were the first three).
  It was probed before a line of Rust was written this time, which is the only
  reason it did not become the fourth to ship wrong.
- **Kit change:** `skeleton/SPIKE.md`'s "Harness machinery the module will need"
  section now asks the redundant-state question by name, and `PLAYBOOK.md`
  Phase 4 and `skills/porting-kit-module/SKILL.md` carry the rule next to the
  differential gate.
- **Section amended:** skills/porting-kit-module/SKILL.md;
  ports/cjson/oracle/cjson_modes.h (the `seq` contract, incl. why `app` exists);
  ports/cjson/oracle/cjson_modes.c (`sb_step`, emitted per step);
  ports/cjson/rust/crates/core/src/modes.rs (`seq`);
  ports/cjson/rust/crates/core/src/dom.rs (the removal family);
  ports/cjson/check.sh (the module-13 block); skeleton/SPIKE.md; PLAYBOOK.md.
- **The rest of the increment**, which this lesson did not drive: `oracle/driver.c`
  (the `seq` dispatch), `spikes/detach_relink.c` + `spikes/run.sh` (the evidence
  that the four reachable detach entry points are safe), `oracle/probes-seq.json`
  and `oracle/matrix-seq.json` (48 each), `API-COVERAGE.md` (ratchet 16 → 9, and
  `cJSON_DetachItemViaPointer` moved to `out-of-scope`), `DIVERGENCES.md` (two
  structural eliminations and the `app` scope refusal), `MUTATION-API-SPIKE.md`,
  `README.md`, `progress.json`.

## 040. The oracle is your code too, and nothing was checking it

*(2026-09-08, cJSON — module `dom-mutate-place`, Insert + Replace.)*

- **What happened:** module 14's first probe program leaked. LeakSanitizer named
  `cJSON_New_Item`, and the cause was a rule nobody had written down:
  `cJSON_InsertItemInArray` and `cJSON_ReplaceItemIn*` adopt the new node only
  when they SUCCEED. On a negative index, a NULL item, a missing key or a
  non-container parent, the caller still owns it. Fine — that is what probes are
  for. The uncomfortable part came next: the identical ownership rule was about
  to be written three lines away in `oracle/cjson_modes.c`, the C driver the
  differential actually executes, **and nothing in the kit would have caught it
  there.**
- **Why not.** A leak does not change stdout. `diff_run` compares stdout, so it
  stays green. `diff_fuzz` compares stdout, so it stays green. The sanitizer gate
  runs miri and ASan over the *Rust* workspace, which is the port's declared
  memory-safety surface — and the C driver is not in it. The oracle is compiled
  plain, deliberately, because it has to behave like the shipped library.
  `ports/cjson/oracle` had been in that position for fourteen modules: about a
  thousand lines of hand-written C, sizing buffers and transferring ownership by
  hand, unchecked and clean only by luck and review.
- **The generalization:** *the code a harness adds in order to observe the
  subject is invisible to that harness's own verdict.* This is LESSONS #39's
  shape turned on the test rig instead of the library — there the C kept state no
  output depended on, here the harness has behavior no comparison depends on.
  Whenever you write code so a gate can watch something, ask what watches THAT.
  For a differential port the answer is not subtle: the driver is C, so run it
  under the sanitizers you already run on everything else.
- **Kit change:** a new control, `harnesses/oracle-sanitize/sanitize_oracle.py`,
  and a row in CLAUDE.md's table so `control-coverage` obliges every port's gate
  to call it. The port builds a sanitized twin of its own oracle
  (`oracle/build_asan.sh`, same sources plus ASan/UBSan/LSan) and the harness
  drives every matrix case through it, failing on any sanitizer report. Two
  fail-closed refusals it needs and would be worthless without: an empty case set
  (0-of-0, LESSONS #18) and an **uninstrumented** binary — a build that silently
  dropped `-fsanitize` would report clean forever, so the harness checks the
  binary for the sanitizer runtime and refuses one that has none. Both are
  mutation-sweep entries. `skeleton/check.sh` ships the step so a new port
  inherits it.
- **A smaller instance of the same bug, inside the new control.** Its self-test
  compiles a deliberately leaky fixture, and my first fixture did not compile —
  so the self-test printed `SKIP  no sanitizer-capable C compiler` on a machine
  that had *just* built a sanitized oracle. A broken test and a missing toolchain
  are not the same event, and collapsing them makes the second one a hiding place
  for the first. The probe now separates them: a compiler that cannot build the
  TRIVIAL fixture is a skip; one that builds it and then chokes on the real
  fixture is a FAIL.
- **What the module itself found**, all executed rather than read
  (`spikes/place_relink.c`): `cJSON_InsertItemInArray` with an index past the end
  does not fail — it falls through to `add_item_to_array` and appends. And
  `cJSON_ReplaceItemInObject` rewrites the replacement's key to the LOOKUP
  string before it looks anything up, so a case-insensitive replace of `a` in
  `{"A":1}` leaves `{"a":…}` and even a *failed* replace has already overwritten
  the caller's node. Both are pinned as probes. Neither is a defect; both are the
  opposite of what the function names suggest.
- **Section amended:** harnesses/oracle-sanitize/sanitize_oracle.py (new);
  harnesses/gate-mutation/mutate_gates.py (two entries);
  ports/cjson/oracle/build_asan.sh (new); ports/cjson/check.sh (step 4a);
  ports/cjson/oracle/cjson_modes.c (the placement ops' ownership handling);
  ports/cjson/rust/crates/core/src/dom.rs (the placement section);
  skeleton/check.sh; CLAUDE.md (control table); Makefile;
  skills/porting-kit-oracle/SKILL.md; PLAYBOOK.md.

## 041. "Subsumed by a safer construct" is a claim about the API surface you ported, not about the code

*(2026-09-13, cJSON — module `entry-opts`, the four parse/print options entry
points.)*

- **What happened:** module 4 ported cJSON's `printbuffer` and deliberately
  threw most of it away. The C's `ensure()` grows a manual byte buffer and
  guards the growth against integer overflow; `Vec` does both intrinsically, so
  the port kept `format` and `depth` and dropped the bookkeeping. The module
  header said so in as many words, with a good argument. Eleven modules later,
  `cJSON_PrintPreallocated` came up the queue — and it sets `noalloc`, in which
  mode `ensure` cannot grow and simply refuses. Its arithmetic *is* the
  function's success predicate. The port had to put all fifteen `ensure(needed)`
  call sites back.
- **The trap is that the original reasoning was correct.** It was not sloppy,
  and re-reading it would not have caught anything: for `cJSON_Print`,
  `cJSON_PrintUnformatted` and `cJSON_PrintBuffered` — every printer then on the
  contract — the accounting genuinely is unobservable. What changed was not the
  code, and not the argument. It was the **API surface**, and an entry point
  that does nothing new except *expose internal bookkeeping as a return value*.
- **The generalization:** when you drop C machinery as redundant, you are
  asserting "no caller can see this" — which is quantified over the callers you
  have ported. Unported entry points are not absent callers, they are
  *pending* ones, and an entry point's whole contribution can be to promote an
  internal invariant to an observable. So record **which entry points make the
  machinery redundant**, in the place you dropped it, and treat that list as a
  precondition to re-check when the API surface grows.
- **This is the design-side dual of LESSONS #26.** #26 says a gate judges only
  the surface the driver exposes — a claim about *testing*. This one says a
  simplification is only sound over the surface you have ported — a claim about
  *implementation*. Both fail the same way: silently, and only when the surface
  grows. #26's remedy was mechanical (the api-coverage gate). This one's is not
  yet, and saying so is better than pretending: the honest control today is that
  the unported list in `API-COVERAGE.md` is read as a list of *assumptions still
  outstanding*, not just work still to do.
- **The same module, the same shape, on the test side.** The port's parse error
  POSITION had never been on the compared contract — `driver.c` keeps error text
  off stdout deliberately, and the offset went with it. `cJSON_ParseWithOpts`'
  entire distinct behavior is `*return_parse_end`, so the `opts` mode had to
  compare it, and it diverged on the first run: cJSON's `parse_string`
  initializes `input_pointer` to `offset + 1` *before* it validates that the
  byte is even a quote, and its `fail:` label rewinds to that pointer
  unconditionally. So `{bad` reports 2 and the port reported 1. Latent since
  module 3, through six green gates, invisible until a mode printed the number.
  Fixed and pinned in the same change (`not_a_quote_reports_the_c_offset`).
- **What the module measured that the library will not tell you:** cJSON's own
  header says to "allocate 5 bytes more than you actually need" for
  `cJSON_PrintPreallocated` — an admission that it does not state its
  requirement. The requirement is `strlen(output) + 2`: `ensure` reserves a NUL
  slot *on top of* `needed`, so the obvious `strlen + 1` returns false. Every
  one of the fifteen sites works out to `offset_after + 2`, so the binding
  constraint is always the last one. The port proves it as a test over a corpus
  rather than implementing it as a closed form — the closed form is a theorem
  about *those fifteen values*, and a per-site model keeps working if they
  change.
- **Section amended:** ports/cjson/rust/crates/core/src/print.rs (the `limit` /
  `ensure` restructuring); .../parse.rs (`parse_with_length_opts`,
  `parse_with_opts`); .../string.rs (the offset fix); .../modes.rs (the `opts`
  mode); ports/cjson/oracle/{cjson_modes.c,cjson_modes.h,driver.c};
  ports/cjson/{check.sh,DIVERGENCES.md,API-COVERAGE.md,README.md,progress.json}.
  (`make_fixed_core.py` gained this module's third correction too, but the
  lesson it carries is #42's, so it is listed there.)

## 042. A corrected reference oracle can hide the bug it was built to reveal

*(2026-09-13, cJSON — module `entry-opts`.)*

- **What happened:** LESSONS #28 established the corrected reference oracle —
  when a divergence is *predicate-defined* (every NaN, every non-number target,
  and now every buffer length below the print boundary) there is no finite set
  of fingerprints to pin, so differential FUZZING runs against a C that shares
  the port's fix and any finding is real. `entry-opts` needed one: its
  partial-write divergence fires for a whole interval of buffer lengths.
- **The risk nobody had written down.** That oracle is a patch *I* wrote against
  the subject under test. If the patch is WIDER than the decision it encodes, it
  suppresses real divergences too — and it suppresses them invisibly, because a
  suppressed finding looks exactly like no finding. Three seeds × 20 000
  iterations of green is then evidence of nothing. The corrected oracle is the
  one control in the kit whose failure mode is *a clean report*.
- **The control:** fuzz the same mode against the **PRISTINE** oracle as well,
  and classify every finding **mechanically** — not by reading a few. For
  `entry-opts`: 25 distinct findings, and a script checked that each one differs
  in the `ppabuf` field alone, on a call where `ppa=0`, with the port's buffer
  all zeros. That is the ledgered class exactly, so the correction is narrow.
  Had the script found a 26th shape, the corrected oracle would have been eating
  it silently on every green run since.
- **Why mechanically matters.** The natural move is to eyeball the first few
  hunks, and the first few hunks are the common case by construction — the rare
  shape is the one that will not be in them. Parsing the descriptor's fields and
  asserting the diff key-set is cheap; it is also the only version of this check
  that scales past the point where reading stops being honest.
- **The generalization:** *any time a harness suppresses a known difference, the
  suppression's width is itself untested.* Ledgered fingerprints are safe here —
  they name exact inputs, so they cannot over-match. A patched oracle is not:
  it is a behavioral change with an unbounded blast radius, and it deserves a
  measurement, not an argument. Budget it as part of adopting the corrected
  oracle, in the same change, the way a fix gets its regression test.
- **Section amended:** ports/cjson/API-COVERAGE.md (the `opts` sweep table now
  carries a PRISTINE-oracle control row alongside the corrected-oracle rows);
  PLAYBOOK.md; skills/porting-kit-diff-fuzz/SKILL.md.

## 043. A correction's completeness is relative to the modes that exercise it

*(2026-09-20, cJSON — module `dom-add-parent` and the `seq` restriction lift.)*

- **What happened:** module 16 corrected the fuzz oracle for the
  `scalar-parent-child` class by patching two public entry points,
  `cJSON_AddItemToArray` and `add_item_to_object`. It then ran LESSONS #42's
  width control — fuzz against the PRISTINE oracle, classify every finding
  mechanically — and passed cleanly: 25 findings, all the ledgered class, none
  outside it. The correction was as wide as the class and no wider.

  It was also **incomplete**, and the very next change proved it. Lifting the
  `seq` mode's array-only restriction put `cJSON_InsertItemInArray` and
  `cJSON_ReplaceItemInArray` on the contract for the first time, and both reach
  the same malformed states by routes neither patch covers:

  * `Insert` falls through to the *static* `add_item_to_array` when the index is
    past the end (cJSON.c:2293), past both patched entry points. Measured on the
    corrected oracle: `ins -> number rc=1 size=1`, `ins -> object print={"":99}`.
  * `Replace` reaches `get_array_item`, which walks ANY node's child list — so
    on an object, index 0 finds the first MEMBER and the replacement, carrying
    no `string`, destroys its key: `{"x":1,"y":2}` becomes `{"":0,"y":2}`.

- **Why #42's control could not have caught it.** This is the part worth
  keeping. A width control asks "does the correction suppress more than the
  ledgered class?" and answers it by comparing against the pristine oracle
  *through a given mode*. An unpatched route that **no mode calls** produces
  zero findings in both oracles, so it contributes nothing to either side of
  the comparison. "0 findings outside the class" is therefore equally
  consistent with a perfect correction and a badly incomplete one. The control
  is not weak; it is measuring a different axis.

- **The generalization:** *a corrected oracle is only as complete as the set of
  modes that exercise the corrected behaviour, and that set grows.* Width and
  completeness are independent, and only one of them has a control. This is
  LESSONS #41's shape one layer down: #41 says a simplification is sound only
  over the API surface you have PORTED; this says a correction is complete only
  over the surface you EXERCISE. Both fail silently, and both fail exactly when
  the surface grows — which is the one moment nobody is looking at the old
  decision.

- **The habit that follows:** when a change puts a new entry point on the
  compared contract, ask which EXISTING corrections that entry point can reach,
  and re-derive them rather than assuming they transfer. Enumerate by call
  graph, not by name similarity: `Insert` and `Replace` do not mention
  `add_item_to_array` in their signatures and reach it anyway. Then patch per
  ROUTE, and record which route each correction closes.

- **Run it, do not argue it — including about your own patch.** I wrote, in two
  files, that `cJSON_ReplaceItemInArray` needed no correction because a
  non-array has no children to find. True of a scalar; false of an object. The
  gate's own diff-fuzz disproved it **109 iterations** after the lift. That is
  LESSONS #38 turned on the CORRECTION rather than on the subject under test:
  the correction is code too, and the half of it you reasoned about instead of
  running is the half that is wrong. Both claims were corrected in place rather
  than quietly dropped.

- **Kit change, and its honest limit.** `make_fixed_core.py` now carries a
  ROUTES table: per correction, which public entry points reach the corrected
  behaviour and which driver mode exercises each. That makes an unexercised
  route visible by inspection instead of leaving it implicit in a call graph
  nobody has drawn. It is **not** a mechanical check — I know of no cheap one
  that distinguishes "this route is unreachable" from "no mode calls it yet",
  which is precisely the distinction that matters. Saying so beats implying the
  gate covers it (the #41 precedent). The playbook and the diff-fuzz skill now
  ask for the completeness pass alongside #42's width pass.

- **Section amended:** ports/cjson/oracle/make_fixed_core.py (the ROUTES table);
  PLAYBOOK.md · Phase 4 step 3; skills/porting-kit-diff-fuzz/SKILL.md.

---

## 044. The name of a field is a key, and an unknown key opened the gate

- **Date:** 2026-09-20
- **Codebase:** the Porting Kit — `doc-check/check_lessons_pinned.py`, brought
  back from the lsof line that had vendored it
- **What happened:** a vendored copy of this kit needed a way to say that an
  IMPORTED entry's amendments happened in the lineage it came from, so it wrote
  `- **Section amended (source lineage):**` and the gate accepted it. That
  seemed fine, and the reason it seemed fine is the whole entry: **nothing
  accepted it.** `AMENDED_RE` matched the bare field exactly, so a parenthesised
  spelling was not an unrecognised field — it was *no field*, and the entry's
  obligations simply ceased to exist.

  Run against a fixture here, the primary line does the same thing:

  ```
  - **Section amended:** harnesses/x/bad.py            1 link checked, 1 unpinned  (rc 1)
  - **Section amended (source lineage):** …            0 links checked, 0 unpinned (rc 0)
  - **Section amended (anything at all):** …           0 links checked, 0 unpinned (rc 0)
  ```

  Any word in parentheses turns the gate off for that entry, and the run line
  announces it as `0 lesson→code link(s) checked` — this kit's own 0-of-0
  signature (LESSONS #18) printed as a pass. The exemption the vendored copy
  relied on was never designed; it was the absence of a check, and it was
  reachable by typing.

- **The general shape.** A format field's NAME is a key into the code that reads
  it, and a reader that recognises one key and silently ignores the rest fails
  in the direction that reads as success. `## 032.` vs `### #032` did this to
  the lesson-number checker in the other lineage; `LESSONS #14` vs `#14` as a
  continuation member did it to the citation expander; `harnesses/` vs `ports/`
  did it to this very harness's path prefixes (#19). Each time the artifact
  *looks* like it carries the thing, and each time the tool's answer is "I found
  nothing here" rather than "I do not understand this." **A parser over a
  human-written format needs a total function: known keys handled, unknown keys
  REPORTED.** Not ignored, and not guessed at.

- **The second half, from the same run.** The vendored copy also reported
  `6 aged path(s) skipped` — the harness's note for a file renamed out from
  under an append-only log, which is a correct and necessary allowance. None of
  the six had been renamed. All six were live `.github/workflows/*.yml` files
  that exist one directory ABOVE the vendored kit, because a vendored kit sits
  at `porting-kit/` inside its host and the workflows a lesson amends live in
  the host. Four of the six were genuinely unpinned. A skip is the one thing a
  gate says about work it did not do, and filing it under a name that explains
  it away converts an unknown into a settled fact: **every skip bucket needs a
  reason that is verified, not assumed.**

- **What the fix cost, and what it caught.** Three verdicts now, not one: does
  the amended file cite its lesson, is the field's spelling one this harness
  knows, and which roots is a path resolved against. Three gate-mutation rows
  for the same reason (#16 — one row pins only the union), and the first draft
  of the variant row **survived the sweep**: every fixture that exercised an
  unknown spelling also happened to be a non-imported entry, so the
  imported-entry verdict caught them all and the spelling check could be deleted
  with the suite green. The isolating case — imported *and* misspelled — is what
  pins it. Writing the check is not the work; finding the input that
  distinguishes it from the check beside it is.

- **Kit change:** `check_lessons_pinned.py` reads every `Section amended`
  variant, treats the bare field as the obligation, accepts `(source lineage)`
  as a designed exemption ONLY on an entry carrying `- **Imported:**` (counted
  and printed, never silent), and **fails on any other spelling**. `--also-scan
  DIR` (repeatable; KIT_ROOT tried first; a missing root is a hard failure, not
  an empty scan) resolves the host-repo paths a vendored copy's lessons amend,
  and `aged` / `resolved outside the kit` are separate numbers so they cannot
  merge again. Eight new self-tests, including that WITHOUT the flag the host
  file is silently skipped — the fail-open itself is a fixture, so dropping
  `--also-scan` from a vendoring repo's Makefile is a behaviour change rather
  than silence. Sweep: 27 gates, 0 survivors.
- **Section amended:** harnesses/doc-check/check_lessons_pinned.py;
  harnesses/gate-mutation/mutate_gates.py · MUTATIONS; Makefile · check-kit;
  README · harness table.

---

## 045. A fix made in a fork stays in the fork

- **Date:** 2026-09-24
- **Codebase:** the Porting Kit, closing the lsof kit-refresh arc — the
  retrospective, run against THIS kit rather than the copy the arc worked in
- **What happened:** the arc found two fail-open classes in one harness of the
  lsof line's vendored copy: a skip bucket whose reason was assumed (#44's
  "aged path(s)"), and a parser that silently dropped a spelling it did not know
  (#44's field variants). The retrospective's step 0 says run every harness
  against the real target, so this kit was probed for the same two classes — by
  execution, not by reading:

  | harness here | probe | result | fixed in the lsof copy? |
  |---|---|---|---|
  | control-coverage | gate names a control only in `# TODO: wire X here` | **RUN, rc 0** | yes, months ago |
  | *(none)* | a citation of an entry that does not exist, planted in a harness | **check-kit green** | yes — a whole checker |
  | c-flaw-scan | `fprintf(stderr, "can't stat() ", p)` | flagged toctou | yes, this arc |
  | control-coverage | a gate-table row naming no harness | **dropped without a word** | no |

  **Three of the four were already fixed** — in the copy. Step 4b of the
  retrospective says to send every harness fix a port forces back to the kit,
  and it assumes the port and the kit are one repository. They are not. A port
  vendors a COPY at `porting-kit/`; the fixes it forces land in the copy; and
  this kit, which is what the NEXT port copies, never hears of them. So the next
  port starts with fail-opens the last port already closed. Nothing flagged the
  gap — the two trees were simply never compared — and it was found here only
  because this pass diffed them (`cmp`, file by file) before probing.

  The one that was new is the row the control-coverage check silently dropped:
  `unsafe contained | #![forbid(unsafe_code)] on core`. **The first row of the
  non-negotiable table.** It names no harness, so it matched neither the script
  regex nor the directory regex and vanished — and the docstring above that code
  said a control "is reported as UNCHECKABLE, counted and listed, never silently
  dropped". True of the directory case; claimed of the set. That is the same
  overclaim the lsof line's entry 060 records about its own fix, now a third
  time in one arc: **a sentence about the member, written as a sentence about
  the class.** Nothing checks the attribute is present in `core` either — it is
  reported now, every run, as enforced by nothing here; it is not yet enforced.

- **Bringing a fix back is an import in the other direction, with the same trap.**
  The lesson-ref checker arrived carrying the lsof line's history — its entries
  022, 032, 033, 048, 056, 057. Four of those numbers do not exist here and the
  checker flagged them itself. The other ones **resolve**, and mean different
  lessons: this log's #22 is "a gate that can never pass", not a deleted heading.
  Existence is the only thing a destination log can check, which is the lsof
  line's entry 046 exactly, and this kit has no import checker to catch it. They
  were rewritten by hand as "the lsof line's entry NNN" — prose, not a citation.

  And a fix correct in one shape can be a false negative in another. The lsof
  scanner blanks string literals; the obvious port blanked them for every check
  here — which would have silenced `scanf("%s")`, whose evidence IS the literal.
  The lsof scanner has no such regex. Caught by reading this kit's check list
  before writing the port, and pinned so it stays caught.

- **And the method trap, during the probing.** One probe read `rc=0` for a
  threat model with a deleted section. The harness had failed; `$?` was `tail`'s,
  because the probe piped through `tail` before echoing it. Re-run unpiped: rc 1.
  The lsof line logged exactly that as its entry 059 — this log did not have it,
  and it happened here, in the pass meant to catch that kind of thing.

- **Kit change:** control-coverage reads only the EXECUTABLE text of a gate
  (comments, `name:` labels and bare YAML keys removed) and reports every table
  row naming no harness; the lesson-ref checker is brought back and wired into
  `check-kit`, with four mutation rows where the lsof line had one (existence,
  duplicate, gap, off-style heading — each fails open alone); c-flaw-scan blanks
  literal contents for the generic sink checks, except those whose evidence is a
  literal. Nine mutation rows new or re-aimed, 34 gates, 0 survivors. The
  retrospective gains **step 4c: diff every shared harness against every
  vendored copy**, with the command, the triage, and the reverse-import warning.
- **Section amended:** harnesses/control-coverage/check_controls.py;
  harnesses/lessons/check_lesson_refs.py (new here);
  harnesses/c-flaw-scan/scan_c_flaws.py; harnesses/gate-mutation/mutate_gates.py
  · MUTATIONS; Makefile · check-kit; PROMPTS/90-retrospective.md · step 4c;
  skills/porting-kit-retrospective/SKILL.md · 4c; PLAYBOOK · the compounding
  loop; README · harness table.

---

## 046. "Contained + documented" ran one check — the one that passes on unsafe in core

- **Date:** 2026-09-24
- **Codebase:** the Porting Kit — enforcing the control LESSONS #45 found reported
  as "enforced by nothing here"
- **What happened:** `#![forbid(unsafe_code)]` on `core` is the first row of this
  kit's non-negotiable table, and RETROSPECTIVE-lsof.md calls it the single
  highest-leverage line in a port. For the kit's whole life, deleting it failed
  nothing. The crate still compiled; `audit_unsafe.py` still passed — it checks
  that `unsafe` is *documented*, not that it is *absent*, so an `unsafe` block
  added to core afterwards with a `// SAFETY:` comment would have passed too.

  The audit skill's step 1 was titled **"Unsafe contained + documented"** and ran
  exactly one command: the documentation check. A step named for two properties
  that verifies one reads as covering both, and nobody reruns a step that looks
  complete. The kit had built the belief that containment was gated out of a
  title.

- **The grep trap was live in the shipped code.** Both core crates this kit ships
  quote the attribute in their `//!` header. Delete the real line and `grep
  'forbid(unsafe_code)'` still finds one hit per file. It caught me before the
  harness existed: scoping this work, I listed the cJSON `ffi` crate as one that
  forbids unsafe, from a grep hit that was its doc comment describing *core*. ffi
  is the one crate that must NOT forbid — it is the unsafe layer. The verdict now
  never comes from raw text; the crate head is tokenized as rustc reads it.

- **Every "does not count" was put to the compiler, not reasoned about.** rustc
  1.94 compiles `unsafe` in each of: `deny(unsafe_code)` beside a local
  `#[allow(unsafe_code)]`; the attribute inside a nested `/* /* */ … */`; the
  attribute only in a `//!` comment; `cfg_attr(test, forbid(unsafe_code))`. It
  rejects `unsafe` under `forbid`, a combined lint list, and `forbid(…, reason =
  "…")`, and refuses to build an inner attribute placed after an item. The gate
  agrees with the compiler on all eight — and those runs are the evidence, not the
  harness's own description of Rust.

- **Why a new script, not a flag on `audit_unsafe.py`.** control-coverage
  recognises a control by its script's name. `audit_unsafe.py` is already invoked
  by every gate, so a `--require-forbid` mode would read as RUN in a gate that
  never passes the flag — the granularity of the check above is the script, and a
  control added below that granularity is invisible to it. Worth knowing before
  the next control is added "as just an option".

- **Kit change:** `harnesses/unsafe-audit/check_forbid_unsafe.py` (new): the named
  crate must forbid `unsafe_code` on every target root (library, `src/main.rs`,
  each binary — each is its own crate), by an unconditional inner attribute or by
  the manifest lint, direct or workspace-inherited; each near-miss is reported by
  what was found. The CLAUDE.md row now names it, so control-coverage *requires*
  every port's gate to call it — a gate without the call fails (probed). Wired
  into `skeleton/check.sh`, `ports/cjson/check.sh` and `make check-kit` (the
  skeleton's own core must pass). The audit skill's step 1 runs both checks and
  says why there are two. Five mutation rows, one per verdict that fails open
  alone; 39 gates, 0 survivors. control-coverage: 10 invoked, 1 uncheckable (the
  fuzz directory) where it was 9 and 2.
- **Section amended:** harnesses/unsafe-audit/check_forbid_unsafe.py (new);
  skeleton/check.sh; ports/cjson/check.sh; harnesses/gate-mutation/mutate_gates.py
  · MUTATIONS; harnesses/control-coverage/check_controls.py (docstring); CLAUDE.md
  · control table; Makefile · check-kit; README · harness table;
  skills/porting-kit-audit/SKILL.md · step 1.

---

## 047. #45 described the other copy without running anything there

- **Date:** 2026-09-25
- **Codebase:** the Porting Kit — correcting LESSONS #45, found when the lsof line
  imported #45 and #46 (its entry 064)
- **What happened:** #45 said of the lsof copy's scanner: "The lsof scanner has
  no such regex." That was false. It has `\bscanf\s*\([^)]*%s`, and its literal
  blanking — the fix #45 brought here — had silenced it. Probed in the lsof tree
  before importing anything back:

  | fixture | lsof scanner | its regex on the raw line |
  |---|---|---|
  | `scanf("%s", b);` | no hit | matches |
  | `fscanf(stdin, "%s", b);` | no hit | `\bscanf` never matched the family |
  | `sscanf(b, "%s", b);` | no hit | — |

  So the false negative #45 congratulated this kit on avoiding was live in the
  copy the fix came from, from the day its blanking landed. #45's table also
  listed the literal fix as "fixed in the lsof copy, this arc": true, and the fix
  was defective there. Nothing was hidden — lsof's only `scanf`-family call is
  `sscanf(fp[0], "%" SCNx64 …)`, with no `%s` — but the scanner every lsof-shaped
  port would have inherited could not see the classic unbounded read at all.

- **How it was written.** #45 is an entry about re-probing what crosses between
  the two copies, and it probed carefully in one direction: it caught the false
  negative HERE by reading this kit's check list before porting. Then it made a
  claim about the OTHER copy from a read of its structure — "structured
  differently" became "has no such regex" — and never ran that copy's scanner on
  the one fixture that would have settled it. The lesson it was writing applied
  to its own sentence, and nothing checks sentences.

- **And the carve-out had a false positive.** Keeping literals for the `scanf`
  check re-admitted what the blanking existed to exclude: a function name inside
  a message. `puts("scanf(%s) is prose")` was flagged here, and in lsof once it
  was fixed the same way. #45's fixture put `strcpy` and `system` in a message,
  never `scanf`, so the one check that reads literals was the one never tested
  against a literal naming it. A match now counts only if its call name is code:
  the two masks are offset-aligned, so a name inside a literal is blank in the
  literal-free one.

- **Kit change:** c-flaw-scan: the call-must-be-code rule, a fixture line with
  `scanf(%s)` inside a message (including after an escaped quote), and the
  comment that repeated #45's claim corrected. The self-test was seen to fail
  without the rule. One mutation row for its dangerous direction — skipping every
  match silences the check; 40 gates, 0 survivors. cJSON's C 25 → 25 and lsof's
  398 → 398: neither tree has the case, so this is for the next port. Step 4c now
  says a claim about the other tree is a run owed in the other tree.
- **Section amended:** harnesses/c-flaw-scan/scan_c_flaws.py;
  harnesses/gate-mutation/mutate_gates.py · MUTATIONS;
  PROMPTS/90-retrospective.md · step 4c.

---

## 048. "One row per verdict" was a convention, and the audit counted harnesses

- **Date:** 2026-09-25
- **Codebase:** the Porting Kit itself — after the lsof line's scanner shipped a
  verdict with no mutation row (its entry 064)
- **What happened:** LESSONS #16 set the rule: one mutation row per verdict that
  fails open alone. Nothing enforced it. The table audit (#25) asks whether a
  HARNESS has a row, never whether each verdict does. In the lsof line's copy of
  this kit, its entry 064 put a call-must-be-code rule into the scanner's verdict
  function with a fixture and no row, and the audit could not see it: the
  scanner already had two. This kit carried the same rule with a row only
  because #47 added one by hand.

  So the sweep now finds the verdicts itself. A verdict function is one holding
  a row's target. Every decision in it — an if/while/conditional test, a
  comparison, an and/or and each operand, a `not` — is forced True, then
  False, and the harness's self-test must go red. Run over this kit for the
  first time: 476 mutants in 27 verdict functions across 20 harnesses, and 144
  of them — 116 decisions in 23 functions — left the self-test green. Three,
  read to see what the number means:
  - **api-coverage's ceiling.** With nothing unported, `ratchet_holds` passes
    any declared ceiling. "Slack is not a pass" is pinned only for a non-zero
    count, so a stale ceiling of 3 over an empty surface — room for three
    ungated symbols to arrive later — passes the self-test either way.
  - **diff_run's timeout note** is part of a divergence's ledger fingerprint,
    and nothing checks it.
  - **control-coverage's `control in t`** can never matter: the basename is a
    suffix of the path, so `base in t` already holds. An equivalent mutant —
    the kind a ledger line exists to explain.

  None was triaged here. All 144 go into `harnesses/gate-mutation/unpinned.jsonl`
  as a dated baseline, and each line says so. The sweep fails on an unpinned
  decision the file does not name, and on a line that no longer names one —
  pinned since, or moved — so the file can only shrink. It ran three times
  with the same 144, and the keys (function, source line, expression; never a
  line number) came out identical on Python 3.10 through 3.13.

- **And on itself.** Run over its own new code, the sweep found the new checks
  pinned only in bundles: the misspelled-field fixture also dropped `why`, so
  the unknown-field check was never tested alone — #44's class, inside the fix
  for it. It found two older rules no fixture pinned: a table gap failing the
  run (the self-test called `coverage_gaps` directly and never through the
  sweep — #31's use-versus-mention, in the harness built to catch it), and a
  hand row that crashes its self-test being a hard error. All are pinned now.
  What still survives there is report text, worker counts and guards no input
  reaches.

- **Where it stops.** Helpers a verdict function calls are plumbing and are not
  enumerated: in this kit they are hundreds of parser bounds checks, and
  LESSONS #20 says their bugs are a different search. A verdict moved into a
  helper escapes unless its call site is itself a decision. Bash harnesses keep
  hand rows only. The sweep adds about two minutes to `make check-kit` on four
  cores.

- **One copy per mutant.** The first draft gave each worker thread one kit copy
  and restored the file after every mutant. The lsof line's entry 066 is the
  reason not to: its hand-rolled drivers restored in place, a mutant survived
  its restore, and later mutants reported kills they had not earned — masking a
  real survivor behind them. Every mutant now gets a fresh copy, as every hand
  row always has; a fixture whose mutant writes into its copy passes on that
  and fails on the draft. The ledger came out the same 144 both ways, so this
  kit had not been fooled — but it cost about 20 seconds to stop hoping so.

- **Kit change:** gate-mutation: verdict functions read from the whole table;
  decisions enumerated (constants and f-string interiors skipped); a threaded
  sweep with a fresh kit copy per mutant; a crash or hang counts as caught, and
  a hang's whole process group is killed — killing only the child left a
  grandchild holding the pipe, and the fixture for it waited 60 s without the
  fix; the ledger parsed fail closed (missing or empty field, unknown field,
  bad `to` or `n`, duplicate, non-object line — each a hard error, each with
  its own fixture); new and stale both fail; `--rows-only` for a quick row
  check. The self-test grew from 9 checks to 45. `unpinned.jsonl` holds the
  144-line baseline.
- **Section amended:** harnesses/gate-mutation/mutate_gates.py;
  harnesses/gate-mutation/unpinned.jsonl; README.md · harness table.

---

## 049. #48's ledger was a file type the citation checker never read

- **Date:** 2026-09-25
- **Codebase:** the Porting Kit — found when the lsof line imported #48 (its
  entry 069) and hit a lesson-number collision the same day
- **What happened:** #48's `unpinned.jsonl` cites #48 on every line — 145
  citations here. `check_lesson_refs.py` scans a fixed list of file types, and
  `.jsonl` was not on it, so none of those citations was checked: a mistyped
  number in a `why` would have passed. The collision resolver in the lsof line
  walks with the same list. When another branch took the number that line's
  copy of #48 held, the resolver moved the entry and repointed every citation
  to it in every file it scans — and planned to leave all 204 lines of that
  ledger citing the other branch's lesson, with every check green.

  It is the lsof line's entry 057 again: a Makefile, outside the same list,
  kept stale citations through a renumber. That fix added one file type. The
  class is "a new file type that cites lessons", and #48 made one without
  asking whether the checker could read it.

- **Kit change:** `.jsonl` is scanned, pinned by a fixture that fails without
  it; 662 → 810 citations checked, 0 problems. Separately, a fix that missed
  #36's merge by seconds lands here: the decision sweep's compile check
  silences compile-time warnings, which a valid mutant such as `((True))[2]`
  printed into check-kit's output.
- **Section amended:** harnesses/lessons/check_lesson_refs.py · SCAN_EXTS.

---

## 050. The ledger was a list of fail-opens, and a count could not say which

- **Date:** 2026-09-26
- **Codebase:** the Porting Kit — triaging #48's decision ledger, line by line
- **What happened:** #48 recorded 144 unpinned decisions as untriaged debt:
  a number, with three lines read to see what it meant. Reading all of them
  meant, for each, either a fixture that fails under the mutant or a reason
  it cannot or need not be pinned. Of the 144, 104 were pinned (one in #38's
  api-coverage fix), 7 went with code that was fixed or removed, and 33 stay
  with a reason: 15 equivalent, 17 report, 1 stricter. The ledger's header
  now defines those three kinds and forbids them for anything a verdict, an
  exit code or another tool depends on.

  The count had hidden a list of gates that could pass wrongly:
  - **the differential's normalizer.** Forcing strip_blank's test on dropped
    every line, so any two outputs compared equal, and strip_blank=True is
    diff_run's own setting. Every other option was pinned in the direction
    that masks nothing extra, and none in the direction that masks too much.
  - **the unsafe audit.** Any comment above a block documented it, and the
    scan window was never enforced. Not in the ledger but found beside it:
    the audit split lines where rustc does not (on a form feed), so one \f
    shifted every later block onto its neighbour's SAFETY comment.
  - **probe verify** passed an oracle whose exit code drifted while its stdout
    held. That is half of its own crown verdict.
  - **progress** advanced a module on an EMPTY diff report. The predicate's
    comment said it must not.
  - **perf_gate** read an oracle timeout as OK, because a fast Rust looks
    fast beside a hung C. **lib_diff** read a C crash as MATCH when both
    sides came back empty.
  - **check_skills** passed a skill with no description. **lessons-pinned**
    let a bare `#8` ("fixed in PR #8") pin lesson 8.
  - **forbid-unsafe**: a forbid inside `/*xx…*/` read as live under a
    misread close. **diff_run**: stdout could drop out of the fingerprint
    a ledger pin locks.

- **The shape they share** is #16's: the fixture asked one question that
  many failures answer. Probe's verify checks, golden's statuses, the threat
  model's stub and sanitize's missing oracle all asked "did it exit 1?", and
  any failure anywhere said yes. The other shape is an option tested in one
  direction only: --with-stderr, --no-require-instrumented, --also-scan and
  each normalizer flag had a fixture showing they work when asked, and none
  showing they stay off when not asked.

- **Behaviour changed, each with a fixture that fails on the old code:**
  golden fails an UNREADABLE .rc sidecar (it warned, and CI reads no
  warnings); lesson-refs fails a log with no entries (0-of-0);
  control-coverage reports a table row with an empty first cell (it vanished,
  which #45 exists to stop); audit_unsafe and the C scanner split lines on
  "\n" only. check_skills' placeholder skip was dead code, since PATH_RE
  cannot match what it looked for. It is removed, and a fixture pins how
  placeholders really behave.

- **Kit change:** fixtures in sixteen harnesses' self-tests, each seen
  failing under its mutant; the five behaviour changes above; the ledger
  down to 34 lines, each with a reason of a defined kind, and a header that
  says what the kinds are.
- **Section amended:** harnesses/differential/normalize.py;
  harnesses/differential/diff_run.py; harnesses/unsafe-audit/audit_unsafe.py;
  harnesses/unsafe-audit/check_forbid_unsafe.py;
  harnesses/c-flaw-scan/scan_c_flaws.py; harnesses/probe/probe.py;
  harnesses/progress/progress.py; harnesses/perf/perf_gate.py;
  harnesses/library-differential/lib_diff.py; harnesses/golden/golden.py;
  harnesses/oracle-sanitize/sanitize_oracle.py;
  harnesses/lessons/check_lesson_refs.py;
  harnesses/doc-check/check_lessons_pinned.py;
  harnesses/control-coverage/check_controls.py;
  harnesses/threat-model/check_threat_model.py; skills/check_skills.py;
  harnesses/gate-mutation/unpinned.jsonl.

---

## 051. The normalizer hid every column the port aligned the other way, and golden locked format through it

- **Date:** 2026-10-03
- **Codebase:** the Porting Kit — bringing over the lsof line's entry 070, plus
  the second consumer of the same case schema that this copy has and that one
  does not use
- **What happened:** the differential normalizes both outputs before
  comparing them. It applies the masking rules, collapses runs of blanks and
  strips trailing ones. The collapse is what lets two formatters be compared
  at all, and it also hides every difference of layout. The lsof line found
  this by reading the C's printing code, not through the gate. Its port had
  left-aligned five columns that the C right-aligns, on every line of every
  table, and all 205 differential cases matched through it. With the renderer
  fixed, comparing spacing found 204 of 205 byte-identical, plus one real bug
  the collapse had hidden (a trailing space on one row kind). Its fix is a
  per-case `keep_whitespace = true`, brought over unchanged: the runner
  compares that case's spacing, a non-boolean value is refused so a typo
  cannot mean "collapse", and a mutation row makes ignoring the key a
  survivor.

  This copy has a second reader of the same matrix that the lsof line does not
  use: `golden.py`, whose docstring calls it the tool for locking output
  *format*. It normalized capture and replay the same collapsing way, so a
  `keep_whitespace` case would have been compared spacing-intact by diff_run
  and captured collapsed by golden, green on any alignment. A key that one
  reader honours and another silently ignores is not a control. golden now
  builds its one normalizer from the case: the key is honoured on capture and
  on replay, with fixtures in both directions and a mutation row of its own.

- **The rule.** Normalize what varies between runs, and nothing else. Spacing
  is output for a tool that prints a table, so once the port matches, compare
  it byte for byte. When a case key is added, find every harness that reads the
  same matrix: the kit's verdict is the strictest reading it gets anywhere, and
  the loosest reading is the one a port will hit.
- **Kit change:** `diff_run.py` takes a per-case `keep_whitespace`, refuses a
  non-boolean value, and has the lsof line's fixtures unchanged: spacing
  matches without the key, diverges with it, and still matches identical
  output. `golden.py` reads the key through one `_normalizer` shared by
  capture and replay. It has fixtures for a default case (captured collapsed,
  spacing-only drift matches) and for a keep case (captured as printed,
  spacing-only drift fails). There are two mutation rows,
  `diff-keep-whitespace` and `golden-keep-whitespace`. The PLAYBOOK Phase 2
  bullet says to mask only what varies, in the same four lines. The oracle
  skill's normalization step says the same.
- **Section amended:** PLAYBOOK · Phase 2; harnesses/differential/diff_run.py;
  harnesses/golden/golden.py; harnesses/gate-mutation/mutate_gates.py;
  skills/porting-kit-oracle/SKILL.md.

---

## 052. A stale verdict read off one run in a busy pool is noise the gate cannot repeat

- **Date:** 2026-10-03
- **Codebase:** the Porting Kit, bringing over the lsof line's entry 073 (its
  CI, on this kit's decision sweep)
- **What happened:** lsof's `kit integrity` job went red on a kit tree that
  had passed two days before. The sweep (#48) called one decision-ledger line
  stale. That evening a commit that touched no kit file failed the same way,
  naming a different decision in the same function, and passed when the job
  was run again. Neither decision can change what its self-test observes:
  one is unreachable as written, and the other only starts a walk that skips
  every file. So no fixture killed them. The self-test failed, or overran its
  budget, about once per sweep on the shared runner, and the sweep took that
  one run's word.

  The sweep here has the same shape: one self-test per CPU at once, each on a
  budget of ten times a baseline measured with nothing beside it. Its CI has
  not hit this yet. That is luck, not a property of the gate. "Stale" claims
  that a fixture now kills the decision, and a fixture kills it on every run.
  One run in a shared pool cannot show that.
- **The rule.** A verdict that fails a gate must be one the gate can repeat.
  When a failure rests on a single run in a shared, parallel environment, run
  it again alone before failing on it. When the two runs disagree, report
  that with the output, rather than failing on noise or swallowing it.
- **Kit change:** `mutate_gates.py`, taken from the lsof line by a three-way
  merge against its pre-change text. `sweep_decisions()` takes the ledger's
  keys as `confirm`. A ledgered decision that is caught or hangs in the pool
  runs again alone, on the same budget. A kill the second run repeats stands,
  and the line is stale as before. One it does not leaves the line standing
  and goes into `unstable` with the tail of the self-test's output. The text
  report prints those as UNSTABLE, which does not fail the run, and `--json`
  carries them. Nothing re-runs unless a ledgered decision dies, so a clean
  sweep costs what it did. The self-test gains the lsof line's toy, whose
  self-test fails once per sweep, or with `--stall` overruns its budget, with
  both its decisions in the ledger. Each of four breakages turns this copy's
  self-test red, each checked here: removing the confirmation, confirming
  kills but not hangs, dropping the report, and not passing the ledger's keys.
- **Section amended:** harnesses/gate-mutation/mutate_gates.py ·
  sweep_decisions, run_gates, self-test; README.md · gate-mutation row.

---

## 053. A fallback written for one input fired only for another

- **Date:** 2026-10-03
- **Codebase:** the Porting Kit, bringing over the PLAYBOOK rule of the lsof
  line's entry 075 (lsof-rs's path arguments)
- **What happened:** lsof-rs matched a path argument by device and inode, as
  the C does, and also compared each row's NAME with the argument. That
  comparison was meant for Unix sockets, which the C finds by their bound
  path. But a socket's NAME is that path plus a `type=` tail, so it never
  matched one. It did match a file at the same path in another mount
  namespace, which is a different file and one the C does not match. The
  differential had no socket named by its path and no second namespace, so
  neither half showed. A review of the fix found the same shape in the new
  code. An exemption by path prefix was sound for fd link targets, which the
  kernel makes canonical. It was reused on bound paths, which are text a
  process chose, so `//`, `/./` or a symlink got past it.
- **The rule.** A fallback, an exemption or a second matching rule is a
  feature of its own. Name the input it is for. Give the matrix one case where
  it must fire for that input, and one where another input must not reach it.
  A check that holds for values from one source does not hold for the same
  type from another until the property it relies on is checked there too.
- **Kit change:** PLAYBOOK Phase 4, step 2, asks for the two cases. The step's
  timeout sentence is tightened to make room. The PLAYBOOK grows by one line,
  to 404.
- **Section amended:** PLAYBOOK · Phase 4 "The module port loop", step 2.

---

## 054. Asked about input that is missing, misspelt or empty, this kit's gates passed where the lsof line's had

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, checked against the lsof line's entries 080,
  082 and 084 and against its own code
- **What happened:** the lsof line's retrospective asked each gate it runs what
  it does with input that is missing, misspelt, empty, or present only as a
  description, and closed nine fail-opens. Its copy of a shared harness is a
  separate file, so each fix stopped at the copy it was made in. The same
  questions, put to this kit, found:
  - `audit_unsafe.py`, a hard gate, given a directory that is not there,
    printed `unsafe blocks: 0` and exited 0. It also skipped every path with a
    `target` component, so a checkout under `/build/target/` audited nothing.
  - `diff_run.py` ignored a case key it did not know: `keep_whitespce = true`
    ran the case without the comparison it names, and it still MATCHed.
  - `check_controls.py` counted `x.py --self-test` as running the control.
  - Three `bash -n "$0" && echo PASS` checks passed a script that does not
    parse: under `set -e`, a failing command inside `&&` does not stop it.
  - `diff_fuzz.py --max-time` alone stopped at 1000 iterations, so the CI
    template's nightly 1800-second sweep ran for about five seconds. A zero
    budget fuzzed nothing and reported clean, and fixed arguments that start
    with `-` could not be passed at all.
  - The documented fuzz-ledger form, `- [x] fuzz:<desc> [sha256:…]`, names
    every entry `fuzz`, so the second entry stops the run.
  - The CI template a port copies never invoked five of the eleven controls
    `CLAUDE.md` declares, and nothing in check-kit read it.

  And three the lsof line had not met. `progress.py` refused a 0-of-0 unsafe
  report by reading `blocks_found`, a key `audit_unsafe.py` never wrote, with a
  default of 1, so every real report passed the guard. Its self-test was green
  because its fixtures were dicts written by hand, and they carried the key.
  `check_doc_flags.py`, given a root that does not exist, printed "0 checked,
  0 drifted" and passed. `skeleton/check.sh` said it shipped with every control
  wired and ran no cargo-fuzz, and its progress step said it replayed the
  ingest into a scratch table while it ingested into the committed one. The
  adler32 example set `sanitized` by hand, which LESSONS #24 rules out, and
  then said it had cleared every gate.
- **The rule.** For every gate, feed it a missing path, a misspelt key, an
  empty input and a description in place of the thing, and make each one a
  failure with a fixture. Build a fixture from the producer's real output, not
  a dict written to suit the consumer: a fixture that carries a key the
  producer never writes pins the bug in place. And a fix to a harness two kits
  share is still open in the other copy: when either line closes a fail-open,
  check the other line's copy the same day.
- **Kit change:** `audit_unsafe.py` refuses a missing or non-Rust path (exit
  2), counts the files it read, and skips cargo's build directory by its
  `CACHEDIR.TAG`. `diff_run.load_matrix` refuses an unknown case key; the known
  set includes golden's `expect_*` keys and PLAYBOOK's `mods`, and `lib_diff`'s
  vectors, a different schema, do not come through it. `check_controls.py` does
  not count a `--self-test` or `--check` invocation. The three `bash -n` checks
  fail. In `diff_fuzz.py`, `--max-time` alone runs for its time, a zero budget
  is refused, fixed arguments go after `--`, and the ledger form is
  backtick-quoted wherever it is documented or printed, with two quoted entries
  in the self-test. `progress.py` counts `documented`, and its fixtures come
  from `audit_unsafe.py --json`. `check_doc_flags.py` exits 2 on a root with no
  harness or no document. The CI template invokes every declared control and
  drops its `ubsan` step, which ran Miri a second time. check-kit runs
  control-coverage over the template, checks that the skeleton's `cli` forbids
  unsafe too, and runs the skeleton gate's `--check`. `skeleton/check.sh` gains
  a cargo-fuzz step (a loud SKIP without the tool, a failure with no target),
  emits the unsafe report, and replays the ingest. adler32 earns `sanitized`
  from a Miri report when Miri is installed. `mutate_gates.py` gains a row for
  each new verdict.
- **Section amended:** harnesses/unsafe-audit/audit_unsafe.py;
  harnesses/differential/diff_run.py; harnesses/control-coverage/check_controls.py;
  harnesses/sanitizers/run_sanitizers.sh; harnesses/supply-chain/run_supply_chain.sh;
  harnesses/skeleton-check/check_skeleton.sh; harnesses/diff-fuzz/diff_fuzz.py;
  harnesses/progress/progress.py; harnesses/doc-check/check_doc_flags.py;
  harnesses/gate-mutation/mutate_gates.py; harnesses/ci/porting-ci.template.yml;
  skeleton/check.sh; skeleton/crates/cli/src/main.rs; examples/adler32/run.sh;
  Makefile · check-kit.

---

## 055. Three documents said every gate was wired, and none of them had run the tool that counts

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit — every document, docstring, template and port
  record checked against the code, the Makefile and CI, after the lsof line's
  entry 080 found about 200 stale claims in its own copy
- **What happened:** three readers took one area each and put every concrete
  claim to the line of code, the recipe or the run that would make it true: a
  path, a flag, a verdict word, an exit code, a count, a behaviour. About forty
  had stopped being true, several in more than one file. "ASan/UBSan" stood in
  seven documents, though rustc has no UB sanitizer and the `ubsan` mode has run
  Miri since LESSONS #22. The PLAYBOOK told a porter to run `progress.py --init`,
  a flag that does not exist, and `check_doc_flags.py` missed it because the
  script and the flag sat on different lines. The PLAYBOOK's control table, a
  copy of `CLAUDE.md`'s, lacked four of its controls and still called the flaw
  scan a Phase-0 review. The cJSON manifest named driver modes that do not
  exist, and five rows named modes that exist but that no case drives.

  The worst were the claims of completeness. `CLAUDE.md` said the gates were
  "wired into CI"; the README said the example went "through every gate"; the
  skeleton gate said it shipped "with every control already wired". None was
  true, and each could have been checked in one command: control-coverage over
  the CI template reports five controls NOT RUN. The checks that read prose
  check its shape: that a flag is defined, that a path or a lesson exists. None
  of them checks that a sentence is true.
- **The rule.** The lsof line's entry 080 holds here: a document that restates
  the code is a second copy, and the copy drifts. Point at the source, state a
  count only where a check derives it or with its date, and audit the rest
  sentence by sentence. A claim of completeness ("every gate", "all controls",
  "wired into CI") gets written only after running the tool that counts, and is
  then kept true by putting that tool in check-kit.
- **Kit change:** each claim was fixed where it stood, after checking it
  against the code. The PLAYBOOK's control table now points at `CLAUDE.md`'s
  and keeps only the harnesses around it, which brings the PLAYBOOK back to 400
  lines. The README's harness table gains its four missing rows (api-coverage,
  control-coverage, oracle-sanitize, probe). Dated corrections, not rewrites,
  where a port record's history is now misleading. The harness docstrings that
  named a flag, an exit code or a category the code lacks (perf_gate,
  sanitize_oracle, run_supply_chain, run_sanitizers, check_controls, probe,
  cando_diff, lib_diff, scan_c_flaws) say what the code does, as do comments in
  the cJSON port's code and in this repo's workflow. `scripts/lift-to-c2rust-port.sh`
  is deleted: the lift is done, and its `FORCE=1` would push the lsof line's
  copy over this kit. The cJSON port's real gaps are recorded, not closed:
  five case-sensitive utils modes no case drives, `cJSON_Parse` and
  `cJSON_GetErrorPtr` compared only through other entry points, and no cargo-fuzz
  target at all, so its `fuzzed` rung rests on the differential fuzzer.
- **Section amended:** CLAUDE.md · the gates; README.md · Start here, Harnesses;
  PLAYBOOK.md · Phase 0, Phase 3, Phase 4 step 4, Cross-cutting safety controls;
  SECURITY-CHECKLIST.md; OPERATING-GUIDE.md §0, §2, §4, §5;
  CROSS-PLATFORM-CAVEATS.md; ARCHITECTURE-TEMPLATE.md;
  C-to-Rust-Playbook-Best-of-Both.md; PROMPTS/10-module-port.md;
  PROMPTS/90-retrospective.md · step 3; skills/porting-kit-audit/SKILL.md,
  skills/porting-kit-cflaw-scan/SKILL.md, skills/porting-kit-diff-fuzz/SKILL.md,
  skills/porting-kit-module/SKILL.md; skeleton/FLAW-SCAN.md,
  skeleton/DIVERGENCES.md; examples/adler32/README.md; the cJSON port's
  README, API-COVERAGE, THREAT-MODEL, FLAW-SCAN and DIVERGENCES.

---

## 056. Every case the matrix could spell agreed, and the rules were wrong on the first it could not

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, bringing over the lsof line's entries 076, 077,
  078 and 081 (its port lsof-rs, 2026-10-03 → 2026-10-04)
- **What happened:** four rules in lsof-rs matched the C on every case in the
  differential, and each was wrong on an input the matrix had no way to hold.
  Every list option was split with `filter(|s| !s.is_empty())`, so an empty
  item vanished, where the C reads an empty `-p` item as PID 0: `lsof -p ,`
  looked for PID 0 in the C and listed the whole host in the port. Path
  arguments went through `canonicalize()`, where the C uses its own `Readlink()`;
  the two agree on an absolute path with no `.`, `..` or relative link, and every
  path in the matrix was one, because the runner started every case in its own
  directory and so no case could name a relative path. Two cases meant to show
  that a run with nothing to list goes on matched because both binaries exited 1
  with empty output, for opposite reasons, and one of them had been recorded as
  a C defect because the C's options end at the first name and the case put a
  name first. And a fixture that bind-mounted a file changed the mount table
  every other case read, so a case that never named it diverged. None of the
  four showed while the cases were written; each was found by measuring the C on
  the input the rule was about.
- **The rule.** Splitting input is a decision about what it means: give every
  list an empty item in each position, a lone prefix, an unnamed separator, a
  repeat and mixed kinds. Spell a path every way a user types it, and where the
  C uses a helper of its own, port the helper and use the C's function as its
  oracle. A case whose outcome is silence needs something to list that its claim
  would change, and a recorded C defect that depends on argument order needs the
  options first. A fixture that changes shared state is an input to every case:
  judge it by the whole matrix.
- **Kit change:** `MATRIX-CHECKLIST.md` (new) holds these rules beside the
  matrix detail that had lived in PLAYBOOK Phase 4 (LESSONS #39, #53) and the
  corrected-oracle procedure of step 3 (LESSONS #28, #42, #43); the PLAYBOOK keeps
  a summary and every citation. `diff_run.py` takes a per-case `cwd`, the
  directory both binaries start in: a case naming one that is not there, or that
  is not a string, is an infra error, and a binary named by a relative path is
  still the one beside the harness (the lsof line's CI broke on that). The key
  joins the known set, and `sanitize_oracle.py` honours a case's `cwd` and
  `env`, which it had ignored, so the sanitized oracle runs the input the
  differential compares. Each is pinned by a self-test fixture. With a
  gate-mutation row on `cwd`, `run_one` is swept for the first time, and the
  sweep found its stdin handling unpinned since LESSONS #11: no fixture fed a
  case a `stdin` string, or showed that a case with none reads EOF rather than
  the harness's own stdin. Both are fixtures now; the one decision in each
  runner that only re-resolves an absolute path is ledgered as equivalent.
- **Section amended:** harnesses/differential/diff_run.py · run_one, self-test;
  harnesses/oracle-sanitize/sanitize_oracle.py · run_case, self-test;
  harnesses/gate-mutation/mutate_gates.py · diff-case-cwd;
  MATRIX-CHECKLIST.md; PLAYBOOK · Phase 4 step 2.

---

## 057. A faithful port brought the C's costs with it, to input a user chose

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, bringing over the lsof line's entry 079
- **What happened:** lsof-rs ported the C's `Readlink()` and its `+D` walk
  faithfully, and took on two costs the code they replaced did not have.
  Spelling every mount's source with `Readlink()` re-read the whole path once
  per link it replaced, so a source of 3,894 bytes ending in 20 links took two
  seconds per mount on every run. And `+D` following links let a tree of links
  to itself make each name longer than the last, so the walk's limit of 200,000
  entries let it reach 1.1 GB. The differential and the unit tests passed: they
  measure answers, not costs.
- **The rule.** A port that takes on the C's behaviour takes on its costs. For a
  routine that runs on data a user can choose, measure its time and memory on
  the worst such input at each place it runs, run it only where its answer is
  used, and bound what it keeps by size, not only by count.
- **Kit change:** SECURITY-CHECKLIST, per module: "Bounded cost on hostile
  input".
- **Section amended:** SECURITY-CHECKLIST · Per module (Phase 4 gates).

---

## 058. A kill table that cannot be run again is a claim, and a mutant left in the tree reads as a kill

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, bringing over the lsof line's entries 026, 059,
  066, 083 and 086 and the harness they built, `mutate_port.py`
- **What happened:** the lsof line's playbook asked each change to mutate the
  cases it wrote, one plausible wrong version of each rule, and to record which
  case killed each mutant. Its 026 is why: a case expecting silence matched for
  the wrong reason, and only a mutant that should have killed it showed it was
  checking nothing. lsof-rs did this sixteen times, 233 mutants, each change
  with a throwaway script, so every kill table survived only as prose; run again
  against master, the last one's table had already moved. Each script re-learnt
  two failures: an edit whose text no longer occurs reads as a survivor (059),
  and a mutant that is not reverted reads as a kill (066). Then a run killed
  outright left a mutant in the source tree, because the harness kept its
  originals only in memory, and the hand-written check that cleared the tree
  read a misspelt key, checked nothing and reported nothing (086). This kit had
  no such harness and asked for no kill table at all.
- **The rule.** A mutant is evidence only if it can be run again: commit the
  mutants as data beside the cases they prove, and run them with a harness that
  refuses an edit that does not apply, restores and checks every file it
  touched, and keeps on disk, before its first write, what it must undo after a
  kill. A check that can find nothing must say how much it looked at.
- **Kit change:** `harnesses/port-mutation/mutate_port.py`, from the lsof line
  with its journal, re-cited to this log: a TOML mutants file (build, gates,
  mutants as `file`/`old`/`new` edits), verdicts KILLED / SURVIVED /
  DOES-NOT-APPLY / NOBUILD / INFRA, a baseline that must be green, `--apply-only`
  for a per-PR check that every mutant still fits the code, a journal under the
  run directory that `--restore` undoes, and `--check-clean` as the proof no
  mutant is left. Its self-test (95 checks) runs in check-kit. Gate-mutation
  gains its three rows, and all 46 decisions in its three swept verdict
  functions are pinned. PLAYBOOK Phase 4 step 2, MATRIX-CHECKLIST, the module
  skill, PROMPTS/10 and SECURITY-CHECKLIST ask for the mutants; PROMPTS/10 also
  teaches the pinned ledger form now (LESSONS #8).
- **Section amended:** harnesses/port-mutation/mutate_port.py;
  harnesses/gate-mutation/mutate_gates.py; Makefile · check-kit; PLAYBOOK ·
  Phase 4 step 2; MATRIX-CHECKLIST.md; skills/porting-kit-module/SKILL.md;
  PROMPTS/10-module-port.md; SECURITY-CHECKLIST · Per module; README · harness
  table.

---

## 059. The differential fuzzer could not reach the input a command-line tool parses

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, bringing over the lsof line's entry 084
- **What happened:** `diff_fuzz.py` fuzzes stdin with argv fixed. lsof does not
  read stdin; its parser is its command line. So the fuzzer could not be pointed
  at lsof-rs, and the option-parsing divergences of a whole arc were found by
  hand, a measured case at a time. A spike that drew option words from the C's
  own option letters, anchored to one fixture process, found 52 distinct
  divergences in 1,500 vectors against the binary from before that arc, 34 of
  which the following eight days had fixed by hand; its first real run found
  four no one had recorded.
- **The rule.** Point the differential fuzzer at the surface the port parses.
  For a command-line tool that is argv, and the C's own option letters are its
  alphabet.
- **Kit change:** `diff_fuzz.py` gains an argv mode: `--argv-inventory` (a TOML
  `[features]` table of option letters and which take a value), `--argv-value`,
  `--argv-exclude`, `--argv-words`. Vectors put options first and at most one
  operand last, minimizing drops whole words, a finding is saved as `<fp>.argv`,
  and the mode refuses stdin seeds rather than ignoring them. Six self-test
  fixtures pin it. The diff-fuzz skill and README describe it, and the skill
  and the CI template no longer say a golden replay can stand in for the live C:
  it answers the captured cases, never a generated input.
- **Section amended:** harnesses/diff-fuzz/diff_fuzz.py;
  harnesses/ci/porting-ci.template.yml · differential job;
  skills/porting-kit-diff-fuzz/SKILL.md; MATRIX-CHECKLIST.md; PLAYBOOK · Phase 4
  step 3; README · harness table.

---

## 060. The loop that found the bugs was not the loop the playbook described

- **Date:** 2026-10-10
- **Codebase:** the Porting Kit, bringing over the lsof line's entry 085
- **What happened:** lsof-rs's last arc ran a loop the playbook did not name.
  The C was measured by hand on fixtures first, as root and not, inside
  namespaces and out; then the Rust was written, then cases and mutants; then a
  second agent was asked to find what the change got wrong and to measure each
  suspicion against the C, and every finding became a ledger row, fixed or not.
  Of the 44 rows that say how they were found, 22 came from that review and 9
  from measuring the C for a change. Every rule found wrong after a merge had
  been reasoned about, not measured. And the progress table read "done" for
  units in which 37 more rows were then found: a gate state says the gates ran,
  not that the port matches. This kit's Phase 4 had no step that measures the C
  before the Rust, and its last step, "review & merge", did not say what a
  review is.
- **The rule.** Measure the C before writing a rule. Have a second reader, with
  no stake in the change, try to break it against the C, and record what they
  find as rows. Read the top of the progress table as "gated"; the open rows are
  the work that remains.
- **Kit change:** PLAYBOOK Phase 4 measures the C before the loop, and step 6
  says what the review is and what it produces. Steps 2 and 3 keep a summary of
  their detail, which moved to `MATRIX-CHECKLIST.md`, so the PLAYBOOK stays under
  the ~400 lines `CLAUDE.md` asks.
- **Section amended:** PLAYBOOK · Phase 4 (before the loop; step 6).

---

## 061. A row said a mode gated the symbol, and no case ran the mode

- **Date:** 2026-10-17
- **Codebase:** the cJSON port, closing the coverage gaps its `API-COVERAGE.md`
  recorded on 2026-10-10
- **What happened:** five `*CaseSensitive` utils rows had read "driver mode
  `ptr-cs`" (and four like it) since module 9 landed on 2026-08-30. Both drivers
  implemented those modes; no case, probe or fuzz run invoked any of them. Two
  base rows, `cJSON_Parse` and `cJSON_GetErrorPtr`, were `ported` on transitive
  arguments: `cJSON_Parse`'s C body is `cJSON_ParseWithOpts(v, 0, 0)`, and that
  was compared. Once cases ran them, the first `patch-cs` input with a
  differently-cased key diverged: the C detaches the LEAF key case-insensitively
  under the case-sensitive entry point (now ledgered as a fix,
  `utils-cs-detach-*`), and the port had differed there, unexamined, since
  module 9. The transitive argument was right for the core's
  `parse_with_opts` and wrong for the cdylib's `cJSON_Parse`, which never called
  it and parsed `strlen` bytes where the C parses `strlen + 1`; a BOM plus one
  digit tells them apart, and only an ABI vector over the export saw it. And the
  cdylib did not export `cJSON_GetErrorPtr` at all; comparing it found the C
  handing back a stale pointer, into the previous call's buffer, after
  `cJSON_Parse(NULL)` (now ledgered as a fix, `errptr-null-input-resets`).
- **The rule.** A coverage row is a claim about a call path. Check that a case
  runs the path it names, in every implementation of the entry point the port
  ships. A flag variant is a mode of its own: put each input under both values
  of the flag.
- **Kit change:** `check_api.py --matrix` (one per matrix file): every driver
  mode a `ported` row names must be the first argv word of some case, or the row
  fails UNDRIVEN; matrices it cannot read, or that hold no case, are exit 2. A
  verdict of its own (`mode_is_driven`) with a gate-mutation row, and ten
  fixtures, the first of which caught the check's own fail-open: the manifest
  parser strips a cell's closing backtick, and a pattern requiring it matched
  nothing and passed every row. Run on the port's manifest and matrices as they
  stood before this change, it names exactly the five modes. The cJSON gate
  passes every matrix; the CI template and the audit skill show the flag, the
  skeleton says when to add it, and MATRIX-CHECKLIST carries both halves of the
  rule. The same change closes the port's third recorded gap: `rust/fuzz/`
  gives CLAUDE.md's "no panic on input" control its first cargo-fuzz targets
  (`check.sh` step 4c, fail-closed where cargo-fuzz exists, a loud SKIP where
  not; CI installs it).
- **Section amended:** harnesses/api-coverage/check_api.py;
  harnesses/gate-mutation/mutate_gates.py; harnesses/ci/porting-ci.template.yml
  · api-coverage step; skeleton/check.sh; ports/cjson/check.sh;
  MATRIX-CHECKLIST.md; skills/porting-kit-audit/SKILL.md; README · harness
  table.

---

## 062. The new cases were new seeds, and they reached bugs older than the change

- **Date:** 2026-10-17
- **Codebase:** the cJSON port, the same change as LESSONS #61
- **What happened:** the cases written for the `-cs` modes — key pairs like
  `a`/`A`, and duplicated keys — went into `matrix-utils.json`, which seeds
  diff-fuzz for every utils mode. The first high-budget sweep with them found
  port bugs in the case-INsensitive modes as well. `compare_json` checked a
  container's length before walking its pairs; the C walks first, sorting each
  nested object in place as it goes, and `patch`'s `test` prints the document it
  sorted. `generate_merge_patch` compared CLONES, so the C's in-place sort, which
  its recursion then sorts again, was lost, and `sort_list` is unstable — a tie
  takes the second run — so tied keys swapped twice in the C and once in the
  port (29 distinct findings in the first `genmerge-cs` sweep, every one gone
  after the two fixes). Both had been there since module 9, through its ~25 000
  input hardening sweep (LESSONS #33), whose seeds held no tied keys. A third
  difference had never been decided: the port's `add` replaced every duplicate
  of its key where the C replaces one, and the C's answer leaves the old value
  first, where every first-match lookup still finds it. It is kept and
  ledgered (`utils-add-dup-key*`).
- **The rule.** A case is also a seed for every mode fuzzed from its matrix.
  After adding cases, re-sweep every mode that matrix seeds, not only the mode
  the cases were written for. And where a C function has side effects, the
  order of its early returns is part of what it does.
- **Kit change:** MATRIX-CHECKLIST's "Where the matrix runs out" says when to
  re-sweep. Not mechanized: what a seed reaches cannot be known in advance, so
  the rule is about when to look, and the sweep records in `API-COVERAGE.md`
  are where it shows.
- **Section amended:** MATRIX-CHECKLIST.md · Where the matrix runs out.

---

## 063. The ABI vectors compared lengths, because no vector passed the buffer's size

- **Date:** 2026-10-17
- **Codebase:** the cJSON port's ABI vectors (`ffi/vectors.json`), and
  `lib_diff.py`
- **What happened:** every shim the cJSON ABI vectors call takes
  `(…, char *out, int out_size)`, and a `lib_diff` `outbuf` is one pointer
  argument. None of the 26 vectors written for those shims passed `out_size`, so
  ctypes called each with one argument fewer than its C signature, and the
  callee read `out_size` from whatever its register held. When that was not a
  usable size nothing was written, both libraries' buffers stayed zero, and the
  output "matched" — measured, in 54 of 78 calls. The return value, the
  printed length, was still compared, so a port bug that changed the printed
  bytes but not how many there were would have passed. It came to light only
  because the 13 new `parse-*` vectors copied the shape, and their one ledgered
  row's fingerprint flipped between runs, as the garbage did or did not let the
  shim write.
- **The rule.** A compared output that neither side wrote compared nothing:
  make "writes nothing" something a vector declares, and fail it otherwise.
  ctypes cannot see a C function's arity, so pass every argument the signature
  has.
- **Kit change:** `lib_diff.py`'s verdict VACUOUS: an `outbuf` neither side
  wrote fails unless the vector declares `"untouched": true`, and a declared
  vector that writes fails too. It is decided before the ledger, so a ledger
  entry cannot excuse it. Ten fixtures, one a real `memset` call, and a
  gate-mutation row. Run on the cJSON vectors as they stood before this change,
  it flags 18. The cJSON vectors now pass `out_size`, and the two whose
  contract is to write nothing (a document that does not parse) declare it.
- **Section amended:** harnesses/library-differential/lib_diff.py;
  harnesses/gate-mutation/mutate_gates.py; README · harness table.

---

## 064. A choice to reproduce the C was made without asking what a reader then sees

- **Date:** 2026-10-18
- **Codebase:** the cJSON port's merge-patch (`utils::merge_patch`)
- **What happened:** module 9 decided, and pinned with a unit test, that a
  merge-patch null removes only the FIRST of a duplicated key, because the C
  does. The decision was about fidelity and was right on its own terms. Two
  days earlier LESSONS #62 had kept the opposite answer for JSON Patch `add`,
  for a security reason: every cJSON lookup is first-match, so a patch that
  touches one duplicate leaves the old value where readers find it. Merge-patch
  has the same shape in both branches — `{"role":null}` on
  `{"role":"admin","role":"admin"}` leaves `admin`, and `{"role":"user"}` leaves
  `admin` first — and the case-insensitive entry point makes `a`/`A` one key,
  so the class reaches documents with no literal duplicate at all. The earlier
  choice had never been read for what a later reader of the document sees.
- **The rule.** A choice to reproduce the C is a decision, and is read the way
  a fix is: for what the output then means to the code that consumes it. When
  one entry point of a family is fixed for a reason, re-read its siblings for
  the same reason in the same change, or record that they still need it.
- **Kit change:** none beyond the port. The port now ledgers the class as
  `utils-merge-dup-key*` (seven rows, controls that match), the corrected
  oracle carries a fourth utils correction, `merge`/`merge-cs` fuzz against it,
  and two mutants pin it.
- **Section amended:** ports/cjson only (DIVERGENCES.md, API-COVERAGE.md,
  mutants.toml).

---

## 065. The dependency gate had never run, and its policy file did not parse

- **Date:** 2026-10-24
- **Codebase:** the Porting Kit's supply-chain harness, through the cJSON port
- **What happened:** `check.sh` step 5b runs `run_supply_chain.sh` when
  `cargo-audit` and `cargo-deny` are installed and prints a loud SKIP when they
  are not. Neither was installed locally or in CI, so the step had SKIPped on
  every run since the port began, and the "clean deps" control in CLAUDE.md's
  table — counted as wired by control-coverage, because the script is invoked —
  had never produced a verdict. The first real run failed before checking
  anything: the kit's `deny.template.toml` used `wildcard-dependencies`, a key
  `cargo-deny` rejects, so the policy every port is told to copy had never
  loaded anywhere. The harness's own `--check` passed it throughout, because it
  only asked Python's TOML parser. Past that, the run found what a real policy
  finds: workspace path dependencies read as wildcards, the fuzz crate had no
  license, and `libfuzzer-sys` carries LLVM's NCSA license, which the allow-list
  lacked. No advisories on either lockfile.
- **The rule.** A SKIP is a gate that has not run, however loud. A control is
  wired only when some run, somewhere, executes it; and a config file is
  validated by the tool that reads it, never by a parser for its syntax.
- **Kit change:** `deny.template.toml` uses `wildcards`, allows wildcard paths
  to `publish = false` crates, and allow-lists NCSA with the reason.
  `run_supply_chain.sh --check` loads the template with `cargo-deny` itself,
  where it is present, against a one-crate fixture, and requires a copy with a
  misspelt key to be refused (failing on the old template, passing on the new).
  The skeleton's crates are `publish = false`, so a port copied from it starts
  green. CI installs both tools as release binaries pinned by SHA-256 (about a
  minute, against five to build them); SECURITY-CHECKLIST says to check the
  gate ran and to audit every lockfile.
- **Section amended:** harnesses/supply-chain/run_supply_chain.sh;
  harnesses/supply-chain/deny.template.toml; ports/cjson/check.sh;
  skeleton/crates · Cargo.toml; SECURITY-CHECKLIST · Per release.

---

## 066. The gate audited one lockfile, and the template every port copies ran it on one

- **Date:** 2026-11-14
- **Codebase:** the Porting Kit's supply-chain harness and CI template, from
  the lsof line's entry 089
- **What happened:** `run_supply_chain.sh DIR` ran `cargo audit` and
  `cargo deny check` in DIR, so it audited DIR's own lockfile and nothing
  else. A workspace nested under DIR has a lockfile of its own, and cargo-fuzz
  makes `fuzz/` one. The cJSON gate called the harness a second time for
  `rust/fuzz` by hand (LESSONS #65), but the CI template, the one a new port
  copies, ran it once on `.`. The lsof line, bringing #65 over, found the hole
  live in its port: lsof-rs's CI ran `cargo deny check` at the workspace root
  only, so its fuzz lockfile (libfuzzer-sys, and the `cc` build script that
  compiles libFuzzer) had never been read by an audit, and it failed lsof-rs's
  own policy on NCSA. Two more defects stood behind it. A nested workspace
  with no `deny.toml` of its own was held to the kit's template instead of the
  policy its port shipped a directory up, because the harness looked for one
  in DIR alone. And the template installed both tools with
  `cargo install cargo-audit cargo-deny`: the newest version of each, its
  dependencies re-resolved without `--locked`, so the tools judging a port's
  dependencies were the least pinned code in its job, though #65 had pinned
  them in this kit's own workflow. Separately, every cJSON gate run printed
  seven `license-not-encountered` warnings, because the port was held to the
  template's eight-licence list and uses two.
- **The rule.** "The dependencies are audited" means every lockfile the
  repository tracks, found by the gate rather than listed by its caller, and
  each held to the port's policy. Pin the auditing tools as the dependencies
  are pinned. And a warning a gate prints on every run is a warning nobody
  reads: hold the port to a policy trimmed to what it uses, so that one means
  something changed.
- **Kit change:** `run_supply_chain.sh` audits every lockfile git tracks under
  DIR (outside a work tree, every one not under `target/`) and skips a
  vendored kit's own; holds each to the nearest `deny.toml` from its workspace
  up to DIR, else the template; fails when it finds none; and ends with the
  count. Five `--check` fixtures and seven gate-mutation rows pin the listing
  and the policy search, each shown red under its mutant. The CI template
  installs both tools as release binaries checked against SHA-256. The
  template excepts NCSA for `libfuzzer-sys` alone, as the lsof line's copy
  does, and says to trim the allow-list. The cJSON port has a `deny.toml` of
  its own (MIT and Apache-2.0, NCSA for libfuzzer-sys alone), its gate prints
  no warning, and it calls the harness once.
- **Section amended:** harnesses/supply-chain/run_supply_chain.sh ·
  port_lockfiles, deny_config, --check, the gate;
  harnesses/supply-chain/deny.template.toml;
  harnesses/gate-mutation/mutate_gates.py · MUTATIONS;
  harnesses/ci/porting-ci.template.yml · supply-chain; ports/cjson/check.sh ·
  step 5b; ports/cjson/rust/deny.toml; SECURITY-CHECKLIST · Per release;
  README · harness table.

---

## 067. The mutants for the early modules found four rules no case could see, and a hang the port had copied

- **Date:** 2026-11-14
- **Codebase:** the cJSON port's `mutants.toml`, extended from the utils rules
  of LESSONS #61 to modules 1–16
- **What happened:** the file held the 23 mutants written with the `-cs`
  modes. It now holds a wrong version of each ledgered divergence family, each
  reverted to what the C does (NaN to INT_MIN, a setter that writes into any
  node, children hung on scalars and keys hidden in arrays, a positional write
  that drops a key, a failed preallocated print that leaves its prefix, the
  tilde decoder's two C defects), and of 23 ported rules of modules 1–8 and the
  DOM, with a gate for each matrix `check.sh` compares. Of the 34 new ones, 29
  died on the first run. One was equivalent: rounding up the colon site's
  reservation in the preallocated printer can move no failure boundary,
  because whatever follows a colon reserves more (9,650 runs around the
  boundaries, port and mutant identical). The other four were rules no case
  could see. An object nested past the limit: every nesting case nested
  arrays, and `parse_object` has its own copy of the guard. A double whose
  15-digit form does not round-trip: the case written for the 17-digit
  branch, DBL_MAX, never reaches it. A control byte whose escape has hex
  letters: `\u0001` cannot tell `x` from `X`. And `cJSON_Compare` on two
  different documents: `dup-eq` and `parent` only ever compare a value with
  its own duplicate, case-sensitively, so a compare that skipped the array
  length check passed every gate, though API-COVERAGE listed the function as
  ported. Writing the first of those cases found more. In `dup-eq`, the
  1000-deep object timed out on both sides. The C's object compare walks a
  against b and then b against a, each walk recursing, so each level of
  nesting doubles its time: 6.3 s at depth 28, a 169-byte document, and no
  answer at depth 1000 (CWE-407). The port had reproduced it through sixteen
  modules. And the new cases were seeds, as #62 says every case is: the
  gate's `dup-eq` fuzz run grew a 20-deep one to 341 levels, timed the C out
  and failed, because the class is defined by a predicate (any object nested
  deep enough), and no list of cases can ledger it.
- **The rule.** A mutant that survives is a rule no case can see, unless it is
  equivalent; tell which by measuring. A case written for one shape of a rule
  is not a case for its twin when the twin has its own code. A function
  compared only with its own copy is compared on its diagonal: put two
  different inputs through it, under every value of its flag. And a time limit
  the C cannot meet is a finding about the C, not a case to drop: find out why
  before taking it out of the matrix.
- **Kit change:** none beyond the port; the harness held. In the port: 57
  mutants, every one killed (the equivalent one removed with its measurement,
  one added for the compare's reused-verdict key); four new matrix cases, and
  a 20-deep `dup-eq` case in place of the 1000-deep one the C cannot finish;
  shim `cjson_compare_docs` on both sides, through each library's own exports,
  and 30 `compare-*` ABI vectors under both flag values; `dom::compare`
  compares each pair of object nodes once (DIVERGENCES, structural elimination
  `compare-exponential-nesting`), pinned by two unit tests; and `dup-eq`
  fuzzes against the corrected oracle, whose ninth correction skips only
  the second walk's recursion into a pair the first already found equal
  (cJSON_Compare is symmetric), identical to the pristine C on 20,000 random
  pairs under both flags.
- **Section amended:** ports/cjson/mutants.toml; ports/cjson/oracle/gen_corpus.py;
  ports/cjson/check.sh · step 4; ports/cjson/oracle/make_fixed_core.py;
  ports/cjson/ffi/shim.c; ports/cjson/ffi/vectors.json;
  ports/cjson/rust/crates/core/src/dom.rs; ports/cjson/rust/crates/ffi/src/lib.rs;
  ports/cjson/DIVERGENCES.md; ports/cjson/API-COVERAGE.md; ports/cjson/README.md.

---

## 068. A toolchain nobody chose changed what the gate accepted

- **Date:** 2026-11-14
- **Codebase:** this repository's CI (`check-kit.yml`) and every Rust
  workspace in it
- **What happened:** CI ran `rustup toolchain install stable`, so it built
  with whichever stable release was current. Rust 1.100 shipped on
  2026-11-09, and its rustfmt lays out a macro call whose first argument is a
  doc comment one argument per line. The next CI run failed
  `cargo fmt --check` on eight `is_variant!` calls in the cJSON port's
  `dom.rs` that no change had touched, and `main` failed it the same way. The
  pull request that hit it carried the reformat. Nothing in the repository
  had changed; the gate had.
- **The rule.** A gate's verdict depends on its tools, so pin them like any
  other input. A new compiler, formatter or lint set is a change to the gate:
  make it a reviewed edit that comes with the reformat and lint fixes it
  needs, never something a scheduled release does to every open branch.
- **Kit change:** `rust-toolchain.toml` at the root pins stable 1.100.0, with
  clippy and rustfmt, for the skeleton, `examples/adler32` and `ports/cjson`.
  `check-kit.yml` reads the channel from that file and installs it as its
  first step: `make check-kit` builds the skeleton whenever cargo exists, so
  stage 1 was never toolchain-free. The nightly for miri, AddressSanitizer
  and cargo-fuzz is still the current one, because those run as
  `cargo +nightly`, which overrides the file.
- **Section amended:** rust-toolchain.toml; .github/workflows/check-kit.yml ·
  gates.

---

## 069. The scanner had never read a C++ file, and the copy that fixed it kept the fix

- **Date:** 2026-12-29
- **Codebase:** the nmap port's copy of this kit, compared with this one
- **What happened:** `scan_c_flaws.py` read `.c` and `.h` and nothing else.
  Pointed at nmap's C++ core, 51 `.cc` files, it printed `0 potential flaw
  site(s)` and passed. The nmap line fixed that on 2026-07-10 (its entry 006),
  and later added seven rules measured on real flaws, a table of allocators,
  and a recursion inventory (its entries 032 and 050). None of it came back, so
  for five months the kit the next port would copy still called a C++ codebase
  clean. A misspelt directory passed the same way. Bringing the recursion
  inventory here showed a gap in it too: a function whose return type is wrapped
  in a macro, `CJSON_PUBLIC(cJSON_bool) name(...)`, was not seen as one, so it
  missed `cJSON_Compare`, the function whose recursion is exponential (#067).
- **The rule.** A scanner says how much it read, and reading nothing is an
  error. A clean result from a tool that skipped the input looks the same as
  one from a tool that read it.
- **Kit change:** the nmap rules, tables and `--inventory recursion` are here;
  the report ends with the number of files read; a missing path, an unreadable
  file, or none read is exit 2; a file named on the command line is read
  whatever its extension; macro-wrapped definitions are recognised. The
  docstring lists what no rule here can find.
- **Section amended:** harnesses/c-flaw-scan/scan_c_flaws.py;
  skills/porting-kit-cflaw-scan/SKILL.md; skeleton/FLAW-SCAN.md.

---

## 070. No gate compared cost, so a port could match every answer and still be a denial of service

- **Date:** 2026-12-29
- **Codebase:** the nmap port (its entries 040 and 059), and cJSON
- **What happened:** Nine of the roughly fifteen review findings in one nmap
  milestone were resource defects, found by reading while every gate was green.
  The kit had a rule (#057) and a ratio at one size (`perf_gate.py`), and
  neither can see growth. The nmap line wrote `scale_check.py` for it. Imported
  and tried on known programs, its estimator was wrong in both directions: it
  fitted successive differences, so noise and start-up read as n^2.00 on time
  that merely doubled, and as n^0.25 on a linear program. Rebuilt, and run on
  nine sizes of cJSON input, it found one real cost: `cJSON_Compare` on objects
  is quadratic in the number of keys, in the C (n^1.78 measured) and in the port
  (n^2.19). 9,000 keys take 0.27 s and 0.5 s.
- **The rule.** For each size an attacker controls, declare how cost may grow,
  and measure it. A bound nobody declared cannot be broken, and a measurement
  lost in start-up time is not a pass.
- **Kit change:** `scale_check.py`, a control in `CLAUDE.md`'s table, so every
  port's gate and the CI template must run it; it subtracts start-up measured at
  a small size, and fails a run too short to judge. `check_threat_model.py`
  requires a "Resource bounds" section. A port that syncs this kit must add
  that section and its runs. cJSON's gate has nine; the quadratic compare is
  declared there, not fixed.
- **Section amended:** harnesses/scaling/scale_check.py; RESOURCE-BOUNDS.md;
  harnesses/threat-model/check_threat_model.py; skeleton/THREAT-MODEL.md;
  skeleton/check.sh; harnesses/ci/porting-ci.template.yml; CLAUDE.md;
  SECURITY-CHECKLIST.md; ports/cjson/oracle/gen_scale.py; ports/cjson/check.sh.

---

## 071. A mutant that ran out of time was counted as caught

- **Date:** 2026-12-29
- **Codebase:** the nmap port (its entries 044, 054 and 055), and this kit's
  `mutate_port.py`
- **What happened:** The nmap line's sabotage runs miscounted three ways: a
  stale build tested the wrong code, a timeout read as a failure, and a mutant
  was "caught" by a case that had nothing to do with it. This kit's runner
  already refused the first. It accepted the other two: any nonzero exit was a
  kill, a timeout's included, and any red gate was enough.
- **The rule.** A kill is a judgement by the case the mutant was written to
  test. A gate that never answered did not judge, and another case's failure
  says nothing about this one.
- **Kit change:** two verdicts that fail the run: HUNG, when only timeouts
  noticed the mutant and it does not say `hang = true`, and WRONG-CASE, when no
  red gate printed what the mutant's `expect` names.
- **Section amended:** harnesses/port-mutation/mutate_port.py;
  skills/porting-kit-module/SKILL.md; MATRIX-CHECKLIST.md.

---

## 072. "They differ" and "I could not tell" had the same exit code

- **Date:** 2026-12-29
- **Codebase:** the lsof port, the nmap port (its entry 011), and this kit's
  differentials
- **What happened:** `diff_run.py` exited 1 for a divergence, for a missing
  binary, and for a crash of its own (a directory given as `--oracle` is
  executable, and raised PermissionError). `mutate_port.py` was told that 2
  means trouble with the harness, and no run ever returned 2, so a broken setup
  killed every mutant. The other half is worse because it is green: two
  `/bin/true` compared as MATCH on every case that expected no output. It had
  happened in the lsof port, whose fixtures slept for ten minutes: a slow run
  took twelve, and from then on both binaries found nothing and agreed. In
  cJSON's matrices, 102 cases are silent on both sides. All but two are declared
  rejections; the two now say so.
- **The rule.** A comparison has three answers: same, different, and not
  judged. Give the third its own exit code, and do not take two empty outputs
  for agreement unless the case says that silence is the answer.
- **Kit change:** `run_cli` turns a refusal or a crash into exit 2, and the
  golden, library, driver, fuzz and performance harnesses use it; both binaries
  must be executable files; the case key `silent`, with verdicts SILENT and
  NOT-SILENT; `--fixture-check CMD` before the first case and after the last.
  A port that syncs this will have to mark its deliberately silent cases.
- **Section amended:** harnesses/differential/diff_run.py;
  skills/porting-kit-oracle/SKILL.md; MATRIX-CHECKLIST.md;
  ports/cjson/oracle/gen_corpus.py.

---

## 073. The tracker cannot show the module nobody added to it

- **Date:** 2026-12-29
- **Codebase:** the nmap port (its entries 021 and 027)
- **What happened:** Code landed in files that `progress.json` did not name, and
  the table went on saying that every module was gated. Every check read the
  table; none read the source.
- **The rule.** Check a list of what is covered against the thing it lists.
- **Kit change:** `progress.py drift --src DIR` fails on a source file that no
  module claims, by name or in `files`, and on a name with no file; an exemption
  needs a reason in `not_modules`. cJSON's gate and the skeleton's run it.
- **Section amended:** harnesses/progress/progress.py; skeleton/check.sh;
  ports/cjson/check.sh; skills/porting-kit-module/SKILL.md.

---

## 074. CI that did not run looks like CI that passed

- **Date:** 2026-12-29
- **Codebase:** the lsof and nmap ports' CI, and this kit's template
- **What happened:** A milestone of nineteen commits merged in the nmap port
  with no CI run at all (its entry 042), and Actions were off in the lsof
  repository from 2026-11-29 to 2026-12-26. No red mark appeared either time.
  Smaller holes of the same kind were in the template. The fuzz crate is its own
  workspace, so no build job compiled it. Path filters left out files the gates
  read. Code behind a feature was never linted. With a pinned
  `rust-toolchain.toml` (#068), plain `cargo fuzz` runs on the pinned stable,
  which cannot build it. And each push to a pull request ran everything twice.
- **The rule.** Read the absence of a check as a failure. When a retrospective
  looks at merged work, it lists the check runs on each commit.
- **Kit change:** the template builds the fuzz crate first, with
  `cargo +nightly fuzz`; installs the pinned toolchain; passes `--all-features`;
  runs on pushes to main and on pull requests, with wider paths and a manual
  trigger. The audit skill lists commits with no check run. The nmap line's
  `ci_local.py`, which would prove a local run of the CI jobs, is deferred
  (`COPIES.toml`), so nothing here enforces this rule.
- **Section amended:** harnesses/ci/porting-ci.template.yml; skeleton/check.sh;
  skills/porting-kit-audit/SKILL.md; harnesses/fuzz/gen_fuzz_target.sh.

---

## 075. What every case shares, no case tests

- **Date:** 2026-12-29
- **Codebase:** the nmap port (its entries 007, 013, 020, 028, 029, 033, 034,
  047 and 057)
- **What happened:** Two defects lived for milestones because every matrix row
  passed `-p` and `-oX -`: a UDP scan used the TCP port list, and the terminal
  report vanished when a file was also written. A gate script's own `-Pn` hid a
  third. Two installed versions of `nmap-services` looked like a sorting bug,
  and nearly had a correct sort changed to match. A listener with a queue of 16
  that nothing drained failed the case that came after enough others. A golden
  recorded how many addresses `localhost` had on the machine that made it, and
  another recorded an answer that the C reads from past the end of an array.
- **The rule.** Look for what is the same in every row: a flag, a data file, a
  fixture, a host. It is an input that the matrix does not vary.
- **Kit change:** documentation only: a section in `MATRIX-CHECKLIST.md`, and
  the oracle and flaw-scan skills point at it.
- **Section amended:** MATRIX-CHECKLIST.md; skills/porting-kit-oracle/SKILL.md;
  skills/porting-kit-cflaw-scan/SKILL.md.

---

## 076. Porting rules the nmap line paid for

- **Date:** 2026-12-29
- **Codebase:** the nmap port (its entries 008 to 010, 012, 014, 017, 018, 030,
  037, 039, 041, 043 and 053)
- **What happened:** One entry for a group of small rules, each from a defect
  that every gate had passed or could not see:
  - a parser of bytes, ported through `&str`, panicked on the first multibyte
    character (012);
  - a `break` for "should not happen" in a scheduling loop dropped work that was
    still outstanding (014);
  - a capture thread, spiked for speed, could not be stopped while the link was
    idle, and the mock it was tested against could (017);
  - the FFI layer was planned as hand-written `unsafe` when maintained safe
    crates covered it (018), and a crate trusted for its own list of what it
    implements got several functions wrong (043);
  - Miri cannot run real I/O, and ThreadSanitizer reports races inside an async
    runtime's own scheduler (008, 010);
  - OpenSSL, and RFC 8032's own reference code, accept forged signatures made
    with a small-order key (037);
  - Miri run on one crate passed, and CI's run on all of them did not (030);
  - a crash file put down to a leftover mutant was real (039);
  - fixes made after a review held two new defects of the eight a second review
    found (053).
- **The rule.** Each is a line in the step where it applies.
- **Kit change:** documentation only. No harness checks any of these.
- **Section amended:** PLAYBOOK.md · Phases 0 and 4; SECURITY-CHECKLIST.md;
  skeleton/SPIKE.md; skills/porting-kit-module/SKILL.md;
  skills/porting-kit-kickoff/SKILL.md.

---

## 077. The step that reads "every copy" had no list of the copies

- **Date:** 2026-12-29
- **Codebase:** this kit, and its copies in the lsof and nmap repositories
- **What happened:** #045 found that fixes stay in the copy of the kit a port
  vendors, and added step 4c to the retrospective: compare with every copy. It
  was then run for the lsof copy, several times, and never for nmap's, because
  nothing said that nmap's existed. By this retrospective that copy had 54
  entries nobody here had read, the scanner fix (#069) among them. The nmap line
  had met the same thing one level down (its entry 019): a lesson written in the
  port's backlog, "worth a LESSONS entry", stayed there for nine pull requests.
- **The rule.** A step that says "every" needs a list, and the list needs a
  check.
- **Kit change:** `harnesses/lessons/COPIES.toml` names each copy, the commit it
  was read at, and a disposition for each lesson it learned: brought here, known
  already, not applicable, or deferred with the reason. `check_copies.py` holds
  the file to its form in `check-kit`, and with `--copy NAME=PATH` to the copy
  itself. `check-kit` cannot see the other repositories, so a stale file still
  passes there; it prints how long ago each copy was read. The lsof entries up
  to 086 have one disposition between them, because they were compared before
  this file existed.
- **Section amended:** harnesses/lessons/check_copies.py;
  PROMPTS/90-retrospective.md; skills/porting-kit-retrospective/SKILL.md.
