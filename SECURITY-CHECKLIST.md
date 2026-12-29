# SECURITY-CHECKLIST — per-module and per-release controls

The control ledger PLAYBOOK.md refers to. Work it top to bottom; each item names
the harness that enforces it. "Do as much as possible to add controls to adhere
to safety and security" — this is that list.

## Per module (Phase 4 gates)

- [ ] **No `unsafe` in `core`.** `#![forbid(unsafe_code)]` on every target root,
      in a form rustc applies → `unsafe-audit/check_forbid_unsafe.py` (hard-fail
      CI; until LESSONS #46 nothing failed when the attribute was deleted).
- [ ] **Every `unsafe` block justified.** `unsafe-audit/audit_unsafe.py crates/`
      reports 0 undocumented. Each `// SAFETY:` states the invariant that makes
      the block sound, not just "it's fine." (Toolchain-free hard gate.)
- [ ] **Every `unsafe fn` justified.** `clippy::missing_safety_doc` is enabled
      (via `[workspace.lints]`) and `-D` in CI, so every `pub unsafe fn` carries a
      `/// # Safety` section. The audit harness deliberately doesn't cover fns —
      clippy does; both must be wired (LESSONS #3: they weren't, so 11 winlsof
      `unsafe fn` went unchecked). `clippy::undocumented_unsafe_blocks` also runs
      as a cross-check of the harness.
- [ ] **`unsafe_op_in_unsafe_fn = "deny"`** (workspace lint), so every unsafe op
      inside an unsafe fn is individually blocked and commented.
- [ ] **No panic on untrusted input.** A `cargo-fuzz` target exists for every
      parse/decode entry point and runs clean (60s smoke min; nightly deep).
      No `unwrap()`/`expect()`/`[i]` indexing on attacker-controlled data.
- [ ] **No UB.** Miri passes on the pure logic; ASan passes over the FFI layer;
      TSan if the module shares state across threads (winlsof's hang class).
      rustc has no UB sanitizer: the harness's `ubsan` mode runs Miri. Miri
      cannot run real I/O, so split the decision from the syscall and test the
      decision; TSan reports races inside an async runtime's own scheduler, so
      there rely on `Send`/`Sync`, no shared state, and a test that every unit of
      work finishes (LESSONS #76).
- [ ] **It can be stopped while idle.** A module that owns a thread or a blocking
      handle has a test, on the real resource and not a mock, that drops it with
      no traffic arriving (LESSONS #76).
- [ ] **Forgeries are rejected.** Signature checks are strict and tested with a
      small-order key and a wrong-length signature: several reference
      implementations accept both (LESSONS #76).
- [ ] **Bounded cost on hostile input.** A routine that runs on data a user can
      choose (a file name, a link, a nesting depth, a length) is measured for time
      and memory on the worst such input at each place it runs. It runs only where
      its answer is used, and what it keeps is bounded by size, not only by
      count. A faithful port of the C brings the C's costs with it (LESSONS #57).
      Each size is a row of `THREAT-MODEL.md` §2b and a `scaling/scale_check.py`
      run (LESSONS #70; [`RESOURCE-BOUNDS.md`](RESOURCE-BOUNDS.md)).
- [ ] **Integer safety.** `overflow-checks = true`; size math uses
      `checked_*`/`saturating_*`; no `as` truncation on lengths/offsets from
      input. (Closes the C `malloc(a*b)` overflow class.)
- [ ] **Bounds by construction.** Slices + lengths, not raw pointer + count.
      Buffer "call-twice-for-size" idioms use a growing `Vec` with checks.
- [ ] **Differential-clean.** `diff_run.py` shows MATCH or a ledgered divergence;
      no unexplained drift.
- [ ] **The cases check something.** The rules the change wrote are mutated, the
      mutants committed beside the cases, and every one is KILLED by
      `port-mutation/mutate_port.py`; `--check-clean` shows none is left in the
      tree (LESSONS #58).
- [ ] **C flaws closed.** Every `scan_c_flaws.py` hit in this module is either
      not-applicable (documented) or fixed → `DIVERGENCES.md` entry with CWE.
- [ ] **No performance cliff.** Where the C baseline runs, `perf_gate.py` shows the
      Rust within `--threshold` (default 1.3×) of the C median over the workload
      matrix — a large regression is a bug, and an input-dependent one is a DoS vector.

## Per release (Phase 5)

- [ ] **Supply chain clean.** `supply-chain/run_supply_chain.sh`: `cargo audit`
      (no open RUSTSEC advisories) + `cargo deny` (licenses allow-listed, sources
      restricted to crates.io, no wildcard dependencies except a path to a
      `publish = false` crate; duplicate versions only warn, and the template bans
      nothing — add bans yourself). Dependency count is justifiable — a safety
      rewrite doesn't import unsafety through its deps. **Check it RAN**: a SKIP is
      not a pass, and this gate skipped on every cJSON run until its tools were
      installed in CI, where the first real run showed the template had never
      loaded (LESSONS #65). Every lockfile the port has is audited — a cargo-fuzz
      crate is its own workspace with its own — and the harness now finds them
      itself and ends with the count (`audited N lockfile(s)`): check it is
      every one you have (LESSONS #66).
- [ ] **Least privilege.** Privileges acquired just-in-time and scoped to the one
      call that needs them (RAII guard), never held globally. Runs unprivileged
      by default; degrades rather than fails when it can't reach something.
- [ ] **No secrets / hostnames / tokens** in the binary, logs, or committed
      artifacts. Default output encoding is the target's lowest-common-denominator
      shell (winlsof: ASCII default; UTF-8 opt-in) so it can't be mis-rendered.
- [ ] **Reproducible + verifiable build.** Publish a checksum; document it.
      Code-sign if distributing binaries (unsigned → SmartScreen/AV friction).
- [ ] **`DIVERGENCES.md` shipped as release notes.** The security fixes over the
      C original are a feature; tell users what behavior changed and why.
- [ ] **Threat model current.** `THREAT-MODEL.md` reflects the shipped surface;
      non-goals stated so reviewers don't assume uncovered protections.

## Threat-model template

See `skeleton/THREAT-MODEL.md`. Fill it at Phase 0: assets, trust boundaries
(→ fuzz priorities), privilege transitions (→ audit hotspots), attacker
capabilities, explicit non-goals, and the C-defect inventory from the flaw scan.
