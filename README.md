# Porting Kit — rewrite C in Rust, safely, and get faster each time

A reusable set of playbooks, working harnesses, an architecture skeleton, and
session prompts for **safety-first C→Rust rewrites**. Distilled from a real port
(see [`RETROSPECTIVE-lsof.md`](RETROSPECTIVE-lsof.md)) and built to **compound**:
every port ends with a retrospective that patches the kit ([`LESSONS.md`](LESSONS.md)).

## Prime directive

The Rust must be **safer and more secure** than the C, not merely equivalent.
The C is a specification that *may itself be buggy* — don't re-implement a
vulnerability. Maximize safety controls.

## Start here

| You want to… | Read / run |
|---|---|
| Understand the whole process | [`PLAYBOOK.md`](PLAYBOOK.md) (≤400 lines) |
| Design a module's differential cases | [`MATRIX-CHECKLIST.md`](MATRIX-CHECKLIST.md) |
| Run a port well (tokens, efficiency, security, backlog) | [`OPERATING-GUIDE.md`](OPERATING-GUIDE.md) |
| Kick off a new port | paste [`PROMPTS/00-new-port-kickoff.md`](PROMPTS/00-new-port-kickoff.md) |
| Port one module | paste [`PROMPTS/10-module-port.md`](PROMPTS/10-module-port.md) |
| Close a port & improve the kit | paste [`PROMPTS/90-retrospective.md`](PROMPTS/90-retrospective.md) |
| Lay out the workspace | copy [`skeleton/`](skeleton/); see [`ARCHITECTURE-TEMPLATE.md`](ARCHITECTURE-TEMPLATE.md) |
| The control ledger | [`SECURITY-CHECKLIST.md`](SECURITY-CHECKLIST.md) |
| Watch a tiny real library port go through the kit's harnesses | run [`examples/adler32/run.sh`](examples/adler32/run.sh) (needs cc + cargo; nightly + miri to earn `sanitized`) |
| How the kit got to v1.0 | [`RETROSPECTIVE-kit-v1.md`](RETROSPECTIVE-kit-v1.md) (dated; its v1.x plan has since been carried out) |
| Standing rules for any kit repo | [`CLAUDE.md`](CLAUDE.md) |

## Skills (invokable wrappers over the kit)

`skills/` holds Claude Code skills that operationalize the kit — each a thin wrapper
that reads the authoritative docs and runs the real harness commands (never a
divergent restatement). `skills/check_skills.py` (run by `make check-kit`) fails if
any skill references a kit path that no longer exists, so they can't drift.

| Skill | Use it to |
|---|---|
| `porting-kit-kickoff` | start a new port: Phase 0 inventory + flaw scan + threat model, propose the order |
| `porting-kit-cflaw-scan` | hunt C vulnerabilities before porting and triage them into the ledger |
| `porting-kit-precondition` | reshape the C in C (globals→context struct, aliasing, `#ifdef`) before translating |
| `porting-kit-oracle` | establish the differential oracle + test-vector harness before translating |
| `porting-kit-module` | port one module through the six safety gates |
| `porting-kit-diff-fuzz` | differential-fuzz the port: same input to C & Rust, minimize divergences |
| `porting-kit-audit` | run the full safety-gate suite and report a gate-status table |
| `porting-kit-retrospective` | close a port and patch the kit (the compounding loop) |

**Install:** copy or symlink `porting-kit/skills/*` into the target repo's
`.claude/skills/` so Claude Code discovers them (they assume the kit lives at
repo-root `porting-kit/`; adjust the paths inside if you vendor it elsewhere).

## Harnesses (all runnable; `make check-kit` smoke-tests them all)

| Harness | Purpose | Gate |
|---|---|---|
| `harnesses/unsafe-audit/audit_unsafe.py` | every `unsafe {}` needs a `// SAFETY:` | **hard-fail CI** |
| `harnesses/unsafe-audit/check_forbid_unsafe.py` | the `core` crate forbids `unsafe_code` on every target root, in a form rustc applies — not in a comment, not `deny`, not under `cfg_attr` | **hard-fail CI** |
| `harnesses/differential/diff_run.py` (+`normalize.py`) | diff Rust vs C oracle; triage divergences via a ledger; timeout = liveness backstop; a case may name the `cwd` it starts in (LESSONS #56) | CI |
| `harnesses/diff-fuzz/diff_fuzz.py` | differential fuzzing: same generated input to C & Rust, minimize divergences; on stdin, or on argv from the C's option letters (`--argv-inventory`, LESSONS #59) | CI + nightly |
| `harnesses/cando/cando_diff.py` (+ driver templates) | function-level differential for C-ABI **libraries**; C-baseline-validated vectors | CI |
| `harnesses/library-differential/lib_diff.py` | complementary ctypes library differential — no driver, auto return + output-buffer/ptr compare; an output buffer neither side wrote is VACUOUS unless declared `untouched` | CI |
| `harnesses/port-mutation/mutate_port.py` | the port's own mutants, committed as data: each a plausible way to get one rule wrong, run against the port's gates; KILLED / SURVIVED / HUNG / WRONG-CASE / DOES-NOT-APPLY / NOBUILD / INFRA, files restored and checked, `--apply-only` to check every mutant still fits the code. A journal on disk, so a run killed outright is named by the next and undone by `--restore`; `--check-clean` proves no mutant is left in the tree (LESSONS #58) | per change; `--apply-only` suits every PR |
| `harnesses/perf/perf_gate.py` | fail a module >1.3× the C median runtime (a perf bug, not "the cost of Rust"); NOISY when repeats disagree; `--warn` advisory mode for shared/noisy runners | CI (advisory on shared runners) |
| `harnesses/scaling/scale_check.py` | time and peak memory grow no faster with input size than declared, by wall clock and RSS, against the C as well; a run lost in start-up noise is UNMEASURABLE, not a pass (`RESOURCE-BOUNDS.md`, LESSONS #70) | **hard-fail CI** |
| `harnesses/golden/golden.py` | capture/version/replay the oracle; flag oracle nondeterminism | CI |
| `harnesses/fuzz/gen_fuzz_target.sh` | scaffold a cargo-fuzz target per module | CI smoke + nightly |
| `harnesses/sanitizers/run_sanitizers.sh` | Miri / ASan / TSan over the unsafe layer (`ubsan` runs Miri: rustc has no UB sanitizer); `--json` feeds the `sanitized` rung | CI |
| `harnesses/supply-chain/run_supply_chain.sh` | `cargo audit` + `cargo deny` over every lockfile under the directory, each to the nearest `deny.toml` | CI |
| `harnesses/c-flaw-scan/scan_c_flaws.py` | find C and C++ vuln classes *before* porting, and re-run every gate; says how many files it read, and refuses none | Phase 0 + every gate |
| `harnesses/threat-model/check_threat_model.py` | the threat model must be filled in, not the shipped blank | Phase 0 + CI |
| `harnesses/api-coverage/check_api.py` | every exported symbol of every public header is `ported`, or recorded as out of scope with a reason; with `--matrix`, every driver mode a `ported` row names is run by some case | **hard-fail CI** |
| `harnesses/control-coverage/check_controls.py` | every control `CLAUDE.md` declares is invoked by the port's gate (a `--self-test` or `--check` run is not the control) | **hard-fail CI** |
| `harnesses/oracle-sanitize/sanitize_oracle.py` | drive every matrix case through a sanitized build of the C oracle: its driver is code the port wrote | CI |
| `harnesses/probe/probe.py` | pin the C's bytes for a module's edge cases and generate the Rust test expectations from them; `coverage` fails a module with no probes | port gate |
| `harnesses/progress/progress.py` | per-module status table incl. safety gates; `drift` fails on a source file no module claims | tracking; `drift` in the port gate |
| `harnesses/doc-check/check_doc_flags.py` | doc'd harness flags must exist (anti-drift) | `check-kit` |
| `harnesses/lessons/check_lesson_refs.py` | every `LESSONS #N` citation — lists and ranges expanded — names an entry that exists; entries unique, contiguous, and in the one heading form it reads. Brought back from the lsof line, which had it for months while nothing here checked a citation at all | `check-kit` |
| `harnesses/lessons/check_copies.py` (+`COPIES.toml`) | every copy of the kit a port vendors, and a disposition for each lesson the copy learned on its own; given a checkout, fails on one learned since (LESSONS #77) | `check-kit` |
| `harnesses/doc-check/check_lessons_pinned.py` | every lesson that amends a harness stays cited/pinned there; an unrecognised `Section amended (…)` spelling fails instead of dropping the entry's obligations, and `--also-scan DIR` reaches the host repo when the kit is vendored | `check-kit` |
| `harnesses/gate-mutation/mutate_gates.py` | break each gate's verdict on purpose; its self-test must go red (self-verifying gate set). Every decision in a Python verdict function is also forced both ways; one the self-test misses fails unless `unpinned.jsonl` names it with a reason, and that ledger only shrinks (LESSONS #48). A ledger line whose decision now fails its self-test is called stale only when a second run, alone, repeats the kill; one that does not is reported as UNSTABLE, with the self-test's output (LESSONS #52) | `check-kit` |
| `harnesses/skeleton-check/check_skeleton.sh` | the skeleton passes the gates it ships (fmt/clippy/build/test) | `check-kit` (toolchain-optional) |
| `harnesses/ci/porting-ci.template.yml` | GitHub Actions for a port: invokes every control `CLAUDE.md` declares | `check-kit` (control-coverage) |

```
make check-kit      # smoke-test every harness (python3 + bash only, no toolchain)
```

## Related

- [`C-to-Rust-Playbook-Best-of-Both.md`](C-to-Rust-Playbook-Best-of-Both.md) — a
  standalone synthesis that merges this kit's executable layer with the
  TRACTOR-hardened (DARPA/MIT-LL, Feb 2026) four-step translation playbook.
  Written as portable feedback; useful when the port is a *translation*
  (transpile / LLM / FFI-coexistence) rather than a reimplementation.
- [`CROSS-PLATFORM-CAVEATS.md`](CROSS-PLATFORM-CAVEATS.md) — porting off Linux
  (Windows/macOS): sanitizer/Miri availability by toolchain, the exit-hard
  liveness pattern, ASCII-default output, and `target/` sync/AV lock hazards.

## The compounding loop

Kick off → per-module loop (port → differential → fuzz → sanitize → unsafe-audit)
→ **retrospective that patches this kit**. The kit is the running sum of every
port it has survived; `LESSONS.md` is its memory.
