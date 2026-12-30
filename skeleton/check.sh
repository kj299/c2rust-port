#!/usr/bin/env bash
# TEMPLATE port gate — copy this next to your port and fill in the PORT-SPECIFIC
# blocks. It ships with **every control in the kit's CLAUDE.md table already
# wired**, because that is the failure this template exists to prevent.
#
# Why this file exists (LESSONS #31): the kit had no gate template, so each port
# assembled `check.sh` by hand. The cJSON port's ended up never invoking three of
# the six script-backed controls — `supply-chain`, `c-flaw-scan` and
# `threat-model`, two of them "hard fail" — and nothing noticed, because the
# gate-mutation sweep measures a harness's self-test, not its use. Starting from
# a template that already calls everything makes the safe arrangement the default
# one, and step 0 below re-checks it on every run.
#
# Deliberately FAIL-CLOSED, not skip-friendly: the port-specific blocks abort
# until you fill them in. A template that quietly passes with nothing wired would
# be the same bug in a new costume (LESSONS #6/#18).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT="${KIT:-$HERE/porting-kit}"       # where the kit is vendored
PY="${PYTHON:-python3}"

[ -d "$KIT/harnesses" ] || { echo "set KIT=<path to the vendored porting-kit>"; exit 2; }

echo "===== 0. declared controls — every one in CLAUDE.md's table must RUN here ====="
# The gate above the gates. Fails if a control below is ever dropped.
"$PY" "$KIT/harnesses/control-coverage/check_controls.py" \
    --controls "$KIT/CLAUDE.md" --gate "$HERE/check.sh"

echo "===== 0b. Phase-0 controls — re-run against the C actually ported ====="
# Re-run EVERY gate, not once at Phase 0: the C in scope grows as modules land,
# and a source added later would otherwise arrive un-triaged (LESSONS #31).
"$PY" "$KIT/harnesses/c-flaw-scan/scan_c_flaws.py" "$HERE/c" | tail -4
"$PY" "$KIT/harnesses/threat-model/check_threat_model.py" "$HERE/THREAT-MODEL.md"
# Every exported symbol must be accounted for: `ported`, or `unported` /
# `out-of-scope` WITH a written reason, with the unported count held to the
# ceiling the manifest declares (LESSONS #34/#35).
# PORT-SPECIFIC: pass --header ONCE PER PUBLIC HEADER — all of them, in one
# invocation against one manifest. Naming only the header you just worked on is
# how the cJSON port stayed green with 35 base-library entry points ungated:
# scoping the checker narrowly moves the hole into the checker. Set
# --export-macro to your library's export marker if it is not CJSON_PUBLIC.
# Once oracle/matrix*.json exist, add `--matrix <file>` per matrix: a `ported`
# row naming a driver mode no case runs then FAILS instead of passing as a
# claim (LESSONS #61; ports/cjson/check.sh shows the loop that builds them).
"$PY" "$KIT/harnesses/api-coverage/check_api.py" \
    --header "$HERE/c/lib.h" --manifest "$HERE/API-COVERAGE.md"

echo "===== 1. rust workspace (fmt / clippy / build / test) ====="
( cd "$HERE/rust"
  cargo fmt --all -- --check
  # --all-features: a module behind a feature is otherwise checked by nothing.
  cargo clippy --all-targets --all-features --release -- -D warnings
  cargo build --release --quiet
  cargo test --all --all-features --quiet )

echo "===== 2. differential — Rust vs C over the ported modules ====="
# PORT-SPECIFIC: build your oracle and point this at your matrix, and name
# your Rust binary (the skeleton's `cli` crate builds `port`).
mkdir -p "$HERE/reports"
if [ ! -x "$HERE/oracle/oracle" ] || [ ! -f "$HERE/oracle/matrix.json" ]; then
  echo "TODO: build oracle/oracle and write oracle/matrix.json, then delete this guard." >&2
  exit 2
fi
"$PY" "$KIT/harnesses/differential/diff_run.py" \
    --oracle "$HERE/oracle/oracle" --rust "$HERE/rust/target/release/driver" \
    --matrix "$HERE/oracle/matrix.json" --ledger "$HERE/DIVERGENCES.md" \
    --json > "$HERE/reports/MODULE.json"

echo "===== 2b. scaling — time and memory grow no faster than declared ====="
# The differential compares answers, not cost: the nmap line's port parsed a
# 1.8 MB body in 270 s where C took 0.17 s, with every other gate green (LESSONS #70).
# PORT-SPECIFIC: one run per SIZE AXIS of the untrusted input (bytes, items,
# distinct keys, nesting, a count on the command line), each with the exponent
# THREAT-MODEL.md declares for it; ports/cjson/check.sh shows nine. A cost
# linear in bytes can be quadratic in items. See RESOURCE-BOUNDS.md.
if [ ! -f "$HERE/oracle/gen_scale.py" ]; then
  echo "TODO: write oracle/gen_scale.py AXIS N (prints an input of size N), then delete this guard." >&2
  exit 2
fi
for axis in bytes items; do
  "$PY" "$KIT/harnesses/scaling/scale_check.py" \
      --gen "$PY '$HERE/oracle/gen_scale.py' $axis {n} > {input}" \
      --cmd "'$HERE/rust/target/release/driver' < {input}" \
      --oracle-cmd "'$HERE/oracle/oracle' < {input}" \
      --sizes 100000,400000,1600000 --time-exp 1 --mem-exp 1 --timeout 60
done

echo "===== 3. diff-fuzz ====="
# The iteration count here is a REGRESSION FLOOR, not proof of sufficiency
# (LESSONS #33): before calling a module DONE, run a high-budget sweep separately
# — >=10x this budget, >=2 seeds, every mode — and argue the budget from the
# module's real input space rather than inheriting this number.
mkdir -p "$HERE/reports/fuzz"
"$PY" "$KIT/harnesses/diff-fuzz/diff_fuzz.py" \
    --oracle "$HERE/oracle/oracle" --rust "$HERE/rust/target/release/driver" \
    --matrix "$HERE/oracle/matrix.json" --ledger "$HERE/DIVERGENCES.md" \
    --iterations 2000 --timeout 5 --json > "$HERE/reports/fuzz/MODULE.json"

echo "===== 3b. fuzz — no panic on input (cargo-fuzz) ====="
# In-process fuzzing of the Rust alone: the differential fuzzer above finds
# where Rust and C disagree, this finds where Rust panics. No target is a
# failure, not a pass (LESSONS #6). This template said every control was wired
# and ran no cargo-fuzz until LESSONS #54. `gen_fuzz_target.sh` scaffolds one per
# module. Toolchain-optional, but the SKIP must be loud.
if cargo +nightly fuzz --version >/dev/null 2>&1; then
  ( cd "$HERE/rust"
    targets="$(cargo +nightly fuzz list)"
    [ -n "$targets" ] || { echo "FAIL  fuzz: no cargo-fuzz targets — scaffold one per module" \
                             "with $KIT/harnesses/fuzz/gen_fuzz_target.sh"; exit 1; }
    # All of them, before any runs: this crate is outside step 1's workspace, so
    # a target that no longer compiles is found here or not at all (LESSONS #74).
    cargo +nightly fuzz build
    for t in $targets; do cargo +nightly fuzz run "$t" -- -max_total_time=60; done )
else
  echo "SKIP  fuzz: no cargo-fuzz on nightly — no target ran, so \"no panic on"
  echo "      input\" was NOT checked this run (cargo install cargo-fuzz)."
fi

echo "===== 3c. oracle-sanitize — the C DRIVER is code this port wrote ====="
# LESSONS #40. `oracle/driver.c` is not vendored C, it is yours: it sizes
# buffers and transfers ownership by hand, and a leak or an overread there
# changes no stdout, so the differential and the fuzzer stay green over it.
# Build a sanitized twin of the same sources and drive every matrix case
# through it. Toolchain-optional, but the SKIP must be loud.
# Three outcomes, not two. "You have not written the build script" and "your
# compiler cannot do ASan" are different facts, and reporting the second when the
# first is true tells a port its environment is thin when actually its control is
# missing — the same conflation LESSONS #40's own self-test had.
if [ ! -x "$HERE/oracle/build_asan.sh" ]; then
  echo "TODO  oracle-sanitize: no oracle/build_asan.sh yet. Write one (same"
  echo "      sources as build.sh, plus -fsanitize=address,undefined) — until"
  echo "      then the C driver you wrote is checked by nothing."
elif bash "$HERE/oracle/build_asan.sh" > /dev/null 2>&1; then
  # one --matrix flag per file: the flag takes a single path, so a bare glob
  # would hand argparse positionals it rejects.
  SAN_MATRICES=()
  for m in "$HERE"/oracle/matrix*.json; do SAN_MATRICES+=(--matrix "$m"); done
  "$PY" "$KIT/harnesses/oracle-sanitize/sanitize_oracle.py" \
      --oracle "$HERE/oracle/oracle_asan" "${SAN_MATRICES[@]}"
else
  echo "SKIP  oracle-sanitize: build_asan.sh exists but did not build (no"
  echo "      ASan-capable compiler?). The C driver was NOT checked this run."
fi

echo "===== 4. sanitizers (toolchain-optional, but SKIP must be loud) ====="
mkdir -p "$HERE/reports/sanitize"
if cargo +nightly miri --version >/dev/null 2>&1; then
  bash "$KIT/harnesses/sanitizers/run_sanitizers.sh" all "$HERE/rust" \
      --json "$HERE/reports/sanitize/MODULE.json"
else
  echo "SKIP  sanitizers: no nightly+miri — no report written, so the sanitized"
  echo "      rung cannot advance (an unrun gate proves nothing, LESSONS #18)."
fi

echo "===== 5. unsafe-audit ====="
# Contained first, then documented. `audit_unsafe.py` checks that every
# `unsafe` block carries a `// SAFETY:` — it passes happily on unsafe in core.
# Only `forbid(unsafe_code)` on core keeps it OUT, and until LESSONS #46
# nothing failed when that line was deleted. Name the core crate explicitly:
# the package is not called `core`, so nothing can infer it.
"$PY" "$KIT/harnesses/unsafe-audit/check_forbid_unsafe.py" "$HERE/rust/crates/core"
"$PY" "$KIT/harnesses/unsafe-audit/audit_unsafe.py" "$HERE/rust/crates"
# ...and as a stamped report, so `unsafe_audited` is earned in step 6.
mkdir -p "$HERE/reports/unsafe"
"$PY" "$KIT/harnesses/unsafe-audit/audit_unsafe.py" "$HERE/rust/crates" --json \
    > "$HERE/reports/unsafe/MODULE.json"

echo "===== 5b. supply-chain — the dependency surface ====="
if command -v cargo-audit >/dev/null 2>&1 && command -v cargo-deny >/dev/null 2>&1; then
  bash "$KIT/harnesses/supply-chain/run_supply_chain.sh" "$HERE/rust"
else
  echo "SKIP  supply-chain: cargo-audit/cargo-deny absent — the dependency audit"
  echo "      did NOT run (cargo install cargo-audit cargo-deny). Reported every"
  echo "      run so an unaudited dependency tree cannot look green."
fi

echo "===== 6. progress — rungs must be EARNED from THIS run's reports ====="
# Replay into a scratch table seeded at `ported`, so a rung that quietly stopped
# being provable cannot coast on the committed table (LESSONS #24): every module
# must re-earn, from this run's reports alone, at least the rung the committed
# table claims. Only then is the committed table ingested. (Until LESSONS #54
# this comment promised the replay and the step ingested straight into the
# committed table.)
# First: a source file no module claims is gated by no rung (LESSONS #73).
"$PY" "$KIT/harnesses/progress/progress.py" --file "$HERE/progress.json" \
    drift --src "$HERE/rust/crates"
INGEST=(--diff-json "$HERE"/reports/*.json
        --fuzz-json "$HERE"/reports/fuzz/*.json
        --sanitize-json "$HERE"/reports/sanitize/*.json
        --unsafe-json "$HERE"/reports/unsafe/*.json)
REPLAY="$(mktemp -d)/progress-replay.json"
"$PY" -c 'import json, sys
mods = json.load(open(sys.argv[1]))["modules"]
json.dump({"modules": {m: "ported" for m in mods}}, open(sys.argv[2], "w"))' \
    "$HERE/progress.json" "$REPLAY"
( cd "$KIT" && "$PY" harnesses/progress/progress.py --file "$REPLAY" ingest "${INGEST[@]}" >/dev/null )
"$PY" -c 'import json, sys
sys.path.insert(0, sys.argv[3])
from progress import GATES
claimed = json.load(open(sys.argv[1]))["modules"]
earned = json.load(open(sys.argv[2]))["modules"]
short = {m: (g, earned.get(m)) for m, g in claimed.items()
         if GATES.index(earned.get(m, "not_started")) < GATES.index(g)}
for m, (g, e) in sorted(short.items()):
    print(f"REPLAY FAILED  {m}: the table claims {g}, this run earned {e}", file=sys.stderr)
sys.exit(1 if short else 0)' \
    "$HERE/progress.json" "$REPLAY" "$KIT/harnesses/progress"
rm -rf "$(dirname "$REPLAY")"
( cd "$KIT" && "$PY" harnesses/progress/progress.py --file "$HERE/progress.json" ingest "${INGEST[@]}" )

echo ""
echo "===== PORT GATE COMPLETE ====="
