# Porting Kit — smoke-test every harness so the kit itself never rots.
# `make check-kit` runs each harness's self-test; the core needs only python3 +
# bash (no Rust toolchain), so it runs anywhere and gates changes to the kit.
# The skeleton gate additionally builds/lints the shipped skeleton WHEN a Rust
# toolchain is present (it SKIPs cleanly otherwise) — LESSONS #9.

PY := python3
H  := harnesses

.PHONY: check-kit
check-kit:
	@echo "== unsafe-audit ==";     $(PY) $(H)/unsafe-audit/audit_unsafe.py --self-test
	@# Contained, not just documented (LESSONS #46): the skeleton every port
	@# copies must itself forbid unsafe in core, or the first thing a port
	@# inherits is the gap.
	@echo "== forbid-unsafe self-test =="; $(PY) $(H)/unsafe-audit/check_forbid_unsafe.py --self-test
	@echo "== forbid-unsafe: the skeleton's portable crates =="; $(PY) $(H)/unsafe-audit/check_forbid_unsafe.py skeleton/crates/core skeleton/crates/cli
	@echo "== normalize ==";        $(PY) $(H)/differential/normalize.py --self-test
	@echo "== diff_run ==";         $(PY) $(H)/differential/diff_run.py --self-test
	@echo "== golden ==";           $(PY) $(H)/golden/golden.py --self-test
	@echo "== c-flaw-scan ==";      $(PY) $(H)/c-flaw-scan/scan_c_flaws.py --self-test
	@echo "== api-coverage ==";     $(PY) $(H)/api-coverage/check_api.py --self-test
	@echo "== control-coverage =="; $(PY) $(H)/control-coverage/check_controls.py --self-test
	@echo "== oracle-sanitize =="; $(PY) $(H)/oracle-sanitize/sanitize_oracle.py --self-test
	@echo "== control-coverage: the shipped gate TEMPLATE must wire every control =="; \
	  $(PY) $(H)/control-coverage/check_controls.py --controls CLAUDE.md --gate skeleton/check.sh
	@# ...and so must the CI template a port copies: it never invoked five of the
	@# eleven controls, and nothing here read it (LESSONS #54).
	@echo "== control-coverage: the shipped CI TEMPLATE must wire every control =="; \
	  $(PY) $(H)/control-coverage/check_controls.py --controls CLAUDE.md --gate $(H)/ci/porting-ci.template.yml
	@echo "== diff-fuzz ==";        $(PY) $(H)/diff-fuzz/diff_fuzz.py --self-test
	@echo "== port-mutation ==";   $(PY) $(H)/port-mutation/mutate_port.py --self-test
	@echo "== probe ==";            $(PY) $(H)/probe/probe.py --self-test
	@echo "== perf-gate ==";        $(PY) $(H)/perf/perf_gate.py --self-test
	@echo "== scaling ==";          $(PY) $(H)/scaling/scale_check.py --self-test
	@echo "== cando ==";            $(PY) $(H)/cando/cando_diff.py --self-test
	@echo "== library-differential =="; $(PY) $(H)/library-differential/lib_diff.py --self-test
	@echo "== progress ==";         $(PY) $(H)/progress/progress.py --self-test
	@echo "== fuzz scaffolder ==";  bash  $(H)/fuzz/gen_fuzz_target.sh --check
	@echo "== supply-chain ==";     bash  $(H)/supply-chain/run_supply_chain.sh --check
	@echo "== sanitizers ==";       bash  $(H)/sanitizers/run_sanitizers.sh --check
	@echo "== matrix parses ==";    $(PY) -c "import tomllib; tomllib.load(open('$(H)/differential/input-matrix.example.toml','rb')); print('PASS  matrix parses')"
	@echo "== vectors parse ==";    $(PY) -c "import tomllib; tomllib.load(open('$(H)/cando/vectors.example.toml','rb')); print('PASS  vectors parse')"
	@echo "== threat-model self-test =="; $(PY) $(H)/threat-model/check_threat_model.py --self-test
	@echo "== threat-model template =="; $(PY) $(H)/threat-model/check_threat_model.py skeleton/THREAT-MODEL.md --template
	@echo "== doc-flags self-test ==="; $(PY) $(H)/doc-check/check_doc_flags.py --self-test
	@echo "== doc-flags integrity =="; $(PY) $(H)/doc-check/check_doc_flags.py
	@# Every `LESSONS #N` citation must name an entry that exists, and entries
	@# must be unique, contiguous and in the one heading form this reads. Until
	@# LESSONS #45 nothing here checked it: a citation of an entry that does not
	@# exist, planted in a harness, left this whole target green. The checker
	@# came back from the lsof line, which had had one for months.
	@echo "== lesson-refs self-test =="; $(PY) $(H)/lessons/check_lesson_refs.py --self-test
	@echo "== lesson-refs integrity =="; $(PY) $(H)/lessons/check_lesson_refs.py .
	@# No --also-scan here: this kit IS the repository root, so everything a
	@# lesson can amend is already under KIT_ROOT. A repo that VENDORS the kit
	@# at porting-kit/ must add `--also-scan ..`, or the .github/workflows files
	@# its lessons amend resolve to nothing and are counted as aged history —
	@# which is how four live unpinned links hid in one (LESSONS #044).
	@echo "== kit-copies self-test =="; $(PY) $(H)/lessons/check_copies.py --self-test
	@echo "== kit-copies: each lesson a vendored copy learned has a disposition =="; $(PY) $(H)/lessons/check_copies.py
	@echo "== lessons-pinned self-test =="; $(PY) $(H)/doc-check/check_lessons_pinned.py --self-test
	@echo "== lessons-pinned integrity =="; $(PY) $(H)/doc-check/check_lessons_pinned.py
	@echo "== skills self-test =="; $(PY) skills/check_skills.py --self-test
	@echo "== skills integrity =="; $(PY) skills/check_skills.py
	@echo "== gate-mutation self-test =="; $(PY) $(H)/gate-mutation/mutate_gates.py --self-test
	@echo "== gate-mutation sweep =="; $(PY) $(H)/gate-mutation/mutate_gates.py .
	@echo "== skeleton self-test =="; bash  $(H)/skeleton-check/check_skeleton.sh --check
	@echo "== skeleton gate ==";    bash  $(H)/skeleton-check/check_skeleton.sh
	@echo ""
	@echo "check-kit: ALL HARNESSES OK"

.PHONY: help
help:
	@echo "make check-kit   smoke-test every harness (python3 + bash only)"
