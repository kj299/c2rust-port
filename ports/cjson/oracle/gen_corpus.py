#!/usr/bin/env python3
"""Generate the cJSON differential corpus: matrix.json (validation set) and
holdout.json (hidden acceptance set). Every case is validated against the C
oracle by `golden.py capture --validate`, so `expect_rc` below is the OBSERVED C
behavior (probed 2026-07-25 against v1.7.18), not a guess.

Each case drives the oracle/rust driver: args = [mode], stdin = the JSON bytes.
  mode ∈ {print-unformatted, print, minify}
  expect_rc: 0 = accepted, 1 = rejected (a JSON parser rejecting bad input is a
             RESULT, not a bad vector — that's why we pin the rc).

The rejection cases are the load-bearing ones: each historical-CVE class from
FLAW-SCAN.md gets a regression input here, so "safer than C" is TESTED. The Rust
port must reproduce every rc, and every accepted case byte-for-byte.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def case(name, mode, stdin, expect_rc, mods=("tree",), **extra):
    """LESSONS #19 — `mods` names the port modules whose behavior fully determines this case
    ("scalar" = alloc-node + scalar-parse + dispatch only; "tree" needs
    string/array/object; "minify" needs entry-minify). The per-module matrices
    below filter on it so an increment diffs ONLY inputs its ported modules
    decide — a tree case against a scalar-only port would fail for "not ported
    yet", which is schedule, not divergence."""
    c = {"name": name, "args": [mode], "stdin": stdin, "expect_rc": expect_rc,
         "mods": list(mods)}
    c.update(extra)
    return c


# ---- validation matrix -----------------------------------------------------
MATRIX = [
    # --- accepted round-trips (print-unformatted) ---
    case("empty-object", "print-unformatted", "{}", 0, mods=("tree",), expect_contains="{}"),
    case("empty-array", "print-unformatted", "[]", 0, mods=("tree",), expect_contains="[]"),
    case("true", "print-unformatted", "true", 0, mods=("scalar",), expect_contains="true"),
    case("false", "print-unformatted", "false", 0, mods=("scalar",), expect_contains="false"),
    case("null", "print-unformatted", "null", 0, mods=("scalar",), expect_contains="null"),
    case("int", "print-unformatted", "42", 0, mods=("scalar",), expect_contains="42"),
    case("negative", "print-unformatted", "-17", 0, mods=("scalar",), expect_contains="-17"),
    case("zero", "print-unformatted", "0", 0, mods=("scalar",)),
    case("float", "print-unformatted", "3.14159", 0, mods=("scalar",)),
    case("exponent", "print-unformatted", "6.022e23", 0, mods=("scalar",)),
    case("bare-string", "print-unformatted", '"hello"', 0, mods=("string",), expect_contains='"hello"'),
    case("string-escapes", "print-unformatted", r'"tab\tnl\nquote\"backslash\\"', 0, mods=("string",)),
    case("unicode-escape", "print-unformatted", r'"éè"', 0, mods=("string",)),
    case("surrogate-pair", "print-unformatted", '"\U0001d11e"', 0, mods=("string",)),  # G-clef 𝄞
    case("nested-object", "print-unformatted",
         '{"a":1,"b":{"c":[true,null,"x"],"d":{}}}', 0, mods=("tree",), expect_contains='"c"'),
    case("mixed-array", "print-unformatted", '[1,"two",3.0,true,null,{}]', 0, mods=("tree",)),
    case("big-int", "print-unformatted", "2147483647", 0, mods=("scalar",)),           # INT_MAX
    case("min-int", "print-unformatted", "-2147483648", 0, mods=("scalar",)),          # INT_MIN
    case("large-double", "print-unformatted", "1.7976931348623157e308", 0, mods=("scalar",)),
    case("whitespace-around", "print-unformatted", '   {  "k" : 1 }   ', 0,
         mods=("tree",), expect_contains='"k":1'),
    # nesting AT the limit is accepted (depth 1000); 1001 is not (below)
    case("nesting-limit-ok", "print-unformatted", "[" * 1000 + "]" * 1000, 0, mods=("tree",)),
    # ...for OBJECTS as well: parse_object carries its own copy of the guard,
    # and with arrays alone an off-by-one in it survived (mutants.toml
    # `object-nesting-off-by-one`, 2026-11-14).
    case("nesting-limit-ok-objects", "print-unformatted", '{"a":' * 1000 + "1" + "}" * 1000, 0,
         mods=("tree",)),
    # trailing garbage is ACCEPTED by cJSON (lax; parses the first value) — a
    # documented candidate divergence, captured here as the C's actual behavior.
    case("trailing-garbage-lax", "print-unformatted", '{"a":1}trailing', 0,
         mods=("tree",), expect_contains='{"a":1}'),

    # --- accepted, formatted (print) ---
    case("fmt-object", "print", '{"a":1,"b":2}', 0, mods=("tree",), expect_contains='"a"'),
    case("fmt-array", "print", "[1,2,3]", 0, mods=("tree",)),

    # --- accepted, minify ---
    case("minify-ws", "minify", '{ "a" : 1 ,  "b" : [ 2 , 3 ] }', 0,
         mods=("minify",), expect_contains='{"a":1,"b":[2,3]}'),
    case("minify-line-comment", "minify", '{"a":1} // tail comment', 0, mods=("minify",)),
    case("minify-block-comment", "minify", '/* lead */ {"a":1}', 0, mods=("minify",)),
    # #338 regression: an unterminated block comment must NOT OOB — the fixed C
    # yields empty output safely.
    case("minify-unterminated-block", "minify", "/* never closed", 0,
         # Both sides print nothing here, on purpose (LESSONS #72).
         mods=("minify",), expect_absent="never", silent=True),

    case("minify-string-verbatim", "minify", '{ "a b" : "c d" }', 0,
         mods=("minify",), expect_contains='{"a b":"c d"}'),
    case("minify-comment-in-string", "minify", '{"k":"a // b /* c */ d"}', 0,
         mods=("minify",), expect_contains='"a // b /* c */ d"'),
    case("minify-lone-slash-dropped", "minify", '{"a":1/2}', 0, mods=("minify",),
         expect_contains='{"a":12}'),  # the lone-'/' quirk
    case("minify-interleaved-comments", "minify", '[ 1, /* c */ 2, // d\n 3 ]', 0,
         mods=("minify",), expect_contains="[1,2,3]"),
    case("minify-escaped-quote", "minify", r'{"a":"x\"y"}', 0, mods=("minify",),
         expect_contains=r'"x\"y"'),
    # diff-fuzz finding (2026-07-25): C minify doesn't track escape parity, so
    # `\` before a `"` still escapes the quote — "\\" " keeps its space.
    case("minify-escape-parity-quirk", "minify", '"\\\\" "', 0, mods=("minify",),
         expect_contains='" "'),

    # --- rejected (expect_rc 1): each pins a bug class ---
    case("reject-empty", "print-unformatted", "", 1, mods=("scalar",)),
    case("reject-garbage", "print-unformatted", "xyzzy", 1, mods=("scalar",)),
    case("reject-unterminated-string", "print-unformatted", '"abc', 1, mods=("string",)),
    case("reject-unterminated-object", "print-unformatted", '{"a":1', 1, mods=("tree",)),
    case("reject-unterminated-array", "print-unformatted", "[1,2", 1, mods=("tree",)),
    case("reject-trailing-comma", "print-unformatted", "[1,2,]", 1, mods=("tree",)),
    case("reject-comment-in-parse", "print-unformatted", "// c\n{}", 1, mods=("tree",)),
    case("reject-bad-escape", "print-unformatted", r'"\x41"', 1, mods=("string",)),
    # --- scalar-only additions (modules 1-2 differential; all validated vs C) ---
    case("ws-number", "print-unformatted", "   42  ", 0, mods=("scalar",),
         expect_contains="42"),
    case("trailing-after-number", "print-unformatted", "123 456", 0,
         mods=("scalar",), expect_contains="123", expect_absent="456"),
    case("neg-zero", "print-unformatted", "-0", 0, mods=("scalar",)),
    case("num-overflow-inf", "print-unformatted", "1e999", 0, mods=("scalar",),
         expect_contains="null"),   # strtod → HUGE_VAL, isinf → prints null
    case("num-underflow", "print-unformatted", "1e-999", 0, mods=("scalar",)),
    case("small-exp", "print-unformatted", "1e-05", 0, mods=("scalar",)),
    case("exp-boundary-fixed", "print-unformatted", "0.0001", 0, mods=("scalar",)),
    case("reject-lone-minus", "print-unformatted", "-", 1, mods=("scalar",)),
    case("reject-incomplete-exp", "print-unformatted", "1e+", 0, mods=("scalar",),
         expect_contains="1"),      # strtod backs off to "1"; trailing lax
    case("bom-number", "print-unformatted", "\ufeff42", 0, mods=("scalar",),
         expect_contains="42"),
    # DBL_MAX print is LOSSY in C (observed; see rust num.rs test): the printed
    # 15-digit form reparses as inf, which prints as null. Both pinned.
    case("dbl-max-lossy-print", "print-unformatted", "1.7976931348623157e308", 0,
         mods=("scalar",), expect_contains="1.79769313486232e+308"),
    case("dbl-max-reparse-null", "print-unformatted", "1.79769313486232e+308", 0,
         mods=("scalar",), expect_contains="null"),
    # The %1.17g branch: %1.15g does not round-trip this double, so the C
    # prints 17 digits. No case reached that branch until 2026-11-14 — DBL_MAX
    # does not (above: compare_double calls its lossy 15 digits equal) — so a
    # printer that never took it survived (mutants.toml
    # `print-number-17-fallback-dropped`).
    case("num-needs-17-digits", "print-unformatted", "0.12345678901234567", 0,
         mods=("scalar",), expect_contains="0.12345678901234566"),

    # --- string-module additions (all probed against C, 2026-07-25) ---
    case("esc-roundtrip", "print-unformatted", r'"\b\f\n\r\t x \/ \" y"', 0,
         mods=("string",), expect_contains=r'"\b\f\n\r\t x / \" y"'),
    case("esc-slash-unescaped-out", "print-unformatted", r'"a\/b"', 0,
         mods=("string",), expect_contains='"a/b"'),
    case("ctrl-reescape", "print-unformatted", r'"\u0001"', 0,
         mods=("string",), expect_contains=r'"\u0001"'),
    # ...with hex LETTERS in the escape, which the C prints lowercase (`%04x`):
    # `\u0001` alone cannot tell `{:04x}` from `{:04X}` (mutants.toml
    # `print-string-hex-uppercase`, 2026-11-14).
    case("ctrl-hex-letters-reescape", "print-unformatted", r'"\u001f\u000b\u001a"', 0,
         mods=("string",), expect_contains=r'"\u001f\u000b\u001a"'),
    # parse_hex4 returns 0 on INVALID hex → \uZZZZ becomes a NUL, and the
    # printer (walking a C string) truncates there: "a\uZZZZb" prints "a"
    case("invalid-hex-as-nul", "print-unformatted", r'"a\uZZZZb"', 0,
         mods=("string",), expect_contains='"a"', expect_absent="b"),
    case("nul-escape-truncates-print", "print-unformatted", r'"a\u0000b"', 0,
         mods=("string",), expect_contains='"a"', expect_absent="b"),
    case("raw-nul-byte-in-string", "print-unformatted", '"a\x00b"', 0,
         mods=("string",), expect_contains='"a"'),  # a REAL NUL byte in stdin
    case("escaped-surrogate-pair", "print-unformatted", r'"\uD834\uDD1E"', 0,
         mods=("string",), expect_contains='"\U0001d11e"'),
    case("empty-string-value", "print-unformatted", '""', 0, mods=("string",),
         expect_contains='""'),
    case("reject-short-u-before-quote", "print-unformatted", r'"\u041"', 1,
         mods=("string",)),
    case("reject-lone-low-surrogate", "print-unformatted", r'"\uDC00"', 1,
         mods=("string",)),
    case("reject-surrogate-bad-second", "print-unformatted", r'"\uD800\u0041"', 1,
         mods=("string",)),
    case("reject-trailing-backslash", "print-unformatted", '"abc\\', 1,
         mods=("string",)),

    # --- tree-module additions (all probed against C, 2026-07-25) ---
    case("dup-keys-preserved", "print-unformatted", '{"a":1,"a":2}', 0,
         mods=("tree",), expect_contains='{"a":1,"a":2}'),
    case("empty-key", "print-unformatted", '{"":1}', 0, mods=("tree",),
         expect_contains='{"":1}'),
    case("ws-heavy-array", "print-unformatted", "[  1 ,   2  ]", 0,
         mods=("tree",), expect_contains="[1,2]"),
    case("nested-empty-arrays", "print-unformatted", "[[[]]]", 0,
         mods=("tree",), expect_contains="[[[]]]"),
    case("fmt-nested-obj-in-array", "print", '[1,{"a":1}]', 0, mods=("tree",)),
    case("fmt-nested-empty-obj", "print", '{"a":{}}', 0, mods=("tree",)),
    case("reject-missing-colon", "print-unformatted", '{"k" 1}', 1, mods=("tree",)),
    case("reject-missing-comma", "print-unformatted", "[1 2]", 1, mods=("tree",)),
    case("reject-leading-comma", "print-unformatted", "[,1]", 1, mods=("tree",)),
    case("reject-obj-trailing-comma", "print-unformatted", '{"a":1,}', 1, mods=("tree",)),
    case("reject-colon-no-value", "print-unformatted", '{"a":}', 1, mods=("tree",)),

    # CVE-class regressions (FLAW-SCAN.md):
    case("cve-lone-surrogate", "print-unformatted", r'"\uD800"', 1, mods=("string",)),   # a167d9e OOB-read class
    case("cve-nesting-1001", "print-unformatted", "[" * 1001 + "]" * 1001, 1, mods=("tree",)),  # stack-overflow guard
    case("cve-nesting-1001-objects", "print-unformatted", '{"a":' * 1001 + "1" + "}" * 1001, 1,
         mods=("tree",)),  # the same guard, parse_object's copy
]

# ---- hidden acceptance holdout (different inputs, same spirit) --------------
HOLDOUT = [
    case("hold-nested", "print-unformatted",
         '{"users":[{"id":1,"name":"a"},{"id":2,"name":"b"}],"n":2}', 0,
         expect_contains='"users"'),
    case("hold-deep-500", "print-unformatted", "[" * 500 + "]" * 500, 0),
    case("hold-unicode", "print-unformatted", r'"café ☃"', 0),
    case("hold-exp-number", "print-unformatted", "-1.5e-10", 0),
    case("hold-minify", "minify", '{ "x" : [ 1 , 2 , 3 ] , "y" : true }', 0,
         expect_contains='{"x":[1,2,3],"y":true}'),
    case("hold-reject-truncated", "print-unformatted", '{"a":', 1),
    case("hold-reject-deep-1001", "print-unformatted", "[" * 1001 + "]" * 1001, 1),
]


def main():
    with open(os.path.join(HERE, "matrix.json"), "w") as f:
        json.dump(MATRIX, f, indent=2)
    with open(os.path.join(HERE, "holdout.json"), "w") as f:
        json.dump(HOLDOUT, f, indent=2)
    # The PORTED set grows as modules land; a case is included when every
    # module it depends on is ported. (matrix-scalar.json was this file's
    # first-increment name; matrix-ported.json is the evolving one.)
    ported_mods = {"scalar", "string", "tree", "minify"}
    ported = [c for c in MATRIX if set(c["mods"]) <= ported_mods]
    with open(os.path.join(HERE, "matrix-ported.json"), "w") as f:
        json.dump(ported, f, indent=2)

    # DOM (module 6) differential matrices: every PARSE-testable case (not the
    # minify-only ones) re-run in `dup` mode (parse -> Duplicate -> print; must
    # byte-match a plain round-trip) and `dup-eq` mode (a value equals its
    # duplicate -> always "true"). Both sides run the same mode, so the C's dup
    # output is the reference. Rejections still reject (parse fails first).
    def _remode(cases, mode, expect_contains=None):
        out = []
        for c in cases:
            if "minify" in c["mods"]:
                continue
            d = {"name": f"{mode}-{c['name']}", "args": [mode],
                 "stdin": c["stdin"], "expect_rc": c["expect_rc"], "mods": c["mods"]}
            if expect_contains and c["expect_rc"] == 0:
                d["expect_contains"] = expect_contains
            out.append(d)
        return out
    dup = _remode(MATRIX, "dup")
    # NB: no expect_contains for dup-eq — cJSON_Compare returns FALSE for inf/nan
    # numbers (compare_double(inf,inf) = nan<=inf = false) and for duplicate
    # object keys (first-match can't resolve the 2nd key). Discovered by this
    # matrix's own C-baseline validation. The Rust must MATCH C's true/false,
    # which diff_run checks; asserting "true" here would be wrong.
    #
    # Not every parse case can be compared: the C's cJSON_Compare is 2^depth in
    # OBJECT nesting (DIVERGENCES, structural elimination
    # `compare-exponential-nesting`), so at the depth `nesting-limit-ok-objects`
    # nests it does not finish and there is no answer to compare the port's
    # with. Depth 20 the C answers in milliseconds, so nested objects stay on
    # the compared contract at a depth both sides can reach (LESSONS #67).
    c_compare_does_not_finish = {"nesting-limit-ok-objects"}
    dupeq = _remode([c for c in MATRIX if c["name"] not in c_compare_does_not_finish], "dup-eq")
    dupeq.append({"name": "dup-eq-nesting-20-objects", "args": ["dup-eq"],
                  "stdin": '{"a":' * 20 + "1" + "}" * 20, "expect_rc": 0, "mods": ["tree"]})
    with open(os.path.join(HERE, "matrix-dup.json"), "w") as f:
        json.dump(dup, f, indent=2)
    with open(os.path.join(HERE, "matrix-dupeq.json"), "w") as f:
        json.dump(dupeq, f, indent=2)

    # ffi-builder (the Create/Add builder + Get/Is query surface). Two shapes:
    #   build  — stdin is a VARIANT NAME, not JSON; the observable result is the
    #            printed document the builder API produced.
    #   query  — every parse-testable corpus document, looked up by key "a" and
    #            described via the Is* predicates and the struct fields
    #            (type/valueint/valuestring) a C caller reads off the pointer.
    #            Most documents have no "a" and must both answer `missing`;
    #            the object cases exercise the real description path.
    builder = [{"name": f"build-{v}", "args": ["build"], "stdin": v,
                "expect_rc": 0, "mods": ["ffi-builder"]}
               for v in ("flat", "array", "nested", "numbers", "dupkey",
                         "add-null", "empty", "strings")]
    builder += [{"name": f"query-{c['name']}", "args": ["query"],
                 "stdin": "a\n" + c["stdin"], "expect_rc": c["expect_rc"],
                 "mods": ["ffi-builder"]}
                for c in MATRIX if "minify" not in c["mods"]]
    with open(os.path.join(HERE, "matrix-builder.json"), "w") as f:
        json.dump(builder, f, indent=2)

    # cJSON_Utils (JSON Pointer / Patch / Merge / Sort). Faithful cases MUST
    # match the C; the ~escape patch cases are LEDGERED divergences — the port
    # FIXES the C's decode_pointer_inplace bug (DIVERGENCES.md). `mods` tags the
    # three utils modules (pointer / patch / sort).
    def ucase(name, mode, a, b, mods, rc=0, **extra):
        stdin = a if b is None else a + "\n" + b
        return {"name": name, "args": [mode], "stdin": stdin,
                "expect_rc": rc, "mods": list(mods), **extra}
    utils = [
        # -- JSON Pointer (faithful, incl. correct ~escape in GET) --
        ucase("u-ptr-key", "ptr", "/a", '{"a":1,"b":2}', ["utils-pointer"]),
        ucase("u-ptr-array", "ptr", "/a/1", '{"a":[10,20,30]}', ["utils-pointer"]),
        ucase("u-ptr-empty", "ptr", "", '{"a":1}', ["utils-pointer"]),
        ucase("u-ptr-missing", "ptr", "/x", '{"a":1}', ["utils-pointer"]),
        ucase("u-ptr-esc-slash", "ptr", "/a~1b", '{"a/b":9}', ["utils-pointer"]),
        ucase("u-ptr-esc-tilde", "ptr", "/a~0b", '{"a~b":9}', ["utils-pointer"]),
        ucase("u-ptr-leadzero", "ptr", "/00", "[7,8]", ["utils-pointer"]),
        ucase("u-ptr-nested", "ptr", "/a/b/0", '{"a":{"b":[5]}}', ["utils-pointer"]),
        # -- FindPointerFromObjectTo / AddPatchToArray: the two public entry
        # points module 9 shipped with NO driver mode, so six gates were green
        # over an unported surface (LESSONS #34). --
        ucase("u-findptr-array", "findptr", "/a/1", '{"a":[10,20],"b":1}', ["utils-pointer"]),
        ucase("u-findptr-key", "findptr", "/a", '{"a":[10,20]}', ["utils-pointer"]),
        ucase("u-findptr-root", "findptr", "", '{"a":1}', ["utils-pointer"],
              silent=True),  # the root's pointer IS the empty string
        ucase("u-findptr-escaped", "findptr", "/a~1b", '{"a/b":7}', ["utils-pointer"]),
        ucase("u-findptr-tilde", "findptr", "/a~0b", '{"a~b":7}', ["utils-pointer"]),
        ucase("u-findptr-missing", "findptr", "/zz", '{"a":1}', ["utils-pointer"]),
        ucase("u-findptr-deep", "findptr", "/a/0/b", '{"a":[{"b":5}]}', ["utils-pointer"]),
        ucase("u-addpatch-value", "addpatch", "add\t/x", "42", ["utils-patch"]),
        ucase("u-addpatch-novalue", "addpatch", "remove\t/y", "", ["utils-patch"]),
        ucase("u-addpatch-obj", "addpatch", "replace\t/a~1b", '{"k":1}', ["utils-patch"]),
        ucase("u-addpatch-emptypath", "addpatch", "add\t", "1", ["utils-patch"]),
        # -- JSON Patch (faithful surface) --
        ucase("u-patch-replace", "patch", '[{"op":"replace","path":"/x","value":9}]', '{"x":1}', ["utils-patch"]),
        ucase("u-patch-remove", "patch", '[{"op":"remove","path":"/x"}]', '{"x":1,"y":2}', ["utils-patch"]),
        ucase("u-patch-add", "patch", '[{"op":"add","path":"/n","value":1}]', '{"a":0}', ["utils-patch"]),
        ucase("u-patch-append", "patch", '[{"op":"add","path":"/a/-","value":9}]', '{"a":[1,2]}', ["utils-patch"]),
        ucase("u-patch-index", "patch", '[{"op":"add","path":"/a/1","value":9}]', '{"a":[1,2]}', ["utils-patch"]),
        ucase("u-patch-test-ok", "patch", '[{"op":"test","path":"/x","value":1}]', '{"x":1}', ["utils-patch"]),
        ucase("u-patch-test-no", "patch", '[{"op":"test","path":"/x","value":2}]', '{"x":1}', ["utils-patch"]),
        ucase("u-patch-move", "patch", '[{"op":"move","from":"/a","path":"/b"}]', '{"a":5}', ["utils-patch"]),
        ucase("u-patch-copy", "patch", '[{"op":"copy","from":"/a","path":"/b"}]', '{"a":5}', ["utils-patch"]),
        ucase("u-patch-root", "patch", '[{"op":"replace","path":"","value":[1,2]}]', '{"o":1}', ["utils-patch"]),
        ucase("u-patch-bad-op", "patch", '[{"op":"nope","path":"/x"}]', '{"x":1}', ["utils-patch"]),
        ucase("u-patch-test-sort", "patch", '[{"op":"test","path":"","value":{"a":1,"b":2}}]', '{"b":2,"a":1}', ["utils-patch"]),
        ucase("u-patch-root-remove", "patch", '[{"op":"remove","path":""}]', '{"x":1}', ["utils-patch"], rc=1),
        # -- Merge / Generate --
        ucase("u-merge-null", "merge", '{"a":null}', '{"a":1,"b":2}', ["utils-patch"]),
        ucase("u-merge-recur", "merge", '{"a":{"c":3}}', '{"a":{"b":2}}', ["utils-patch"]),
        ucase("u-genmerge", "genmerge", '{"a":1,"b":2}', '{"a":1,"c":3}', ["utils-patch"]),
        ucase("u-genpatch", "genpatch", '{"a":1}', '{"a":2,"b":3}', ["utils-patch"]),
        ucase("u-genpatch-arr", "genpatch", "[1,2,3]", "[1,9]", ["utils-patch"]),
        # -- Sort (quirks) --
        ucase("u-sort-keys", "sort", '{"c":3,"a":1,"b":2}', None, ["utils-sort"]),
        ucase("u-sort-nonrec", "sort", '{"b":1,"a":{"z":1,"y":2}}', None, ["utils-sort"]),
        ucase("u-sort-array", "sort", "[3,1,2]", None, ["utils-sort"]),
        ucase("u-sort-dupkey", "sort", '{"a":1,"a":2}', None, ["utils-sort"]),
        ucase("u-sort-cs", "sort-cs", '{"B":1,"a":2}', None, ["utils-sort"]),
    ]
    # LEDGERED divergences: the port fixes decode_pointer_inplace, so these
    # DIVERGE from the buggy C (asserted by DIVERGENCES.md `utils-tilde-*`).
    utils_diverge = [
        ucase("utils-tilde-add", "patch", '[{"op":"add","path":"/a~1b","value":42}]', "{}", ["utils-patch"]),
        ucase("utils-tilde-add0", "patch", '[{"op":"add","path":"/a~0b","value":1}]', "{}", ["utils-patch"]),
        ucase("utils-tilde-remove", "patch", '[{"op":"remove","path":"/a~1b"}]', '{"a/b":1,"x":2}', ["utils-patch"]),
    ]
    # LESSONS #61/#62 (2026-10-17): every input below goes in TWICE, under the
    # case-insensitive mode and its `-cs` twin, so the case flag is pinned in
    # both directions. Each input's note lives with its probe in
    # probes-utils.json. Matching cases only: the `-cs` divergences are below.
    cs_pairs = [
        ('ptr', 'case-miss', '/A\n{"a":1}', 'utils-pointer'),
        ('ptr', 'exact-second', '/A\n{"a":1,"A":2}', 'utils-pointer'),
        ('ptr', 'exact-first', '/a\n{"A":1,"a":2}', 'utils-pointer'),
        ('ptr', 'nested-leaf', '/a/B\n{"a":{"b":1,"B":2}}', 'utils-pointer'),
        ('ptr', 'parent-seg', '/O/x\n{"o":{"x":1},"O":{"x":2}}', 'utils-pointer'),
        ('ptr', 'escaped', '/A~1B\n{"a/b":1,"A/B":2}', 'utils-pointer'),
        ('ptr', 'non-ascii', '/Ä\n{"ä":1}', 'utils-pointer'),
        ('findptr', 'exact-second', '/A\n{"a":1,"A":2}', 'utils-pointer'),
        ('findptr', 'nested', '/b/A\n{"b":{"a":1,"A":2}}', 'utils-pointer'),
        ('patch', 'op-key-upper', '[{"OP":"add","path":"/x","value":1}]\n{}', 'utils-patch'),
        ('patch', 'path-key-upper', '[{"op":"add","PATH":"/x","value":1}]\n{}', 'utils-patch'),
        ('patch', 'value-key-upper', '[{"op":"add","path":"/x","VALUE":1}]\n{}', 'utils-patch'),
        ('patch', 'from-key-upper', '[{"op":"copy","FROM":"/a","path":"/z"}]\n{"a":1}', 'utils-patch'),
        ('patch', 'add-other-case', '[{"op":"add","path":"/A","value":3}]\n{"a":1}', 'utils-patch'),
        ('patch', 'test-keys', '[{"op":"test","path":"/o","value":{"a":1,"A":2}}]\n{"o":{"A":2,"a":1}}', 'utils-patch'),
        ('patch', 'test-mismatch', '[{"op":"test","path":"/o","value":{"A":1}}]\n{"o":{"a":1}}', 'utils-patch'),
        ('patch', 'copy-from-exact', '[{"op":"copy","from":"/A","path":"/z"}]\n{"a":1,"A":2}', 'utils-patch'),
        ('patch', 'remove-parent-seg', '[{"op":"remove","path":"/O/A"}]\n{"o":{"A":1},"O":{"A":2}}', 'utils-patch'),
        ('patch', 'remove-exact-first', '[{"op":"remove","path":"/A"}]\n{"A":1,"a":2}', 'utils-patch'),
        ('merge', 'null-exact', '{"A":null}\n{"a":1,"A":2}', 'utils-patch'),
        ('merge', 'null-other-case', '{"a":null}\n{"A":1}', 'utils-patch'),
        ('merge', 'add-other-case', '{"A":5}\n{"a":1}', 'utils-patch'),
        ('merge', 'nested', '{"o":{"B":2}}\n{"o":{"b":1}}', 'utils-patch'),
        ('merge', 'object-other-case', '{"A":{"x":1}}\n{"a":{"y":2}}', 'utils-patch'),
        ('genmerge', 'nested-case', '{"o":{"a":1}}\n{"o":{"A":1}}', 'utils-patch'),
        ('genmerge', 'sort-order', '{"a":1,"B":2}\n{"B":2,"c":3}', 'utils-patch'),
        ('genmerge', 'nested-ci-recursion', '{"o":{"a":1,"B":2}}\n{"o":{"B":2,"c":3}}', 'utils-patch'),
        ('genpatch', 'rename-case', '{"a":1}\n{"A":1}', 'utils-patch'),
        ('genpatch', 'both-spellings', '{"a":1,"A":2}\n{"A":2,"a":3}', 'utils-patch'),
        ('genpatch', 'nested', '{"o":{"b":1,"B":2}}\n{"o":{"B":2,"b":1}}', 'utils-patch'),
        ('genpatch', 'array-child', '[{"a":1}]\n[{"A":1}]', 'utils-patch'),
        ('sort', 'ties', '{"b":1,"A":2,"a":3,"B":4}', 'utils-sort'),
        ('patch', 'test-sorts-before-length', '[{"op":"test","path":"","value":[{"b":1,"a":2}]}]\n[{"b":1,"a":2},5]', 'utils-patch'),
        ('patch', 'test-sorts-before-count', '[{"op":"test","path":"","value":{"o":{"b":1,"a":2}}}]\n{"o":{"b":1,"a":2},"p":1}', 'utils-patch'),
        ('genmerge', 'tie-sorted-twice', '{"o":{"b":5,"B":2}}\n{"o":{"":1}}', 'utils-patch'),
        ('genmerge', 'tie-nested-array', '{"o":{"x":[{"b":1,"B":2}],"y":1}}\n{"o":{"x":[{"b":1,"B":3}]}}', 'utils-patch'),
        ('genmerge', 'duplicate-key-ties', '{"o":{"":1,"":2}}\n{"o":{"":9,"":1}}', 'utils-patch'),
    ]
    for mode, label, stdin, mod in cs_pairs:
        for m in (mode, mode + "-cs"):
            utils.append({"name": f"u-{m}-{label}", "args": [m], "stdin": stdin,
                          "expect_rc": 0, "mods": [mod]})
    # The C detaches a patch's LEAF case-insensitively even under the
    # case-sensitive entry point; the port does not (DIVERGENCES.md
    # `utils-cs-detach-*`). The `patch` twin matches; the `-cs` row diverges.
    cs_detach = [
        ('remove', '[{"op":"remove","path":"/A"}]\n{"a":1}'),
        ('remove-first', '[{"op":"remove","path":"/A"}]\n{"a":1,"A":2}'),
        ('replace', '[{"op":"replace","path":"/a","value":9}]\n{"A":1,"a":2}'),
        ('move', '[{"op":"move","from":"/A","path":"/z"}]\n{"a":1,"A":2}'),
        ('nested', '[{"op":"remove","path":"/O/a"}]\n{"o":{"a":1},"O":{"A":2}}'),
    ]
    for label, stdin in cs_detach:
        utils.append({"name": f"u-patch-detach-{label}", "args": ["patch"],
                      "stdin": stdin, "expect_rc": 0, "mods": ["utils-patch"]})
        utils_diverge.append({"name": f"utils-cs-detach-{label}", "args": ["patch-cs"],
                              "stdin": stdin, "expect_rc": 0, "mods": ["utils-patch"]})
    # An add replaces EVERY duplicate of its key; the C replaces one
    # (DIVERGENCES.md `utils-add-dup-key*`). Single-key controls match.
    dup = '[{"op":"add","path":"/role","value":"user"}]\n{"role":"admin","role":"admin"}'
    utils_diverge += [
        {"name": "utils-add-dup-key", "args": ["patch"], "stdin": dup, "expect_rc": 0, "mods": ["utils-patch"]},
        {"name": "utils-add-dup-key-cs", "args": ["patch-cs"], "stdin": dup, "expect_rc": 0, "mods": ["utils-patch"]},
        {"name": "utils-add-dup-key-move", "args": ["patch"],
         "stdin": '[{"op":"move","from":"/x","path":"/role"}]\n{"role":"admin","x":"user","role":"admin"}',
         "expect_rc": 0, "mods": ["utils-patch"]},
    ]
    # Merge-patch acts on EVERY duplicate its key names; the C detaches or
    # deletes one (DIVERGENCES.md `utils-merge-dup-key*`).
    mdoc = '{"role":"admin","role":"admin"}'
    for m in ("merge", "merge-cs"):
        sfx = "-cs" if m == "merge-cs" else ""
        utils_diverge += [
            {"name": f"utils-merge-dup-key-null{sfx}", "args": [m],
             "stdin": '{"role":null}\n' + mdoc, "expect_rc": 0, "mods": ["utils-patch"]},
            {"name": f"utils-merge-dup-key-value{sfx}", "args": [m],
             "stdin": '{"role":"user"}\n' + mdoc, "expect_rc": 0, "mods": ["utils-patch"]},
            {"name": f"utils-merge-dup-key-object{sfx}", "args": [m],
             "stdin": '{"o":{"y":2}}\n{"o":{"x":1},"o":{"z":3}}', "expect_rc": 0,
             "mods": ["utils-patch"]},
        ]
        utils.append({"name": f"u-{m}-single-key", "args": [m],
                      "stdin": '{"role":null,"x":{"y":2}}\n{"role":"admin","x":{"x":1}}',
                      "expect_rc": 0, "mods": ["utils-patch"]})
    for m in ("patch", "patch-cs"):
        utils.append({"name": f"u-{m}-add-single-key", "args": [m],
                      "stdin": '[{"op":"add","path":"/role","value":"user"}]\n{"role":"admin","x":1}',
                      "expect_rc": 0, "mods": ["utils-patch"]})
    with open(os.path.join(HERE, "matrix-utils.json"), "w") as f:
        json.dump(utils + utils_diverge, f, indent=2)

    print(f"wrote matrix.json ({len(MATRIX)} cases), holdout.json ({len(HOLDOUT)}), "
          f"matrix-ported.json ({len(ported)}), matrix-dup.json ({len(dup)}), "
          f"matrix-dupeq.json ({len(dupeq)}), matrix-builder.json ({len(builder)}), "
          f"matrix-utils.json ({len(utils)+len(utils_diverge)})")


if __name__ == "__main__":
    main()
