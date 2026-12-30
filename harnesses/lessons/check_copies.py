#!/usr/bin/env python3
"""Every copy of the kit, and every lesson a copy learned, accounted for.

A port vendors the kit, and the fixes it forces land in its copy. LESSONS #45
said so, and PROMPTS/90 step 4c told the retrospective to diff "every copy". No
file named the copies, so the step was run for the one everybody remembered: the
nmap line fixed this kit's flaw scanner for C++ on 2026-07-10, and five months
later the scanner here still called a C++ codebase clean (LESSONS #77).
COPIES.toml names them, with a disposition for each lesson.

Usage:
  check_copies.py [--file COPIES.toml]      its form: every entry disposed of once,
                                            every LESSONS #N it names existing here
  check_copies.py --copy NAME=PATH ...      also hold it to a checkout of that copy:
                                            fails when PATH/LESSONS.md has an entry
                                            after `last`, or lacks one up to it
  check_copies.py --open                    also list what is deferred
  check_copies.py --self-test
Exit: 0 = accounted for; 1 = not; 2 = usage, or a file that cannot be read.

It cannot reach the copies by itself (they are other repositories), so it prints
how long ago each was read. That is a note: a gate that turns red with the
calendar fails changes that did nothing wrong.
"""
from __future__ import annotations

import argparse
import datetime
import os
import re
import sys

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - python < 3.11
    sys.exit("error: check_copies.py needs Python 3.11+ (tomllib)")

HERE = os.path.dirname(os.path.abspath(__file__))
HEADING = re.compile(r"^## (\d+)\. ", re.M)
CITE = re.compile(r"LESSONS [#]0*(\d+)")
KEY = re.compile(r"(\d+)(?:-(\d+))?")
VERDICT = re.compile(r"(here|have) LESSONS #\d|(n/a|deferred): \S.{9,}")
KEYS = {"name", "repo", "path", "commit", "read", "shared", "last", "lessons"}


def entries(path):
    with open(path, encoding="utf-8") as fh:
        return {int(n) for n in HEADING.findall(fh.read())}


def check(copies, ours, checkouts):
    """Problems, as strings. `ours`: this kit's entry numbers; `checkouts`:
    {copy name: the entry numbers its own LESSONS.md has}."""
    bad = []
    if not copies:
        bad.append("no [[copy]]: a check over no copies proves nothing")
    for c in copies:
        name = c.get("name", "?")
        if set(c) != KEYS or not isinstance(c.get("read"), datetime.date):
            bad.append(f"{name}: needs exactly {', '.join(sorted(KEYS))}, `read` as a date")
            continue
        seen = {}
        for key, said in c["lessons"].items():
            m = KEY.fullmatch(key)
            if not m:
                bad.append(f"{name} {key!r}: not an entry number or a range")
                continue
            for n in range(int(m[1]), int(m[2] or m[1]) + 1):
                if n in seen:
                    bad.append(f"{name} {n:03}: disposed of twice")
                seen[n] = said
            if not VERDICT.match(said):
                bad.append(f"{name} {key}: {said!r} is not `here LESSONS #N`, `have LESSONS #N`, "
                           f"`n/a: why` or `deferred: why`")
            bad += [f"{name} {key}: LESSONS #{n} is no entry of this kit"
                    for n in CITE.findall(said) if int(n) not in ours]
        want = set(range(c["shared"] + 1, c["last"] + 1))
        bad += [f"{name} {n:03}: no disposition" for n in sorted(want - set(seen))]
        bad += [f"{name} {n:03}: disposed of, and outside {c['shared'] + 1}..{c['last']}"
                for n in sorted(set(seen) - want)]
        if name in checkouts:
            theirs = checkouts[name]
            bad += [f"{name} {n:03}: learned there and not read here"
                    for n in sorted(theirs) if n > c["last"]]
            bad += [f"{name} {n:03}: read here, and that copy has no such entry"
                    for n in sorted(want - theirs)]
    bad += [f"--copy {n}: no such copy in the file" for n in checkouts
            if n not in {c.get("name") for c in copies}]
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=os.path.join(HERE, "COPIES.toml"))
    ap.add_argument("--copy", action="append", default=[], metavar="NAME=PATH")
    ap.add_argument("--open", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return _self_test()
    try:
        with open(a.file, "rb") as fh:
            copies = tomllib.load(fh).get("copy", [])
        ours = entries(os.path.join(HERE, "..", "..", "LESSONS.md"))
        checkouts = {}
        for spec in a.copy:
            name, eq, path = spec.partition("=")
            if not eq:
                ap.error(f"--copy takes NAME=PATH, not {spec!r}")
            checkouts[name] = entries(os.path.join(path, "LESSONS.md"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    bad = check(copies, ours, checkouts)
    for b in bad:
        print(f"FAIL  {b}")
    today = datetime.date.today()
    for c in copies if not bad else []:
        late = [(k, v) for k, v in c["lessons"].items() if v.startswith("deferred")]
        held = "held to its checkout" if c["name"] in checkouts else "its checkout not given"
        print(f"ok    {c['name']}: entries {c['shared'] + 1}-{c['last']} accounted for, "
              f"{len(late)} deferred; read {(today - c['read']).days} day(s) ago; {held}")
        for k, v in late if a.open else []:
            print(f"        {k} {v}")
    return 1 if bad else 0


def _self_test():
    ok = True

    def expect(name, bad, *says):
        nonlocal ok
        good = len(bad) == len(says) and all(any(s in b for b in bad) for s in says)
        print(("PASS  " if good else "FAIL  ") + name)
        ok = ok and good

    def one(lessons, checkouts=(), **over):
        c = {"name": "x", "repo": "o/x", "path": "k", "commit": "c", "shared": 5, "last": 7,
             "read": datetime.date(2026, 1, 1), "lessons": lessons, **over}
        return check([c], {1, 2, 45}, dict(checkouts))
    good = {"006": "here LESSONS #45", "007": "n/a: only about that port"}
    expect("every entry disposed of once passes", one(good))
    expect("a range covers each entry in it", one({"006-007": "have LESSONS #1 to #2"}))
    expect("an entry with no disposition fails", one({"006": "here LESSONS #45"}), "007: no disp")
    expect("an entry disposed of twice fails", one({**good, "006-006": "have LESSONS #1"}), "twice")
    expect("a disposition past `last` fails", one({**good, "008": "have LESSONS #1"}), "outside")
    expect("a disposition in no known form fails", one({**good, "007": "done"}), "is not `here")
    expect("a deferral without a reason fails", one({**good, "007": "deferred: later"}), "is not `here")
    expect("a citation of no entry here fails", one({**good, "006": "here LESSONS #46"}), "#46 is no")
    expect("a key that is no number fails", one({**good, "x7": "have LESSONS #1"}), "not an entry number")
    expect("a missing or misspelt field fails", one(good, commmit="c"), "needs exactly")
    expect("a `read` that is no date fails", one(good, read="lately"), "needs exactly")
    expect("no copy at all fails", check([], {1}, {}), "no copies")
    upto = lambda n: {"x": set(range(1, n + 1))}  # noqa: E731
    expect("a checkout that matches passes", one(good, upto(7)))
    expect("an entry learned there since fails", one(good, upto(8)), "008: learned there")
    expect("an entry the checkout lacks fails", one(good, upto(6)), "007: read here")
    expect("a checkout of an unlisted copy fails", one(good, {"y": {1}}), "no such copy")
    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
