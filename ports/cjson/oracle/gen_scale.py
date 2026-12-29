#!/usr/bin/env python3
"""Write one scaling input of size N for a named axis of cJSON's input
(LESSONS #70). check.sh step 3b runs harnesses/scaling/scale_check.py once per axis: a
cost that is linear in bytes can be quadratic in keys.

Usage: gen_scale.py AXIS N   (AXIS: one of the functions' names below)
"""
import json
import sys


def items(n):
    """One flat array of n numbers."""
    return "[" + ",".join(["1"] * n) + "]"


def string(n):
    """One string of n bytes, half of them escapes."""
    return '"' + "\\n" * (n // 2) + '"'


def spaces(n):
    """n bytes of blanks and comments around one value (minify)."""
    return " " * (n // 2) + "/*" + "x" * (n // 2) + "*/1"


def keys(n):
    """One object of n distinct keys."""
    return "{" + ",".join(f'"k{i}":1' for i in range(n)) + "}"


def nested(n):
    """n separate objects nested 20 deep: a walk that repeats itself per level
    is exponential in that depth (LESSONS #67)."""
    return "[" + ",".join(['{"a":' * 20 + "1" + "}" * 20] * n) + "]"


def ops(n):
    """A JSON Patch of n appends to one array."""
    return json.dumps([{"op": "add", "path": "/-", "value": 1}] * n) + "\n[]"


if __name__ == "__main__":
    axes = {f.__name__: f for f in (items, string, spaces, keys, nested, ops)}
    if len(sys.argv) != 3 or sys.argv[1] not in axes:
        sys.exit(__doc__)
    sys.stdout.write(axes[sys.argv[1]](int(sys.argv[2])))
