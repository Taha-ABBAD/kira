#!/usr/bin/env python3
"""Compare two KIRA KAT directories (kat/SCHEMA.md format) field by field.

Usage: python3 compare.py DIR_A DIR_B
Exit status 0 iff every suite file has the same vectors, the same field
names and values, and the same results.
"""
import json
import sys


def load(path):
    with open(path) as f:
        d = json.load(f)
    assert d["format"] == "kira-kat-v1", path
    return {v["id"]: v for v in d["vectors"]}


def main(a, b):
    problems = 0
    total_fields = 0
    for s in (1, 2, 3):
        va = load(f"{a}/suite{s}.json")
        vb = load(f"{b}/suite{s}.json")
        if va.keys() != vb.keys():
            print(f"suite {s}: vector ids differ: {sorted(va.keys() ^ vb.keys())}")
            problems += 1
        for vid in sorted(va.keys() & vb.keys()):
            fa, fb = va[vid]["fields"], vb[vid]["fields"]
            for name in sorted(fa.keys() | fb.keys()):
                if name not in fa or name not in fb:
                    print(f"{vid}: field {name} only in {'A' if name in fa else 'B'}")
                    problems += 1
                elif fa[name] != fb[name]:
                    print(f"{vid}: field {name} differs")
                    problems += 1
                else:
                    total_fields += 1
            if va[vid]["results"] != vb[vid]["results"]:
                print(f"{vid}: results differ: {va[vid]['results']} vs {vb[vid]['results']}")
                problems += 1
    print(f"{total_fields} fields equal; {problems} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
