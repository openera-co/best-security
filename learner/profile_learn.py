#!/usr/bin/env python3
"""Positive-security profiler: learns what NORMAL traffic looks like, so the
shield can flag anything abnormal -- including attack shapes nobody has written
a signature for yet.

Input: a sample of known-good requests (one URL-encoded query string, form body,
or `METHOD path?query` line per row -- e.g. replayed from your access logs during
a clean period). For each (path, parameter) it records:
  * the set of non-alphanumeric characters that legitimately appear,
  * a typical maximum length,
  * a score to assign when a value steps outside that set.

Output: rules/profile.json, which the shield hot-reloads. At runtime a value
that uses characters this parameter has never legitimately needed (a `;`, `|`,
`` ` ``, `<`, `$` in a parameter that only ever held names or numbers) is
penalised -- whatever encoding or novel trick produced it.

This is conservative by design: it only profiles a parameter it has seen enough
times, and it widens the allowed set to cover every benign sample, so it will
not flag normal input. Review rules/profile.json before trusting it in block
mode on a new app.
"""
import argparse, json, re, sys, urllib.parse
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE = ROOT / "rules" / "profile.json"

# A parameter must be seen at least this many times before we trust its profile.
MIN_SAMPLES = 20
# Characters that are almost always a sign of injection; if a parameter legitimately
# uses them we simply record that and never flag them for that parameter.
SCORE = 4


def parse_line(line):
    """Accepts: 'GET /search?q=hat', '/search?q=hat', 'q=hat&n=1', or a bare
    query string. Yields (path, key, value) tuples."""
    line = line.strip()
    if not line:
        return
    path = ""
    qs = line
    m = re.match(r"^[A-Z]+\s+(\S+)", line)
    if m:
        line = m.group(1)
    if line.startswith("/") or "://" in line:
        split = urllib.parse.urlsplit(line)
        path = split.path
        qs = split.query
        # also profile form-style fragments after a space
    if "=" not in qs:
        return
    for k, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
        yield (path or "/", k, v)


def profile_char_set(values):
    allowed = set()
    maxlen = 0
    for v in values:
        maxlen = max(maxlen, len(v))
        for c in v:
            if not c.isalnum() and c != " ":
                allowed.add(c)
    return "".join(sorted(allowed)), maxlen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample", help="file of known-good requests, one per line")
    ap.add_argument("--min-samples", type=int, default=MIN_SAMPLES)
    ap.add_argument("--merge", action="store_true",
                    help="widen an existing profile.json instead of replacing it")
    ap.add_argument("--score", type=int, default=SCORE)
    a = ap.parse_args()

    seen = defaultdict(list)
    try:
        lines = Path(a.sample).read_text(errors="replace").splitlines()
    except OSError as e:
        sys.exit(f"cannot read sample: {e}")
    for line in lines:
        for path, key, value in parse_line(line):
            seen[f"{path} {key}"].append(value)

    params = {}
    if a.merge and PROFILE.exists():
        params = json.loads(PROFILE.read_text()).get("params", {})

    learned, skipped = 0, 0
    for name, values in seen.items():
        if len(values) < a.min_samples:
            skipped += 1
            continue
        allowed, maxlen = profile_char_set(values)
        if name in params:  # widen, never narrow
            allowed = "".join(sorted(set(allowed) | set(params[name]["allowed"])))
            maxlen = max(maxlen, params[name]["max_len"])
        params[name] = {"allowed": allowed, "max_len": max(maxlen, 1), "score": a.score}
        learned += 1

    out = {"params": params}
    tmp = PROFILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=1) + "\n")
    tmp.replace(PROFILE)
    print(f"profiled {learned} parameter(s) ({skipped} skipped for <{a.min_samples} samples)")
    for name, p in sorted(params.items()):
        print(f"  {name!r}: allowed={p['allowed']!r} max_len={p['max_len']}")
    print(f"\nwrote {PROFILE}; the shield will hot-reload it.")


if __name__ == "__main__":
    main()
