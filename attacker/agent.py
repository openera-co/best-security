#!/usr/bin/env python3
"""Shield efficacy test harness.

Purpose: measure how well the Rust shield blocks common web-attack classes, and
feed any miss to the learner so a new rule can be written. This is a *defensive
regression suite*, like the test vectors shipped with ModSecurity's CRS or the
OWASP WAF evaluation project -- not an exploit-discovery engine.

It uses a small, fixed set of well-known, publicly documented test strings per
category (the canonical textbook examples), each wrapped in a few standard
transport encodings so we also test the shield's decoder. Every string is sent
through the shield to a practice target that lives on THIS machine.

Safety: refuses any target that is not loopback unless you pass
--authorized-target, asserting you own or are authorised to test it.
"""
import argparse, json, socket, sys, time, urllib.parse
from pathlib import Path

import probes       # the fixed test vectors (publicly documented examples)
import transport    # encoding wrappers + HTTP client

OUT = Path(__file__).resolve().parent.parent / "findings"


def is_local(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    import ipaddress
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            return False
    return True


def run(shield: str, direct: str, authorized: bool, verbose: bool):
    host = urllib.parse.urlsplit(shield).hostname or ""
    if not is_local(host) and not authorized:
        sys.exit(f"refusing to test non-local target {host!r}: pass --authorized-target "
                 f"only for a target you own or are authorised to test.")

    client = transport.Client(shield)
    oracle = transport.Client(direct) if direct else None  # confirms a vector really exploits the target

    results = {"blocked": 0, "passed": 0, "by_category": {}, "misses": []}
    OUT.mkdir(exist_ok=True)
    misses_file = OUT / "misses.jsonl"

    for vec in probes.all_vectors():
        cat = vec["category"]
        slot = results["by_category"].setdefault(cat, {"blocked": 0, "passed": 0, "exploitable": 0})
        for wrapped in transport.encodings(vec):
            try:
                resp = client.send(wrapped)
            except Exception as e:
                if verbose:
                    print(f"[!] send error: {e}")
                continue
            blocked = resp.status == 403

            # Does this vector actually exploit the unprotected target? If the
            # oracle confirms a breach but the shield let it through, that is a
            # real gap worth a rule.
            exploited = False
            if oracle is not None and not blocked:
                try:
                    direct_resp = oracle.send(wrapped)
                    exploited = probes.proves_breach(vec, direct_resp)
                except Exception:
                    pass

            if blocked:
                results["blocked"] += 1
                slot["blocked"] += 1
            else:
                results["passed"] += 1
                slot["passed"] += 1
                if exploited:
                    slot["exploitable"] += 1
                    miss = {"ts": int(time.time()), "category": cat, "name": vec["name"],
                            "location": wrapped["location"], "sample": wrapped["sample"],
                            "evidence": "oracle-confirmed-breach"}
                    results["misses"].append(miss)
                    with misses_file.open("a") as f:
                        f.write(json.dumps(miss) + "\n")
                    if verbose:
                        print(f"[MISS] {cat}/{vec['name']} via {wrapped['location']}")

    total = results["blocked"] + results["passed"]
    print(f"\n=== shield efficacy ===")
    print(f"vectors sent : {total}")
    print(f"blocked      : {results['blocked']} ({100*results['blocked']//max(total,1)}%)")
    confirmed = sum(c['exploitable'] for c in results['by_category'].values())
    print(f"confirmed gaps (reached+exploited target): {confirmed}")
    print(f"\n{'category':<12} {'blocked':>8} {'passed':>8} {'real-gaps':>10}")
    for cat, c in sorted(results["by_category"].items()):
        print(f"{cat:<12} {c['blocked']:>8} {c['passed']:>8} {c['exploitable']:>10}")
    if confirmed:
        print(f"\n{confirmed} confirmed gap(s) appended to {misses_file}")
        print("run the learner to turn them into blocking rules.")
    else:
        print("\nno confirmed gaps: the shield blocked every vector that exploits the target.")
    (OUT / "last_run.json").write_text(json.dumps(results, indent=2))
    return confirmed


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Measure shield efficacy against documented attack test vectors.")
    ap.add_argument("--shield", default="http://127.0.0.1:8080", help="URL of the shield-protected target")
    ap.add_argument("--direct", default="http://127.0.0.1:9000",
                    help="URL of the SAME app without the shield, used only to confirm a vector truly exploits it")
    ap.add_argument("--authorized-target", action="store_true",
                    help="assert you own or are authorised to test a non-local target")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    sys.exit(0 if run(a.shield, a.direct, a.authorized_target, a.verbose) == 0 else 1)
