#!/usr/bin/env python3
"""Self-patching loop.

Reads confirmed gaps (findings/misses.jsonl) -- attacks that reached and
exploited the target because the shield missed them -- and for each one:

  1. derives a NARROW signature from the payload (anchored to the attack
     tokens, not the surrounding noise),
  2. tests the candidate rule against the shield's /__shield/normalize endpoint
     to confirm it would now score/block the miss,
  3. tests it against a corpus of benign requests to confirm it does NOT fire
     on normal traffic (no new false positives),
  4. only then appends it to rules/rules.json, which the shield hot-reloads.

A rule that cannot pass (2) and (3) is written to findings/needs_review.jsonl
for a human instead of being force-fitted. This is deliberately conservative:
a WAF that invents sloppy rules is worse than one that asks for help.
"""
import argparse, json, re, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "rules.json"
MISSES = ROOT / "findings" / "misses.jsonl"
NEEDS_REVIEW = ROOT / "findings" / "needs_review.jsonl"
BENIGN = ROOT / "learner" / "benign_corpus.json"

# Attack-token vocabulary per category: the strings that, when present together,
# strongly indicate the attack. A derived rule requires the tokens actually seen
# in the miss, so it stays specific to what got through.
TOKENS = {
    "sqli": ["union", "select", "from", "where", "or", "and", "sleep", "benchmark",
             "--", "/*", "'", "\"", "information_schema", "load_file", "=", "<>", "like"],
    "xss": ["<script", "onerror", "onload", "onfocus", "ontoggle", "onbegin", "javascript:",
            "<svg", "<img", "<iframe", "srcdoc", "alert", "<body", "<details", "<input", "<video", "<source"],
    "traversal": ["../", "..\\", "/etc/passwd", "/etc/", "secret", "/proc/", "boot.ini"],
    "cmdi": [";", "|", "&&", "`", "$(", "id", "whoami", "cat", "nl", "tac", "head", "{", "/???/"],
    "ssti": ["{{", "}}", "${", "<%", "#{", "config", "self", "__class__", "__globals__", "lipsum", "cycler"],
    "ssrf": ["http://127.", "file://", "localhost", "169.254.", "gopher://", "::1", "@127."],
    "log4j": ["${jndi", "jndi:", "ldap:", "${lower:", "${upper:", "${::-", "rmi:"],
    "xxe": ["<!doctype", "<!entity", "system", "file://", "&"],
    "nosql": ["$ne", "$gt", "$regex", "$where", "$in", "$nin", "$exists"],
    "proto": ["__proto__", "constructor", "prototype", "isadmin"],
    "crlf": ["\r", "\n", "set-cookie", "location:", "content-type:"],
}


def shield_normalize(samples, admin="http://127.0.0.1:8080/__shield/normalize"):
    """Ask the running shield how it sees each sample (decoded + its current score)."""
    data = json.dumps(samples).encode()
    req = urllib.request.Request(admin, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def derive_pattern(category, decoded):
    """Build a narrow regex from the attack tokens present in the decoded miss.
    Uses the shield's own canonical form so the pattern matches what the shield
    will actually test against."""
    low = decoded.lower()
    present = [t for t in TOKENS.get(category, []) if t in low]
    if len(present) < 2 and category not in ("log4j", "proto", "nosql", "traversal"):
        return None, present
    # order tokens by their position in the payload, require them in sequence
    # separated by a bounded gap, so the rule is specific to this attack shape.
    present = sorted(set(present), key=lambda t: low.find(t))
    parts = [re.escape(t) for t in present[:4]]
    pattern = r".{0,40}?".join(parts)
    return pattern, present


def rule_fires(pattern, text):
    try:
        return re.search(pattern, text.lower()) is not None
    except re.error:
        return False


def load_rules():
    return json.loads(RULES.read_text())["rules"] if RULES.exists() else []


def save_rules(rules):
    tmp = RULES.with_suffix(".tmp")
    tmp.write_text(json.dumps({"rules": rules}, indent=1) + "\n")
    tmp.replace(RULES)


def load_benign():
    if BENIGN.exists():
        return json.loads(BENIGN.read_text())
    return ["q=blue+hat", "name=Ana O'Brien", "to=/account/settings",
            "search=t-shirts (size M) & shorts", "comment=2 < 3 and 5 > 1",
            "tpl=Hello {name}", "host=example.com", "url=https://cdn.example.com/a.png",
            "bio=I love C++ && Rust; they're great.", "path=/reports/2024/q3.pdf"]


def main(once=False):
    processed = set()
    seen_file = ROOT / "findings" / ".processed"
    if seen_file.exists():
        processed = set(seen_file.read_text().split())

    if not MISSES.exists():
        print("no misses recorded yet. run the test harness first.")
        return

    rules = load_rules()
    existing_ids = {r["id"] for r in rules}
    benign = load_benign()
    added, flagged = 0, 0

    for line in MISSES.read_text().splitlines():
        if not line.strip():
            continue
        miss = json.loads(line)
        key = f"{miss['category']}:{miss['sample']}"
        if key in processed:
            continue
        processed.add(key)

        # Get the shield's decoded view of the raw sample.
        try:
            view = shield_normalize([miss["sample"]])[0]
        except Exception as e:
            print(f"[learner] cannot reach shield admin API: {e}")
            return
        decoded = view["decoded"]

        pattern, tokens = derive_pattern(miss["category"], decoded)
        reason = None
        if pattern is None:
            reason = "could not derive a specific pattern (too few attack tokens)"
        elif not rule_fires(pattern, decoded):
            reason = "derived pattern does not match the decoded miss"
        else:
            # False-positive check against benign corpus (decoded view).
            try:
                benign_views = shield_normalize(benign)
            except Exception:
                benign_views = [{"decoded": b} for b in benign]
            fp = [b for b, v in zip(benign, benign_views) if rule_fires(pattern, v["decoded"])]
            if fp:
                reason = f"pattern would false-positive on benign traffic: {fp[:3]}"

        if reason:
            flagged += 1
            with NEEDS_REVIEW.open("a") as f:
                f.write(json.dumps({**miss, "decoded": decoded, "candidate": pattern,
                                    "tokens": tokens, "rejected_because": reason}) + "\n")
            print(f"[learner] FLAGGED {miss['category']}/{miss.get('name','?')}: {reason}")
            continue

        rid = f"learned-{miss['category']}-{int(time.time())}-{added}"
        while rid in existing_ids:
            rid += "x"
        rule = {"id": rid, "category": miss["category"], "pattern": pattern,
                "score": 5, "source": "learned",
                "note": f"derived from confirmed gap {miss.get('name','?')} via {miss.get('location','?')}; tokens={tokens}"}
        rules.append(rule)
        existing_ids.add(rid)
        added += 1
        print(f"[learner] ADDED {rid}: /{pattern}/")

    if added:
        save_rules(rules)
        print(f"\n[learner] wrote {added} new rule(s); shield will hot-reload them.")
    if flagged:
        print(f"[learner] {flagged} gap(s) need human review -> {NEEDS_REVIEW}")
    if not added and not flagged:
        print("[learner] nothing new to do.")
    seen_file.write_text("\n".join(sorted(processed)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="process current misses and exit")
    main(once=True)
