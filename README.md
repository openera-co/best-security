# best-security

A **self-patching web application firewall (WAF)**: a fast reverse proxy that
sits in front of any website, inspects every request for attacks, and a
learning loop that turns any attack it misses into a new blocking rule.

It is built on proven ideas (positive + negative security models, request
canonicalisation, rate limiting) rather than invented crypto or a new language,
because for security "boring and reviewable" beats "novel and untested."

```
          ┌────────────┐      ┌──────────────────────────┐      ┌──────────┐
 client ─▶│   shield   │─────▶│      your website        │      │  attack  │
          │ (Rust WAF) │      │ (any language, any stack)│      │  tests   │
          └─────┬──────┘      └──────────────────────────┘      └────┬─────┘
                │ logs misses                                        │ hit shield
                ▼                                                    ▼
          ┌────────────┐   derives + verifies a rule           measures block
          │  learner   │◀──────────────────────────────────────  rate, records
          │  (Python)  │────▶ appends to rules.json ─▶ shield hot-reloads   gaps
          └────────────┘
```

## Components

| Dir | What it is | Language |
|-----|-----------|----------|
| `shield/` | The WAF / reverse proxy. Inspects path, query, headers, cookies, JSON, forms, XML. Decodes every encoding to one canonical form before matching. Rate-limits and auto-bans abusive IPs. Adds security headers. Hot-reloads rules with zero downtime. | Rust |
| `rules/` | Signature rules (JSON) + a learned per-parameter "normal traffic" profile. `build_builtin_rules.py` generates the 40 starting rules. | — |
| `lab/` | A deliberately vulnerable practice app with 11 classic holes, **bound to 127.0.0.1 only**. Used as a safe target to test the shield. | Python |
| `attacker/` | A **defensive test harness**: sends documented attack test vectors (textbook examples, like a WAF regression suite) through the shield and measures the block rate. Confirms a "gap" only when an unprotected copy of the app actually gets exploited. | Python |
| `learner/` | The self-patching loop. For each confirmed gap it derives a narrow signature, verifies it blocks the attack **and** does not false-positive on benign traffic, then appends it. Rules it can't verify go to `findings/needs_review.jsonl` for a human. | Python |

## How the shield defends against attacks nobody has a rule for yet

Two layers beyond signatures:

1. **Positive security model** (`rules/profile.json`): `learner/profile_learn.py`
   studies a sample of your real (clean) traffic and records which characters
   each parameter legitimately uses. A `host` parameter that has only ever held
   `example.com`-style values never needs `;`, `|`, `` ` `` or `$`, so any value
   with them is rejected — whatever new trick produced it.
2. **Structural heuristic**: real input rarely mixes many code-syntax characters
   at once; injected code almost always does.

   **Proven:** with *every SQL-injection signature removed*, a profile learned
   from 60 normal `/search?q=` requests still blocked `' OR 1=1--`, a `UNION
   SELECT`, and a novel `` `);$x `` shape that has no rule at all — while normal
   searches passed untouched. That is the layer that catches attacks nobody has
   named yet.

   ```bash
   # learn a profile from a clean sample of requests (replayed access logs)
   python3 learner/profile_learn.py your_clean_traffic.txt --score 5
   ```

## Run it

```bash
./run_loop.sh 3      # build, start lab + shield, run 3 attack→learn rounds
```

Or put the shield in front of your own app:

```bash
cd shield && cargo build --release
SHIELD_LISTEN=0.0.0.0:8080 \
SHIELD_UPSTREAM=http://127.0.0.1:3000 \
SHIELD_MODE=monitor \                  # log only; switch to "block" once tuned
./target/release/shield
```

Key env vars: `SHIELD_THRESHOLD` (block when a request's score reaches this),
`SHIELD_RATE`/`SHIELD_BURST`, `SHIELD_BAN_STRIKES`, `SHIELD_TRUST_XFF` (set to 1
only if a trusted proxy sets `X-Forwarded-For`), `SHIELD_CSP`.

## What this is NOT — honest limits

This is a real, useful tool, but security has no finish line. Be clear-eyed:

- **It is one layer, not a force field.** A WAF reduces the attack surface of
  web traffic. It does **not** fix stolen passwords, phishing, misconfigured
  servers, unpatched software, or insider threats — which is how most real
  breaches actually happen. Keep patching, use MFA, least privilege, backups.
- **No WAF blocks everything.** A determined attacker can find encodings or
  logic flaws a signature misses. That is *why* the learning loop exists — to
  shrink the gap over time — but "unhackable" is not a thing.
- **The learner is deliberately conservative.** It only auto-adds a rule it can
  verify blocks the attack without breaking normal traffic. It does not invent
  crypto, rewrite your app, or "auto-recover" from a compromise. Those claims
  are where security products lie; this one won't.
- **Test only systems you own or are authorised to test.** The lab app binds to
  localhost; the harness refuses non-local targets without an explicit flag.

## Status

All components build and the end-to-end loop is tested: the harness blocked
100% of the built-in documented vectors, and in a gap-injection test (SSTI rules
removed) the learner detected the live exploit, wrote a verified rule, and the
shield blocked it after a hot-reload — with no false positives on the benign
corpus.
