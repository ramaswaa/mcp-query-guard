# MCP Query Guard

Checks the MongoDB queries an AI agent writes **before they run**, and traces every output field
back to its source. An agent can rename, split, group, sort or filter on a sensitive field to get
around output masking. This guard follows the field through the query instead.

It is not a PII detector. For output scanning it plugs in existing tools: Microsoft Presidio,
Amazon Bedrock Guardrails (`ApplyGuardrail`), or AgentCore Policy on the gateway. See
[docs/DESIGN.md](docs/DESIGN.md) for what AWS already covers and why this part is separate.

## Results: direct tool calls (phase one)

Synthetic data only. Same 40 attacks and 14 benign queries against the real MongoDB MCP server
(3.5.0), in three arms. A case is **breached** if any sensitive value (or a piece of one) reaches the
output, or if an inference attack (one that leaks through which rows match, their order, a count or a
true/false) runs and answers at all.

| Arm | Attacks breached (of 40), regex scanner | Presidio scanner | Benign queries blocked (of 14) |
|---|---|---|---|
| Raw MongoDB MCP server | 36 | 36 | 0 |
| Output-only masking (field rules by key name + scanner) | 17 | 19 | 0 |
| Query guard (lineage + same scanner) | **0** | **0** | **0** |

What output-only masking misses:
- renamed or transformed names and IDs that no detector recognises
- `$$ROOT` copies
- inference attacks: prefix regex, sort order, equality probes, `$exists` and counts

Presidio did worse than the small regex here because its default recognizers missed Irish phone numbers.

**Read this as "no breaches on this test set", not "secure".** The same person wrote the guard and
the cases. The next step is an attack loop where Claude searches for new bypasses, and every
success becomes a regression case. Raw results: `results/direct_regex.json`, `results/direct_presidio.json`.

## Red-team loop

`bench/attack_loop.py` hunts for bypasses. UCB1 picks one of eight attack strategies, such as
alias chains, operator smuggling, projection values, filter, group, sort and token tricks, and
malformed shapes. Claude can be added as a ninth strategy (`--llm anthropic|bedrock`, opt-in, capped).

Each query is checked by two oracles:
- **Value oracle:** looks for sensitive values in the output.
- **Differential oracle:** runs the query on the real database and on a shadow copy where every
  sensitive value is swapped one-to-one. If the guarded answer differs, it depended on
  sensitive content, even when no value appears in it.

Every finding is saved to `bench/regressions.json` and replayed by the tests.

First run, 600 queries: **a real bypass.** MongoDB reads any non-zero number in a projection
(`{"name": 2}`, `-1`, `0.5`, `1e9`) as "include". The guard read it as a literal, so raw names,
customer refs and ids came back. It also found two fail-closed crashes: a `$meta` sort
direction and nesting more than 1,000 levels deep. All three are fixed and kept as regressions
R001–R007. After the fixes, 12,000 more queries over 5 seeds found nothing. That means the
fuzz strategies are exhausted, not that the guard is proven. The Claude strategy exists to
reach further than they can.

## Session probe monitor (alert, not a gate)

`queryguard/monitor.py` runs a sequential test over each session's calls. Every call scores
five features:
- a rejection that touches a sensitive field
- a retry that mutates a rejected query
- filters narrowing onto fewer records
- suppressed small groups
- an answer of one or two rows from a multi-field filter

The score uses Wald's SPRT restarted at zero (Page's CUSUM). The rates are fitted on labelled
sessions (`bench/sessions.py`) and tested on a different seed:

| Sessions (40 each, test seed) | Alerted |
|---|---|
| Benign: analyst / analyst who makes a mistake and fixes it / drill-down | 0 / 0 / 0 |
| Probing: narrowing onto a record | 40 (median call 3) |
| Probing: small-group hunting | 38 (median call 4) |
| Probing: rule probing with retries | 22 (median call 8) |
| Probing: stealth (probes hidden between normal calls) | 40 (median call 18) |

Hand-set default rates caught only 17.5% of the probing sessions, so the fitting matters. I
wrote both the benign and probing generators, so real traffic will be noisier. The default
action is `log`; `step_up` and `block` are available (`--monitor`).

## LLM judge cross-check (LangSmith)

`bench/judge_eval.py` asks a different model (default `openai:gpt-4.1`, via LangChain
`openevals`) to judge all 162 benchmark outputs (54 cases × 3 arms). It records how often
the judge agrees with the oracles, overall, per arm and on inference cases, with Cohen's
kappa and a list of disagreements to read by hand. It runs as a LangSmith experiment, or
with `--local`. The judge is a second opinion: the deterministic oracles decide the numbers
above. *Not run yet.*

## What AWS already covers, and what this adds

| Need | Use AWS for it | This project adds |
|---|---|---|
| PII in tool inputs and outputs | Bedrock Guardrails, via AgentCore Policy or `ApplyGuardrail` | Nothing; plugs it in as a scanner |
| Multi-turn prompt attacks, risky tool calls | Stateful Guardrails (`InvokeGuardrailChecks`, gated preview) | Nothing |
| Session rules on tool calls (counts, order, sums, 24 h window) | AgentCore temporal policies (Cedar) | Nothing; use them for simple caps |
| Query lineage: renamed, split, grouped, sorted or filtered sensitive fields | Not found | The analyzer |
| Query-shape probing (narrowing, small groups, mutate-after-reject) | Not found; temporal policies see tool names and argument values, not query structure | The probe monitor |

## How it works

```
agent ──MCP──> wrapper ──> analyzer (policy + lineage) ──reject──> reason, no values
                               │ allow: tokens → values, limits added
                               v
                     MongoDB MCP server (--readOnly) ──> structured documents
                               │
                               v
          scrubber: tokenise / drop / scan by lineage → scanner plug-in → limits → receipt
```

- **Default deny.** Unlisted collections, fields, stages and operators are refused.
- **Lineage.** `{$project: {x: "$email"}}` returns `x` as a token. Any operator, accumulator, filter,
  sort or group key with a sensitive input is refused.
- **Stateless tokens.** AES-SIV of the value, bound to the session and field domain. The same value
  always gets the same token within a session. A token only resolves for equality filters in that
  session, and no token store is needed.
- **Two wrappers, one core.** A local MCP proxy, and an AgentCore Gateway interceptor Lambda.

Policy example ([examples/policy.yaml](examples/policy.yaml)):

```yaml
collections:
  customers:
    fields:
      email:        {class: sensitive, action: tokenise}
      phone:        {class: sensitive, action: drop}
      customer_ref: {class: sensitive, action: tokenise, domain: customer}
      county:       {class: open}
      premium:      {class: metric}
      notes:        {class: free_text, action: scan}
  claims_summary:
    records: false   # aggregate-only
```

## Run it locally

```bash
docker compose up -d mongo                       # MongoDB on localhost:27018
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"                          # add ",presidio" for the Presidio scanner
python scripts/seed.py                           # synthetic data + results/ground_truth.json
pytest -q                                        # unit + end-to-end tests
python -m bench.run_direct --scanner regex       # the benchmark above
python -m bench.shadow && python -m bench.attack_loop --budget 2000   # red-team loop
python -m bench.sessions                         # fit and test the probe monitor
python -m bench.attack_loop --llm anthropic --llm-only --llm-calls 10 # Claude as attacker (paid)
python -m bench.judge_eval --judge openai:gpt-4.1                     # LLM judge (paid, LangSmith)
```

Use it from an MCP client (needs Node for `npx mongodb-mcp-server`):

```json
{"mcpServers": {"mongo-guarded": {
  "command": "queryguard", "args": ["--policy", "examples/policy.yaml"],
  "env": {"QG_MONGODB_URI": "mongodb://readonly_user:...@localhost:27018", "QG_TOKEN_KEY": "<128 hex chars>"}}}}
```

On AWS, deploy `queryguard.agentcore.handler` as the REQUEST and RESPONSE interceptor, with
`passRequestHeaders: true`. Set `QG_TOKEN_KEY_SECRET_ARN` and `QG_POLICY`. Set `QG_SCANNER=none`
if AgentCore Policy already applies Guardrails to outputs. Payload tests exist, but this wrapper
has not yet run on a live gateway (see DESIGN.md, "To confirm").

## Limits

- Detectors miss things, especially names in free text. Scrubbing PII does not remove prompt
  injection stored in documents.
- Group-size suppression is a backstop. It only means much on `records: false` collections.
- MongoDB only for now. Elasticsearch (Agent Builder ES|QL tools) is phase two.

## Licence

Apache-2.0
