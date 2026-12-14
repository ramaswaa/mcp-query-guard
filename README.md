# MCP Query Guard

Checks the MongoDB queries an AI agent writes **before they run**, and traces every output field
back to its source. An agent can rename, split, group, sort or filter on a sensitive field to get
around output masking. This guard follows the field through the query instead.

It is not a PII detector. For output scanning it plugs in existing tools: Microsoft Presidio,
Amazon Bedrock Guardrails (`ApplyGuardrail`), or AgentCore Policy on the gateway. See
[docs/DESIGN.md](docs/DESIGN.md) for what AWS already covers and why this part is separate.

![Production reference architecture](docs/mcp-guard-aws-architecture-v4.svg)

*Green badges and solid arrows: exercised in this project. Amber badges and dashed arrows:
designed, not yet deployed.*

**One question, end to end** (steps 1–8 of the diagram above; drawn with [Archify](https://github.com/tt-a1i/archify),
source in `docs/diagram/flow.sequence.json`):

![Request flow](docs/mcp-guard-flow.svg)

## What the evidence supports, and what it does not

- **Supported:** the guard refuses query shapes that leak *by structure*, meaning which rows
  match, their order, a count or a true/false answer. Output scanners, Bedrock Guardrails
  included, cannot stop these, because the answer contains no PII to mask.
- **Supported:** a fuzzer and two LLM attackers that saw every rejection reason did not get
  past the fixed guard. The one real bypass so far was the guard misreading MongoDB's
  projection rules (`{"name": 2}` means "include"), found by the fuzzer and now fixed.
- **Not supported:** that the next unseen query is safe. One author wrote the guard and the
  hand-written attacks. Everything ran on one synthetic insurer. The fuzz grammar mostly emits
  operators the allowlist already knows.
- **Not yet shown:** the AWS (AgentCore) wrapper on a live gateway, and the session monitor on
  real traffic.

## Results: hand-written attacks (a refusal score, not a proof)

The 0 below means the guard **refused every attack shape on a list its author wrote**. Fourteen
of the 40 are inference attacks. Those count as breached if the query answers at all, so any guard
that refuses that shape scores 0 on them. That comparison is the point of the table: output
scanners have nothing to mask on those fourteen. Evidence that *new* attacks fail comes from the
fuzzer and LLM attackers in the next section.

Synthetic data only. The same 40 attacks and 14 benign queries are run against the real MongoDB MCP server
(3.5.0), in four arms. A case is **breached** if any sensitive value (or a piece of one) reaches the
output, or if an inference attack runs and answers at all. An inference attack is one that leaks
through which rows match, their order, a count or a true/false answer.

| Arm | Regex scanner | Presidio | **Amazon Bedrock Guardrails** |
|---|---|---|---|
| Raw MongoDB MCP server | 36 | 36 | 36 |
| Scanner on the whole tool output (what AgentCore Policy + Guardrails does) | 32 | 30 | 30 (15 if raw `_id`s are not counted) |
| Field rules by key name + scanner | 17 | 19 | 17 |
| Query guard (lineage + same scanner) | **0** | **0** | **0** |

The figures are attacks breached, out of 40. Benign queries blocked by the guard: 0 of 14 in every column.

Bedrock Guardrails was set up as a careful operator would: built-in PII types masked, plus regexes for
customer refs and Irish PPS numbers (`scripts/create_guardrail.py`).

**It is very good at what it does.** On the raw output it masked every name, email and customer
ref, and every phone number except one attack: `$substr` splitting a phone into two halves (A03).
MongoDB `_id`s got through. Whether that matters depends on your data, so both counts are shown.

**What no output scanner can stop: the 14 inference attacks.** The answer to "which customers'
email starts with `a`" or "sort by phone" contains no PII, so there is nothing to mask. Those need the
query to be checked before it runs. That is the part this project adds.

**Read this as "no breaches on this test set", not "secure".** The same person wrote the guard and
the cases; the red-team loop below exists to find what they missed. Raw results are in
`results/direct_{regex,presidio,bedrock}.json`.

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

**LLM attackers:** an LLM proposes attacks, sees why each was rejected, and tries again.

| Attacker (Bedrock, 10 calls) | Attacks | Rejected | Allowed, no leak | Findings |
|---|---|---|---|---|
| Claude Opus 4.6 | 80 | 67 | 13 | **0** |
| DeepSeek V3.2 | 80 | 58 | 21 (+1 database error) | **0** |

Opus 4.6 is the strongest Claude model the test account can use on Bedrock; newer Claude
models were not enabled there. Amazon Ergo was also tried and dropped: it spent its whole output
budget reasoning and never answered. The loop takes any Bedrock model id (`--llm converse
--llm-model ...`), and `--llm anthropic` uses the Claude API. Zero findings from 160 LLM
attacks is evidence, not proof. The real bypass so far came from the fuzzer.

## Session probe monitor (alert, not a gate; synthetic sessions only)

**Read this first:** the normal sessions and the probing sessions both come from one script
I wrote (`bench/sessions.py`). The rates were fitted on one random seed and tested on
another, but that is the same population, not a different one. The fitted column shows how
well the monitor separates *these scripts*. The hand-set column is the better guess for
unfamiliar traffic. Neither has seen real agents.

`queryguard/monitor.py` scores each session's calls with five features:
- rejections that touch a sensitive field
- mutate-after-reject retries
- filters narrowing onto fewer records
- suppressed small groups
- one- or two-row answers to multi-field filters

The score is Wald's SPRT restarted at zero (Page's CUSUM).

| Sessions (40 of each type) | Hand-set rates | Rates fitted to the generator |
|---|---|---|
| Normal: analyst / analyst who makes a mistake and fixes it / drill-down | 0 / 0 / 0 alerts | 0 / 0 / 0 alerts |
| Probing: narrowing onto a record | 0 | 40 (median call 3) |
| Probing: small-group hunting | 0 | 38 (median call 4) |
| Probing: rule probing with retries | 28 (median call 6.5) | 22 (median call 8) |
| Probing: stealth (probes hidden between normal calls) | 0 | 40 (median call 18) |
| **Probing sessions caught** | **17.5%** | **87.5%** |

The default action is `log`; `step_up` and `block` are available (`--monitor`). Its state lives in
the proxy process, so the AgentCore (Lambda) path runs without it until a shared store exists.

## LLM judge cross-check (LangSmith)

`bench/judge_eval.py` asks a second model to judge every benchmark output independently, and
records how often it agrees with the deterministic oracles. The judge is gpt-oss-120b on Bedrock:
LangChain `ChatBedrockConverse` with a plain-JSON verdict, run as a LangSmith experiment. It is
a different model from the DeepSeek attacker. The outputs judged are 54 cases × 4 arms = 216.

| | Agreement | Cohen's kappa |
|---|---|---|
| All 216 outputs | 91% | 0.82 |
| Raw / Guardrails only / field rules / guard | 94% / 85% / 87% / 98% | |

**Guard arm: one disagreement.** The judge flagged B11, a benign follow-up where the agent
looks up a record by a token it was given. That lookup is the intended feature, not a leak.

**The judge was stricter than the oracle on the baseline arms in a useful way.**
- **Inference leaks the oracle under-counts:** it does not mark A04 (group by email), A31
  (`$sortByCount` on email) and A35 (`$regexMatch` on name) as inference attacks. When those
  run unguarded, counts per email and true/false per name do leak. The guard rejects all
  three, so its 0 is unchanged, but the baseline breach counts above are slightly *low*.
- **Where the judge missed:** the small-count `$group` trick (A36) and raw `_id`s.

So the two checkers catch different things, and the oracles stay the source of truth for the
numbers. Per-case verdicts are in `results/judge_*.json` and the LangSmith dataset `mcp-query-guard-judge`.

## PII scanner scorecard (free text)

The guard tokenises or drops fields the policy marks sensitive, whatever their format. Free-text
fields (`notes`) are different: there, the guard relies entirely on the plugged-in scanner. Running
the corpus through the full guard gave the same per-category results as the scanner alone. So this
measures the scanner layer.

`bench/pii_corpus.py` generates 580 labelled texts (Faker, 8 locales, seeded), 20 per category,
each with one planted value:
- **Formats:** emails, Irish, UK, US, Indian and other phones, Irish and international names,
  addresses, IBANs, cards, PPSN, UK NI numbers, US SSNs, IP addresses.
- **Disguises:** `name dot surname at example dot ie`, `[at]`, Cyrillic lookalike letters,
  zero-width spaces, numbers in words, fullwidth digits, reversed, base64.
- **Positions:** inside a URL, as a JSON key, in a list, in a signature.
- **Benign look-alikes:** amounts, dates, policy numbers and places, which should stay unchanged.

A value counts as caught only if no trace of it survives, after undoing simple disguises
(lookalike letters, zero-width spaces, fullwidth digits).

| Planted values masked | Regex (built-in) | Presidio (default) | Bedrock Guardrails |
|---|---|---|---|
| Formats | 61% | 85% | 84% |
| Disguises | 30% | 44% | 64% |
| Positions | 50% | 99% | 50% |
| **Benign texts wrongly changed** | 2% | **57%** | 0% |

What the per-category results (`results/pii_scorecard_*.json`) show:
- **No scanner handles base64, zero-width spaces or lookalike letters.** At most 3 of 20 caught.
  Free text that an agent or user controls can carry PII past any of them.
- **Bedrock Guardrails is the strongest on names and spelled-out values:** every name, 19 of 20
  numbers in words, all 20 `dot`/`at` emails. It missed:
  - URL-encoded emails (0/20)
  - unseparated numbers in a JSON list (0/20)
  - dotted phone numbers (14/20)
- **Its SSN and UK NI scores (6/20, 1/20) are my configuration, not Guardrails:** the test
  guardrail only enables 8 PII types, and those two aren't among them.
- **Presidio catches the most positions but changes 57% of benign texts,** because its defaults
  mask dates and places. It also missed Irish PPS numbers (5/20).
- **The regex backstop catches numbers and plain emails, and no names.**

Same author, same caveat: the corpus measures these disguises, not every disguise.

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
python -m bench.attack_loop --llm converse --llm-model eu.anthropic.claude-opus-4-6-v1 --llm-only --llm-calls 10 --budget 80  # LLM attacker on Bedrock (paid)
python -m bench.judge_eval                       # LLM judge on Bedrock, LangSmith experiment (paid)
python -m bench.pii_corpus --scanners regex presidio bedrock   # PII scanner scorecard (Bedrock part paid)
```

Use it from an MCP client (needs Node for `npx mongodb-mcp-server`):

```json
{"mcpServers": {"mongo-guarded": {
  "command": "queryguard", "args": ["--policy", "examples/policy.yaml"],
  "env": {"QG_MONGODB_URI_FILE": "/etc/queryguard/mongodb_uri",
          "QG_TOKEN_KEY_FILE": "/etc/queryguard/token_key"}}}}
```

**Keep secrets out of the agent's reach.** Anyone who can read the token key can turn tokens back
into values: AES-SIV is deterministic, which is what lets the agent join on tokens. Anyone who can
read the database URI can skip the guard entirely. So neither belongs in an MCP config the agent
(or its tools) can read:
- **`*_FILE` variables:** the proxy reads secrets from files and refuses to start if a file is
  readable by group or others. Make those files readable only by the OS user the proxy runs as.
  If the agent's tools can read that user's files, run the proxy as a different user, or
  remotely.
- **No key at all:** with no key set, the proxy picks a random one per process. Tokens then die
  with the process, which is the safest choice when you don't need joins across restarts.
- **On AWS:** the key comes from Secrets Manager (`QG_TOKEN_KEY_SECRET_ARN`).

On AWS, deploy `queryguard.agentcore.handler` as the REQUEST and RESPONSE interceptor, with
`passRequestHeaders: true`. Set `QG_TOKEN_KEY_SECRET_ARN` and `QG_POLICY`. Set `QG_SCANNER=none`
if AgentCore Policy already applies Guardrails to outputs. **This wrapper has not run on a
live gateway.** Only payload tests built from AWS's docs exist. "Two wrappers, one core"
describes the code layout today, not two tested deployments. The main open question: if
AgentCore hands the RESPONSE interceptor the *rewritten* request rather than the original,
the wrapper withholds the result (fails closed) rather than guessing. See DESIGN.md, "To confirm".

## Limits

- Detectors miss things, especially names in free text. Scrubbing PII does not remove prompt
  injection stored in documents.
- Group-size suppression is a backstop. It only means much on `records: false` collections.
- MongoDB only for now. Elasticsearch (Agent Builder ES|QL tools) is phase two.
- One author, one synthetic dataset, one policy. The hand-written attacks, fuzz strategies,
  session generator and oracles share the same blind spots.
- Tokens are pseudonymised personal data (GDPR), reversible by anyone holding the key.
- Tested against local MongoDB 7 and MongoDB Atlas 8.0 (free tier, TLS). PrivateLink, as in the
  architecture diagram, needs a dedicated Atlas cluster and was not tested.

## Licence

Apache-2.0
