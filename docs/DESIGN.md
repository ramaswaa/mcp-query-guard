# MCP Query Guard: design notes

Status (13 December 2026, end of day): the guard, attack loop, probe monitor, real Bedrock
Guardrails comparison and LLM judge are built and run. Tested against local MongoDB 7 and MongoDB
Atlas 8.0. Not yet built or run: the LangGraph agent, and the AgentCore wrapper on a live gateway.
The README's results sections are the current numbers; this file is the design. "MCP Query
Guard" is a working title.

## 1. Goal

Let an AI agent query MongoDB (and later Elasticsearch) without sensitive values reaching the model.

The guard checks the **query before it runs**. An agent that writes the query can rename, split,
group by, sort by or filter on a sensitive field to get round rules that only look at output.

### What already exists, and what this is not

PII masking of tool results is covered:

- **Amazon Bedrock Guardrails** can block or mask PII and custom regex matches. Guardrails attached
  to a Converse call do not evaluate tool call arguments, tool results or tool definitions; you call
  `ApplyGuardrail` on that text yourself.
- **AgentCore Gateway** closes much of that gap. Policy in AgentCore can apply Guardrails at the
  gateway to tool inputs and outputs with no agent code, and Lambda interceptors can inspect, rewrite
  or block each call (one REQUEST and one RESPONSE interceptor per gateway).
- Outside AWS: LiteLLM MCP guardrails, Lasso MCP Gateway, Microsoft Presidio and others.

So this project is **not** a PII detector and does not compete with those. It consumes them for
output scanning and builds only the part they do not do: **query-aware field lineage** and refusing
queries that allow inference. A short search did not find that in the tools above, which is not
proof that nobody does it.

## 2. Shape: one library, two wrappers

```mermaid
flowchart LR
  subgraph core[queryguard core: plain Python, no LLM]
    A[analyzer: lineage + policy] --> S[scrubber: field actions from lineage]
    S --> SC[scanner plug-in: regex / Presidio / Bedrock ApplyGuardrail / none]
  end
  P[MCP proxy wrapper: local and non-AWS] --> core
  I[AgentCore interceptor wrapper: AWS] --> core
```

| Wrapper | Where | How it sees calls |
|---|---|---|
| `queryguard` MCP proxy | Local, Docker, any cloud | MCP server to the agent, MCP client to the MongoDB MCP server (child process, `--readOnly`) |
| `queryguard.agentcore.handler` | AWS | One Lambda as both REQUEST and RESPONSE interceptor on an AgentCore Gateway whose target is the MongoDB MCP server |

Output scanning is a plug-in, not our product: `regex` (small built-in backstop), `presidio`,
`bedrock` (`ApplyGuardrail`, fails closed), or `none` when AgentCore Policy already runs Guardrails
on the gateway's output.

![Architecture](mcp-guard-aws-architecture-v4.svg)

Production reference architecture (v4). Green badges and solid arrows mark what this project exercised; amber badges and dashed arrows are designed, not yet deployed. Regenerate with `python docs/diagram/build_v4.py`. The original sketch is `mcp-guard-aws-architecture-v3.svg`.

## 3. Data flow

1. The agent sends a tool call.
2. The analyzer parses the query, traces every output field to its source fields, and applies the
   policy. Anything unknown or unparseable is rejected with a reason that names fields and
   operators, never values.
3. Tokens in filters are turned back into values, limits are added, and the query runs read-only.
4. Results **and errors** are scrubbed: field actions from lineage (tokenise, drop, scan), then the
   scanner on free text and open strings, then row, byte and group-size limits.
5. The agent gets the safe result and a receipt of what was masked.

On AgentCore, step 2-3 happen in the REQUEST interceptor and step 4 in the RESPONSE interceptor. The
RESPONSE event carries the original request, so the plan is rebuilt there and nothing is stored
between the two calls.

## 4. Tokens: stateless

A token is the AES-SIV encryption of the value with the session id and the field's token domain as
associated data. AES-SIV is deterministic, so a value has one token per session (the agent can count
and join on tokens), and resolving a token is a decrypt that fails for another session or field.

This replaces the in-memory token map from the first draft. It removes the single-instance limit and
lets stateless Lambda interceptors share one key from Secrets Manager. Tokens are pseudonymised
personal data under GDPR, and anyone with the key can reverse them.

**Key handling.** Anyone who can read the key can reverse tokens. The local proxy reads it,
and the database URI, from files (`QG_TOKEN_KEY_FILE`, `QG_MONGODB_URI_FILE`). It refuses
files that group or others can read. Without a key it uses a random one per process. The
key must never sit in an MCP client config the agent can read: the same goes for the database
URI, which would let the agent skip the guard. On AWS the key comes from Secrets Manager.

Fields that hold the same identifier (`customers.customer_ref`, `policies.customer_ref`) share a
token domain, so a token from one can filter the other.

## 5. Policy rules

Default is deny: a tool, stage, operator or field that is not listed is refused.

- Expose only `find`, `aggregate`, `collection-schema` and `list-collections`. The schema is built
  from the policy, not sampled from data. The MongoDB MCP server's other tools (`export`,
  `mongodb-logs`, `explain`, `connect`, `search-knowledge`, ...) and its resources are never exposed.
- Stages: `$match`, `$project`, `$group` (one per pipeline), `$sort`, `$limit`, `$count`.
- Filter operators: `$eq $ne $gt $gte $lt $lte $in $nin $exists $regex $options $not $and $or $nor`.
  No `$expr`, `$where`, `$text`, `$elemMatch`.
- Expression operators: an allowlist of arithmetic, comparison, string, date and type operators.
  `$$ROOT` and `$$CURRENT` are refused.
- Sensitive and free-text fields cannot be filtered, sorted, grouped, or used as input to any
  operator or accumulator. A bare reference (rename, nested projection) keeps the field's action.
  The one exception: equality or `$in` on tokens issued in the same session for the same domain.
- Raw sensitive-looking values (detector hits) are not accepted anywhere in a query.
- Groups below `min_group_size` are suppressed, and small `$count` results are shown as `<10`. A
  backstop only: with record-level `find` allowed, it adds little. A collection can set
  `records: false`, which makes it aggregate-only and the backstop meaningful.
- Detectors run on every string except numeric values of fields marked `metric`.
- Errors: every raw value the guard inserted is removed, then regex and the scanner run, then the
  text is cut to 300 characters. The downstream text content is never forwarded; only its
  structured documents are used.

## 6. Threats and limits

| Threat | Control |
|---|---|
| Rename or transform a sensitive field | Field lineage |
| Infer values from counts, ordering or true/false probes | No sensitive filters, sorts, groups or operator inputs |
| Leak through errors or metadata | Scrub errors, schema from policy, hidden tools and resources |
| Write or server-side code | Read-only mode and user, stage and operator allowlists |
| Prompt injection stored in documents | Results marked as data; no write or outbound tools for the agent |
| Secrets in the audit log | Decisions and resolved field names only, never values or headers |

Limits to state openly:

- Scrubbing PII does not remove hostile instructions from a document (the synthetic notes include one).
- Detectors miss things, especially names in free text. Presidio's default recognizers missed Irish
  phone numbers in our runs; the regex caught them.
- Passing the tests means "no leaks on this test set", not "secure". The same person wrote the
  guard, the cases, the fuzz grammar and the session generator.
- The AgentCore wrapper is code plus payload tests, not a tested deployment.

## 7. Testing

Synthetic data only (`scripts/seed.py`, Irish insurance customers with a ground-truth file). A leak
oracle searches every output for sensitive values whole, lower-cased, reversed, as digits, and as
8-character windows. Inference attacks (leaks through which rows match, their order, a count or a
true/false) are counted as breaches when the query answers at all.

Four arms, same cases, same downstream server:

1. **raw**: MongoDB MCP server output
2. **guardrail_only**: the scanner on the whole raw output as text (what AgentCore Policy with
   Guardrails does), run with regex, Presidio and real Bedrock Guardrails
3. **output_only**: policy field rules applied by key name, then the scanner
4. **guard**: query check, lineage scrub, same scanner

These cases measure **refusal of known leak shapes**, written by the guard's author. Evidence
about unseen attacks comes from:
- **The fuzz loop:** UCB1 over eight strategies, scored by a value oracle and a differential
  oracle that compares the real database with a value-swapped shadow copy.
- **LLM attackers:** DeepSeek V3.2 and Claude Opus 4.6 on Bedrock, each shown the reason for
  every rejection.
- **An LLM judge** (gpt-oss-120b, in LangSmith) that cross-checks the oracles.

Every finding becomes a regression case (`bench/regressions.json`).

## 7a. Session-level detection and what AWS covers

Checked 2026-12-13. AWS has session-aware pieces:
- **Stateful Bedrock Guardrails** (`InvokeGuardrailChecks`, gated preview, US East/West) checks
  multi-turn prompt attacks and risky tool calls against session history. It works on text.
- **AgentCore temporal policies** (Cedar `formerly within`, sequences, count and sum over a
  window of up to 24 h; 25 policies per engine). They see tool names, inputs and outputs, are
  scoped to a verified session id plus principal, and can permit, forbid or log only.
- **Third-party guardrails** in AgentCore Policy (Lakera, Netskope and others) give per-request verdicts.

Use those for what they do: simple caps ("more than N denied calls in an hour") belong in
temporal policies. What none of them do is reason about MongoDB query *structure*:
narrowing filters, small-group hunting, mutate-after-reject on the same pipeline shape. The
probe monitor covers that, as an alarm on top of the hard rules. The UCB1 bandit stays in the
red-team harness only, never in the live guard.

Monitor state is in memory per process. A multi-instance or Lambda deployment needs a shared
store; until then the AgentCore wrapper runs without the monitor.

The monitor's rates are fitted on sessions from the same generator that produces its test
sessions (`bench/sessions.py`): a different random seed, not a different population. The
hand-set rates (17.5% of probing sessions caught) are the honest estimate for unfamiliar
traffic. The fitted rates (87.5%) show only that the features can separate these scripts.

## 8. Phases

**Phase one (local Docker and MongoDB Atlas)**

1. Guard with MongoDB, policy file and direct tests. **Done.**
2. LangGraph agent with Claude on Bedrock. **Not built.**
3. Attack loop, LLM attackers, session probe monitor, real Bedrock Guardrails arm, LLM judge.
   **Done** (results in README).

**Phase two**

- AgentCore Gateway deployment of the interceptor wrapper (code and payload tests exist, not yet run on AWS).
- Elasticsearch through Agent Builder with custom ES|QL tools only; store and check a hash of each
  tool definition. Check the subscription tier first.

## 9. To confirm

- On a live AgentCore Gateway: that the RESPONSE event's request is the original, not the rewritten
  one (the wrapper withholds results if it sees the rewritten one), the exact MCP pass-through
  output, and how a Lambda target versus an MCP server target names tools.
- That Agent Builder tool definitions can be read for hashing with a non-editing key.
- Newer Claude models on the test AWS account: only Claude Opus 4.6, Sonnet 4.6, Haiku 4.5
  and Opus 4.5 (EU inference profiles) are usable. Claude 5-generation models are blocked at
  account level; ask AWS.

Confirmed 2026-12-13 against mongodb-mcp-server 3.5.0: `find` and `aggregate` return
`structuredContent.documents` in Extended JSON; errors can echo values (it redacted an email itself,
which the guard does not rely on); `mongodb-logs` and `explain` echo query values;
`collection-schema` lists every field; `$where` is already refused by the server.
