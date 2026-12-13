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
