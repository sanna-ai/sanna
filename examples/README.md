# Run Sanna SDK examples

Run these demos from the repository root in a general SDK environment. The
demos generate receipts and write local files. Use the
[1.6.0 verifier staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md)
to authenticate an existing signed receipt in a separate reader environment.

## Generate and authenticate a sample receipt

Run this command in a new local demo directory.

```bash
sanna demo
```

The demo prints the paths to the receipt and its public key. Use those paths
in this example command.

```bash
sanna-verify sanna-demo/receipt-demo-553dfae7.json \
  --strict --public-key sanna-demo/public_key.pem --format json
```

A successful check exits with status `0` and returns `"valid": true` and
`"signature_verified": true`. Use the generated key only for the local demo.
Use an operator-configured issuer key to authenticate a production receipt.

## Inspect earlier governance examples

These scripts illustrate earlier SDK workflows.

### Compare enforcement across constitutions

Run the same input through three constitutions to see how each policy changes
the enforcement result and receipt.

See [the three constitutions demo source](three_constitutions_demo.py).
The script does not supply the constitution public key required by the
current SDK defaults.

### Inspect decisions for MCP tool calls

The demo uses four scenarios to show how a constitution applies to tool calls.

| Scenario | Action | Authority Decision | Sources |
|----------|--------|--------------------|---------|
| 01 Query Database | `query_database` | ALLOW (can_execute) | tier_1: internal_database |
| 02 Send Email | `send_email` | HALT (cannot_execute) | tier_1: internal_database |
| 03 Access personal information | `access_customer_record` | ESCALATE (must_escalate) | tier_2: partner_api |
| 04 Generate Report | `generate_report` | ALLOW (can_execute) | tier_1 + tier_2 + tier_3 |

See [the tool call demo source](one_more_connector_demo.py). The script uses
an earlier trace API. The example scenarios cover these receipt fields.
- **Authority decisions** — whether the action was allowed, halted, or escalated
- **Escalation events** — logged escalation details for access to personal information
- **Source trust evaluations** — per-source trust tier classification
- **Coherence checks** — C1 (context contradiction) and C2 (unmarked inference) results
- **Ed25519 signatures** — cryptographic provenance on both constitution and receipt

### Analyze changes in agent behavior

The demo simulates three agents over 90 days. It stores receipts, compares
behavior across time ranges, and exports reports.

| Agent | Template | Enforcement | Behavior |
|-------|----------|-------------|----------|
| snow-agent | Enterprise IT | strict | Stable ~2% failure rate |
| sfdc-agent | Customer-Facing | standard | **Drifting** — starts at 2%, ends at 35% |
| custom-agent | General Purpose | advisory | Stable ~3% + custom evaluator |

See [the fleet demo source](fleet_governance_demo.py). The example writes
540 receipts, analyzes 30-day and 90-day windows, and exports reports in
CSV and JSON. The simulation disables constitution signature verification.

## Choose a sample constitution

The `constitutions/` directory contains these sample policies.

| File | Domain | Enforcement |
|------|--------|-------------|
| `strict_financial_analyst.yaml` | Finance | All invariants at HALT |
| `permissive_support_agent.yaml` | Support | 2 at WARN + 1 custom |
| `research_assistant.yaml` | Research | C1=HALT, rest=LOG |
| `governance_connector.yaml` | Enterprise | Authority boundaries + trusted sources |
