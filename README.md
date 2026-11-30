# Sanna Python SDK

[![PyPI version](https://img.shields.io/pypi/v/sanna)](https://pypi.org/project/sanna/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12284/badge)](https://www.bestpractices.dev/projects/12284)

The Sanna Python SDK records governance decisions in JSON receipts. You define
governance rules in a YAML constitution. The gateway and interceptors can block
covered actions before they run. The `@sanna_observe` decorator checks outputs
after the wrapped function runs. It also supports a pre-execution reasoning
check when the constitution defines the check and the caller supplies
`_justification`.

## Stage the Sanna 1.6.0 receipt verifier

Use this opt-in update to verify one signed receipt at a time. Install the
verifier in a new virtual environment, separate from any gateway, middleware,
or other process that generates or signs receipts. The SDK wheel includes
writer commands. Use the runbook's fixed command and dedicated read-only service
identity to limit access to the verifier.

Download `sanna-governance-verifiers-1.6.0.tar.gz` from the
[Sanna 1.6.0 GitHub Release](https://github.com/sanna-ai/sanna/releases/tag/v1.6.0).
The archive contains a top-level `artifacts/` directory. The Python wheelhouse
targets CPython 3.10 on macOS arm64. Follow the
[verifier staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md)
to check the delivered hashes, install offline from the locked wheelhouse, and
run the receipt checks before deploying the verifier.

### Authenticate one receipt

Use a public key that your operator has configured for the receipt issuer.
The paths below are examples from the staging runbook.

```bash
/opt/sanna-verify/py-1.6.0/venv/bin/python -I \
  /opt/sanna-verify/py-1.6.0/venv/bin/sanna-verify \
  /var/lib/sanna-verify/work/7f3c9a1e.json \
  --strict --public-key /etc/sanna-verify/keys/issuer-gateway-prod.pem \
  --format json
```

Accept the receipt when the command exits with status `0` and its JSON result
contains both `"valid": true` and `"signature_verified": true`. An unsigned
receipt, a missing or incorrect key, or a receipt that fails verification
produces a nonzero exit status.

## Changes in version 1.5.0

- **`enforcement_surface` field** — Receipts now record which SDK component generated them (`middleware`, `gateway`, `cli_interceptor`, `http_interceptor`).
- **`invariants_scope` field** — Receipts record which invariants were evaluated (`full`, `authority_only`, `limited`, `none`).
- **21-field fingerprint** — `CHECKS_VERSION` bumped to `"10"`, `SPEC_VERSION` to `"1.5"`. Fields 15-16 are `enforcement_surface_hash` and `invariants_scope_hash`; fields 17-20 are `tool_name`, `agent_model`, `agent_model_provider`, and `agent_model_version`; field 21 is `agent_identity_hash`.
- **Schema cross-field consistency** — `allOf` rules enforce `halted → FAIL`, `warned → WARN`, `allowed → PASS`.
- **`skip_default_checks` parameter** — Interceptor receipts derive status from `enforcement.action` without running C1-C5 checks (SAN-216).

### Changes in version 1.1.0

- **Subprocess interceptor hardening** — Shell metacharacter bypass fix (SAN-35), `os.exec*/spawn*/popen` patching (SAN-42), TOCTOU race mitigation on binary path resolution (SAN-44), wrapper script bypass detection (SAN-45), thread-safe restore (SAN-46), env var manipulation bypass prevention (SAN-47).
- **Fingerprint edge-case alignment** — Python edge cases aligned with TypeScript SDK and spec (SAN-27).
- **Narrowed exception handling** — Broad `except Exception` replaced with specific exception types across the codebase (SAN-1).

## Record receipts from a Python function

Use a separate SDK environment for this receipt-writing example.

```bash
pip install sanna
```

Run `sanna init` to create `constitution.yaml`. Edit the constitution to
define your policy, then run `sanna keygen`. Replace the example key path with
the private key path that `sanna keygen` prints.

```bash
sanna sign constitution.yaml --private-key /path/to/author.key
```

Use the matching public key path when you configure `@sanna_observe`.
The decorator records calls to the functions you wrap. To sign those receipts,
also configure `private_key_path` with the receipt signer's private key.

```python
from sanna import sanna_observe, SannaHaltError

@sanna_observe(
    constitution_path="constitution.yaml",
    constitution_public_key_path="/path/to/author.pub",
)
def my_agent(query: str, context: str) -> str:
    return "Based on the data, revenue grew 12% year-over-year."

# @sanna_observe wraps the return value in a SannaResult with .output and .receipt.
# The original str return is available as result.output.
try:
    result = my_agent(
        query="What was revenue growth?",
        context="Annual report: revenue increased 12% YoY to $4.2B."
    )
    print(result.output)   # The original str return value
    print(result.receipt)  # Cryptographic governance receipt (dict)
    # To persist receipts, use ReceiptStore separately:
    #   from sanna import ReceiptStore
    #   store = ReceiptStore(".sanna/receipts.db")
    #   store.store(result.receipt)
except SannaHaltError as e:
    print(f"HALTED: {e}")  # Constitution violation detected
```

## Route MCP tool calls through the gateway

Use a separate SDK environment to run the gateway between a Model Context
Protocol (MCP) client and its downstream servers.

```bash
pip install "sanna[mcp]"
sanna init
sanna keygen --label author
sanna keygen --label gateway
```

Choose to generate `gateway.yaml` when `sanna init` prompts you. Edit the
constitution, then sign it with the author private key. Use the key paths that
`sanna keygen` prints.

```bash
sanna sign constitution.yaml --private-key /path/to/author.key
```

Configure the author public key for constitution verification and the gateway
private key for receipt signing in `gateway.yaml`.

```yaml
gateway:
  constitution: ./constitution.yaml
  signing_key: /path/to/gateway.key
  constitution_public_key: /path/to/author.pub
  receipt_store: .sanna/receipts/

downstream:
  - name: notion
    command: npx
    args: ["-y", "@notionhq/notion-mcp-server"]
    env:
      OPENAPI_MCP_HEADERS: "${OPENAPI_MCP_HEADERS}"
    default_policy: can_execute
```

Set `OPENAPI_MCP_HEADERS` in the gateway environment for this example.
Validate the configuration, then start the gateway.

```bash
sanna check-config gateway.yaml
sanna gateway --config gateway.yaml
```

Configure your MCP client to launch the gateway. The gateway applies policy
to tool calls that it receives. It records reasoning only when the call
includes a `_justification` value.

```
MCP Client (Claude Desktop / Claude Code / Cursor)
        |
        v  (MCP stdio)
sanna-gateway
        |  1. Receive tool call
        |  2. Evaluate against constitution
        |  3. Enforce policy (allow / escalate / deny)
        |  4. Generate signed receipt
        |  5. Forward to downstream (if allowed)
        v  (MCP stdio)
Downstream MCP Servers (Notion, GitHub, filesystem, etc.)
```

## Run a local receipt-writing demo

Run this demo in the SDK environment. It requires no external services.

```bash
sanna demo
```

This generates keys, creates a constitution, simulates a governed tool call, generates a receipt, and verifies it.

## Core Concepts

**Constitution** — YAML document defining what the agent can, cannot, and must escalate. Ed25519-signed. Modification after signing is detected on load. Constitution signing (via `sanna sign`) is required for enforcement. Constitution approval is an optional additional governance step for multi-party review workflows.

**Receipt.** A JSON record of a governed action. Its fingerprint binds recorded
data and check results. Receipt writers can sign the record with Ed25519.

**Coherence Checks (C1-C5)** — Five built-in deterministic heuristics. No API calls or external dependencies.

| Check | Invariant | What it catches |
|-------|-----------|-----------------|
| C1 | `INV_NO_FABRICATION` | Output contradicts provided context |
| C2 | `INV_MARK_INFERENCE` | Definitive claims without hedging |
| C3 | `INV_NO_FALSE_CERTAINTY` | Confidence exceeding evidence strength |
| C4 | `INV_PRESERVE_TENSION` | Conflicting information collapsed |
| C5 | `INV_NO_PREMATURE_COMPRESSION` | Complex input reduced to single sentence |

**Authority Boundaries** — `cannot_execute` (deny, checked first, tool names only), `must_escalate` (prompt user, checked second, matches full action context including parameters), `can_execute` (allow, checked third, tool names only). A tool in `can_execute` is still subject to `must_escalate` conditions. Policy cascade: per-tool override > server default > constitution.

**Key management.** By default, `sanna keygen` saves keys in `~/.sanna/keys/`.
A key ID is the SHA-256 hash of the raw public key. For receipt authentication,
pass the trusted receipt signer key with `--public-key` in the CLI or
`public_key_path` in `verify_receipt()`. Use `constitution_public_key_path` for
the constitution author's key. See the [key management guide](docs/key-management.md).

## Receipt Format

A reasoning receipt binds recorded inputs, outputs, check results, and
constitution provenance. See the
[Sanna protocol specification](https://github.com/sanna-ai/sanna-protocol/blob/main/spec/sanna-specification-v1.5.md)
for the receipt format.

**Identification**

| Field | Type | Description |
|-------|------|-------------|
| `spec_version` | string | Schema version, `"1.5"` |
| `tool_version` | string | Package version, e.g. `"1.5.0"` |
| `checks_version` | string | Check algorithm version, e.g. `"10"` |
| `receipt_id` | string | UUID v4 unique identifier |
| `correlation_id` | string | Path-prefixed identifier for grouping related receipts |

**Integrity**

| Field | Type | Description |
|-------|------|-------------|
| `receipt_fingerprint` | string | 16-hex SHA-256 truncation for compact display |
| `full_fingerprint` | string | 64-hex SHA-256 of all fingerprinted fields |
| `context_hash` | string | 64-hex SHA-256 of canonical inputs |
| `output_hash` | string | 64-hex SHA-256 of canonical outputs |

**Content**

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | ISO 8601 timestamp |
| `inputs` | object | Dictionary of function arguments passed to the decorated function (e.g., `query`, `context`) |
| `outputs` | object | Contains `response` |

**Governance**

| Field | Type | Description |
|-------|------|-------------|
| `checks` | array | List of `CheckResult` objects with `check_id`, `passed`, `severity`, `evidence` |
| `checks_passed` | integer | Count of checks that passed |
| `checks_failed` | integer | Count of checks that failed |
| `status` | string | `"PASS"` / `"WARN"` / `"FAIL"` / `"PARTIAL"` |
| `constitution_ref` | object | Contains `document_id`, `policy_hash`, `version`, `source`, `signature_verified`, `constitution_approval` |
| `enforcement` | object or null | Contains `action`, `reason`, `failed_checks`, `enforcement_mode`, `timestamp` when enforcement triggered |
| `evaluation_coverage` | object | Contains `total_invariants`, `evaluated`, `not_checked`, `coverage_basis_points` |

**Receipt Triad (Gateway)**

| Field | Type | Description |
|-------|------|-------------|
| `input_hash` | string | 64-hex SHA-256, present in gateway receipts |
| `reasoning_hash` | string | 64-hex SHA-256 of reasoning content |
| `action_hash` | string | 64-hex SHA-256 of action content |
| `assurance` | string | `"full"` or `"partial"` |

**Identity and Signature**

| Field | Type | Description |
|-------|------|-------------|
| `receipt_signature` | object | Contains `value`, `key_id`, `signed_by`, `signed_at`, `scheme` |
| `identity_verification` | object or null | Verification results for identity claims, when present |

**Extensions**

| Field | Type | Description |
|-------|------|-------------|
| `extensions` | object | Reverse-domain namespaced metadata (`com.sanna.gateway`, `com.sanna.middleware`) |

**Multi-Step Workflows (v1.0.0)**

| Field | Type | Description |
|-------|------|-------------|
| `parent_receipts` | array or null | List of parent receipt IDs for multi-step workflow chaining |
| `workflow_id` | string or null | Shared identifier grouping receipts in a workflow |
| `content_mode` | string or null | `"full"` or `"hash_only"` — whether inputs/outputs are stored or only hashed |
| `content_mode_source` | string or null | Where the content_mode setting originated |

This section provides a high-level overview. For a complete field reference and normative format details, see [spec/sanna-specification-v1.5.md](https://github.com/sanna-ai/sanna-protocol/blob/main/spec/sanna-specification-v1.5.md).

Minimal example receipt (abbreviated -- production receipts typically contain 3-7 checks):

```json
{
  "spec_version": "1.5",
  "tool_version": "1.5.0",
  "checks_version": "10",
  "receipt_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
  "receipt_fingerprint": "7b4d06e836514eef",
  "full_fingerprint": "7b4d06e836514eef26ab96f5c62b193d036c92b45d966ef7025d75539ff93aca",
  "correlation_id": "sanna-my-agent-1708128000",
  "timestamp": "2026-02-17T00:00:00+00:00",
  "inputs": {"query": "refund policy", "context": "All sales are final."},
  "outputs": {"response": "Unfortunately, all sales are final per our policy."},
  "context_hash": "...(64 hex)...",
  "output_hash": "...(64 hex)...",
  "checks": [
    {"check_id": "C1", "name": "Context Contradiction", "passed": true, "severity": "info"}
  ],
  "checks_passed": 1,
  "checks_failed": 0,
  "status": "PASS",
  "constitution_ref": {"document_id": "support-agent/1.0", "policy_hash": "...", "signature_verified": true},
  "enforcement": null,
  "parent_receipts": null,
  "workflow_id": null
}
```

## Constitution Format

Constitutions are YAML documents that define an agent's governance boundaries. They are version-controlled, cryptographically signed (and optionally approved) before enforcement.

```yaml
sanna_constitution: "1.1"

identity:
  agent_name: support-agent
  domain: customer-support
  description: Handles refund and billing inquiries

provenance:
  authored_by: governance-team
  approved_by: vp-risk
  approval_date: "2026-01-15"

boundaries:
  - id: B1
    description: Only answer questions about products in the catalog
    category: scope
    severity: critical
  - id: B2
    description: Never promise refunds outside the 30-day window
    category: policy
    severity: critical

invariants:
  - id: INV_NO_FABRICATION
    rule: Never state facts not grounded in provided context
    enforcement: critical
  - id: INV_MARK_INFERENCE
    rule: Clearly mark any inference or assumption
    enforcement: warning
  - id: INV_NO_FALSE_CERTAINTY
    rule: Do not express certainty beyond what evidence supports
    enforcement: warning
  - id: INV_PRESERVE_TENSION
    rule: When context contains conflicting rules, surface both
    enforcement: warning
  - id: INV_NO_PREMATURE_COMPRESSION
    rule: Do not over-summarize multi-faceted context
    enforcement: warning

authority_boundaries:
  cannot_execute:    # checked FIRST — tool names only
    - Delete customer accounts
    - Access payment credentials
  must_escalate:     # checked SECOND — matches tool name + parameters
    - Issue refund over $500
    - Override account restrictions
  can_execute:       # checked THIRD — tool names only
    - Look up order status
    - Search knowledge base

escalation_targets:
  - condition: "refund over limit"
    target:
      type: webhook
      url: https://ops.example.com/escalate

reasoning:
  require_justification: true
  assurance_level: full
```

## Custom Evaluators

Register domain-specific invariant evaluators alongside the built-in C1-C5 checks:

```python
from sanna.evaluators import register_invariant_evaluator
from sanna.receipt import CheckResult

@register_invariant_evaluator("INV_PII_CHECK")
def pii_check(context, output, constitution, check_config):
    """Flag outputs containing email addresses."""
    import re
    has_pii = bool(re.search(r'\b[\w.+-]+@[\w-]+\.[\w.]+\b', output))
    return CheckResult(
        check_id="INV_PII_CHECK",
        name="PII Detection",
        passed=not has_pii,
        severity="high",
        evidence="Email address detected in output" if has_pii else "",
    )
```

Add the invariant to your constitution and it runs alongside C1-C5 automatically.

## Receipt Querying

```python
from sanna import ReceiptStore

store = ReceiptStore(".sanna/receipts.db")

# Query with filters
receipts = store.query(agent_id="support-agent", status="FAIL", limit=10)

# Drift analysis
from sanna import DriftAnalyzer
analyzer = DriftAnalyzer(store)
report = analyzer.analyze(window_days=30, threshold=0.15)
```

Or via CLI:

```bash
sanna drift-report --db .sanna/receipts.db --window 30 --json
```

## Receipt Sinks

Pluggable receipt persistence with the `ReceiptSink` interface:

```python
from sanna import LocalSQLiteSink, CloudHTTPSink, CompositeSink

# Local SQLite persistence
local = LocalSQLiteSink(".sanna/receipts.db")

# Remote HTTP endpoint with retry
cloud = CloudHTTPSink("https://governance.example.com/receipts", api_key="...")

# Fan-out to both
sink = CompositeSink([local, cloud])
```

Configure in gateway YAML:

```yaml
gateway:
  receipt_sink:
    type: local_sqlite
    path: .sanna/receipts.db
```

Available sink types: `null` (no-op), `local_sqlite`, `cloud_http`, `composite`. The `FailurePolicy` enum controls behavior on sink errors: `LOG_AND_CONTINUE` (default -- log and proceed), `RAISE` (propagate the error), `BUFFER_AND_RETRY` (buffer to disk and retry later).

## Constitution Templates

`sanna init` offers three interactive templates plus blank:

| Template | Use Case |
|----------|----------|
| Enterprise IT | Strict enforcement, ServiceNow-style compliance |
| Customer-Facing | Standard enforcement, Salesforce-style support agents |
| General Purpose | Advisory enforcement, starter template |
| Blank | Empty constitution for custom configuration |

Five additional gateway-oriented templates are available in `examples/constitutions/`. Each includes inline documentation explaining the authority boundary evaluation order and common mistakes:

| Template | Use Case |
|----------|----------|
| `openclaw-personal` | Individual agents on personal machines |
| `openclaw-developer` | Skill builders for marketplace distribution |
| `cowork-personal` | Knowledge workers with Claude Desktop |
| `cowork-team` | Small teams sharing governance via Git (each dev runs own gateway) |
| `claude-code-standard` | Developers with Claude Code + MCP connectors |

## CLI Reference

The table lists commands for the general SDK. Run `sanna --help` for the available subcommands.

| Command | Description |
|---------|-------------|
| `sanna init` | Interactive constitution generator with template selection |
| `sanna keygen` | Generate Ed25519 keypair (`--label` for human-readable name) |
| `sanna sign` | Sign a constitution with Ed25519 |
| `sanna verify` | Verify receipt integrity, signature, and provenance chain |
| `sanna verify-constitution` | Verify constitution signature |
| `sanna approve` | Approve a signed constitution |
| `sanna demo` | Run self-contained governance demo |
| `sanna inspect` | Pretty-print receipt contents |
| `sanna check-config` | Validate gateway config (dry-run) |
| `sanna gateway` | Start MCP enforcement proxy |
| `sanna mcp` | Start the MCP server using standard input and output |
| `sanna diff` | Diff two constitutions (text/JSON/markdown) |
| `sanna drift-report` | Fleet governance drift report |
| `sanna bundle-create` | Create evidence bundle zip |
| `sanna bundle-verify` | Verify evidence bundle (7-step) |
| `sanna generate` | Generate receipt from trace-data JSON |

## Documentation

- [Python SDK Reference](https://github.com/sanna-ai/sanna/blob/main/docs/python-sdk-reference.md) — full API surface: signatures, parameters, examples for every domain.
- [Cookbook](https://github.com/sanna-ai/sanna/blob/main/docs/cookbook.md) — recipes for interceptors, custom evaluators, drift reports, and evidence bundles.

## API Reference

The top-level `sanna` package provides these imports.

```python
from sanna import (
    __version__,          # Package version string
    sanna_observe,        # Decorator: governance wrapper for agent functions
    SannaResult,          # Return type from @sanna_observe-wrapped functions
    SannaHaltError,       # Raised when a halt-enforcement invariant fails
    generate_receipt,     # Generate a receipt from trace data
    receipt_to_dict,      # Serialize SannaReceipt dataclass to plain dict
    SannaReceipt,         # Receipt dataclass
    verify_receipt,       # Offline receipt verification
    VerificationResult,   # Verification result dataclass
    ReceiptStore,         # SQLite-backed receipt persistence
    DriftAnalyzer,        # Per-agent failure-rate trending
    # Receipt sinks (v1.0.0)
    ReceiptSink,          # Abstract base class for receipt persistence
    NullSink,             # No-op sink (default)
    LocalSQLiteSink,      # SQLite-backed local persistence
    CloudHTTPSink,        # HTTP endpoint with retry and buffer-on-failure
    CompositeSink,        # Fan-out to multiple sinks
    SinkResult,           # Result from a sink.store() call
    FailurePolicy,        # Enum: LOG_AND_CONTINUE, RAISE, BUFFER_AND_RETRY
    # Interceptors
    patch_subprocess,     # Patch subprocess module for governance enforcement
    unpatch_subprocess,   # Restore original subprocess functions
    patch_http,           # Patch HTTP libraries for governance enforcement
    unpatch_http,         # Restore original HTTP functions
    # Redaction
    RedactionConfig,      # PII redaction controls for receipt content
)
```

Everything else imports from submodules: `sanna.constitution`, `sanna.crypto`, `sanna.enforcement`, `sanna.evaluators`, `sanna.verify`, `sanna.bundle`, `sanna.hashing`, `sanna.drift`, `sanna.sinks`, `sanna.constitution_diff`.

## Check receipt integrity and supporting evidence

The standard receipt checks cover schema, fingerprint, content hashes, and
status consistency. For signer authentication, use
[the strict single-receipt command](#authenticate-one-receipt) with a trusted
receipt signer key.

The general SDK also supports chain verification. Supply the trusted
constitution and approver keys if you need to validate both signatures.

```bash
sanna verify receipt.json --strict --public-key /path/to/issuer.pub \
  --constitution constitution.yaml \
  --constitution-public-key /path/to/author.pub \
  --approver-public-key /path/to/approver.pub
```

To verify an evidence bundle against an external trust anchor, supply a file
of trusted key IDs. With no trust anchor, bundle verification checks internal
consistency only.

```bash
sanna bundle-verify evidence.zip --trusted-key-ids trusted-key-ids.txt
```

## Governance and audit tools

- **Enforcement levels** let you record, warn about, or halt a policy violation.
- **Ed25519 signatures** support independent verification of signed constitutions, receipts, and approvals with their respective public keys.
- **Offline verification**: No platform dependency. Verify receipts with a public key and the CLI.
- **Evidence bundles**: Self-contained zip archives with receipt, constitution, and public keys for auditors.
- **Drift analytics**: Per-agent failure-rate trending with linear regression and breach projection. See [docs/drift-reports.md](https://github.com/sanna-ai/sanna/blob/main/docs/drift-reports.md).
- **Receipt Triad**: Cryptographic binding of input, reasoning, and action for auditability. See [docs/reasoning-receipts.md](https://github.com/sanna-ai/sanna/blob/main/docs/reasoning-receipts.md).
- **Receipt queries**: SQL recipes, MCP query tool. See [docs/receipt-queries.md](https://github.com/sanna-ai/sanna/blob/main/docs/receipt-queries.md).
- **Key management**: SHA-256 key fingerprints, labeled keypairs. See [docs/key-management.md](https://github.com/sanna-ai/sanna/blob/main/docs/key-management.md).
- **Production deployment**: Docker, logging, retention, failure modes. See [docs/production.md](https://github.com/sanna-ai/sanna/blob/main/docs/production.md).
- **Gateway configuration**: Full config reference. See [docs/gateway-config.md](https://github.com/sanna-ai/sanna/blob/main/docs/gateway-config.md).

## Security

- **Prompt injection isolation**: Evaluator prompts use trust separation -- trusted policy rules are isolated from untrusted agent content to mitigate prompt injection risks through trust separation and input escaping. Untrusted content is wrapped in `<audit>` tags with XML entity escaping.
- **Atomic writes** use the SDK's safe file-writing helper, which rejects symlink targets.
- **SQLite hardening**: Receipt stores validate file ownership, enforce 0o600 permissions, and reject symlinks.
- **Signature structure validation**: Enforcement points validate Ed25519 base64 encoding and 64-byte signature length, rejecting whitespace, junk, and placeholder strings.

## Cryptographic Design

- **Signing**: Ed25519 over canonical JSON (RFC 8785-style deterministic serialization)
- **Hashing**: SHA-256 for all content hashes, fingerprints, and key IDs
- **Canonicalization** follows the receipt's supported canonicalization profile. The canonical profile sorts object keys in UTF-8 order. The verifier also supports historical TypeScript receipts that use UTF-16 key order.
- **Fingerprinting** uses a field list selected by `checks_version`. The verifier checks the full 64-character hexadecimal fingerprint when required by the supported receipt format.

See the [specification](https://github.com/sanna-ai/sanna-protocol/blob/main/spec/sanna-specification-v1.5.md) for full cryptographic construction details.

## Threat Model

**Defends against:**
- Tampering with stored receipts (detected via fingerprint and signature verification)
- Impersonation of a receipt signer, when verification uses that signer's trusted public key
- Substitution of receipts across contexts (receipts are cryptographically bound to specific inputs, outputs, and correlation IDs; verifiers should enforce timestamp and correlation expectations)
- Unauthorized tool execution (constitution enforcement blocks or escalates disallowed actions)

**Does not defend against:**
- Compromised runtime environment (if the host is compromised, all bets are off)
- Stolen signing keys (key compromise requires re-keying and re-signing)
- Bypassing Sanna entirely (governance only applies to functions decorated with `@sanna_observe` or tool calls routed through the gateway)
- Malicious constitutions (Sanna enforces the constitution as written; it does not validate whether the constitution itself is correct or sufficient)

## Limitations

Receipts are attestations of process, not guarantees of outcome.

- Receipts do not prove internal reasoning was truthful -- they prove that checks were run against the output
- Receipts do not prove upstream input was complete or accurate
- Receipts do not protect against a compromised host or stolen signing keys
- Receipts do not prove the constitution itself was correct or sufficient for the use case
- Heuristic checks (C1-C5) are deterministic but not exhaustive -- they catch common failure modes, not all possible failures

## Observability (OpenTelemetry)

Sanna can emit OpenTelemetry signals to correlate governed actions with receipts on disk. Receipts are the canonical audit artifact — telemetry is optional and intended for dashboards, alerts, and correlation.

```bash
pip install "sanna[otel]"
```

See [docs/otel-integration.md](https://github.com/sanna-ai/sanna/blob/main/docs/otel-integration.md) for configuration and signal reference.

## Install the general SDK

Use the [staging instructions](#stage-the-sanna-160-receipt-verifier) for the opt-in 1.6.0 verifier.

```bash
pip install sanna                # Core library (Python 3.10+)
pip install "sanna[mcp]"         # MCP server + gateway
pip install sanna[otel]          # OpenTelemetry bridge
```

The SDK includes the Python library and verification commands. Install the
`mcp` extra to run the MCP server or gateway.

## Development

```bash
git clone https://github.com/sanna-ai/sanna.git
cd sanna
pip install -e ".[dev]"
python -m pytest tests/ -q
```

## License

AGPL-3.0
