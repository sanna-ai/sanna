# Sanna MCP Server

The Model Context Protocol (MCP) server provides governance tools to clients
such as Claude Desktop and Cursor. Use the
[1.6.0 verifier staging runbook](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md)
if you need a dedicated service to authenticate a single signed receipt.

## Install the MCP server

Install the extra in a general SDK environment.

```bash
pip install "sanna[mcp]"
```

## Launch the server from an MCP client

```bash
sanna-mcp                    # via entry point
python -m sanna.mcp           # via module
```

Configure your MCP client to start the server using standard input and output.

## Tools

### `sanna_verify_receipt`

Check the receipt's schema, fingerprint, content hashes, and status
consistency offline. The tool has no trusted-key parameter. A `valid` result
reports the integrity checks. For signer authentication, use
`sanna-verify --strict --public-key` as shown in the staging runbook.

**Input:** `receipt_json` (string) — JSON string of the receipt to verify.

**Output:** JSON with `valid`, `exit_code`, `errors`, `warnings`, computed/expected fingerprints and status.

### `sanna_generate_receipt`

Generate a receipt from a query, context, and response. When you supply a
constitution, its invariants determine the coherence checks and enforcement
levels. The tool requires a verified constitution signature by default when
you supply a constitution.

**Input:**
- `query` (string) — User query
- `context` (string) — Retrieved context
- `response` (string) — Agent response
- `constitution_path` (string, optional) — Path to the signed constitution YAML file
- `constitution_public_key_path` (string, optional) — Path to the trusted public key for the constitution signer

**Output:** A JSON receipt with check results, fingerprint, and provenance.

### `sanna_list_checks`

List all C1-C5 coherence checks with descriptions, invariant mappings, severity levels, and default enforcement.

**Input:** None required.

**Output:** JSON array of check metadata.

### `sanna_evaluate_action`

Evaluate whether an action is permitted under a constitution's authority boundaries. Returns halt/allow/escalate decision with reason and boundary type.

**Input:**
- `action_name` (string) — Name of the action, for example `send_email`
- `action_params` (object) — Parameters of the action, or `{}` for an action with no parameters
- `constitution_path` (string) — Path to the constitution YAML file

**Output:** JSON with `decision`, `reason`, `boundary_type`, optional `escalation_target`.

## Configure Claude Desktop

Add to your Claude Desktop `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sanna": {
      "command": "sanna-mcp",
      "args": []
    }
  }
}
```

See the [Claude Desktop setup guide](../../../examples/CLAUDE_DESKTOP_SETUP.md).

## Apply constitution rules

The tools use different parts of the constitution.

- **Invariants** determine which C1-C5 checks run and at what level (halt/warn/log)
- **Authority boundaries** determine which actions are allowed, halted, or escalated
- **Trusted sources** affect C1 context contradiction evaluation

`sanna_evaluate_action` returns the authority decision.
`sanna_generate_receipt` returns the receipt for the checks it runs.
