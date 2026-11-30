# Golden Receipt Archive

This directory contains archived golden receipt test vectors from prior SDK versions.

## Purpose

- **Regression testing.** Historical fixtures exercise receipt validation and
  rejection for earlier SDK formats.
- **SOC 2 audit trail**: Archived receipts document the exact receipt format at each
  release boundary, providing evidence for auditors that format changes were intentional
  and versioned.
- **Customer reference.** Use fixtures to identify the format of a historical
  receipt. Use the original signed receipt and a trusted issuer key to
  authenticate it.

## Version Directories

### `pre-v1.3/`

Golden receipts from the v0.13.x / v1.0.x / v1.1.x era (CHECKS_VERSION "5"–"7",
14-field fingerprint formula). These were the live golden vectors before the SAN-213
v1.3 release upgraded to CHECKS_VERSION "8" (16-field fingerprint).

The `v13_*` filenames in this directory used CHECKS_VERSION "6" despite the "v13" naming
(they predate the version renaming in v1.0.0). They are preserved here as regression
fixtures.

### `v1.3/`

Golden receipts for specification version 1.3 and `checks_version` `8`.
They use the 16-field fingerprint formula. The `999_tampered.json` fixture
represents a receipt that the verifier should reject.

The verifier selects the fingerprint formula using the receipt's
`checks_version`. These fixtures cover historical formats. They also include
cases that are unsigned or intentionally invalid.

## Live Goldens

The `golden/receipts/*.json` files at the top level are the current golden vectors.
Pre-v1.0 numbered receipts (001–011, 999_tampered) are still referenced by tests and
remain at the top level.
