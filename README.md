# QuorumProof Verify

Verify QuorumProof evidence bundles and compare decimal rounding offline. Requires Python 3.10 or later. The base install uses only the Python standard library at runtime.

## Install

From the repository checkout, run:

```sh
python -m pip install .
```

Install the `cryptography` extra to check Ed25519 signatures:

```sh
python -m pip install '.[cryptography]'
```

## Verify a bundle

```sh
quorumproof-verify bundle ./evidence --strict --json
quorumproof-verify bundle ./evidence --strict --pubkey ./trusted-ed25519.pem
```

The bundle command uses POSIX descriptor-relative reads. It verifies every listed file against `MANIFEST.sha256`, then recomputes the SHA-256 chain in `evidence_bundle.json` and checks its cent deltas, summary counts, and verdict. The manifest must pin `evidence_bundle.json` and `RELEASE-SIGNOFF.md`. Each nonempty line contains a lowercase SHA-256 digest and a relative file path separated by whitespace. Paths with traversal, duplicate entries, and symlinks are rejected.

`--pubkey` checks the Ed25519 signature in `MANIFEST.sig.json` against a PEM you trust. For an older bundle that contains only the raw 64-byte `MANIFEST.sha256.sig`, add `--allow-legacy-sig`. A present envelope always takes priority.

A valid bundle can carry either a release pass or a release hold. The JSON report includes that `verdict` and whether the Ed25519 signature was checked successfully.

## Compare rounding

```sh
quorumproof-verify rounding --amount 1110.00 --rate 0.0575 --json
quorumproof-verify rounding --csv invoices.csv --json
```

Pass the rate as a fraction, such as `0.0575` for 5.75%. Inputs are fixed-point decimals with up to 1024 characters each. The tool computes `1110.00 * 0.0575 = 63.825` exactly with `Decimal` and 0 LLM calls.

| C#/.NET `MidpointRounding.ToEven` | SQL Server `ROUND()` | Drift |
| --- | --- | --- |
| $63.82 | $63.83 | $0.01 |

SQL Server rounds ties away from zero, represented by `ROUND_HALF_UP`. Drift is SQL Server minus .NET. JSON reports decimal values as strings to preserve precision.

CSV files use UTF-8 and must include `amount` and `rate` headers. Extra columns are allowed. The JSON report includes each row's CSV line number, its two rounded values and signed drift, and a count of rows with drift.

```csv
invoice_id,amount,rate
INV-001,1110.00,0.0575
INV-002,100.00,0.0575
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Bundle integrity passed or rounding matched on every row. |
| `1` | Rounding drift or a bundle integrity mismatch. |
| `3` | Invalid or missing input, including malformed UTF-8 (`MANIFEST_UTF8_INVALID`). With `bundle --strict`, every verification failure uses this code, including digest and chain mismatches. |

`--json` writes one object to stdout, including an error code when verification or input validation fails.

## Related tools

- [QuorumProof (Pittsburgh, PA)](https://quorumproof.com/)
- [Offline Ed25519 evidence bundle verifier](https://quorumproof.com/tools/offline-evidence-bundle-verifier/)
- [C# vs SQL Server bankers rounding calculator](https://quorumproof.com/tools/dotnet-bankers-rounding-tester/)
- [Dynamics GP to Business Central SQL tie-out](https://quorumproof.com/compare/dynamics-gp-to-business-central-sql-tieout/)
- [Free DMARC, SPF, DNSSEC & CAA checker](https://quorumproof.com/tools/domain-security-audit/)
- [Public Streamable HTTP MCP server](https://quorumproof.com/mcp)
