# cproof

Cryptographic simulation and wind-tunnel receipt verifier for Canvass CFD.

`.cproof` is a small, self-contained, Ed25519-signed audit bundle extracted from a
converged Canvass run. It is separate from `.cnv`, the closed project workspace.
This package holds the receipt schema, the public trust data and the offline
verifier. It has no solver code, geometry kernels or private keys.

## Install

```sh
pip install cproof
```

Or from a checked-out copy:

```sh
pip install .
```

## Verify a receipt

```sh
cproof verify receipt.cproof --step model.stp
cproof verify receipt.cproof
cproof verify receipt.cproof --allow-unconverged
```

The command exits `0` on a passing receipt and `1` on any failure: bad signature,
schema error, wrong STEP hash, unconverged run, conservation defect, benchmark out
of tolerance, or a licence hash listed in `leaked_licenses.json`.

Print the schema description:

```sh
cproof schema
```

## See every verifier outcome

```sh
cproof demo
cproof demo --out /tmp/cproof-demo
```

Writes sample receipts to the output directory (default `cproof-demo`) and prints
the `cproof verify` report for each case: valid local (ZIP and `.cproof.json`),
valid official benchmark, tampered payload, wrong STEP, unconverged (with and
without `--allow-unconverged`), leaked licence, conservation defect, benchmark
out of tolerance, benchmark error arithmetic mismatch, benchmark status
mismatch, local receipt with a reference block, missing schema field, unknown
official key, extra archive entry and unreadable file. Keys and trust lists are
generated for the demo only and are not real Canvass data.

## Trust model

Two Ed25519 tiers, no others:

| Tier | Signer | How it is checked |
|---|---|---|
| `official_benchmark` | Canvass CFD Official Benchmark Key | Key id looked up in `cproof/data/official_benchmark_keys.json`; embedded public key, when present, must match. Used for benchmark receipts with a `reference` block. |
| `local_workstation` | Per-licence workstation key | Public key travels in the receipt; its SHA-256 is the key id. The receipt's `licence_sha256` is checked against `cproof/data/leaked_licenses.json`. |

No private key lives here. The official public root key is an offline key held by
Canvass and pasted into `cproof/data/official_benchmark_keys.json` by id.

Both registries (`official_benchmark_keys.json` and `leaked_licenses.json`) are
empty lists for now, until the offline root key and the first leaked hash are
added. An empty registry means no official key is trusted and no hash is flagged;
the verifier does not pretend otherwise.

## Files

- `cproof/schema.py` — the schema source of truth: version, field lists, validation
  and canonical JSON bytes for signing.
- `cproof/verifier.py` — receipt loader and offline checks.
- `cproof/cli.py` — `cproof verify`, `cproof schema` and `cproof demo`.
- `cproof/demo.py` — sample receipt generator for `cproof demo`.
- `cproof/keys.py` — official key and leaked-licence registries.
- `cproof/data/official_benchmark_keys.json` — public benchmark root keys.
- `cproof/data/leaked_licenses.json` — SHA-256 hashes of leaked `.lic` files.

## Licence

MIT. See `LICENSE`.
