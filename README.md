# cproof

Offline verifier for Canvass CFD simulation and wind-tunnel receipts.

- Website: https://canvass.cfd
- Documentation: https://docs.canvass.cfd/cproof/
- PyPI: https://pypi.org/project/cproof/

## Install

```bash
pip install cproof
```

## Quick start

Verify a receipt:

```bash
cproof verify receipt.cproof --step model.stp
```

Other commands:

```bash
cproof verify receipt.cproof
cproof verify receipt.cproof --allow-unconverged
cproof schema
cproof demo --out /tmp/cproof-demo
```

`cproof verify` exits `0` when the receipt passes and `1` on any failure.
