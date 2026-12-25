# platform-azure

> Provided as is, without warranty.

Azure confidential containers (SEV-SNP): the platform (`azure`: SNP report, MAA token, Key Vault secure key release) and the mark log in a Blob Storage container under a locked time-based retention policy (`azlog`).

Deploy files (image, ACI template, key release policy): [deploy/](deploy/README.md).

**The operator tools refuse a signer that holds a key alone (1 of 1) on Azure unless the operator accepts the risk** (`-allow-azure-unsafe-single-key`). The operator tools ask for the same acceptance as on GCP; on Azure the runner does not enforce it. Such a signer puts the whole validator key under one cloud account. Use a threshold setup whose signers have separate administrators, or accept it with the flag. See [deploy/README.md](deploy/README.md#single-node-signer), "Single-node signer".

Module path `github.com/lidofinance/tee-signer/platform-azure`, with its own `go.mod`. It uses other modules of this repo only through their public packages (`scripts/check-imports.sh`).

Test it on its own from the repo root: `scripts/test-modules.sh platform-azure`.
