# ARGOS Stable signature distribution

This directory is the public Stable-only signature distribution contract.

## Permanent endpoint

Latest fully published Stable generation:

https://raw.githubusercontent.com/ant0nX/argos-distribution/main/stable/latest.json

The pointer is updated **only after** the versioned GitHub Release is complete,
every asset digest/size matches the committed release source, and every public
versioned URL has been downloaded and SHA256-verified by GitHub Actions.

## Release layout

Immutable publication inputs live under:

`stable/releases/<version>/`

The GitHub workflow publishes the same files at:

`https://github.com/ant0nX/argos-distribution/releases/download/stable-v<version>/<asset>`

Each generation contains exactly five runtime/context artifacts plus:

- `stable-release-manifest.json` — SHA256, sizes, record counts, compatibility,
  semantic roles, versioned URLs and source lineage.
- `SHA256SUMS.txt` — integrity checksums for artifacts and metadata.
- `qualification.json` — native Stable qualification receipt.
- `authenticity.json` — trust/signing state.

**No Staging or Testing content is published.**

## Authenticity

The current trust contract is `argos-artifact-authenticity-v1`: detached
Minisign-compatible Ed25519 signatures over complete artifact bytes are required
before runtime activation. SHA256 is integrity only, not authenticity.

Until the production publisher key is independently provisioned and cryptographic
signature verification is wired into the distribution gate, Stable distributions
may be public for integration/download but remain:

`activation_eligible=false`

The pipeline fails closed if metadata claims `signed=true` before a provisioned
cryptographic verifier exists. Private signing keys are forbidden in this repository.

Publication is not deployment.
