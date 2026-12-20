# ARGOS Pankratis signatures

## Download endpoints

- [Candidate manifest](latest.json)
- [Production manifest](production-latest.json)
- [Versioned releases](https://github.com/ant0nX/argos-distribution/releases)

Release tags follow `pankratis-signatures-v<version>-b<build>`.

The manifest identifies the artifact format, compatibility, release tag, asset sizes, SHA-256 digests and signing state. Current releases use ARGOSPK1 with ARGDOM4, DNSFD2 and ARGFSST1 rule sections.

Use the production endpoint for production imports. Verify compatibility, asset digests and detached Minisign signatures against the trusted publisher key before activation. Candidate publication does not authorize production activation.

Published release assets are immutable. Publication does not deploy or restart a router.
