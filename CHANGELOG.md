# Changelog

All notable changes to this project are documented here.

## [0.1.0] - Candidate

- Added framework-agnostic authenticatable identity and user-provider contracts.
- Added password hashing, verification, dummy verification for unknown accounts, and rehash support through GouveaTech Security.
- Added request-scoped session login/logout, session ID regeneration, and per-request identity/version revalidation.
- Added PSR-15 middleware for protected routes.
- Added password recovery ports with digest-only, expiring, single-use token semantics.
- Added an atomic rate-limiter contract with keyed pseudonymous buckets.
- Added Core service provider integration, documentation, tests, and an HTTP integration demo.

This is an implementation candidate. The release tag will be created only after independent audit and approval.
