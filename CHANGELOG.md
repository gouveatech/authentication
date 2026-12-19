# Changelog

All notable changes to this project are documented here.

## [Unreleased]

- Adds configurable authentication-failure responders while keeping the existing five-argument middleware constructor valid.
- Uses a safe, non-cacheable local login redirect for missing or stale session identities by default; HTTP challenge responses require an explicitly configured scheme and `WWW-Authenticate` challenge.
- Rejects challenge-less 401 responses, unsafe redirects, and unsupported responder statuses with a generic 503; failure bodies and unrelated headers are discarded.
- Keeps authentication-service outages as generic, non-cacheable 503 responses.

## [0.1.0] - 2026-12-19

- Added framework-agnostic authenticatable identity and user-provider contracts.
- Added password hashing, verification, dummy verification for unknown accounts, and rehash support through GouveaTech Security.
- Added request-scoped session login/logout, session ID regeneration, and per-request identity/version revalidation.
- Added PSR-15 middleware for protected routes.
- Added password recovery ports with digest-only, expiring, single-use token semantics.
- Added an atomic rate-limiter contract with keyed pseudonymous buckets.
- Added Core service provider integration, documentation, tests, and an HTTP integration demo.
- Rejects passwords that would be truncated by the active algorithm, before recovery-token consumption.
- Adds compare-and-swap password writes, identity-based rate limiting, and atomic single-pending-token issuance requirements.
- Requires trusted tenant context for current identities and middleware, redacts sensitive trace arguments, protects rate-limit keys from ordinary object dumps, and keeps recovery infrastructure failures out of public results.
