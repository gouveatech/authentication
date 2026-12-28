# Changelog

All notable changes to this project are documented here.

## [0.2.2] - 2026-12-28

- Composer requirements now accept the source-available releases of the GouveaTech libraries: `gouveatech/core` ^0.1.0 || ^0.2.1, `gouveatech/security` ^0.1.0 || ^0.2.0, `gouveatech/session` ^0.1.0 || ^0.2.1.
  Without this, this package could not be installed together with their newer versions.
- `LICENSE` now names this release among the versions it applies to. The license terms are unchanged.
- PHP code, APIs and behavior are unchanged.

## [0.2.1] - 2026-12-28

- Fixes the HTTP demo autoloader lookup for Composer-installed packages and
  adds a regression test for the installed-package layout.
- Retains the source-available license terms introduced in `0.2.0`.

## [0.2.0] - 2026-12-28

- Applies the source-available MIT, Commons Clause 1.0 and GouveaTech addendum
  terms for this version; previous published versions retain their original
  MIT terms.
- Retains its existing compatible dependency constraints; no dependency update
  was required for this licensing release.
- No Authentication runtime source or public API changed in this release.

## [0.1.1] - 2026-12-19

- Adds configurable authentication-failure responders while keeping the existing five-argument middleware constructor valid.
- Uses a safe, non-cacheable local login redirect for missing or stale session identities by default; HTTP challenge responses require an explicitly configured scheme and `WWW-Authenticate` challenge.
- Rejects challenge-less 401 responses, unsafe redirects, and unsupported responder statuses with a generic 503; failure bodies and unrelated headers are discarded.
- Keeps authentication-service outages as generic, non-cacheable 503 responses.
- Validates every `WWW-Authenticate` value from a custom responder against the RFC 9110 challenge grammar (balanced quoting, token68, no stray characters) and requires exactly one `realm` in each Basic challenge (RFC 7617); malformed challenges become a generic 503. The built-in `WwwAuthenticateResponder` and the middleware now agree on every realm the responder accepts, including non-ASCII realms.

### Behavior change for v0.1.0 consumers

Version 0.1.0 answered a missing or stale session with `401` and no `WWW-Authenticate`, which RFC 9110 section 11.6.1 does not allow. The default is now `303 Location: /login` with `Cache-Control: no-store`. Browser flows keep working; clients that treated the challenge-less `401` as an API signal will instead follow a redirect to the login page. API routes that need `401` must pass a `WwwAuthenticateResponder` (or a custom responder returning a valid challenge) as the optional sixth constructor argument. The five-argument constructor is unchanged.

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
