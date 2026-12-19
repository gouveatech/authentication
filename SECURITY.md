# Security Policy

## Supported versions

Security fixes are targeted at the latest approved stable release. This repository currently contains an unreleased `v0.1.0` candidate.

## Reporting a vulnerability

Please do not report exploitable details in a public issue. Use GitHub's private vulnerability reporting for this repository:

<https://github.com/gouveatech/authentication/security/advisories/new>

Include a concise impact description, affected commit or version, reproduction steps using synthetic data, and any suggested mitigation. Do not include real user credentials, tokens, or production data.

## Consumer responsibilities

Consumers must provide tenant-aware user and persistence adapters, atomic compare-and-swap password writes, atomic one-use recovery-token storage, safe delivery, CSRF protection for state-changing authentication routes, secure session-cookie settings, and protected diagnostic logging. The context resolver must derive tenant context from trusted application state, not an untrusted request header. See the integration contracts in [README.md](README.md).

The default incident reporter writes operation and exception class names only. Custom reporters must use a restricted channel and must not log exception messages, traces, passwords, identifiers, tokens, or complete identity objects. Authentication and recovery managers call adapters directly through typed helpers and mark their sensitive arguments. Operational causes are preserved for protected diagnostics except when writing the authenticated identity to Session: Session v0.1.0 includes the `SessionManager::set()` value in its trace, so Authentication drops that raw exception and retains only a sanitized exception containing its class name. The login remains fail-closed and invalidates the session. Consumers must not expose or log exception chains, messages, traces, or objects containing authentication data. Concrete consumer adapter methods must mark password, token, hash, identifier, bucket, context, identity, user, and failure parameters with `#[SensitiveParameter]` as applicable.

PHP 8.2+ redacts marked parameters in traces. PHP 8.1 ignores the attribute and has no runtime argument redaction, so configure `zend.exception_ignore_args=On` anywhere traces may be captured. Diagnostic channels must remain restricted on every supported PHP version.

With bcrypt, passwords are limited to 72 bytes to avoid silent truncation; Argon2id accepts up to 4096 bytes. If a consumer previously stored bcrypt hashes from passwords longer than 72 bytes, require affected users to reset their passwords because the hash cannot reveal the original input length. Never pre-hash passwords as a workaround. The configured HMAC rate-limit key is redacted from ordinary dumps and cannot be serialized or cloned, but this does not protect it from reflection, process-memory inspection, or privileged debuggers.
