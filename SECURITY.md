# Security Policy

## Supported versions

Security fixes are targeted at the latest approved stable release. This repository currently contains an unreleased `v0.1.0` candidate.

## Reporting a vulnerability

Please do not report exploitable details in a public issue. Use GitHub's private vulnerability reporting for this repository:

<https://github.com/gouveatech/authentication/security/advisories/new>

Include a concise impact description, affected commit or version, reproduction steps using synthetic data, and any suggested mitigation. Do not include real user credentials, tokens, or production data.

## Consumer responsibilities

Consumers must provide tenant-aware user and persistence adapters, atomic rate limiting, atomic one-use recovery-token storage, safe delivery, CSRF protection for state-changing authentication routes, secure session-cookie settings, and protected diagnostic logging. See the integration contracts in [README.md](README.md).
