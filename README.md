# GouveaTech Authentication

Session-backed authentication and password recovery for the GouveaTech PHP Framework.

- PHP `>=8.1 <8.6`, Composer and PSR-4.
- Immutable request identity, credential verification and rehashing.
- Session login/logout with identifier regeneration and per-request user revalidation.
- PSR-15 middleware for protected routes.
- Extensible one-use password recovery tokens and an atomic rate-limiter contract.
- Core service provider; application-owned user and persistence adapters.
- Source-available license; see [LICENSE](LICENSE).

Versions `0.2.0` and `0.2.1` are source-available. The published `v0.1.0`
and `v0.1.1` releases remain under their original MIT terms.

## Installation

Install the stable package from Packagist:

```sh
composer require gouveatech/authentication:^0.2.0
```

The package uses the stable `gouveatech/core`, `gouveatech/session`, and `gouveatech/security` contracts (`^0.1.0` or the source-available `0.2` releases), plus PSR HTTP message, factory, and middleware interfaces. The published Session package requires `ext-session` even when an application supplies a custom store.

## Quick Start

The application supplies its own user provider and a shared, atomic rate limiter. Neither a user table nor an in-memory production fallback is imposed by this package.

```php
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Provider\AuthenticationServiceProvider;
use GouveaTech\Core\Application\Application;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Provider\SessionServiceProvider;

$app = new Application();
$container = $app->container();

// Bind application-owned adapters before boot. Load this secret from secure configuration.
$container->instance(UserProviderInterface::class, $userProvider);
$container->instance(AuthenticationRateLimiterInterface::class, $rateLimiter);
$container->instance(AuthenticationContextResolverInterface::class, $contextResolver);

$sessionConfiguration = new SessionConfiguration(); // Secure, HttpOnly, SameSite=Lax by default.
$app->registerProvider(new SessionServiceProvider($sessionConfiguration));
$app->registerProvider(new AuthenticationServiceProvider(
    new AuthenticationConfiguration($rateLimitKey), // At least 32 random bytes.
));
$app->boot();
```

Inside an HTTP request scope, `AuthenticationServiceInterface::authenticate()` accepts the login identifier, submitted password, and the `SessionManagerInterface` attached by Session middleware. It returns an `AuthenticatedIdentity` on success and `null` for rejected or throttled credentials. Operational failures throw `AuthenticationServiceUnavailableException`, whose public message is generic.

```php
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Psr\Http\Message\ServerRequestInterface;

$login = static function (ServerRequestInterface $request) use ($container, $responses) {
    $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
    if (!$session instanceof SessionManagerInterface) {
        return $responses->text('Authentication unavailable.', 503);
    }

    $body = $request->getParsedBody();
    if (!is_array($body) || !is_string($body['identifier'] ?? null) || !is_string($body['password'] ?? null)) {
        return $responses->text('Invalid request.', 400);
    }

    $authentication = $container->get(AuthenticationServiceInterface::class);
    $identity = $authentication->authenticate(
        $body['identifier'],
        $body['password'],
        $session,
        $tenantContext, // Resolve from the application's trusted tenant context.
    );

    return $identity instanceof AuthenticatedIdentity
        ? $responses->text('Signed in.')
        : $responses->redirect('/login', 303);
};
```

On successful login the service regenerates the session ID before storing a small scalar identity record. `currentIdentity($session, $expectedContext)` and `currentUser($session, $expectedContext)` require the active trusted context, reload the user, and compare subject, identifier, context, enabled state, and credential version. A context mismatch invalidates the session before any user lookup. `logout()` invalidates the whole session. The protected-route middleware checks for the configured Session cookie before opening a lazy session, resolves context through `AuthenticationContextResolverInterface`, and adds only the immutable identity to the PSR-7 request. The resolver must use trusted routing/application state; do not trust a tenant ID supplied directly in an untrusted request header.

Attach the middleware to protected routes, using the same `SessionConfiguration` that was registered with the Session provider:

```php
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

$authenticationMiddleware = new AuthenticationMiddleware(
    $container,
    $container->get(ResponseFactoryInterface::class),
    $container->get(StreamFactoryInterface::class),
    $sessionConfiguration,
    $contextResolver, // Trusted application context; never resolve tenants from raw headers.
);
$router->get('/account', static function (ServerRequestInterface $request) use ($responses) {
    $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
    return $responses->text(
        $identity instanceof AuthenticatedIdentity ? 'Account access granted.' : 'Authentication context is unavailable.',
        $identity instanceof AuthenticatedIdentity ? 200 : 500,
    );
})->middleware($authenticationMiddleware);
```

Run the end-to-end Core, HTTP, Session, Security, CSRF, login, protected-route, and logout example with:

```sh
composer demo
```

The runnable example uses demo-only in-memory adapters. They are single-process examples, not production storage implementations.

## Contracts and integration

### User provider

Implement `AuthenticatableInterface` with a stable subject namespace, opaque identifier, tenant/application context, stored password hash, credential version, and enabled state. Implement `UserProviderInterface` so every credential and identity lookup is constrained to the active tenant/context.

- `retrieveByCredentials()` resolves a login identifier in the supplied context.
- `retrieveByIdentity()` re-loads the account and must enforce the current tenant boundary.
- `updatePasswordHash()` stores a stronger hash after successful verification without changing the credential version.
- `replacePassword()` atomically stores the new password and advances the credential version. This invalidates sessions carrying the old version.

Both writes use compare-and-swap against `expectedVersion`. `updatePasswordHash()` must leave the version unchanged and return `false` if the row changed after it was loaded. `replacePassword()` must atomically compare the version, write the hash, and advance the version; it returns `false` on conflict. A conflict prevents a stale login rehash or competing reset from overwriting a newer password.

The package does not define a user schema, database adapter, canonical login field, or account-state policy beyond the `authenticationEnabled()` contract. A consumer must use parameterized queries and apply tenant ownership in every read and write.

### Passwords and session identity

The default verifier adapts `GouveaTech\Security\Password\PasswordHasher` and `TokenGenerator`. It uses the runtime's `PASSWORD_DEFAULT`, verifies a dummy hash for unknown accounts, and checks for rehash only after a correct password. Empty passwords and NUL bytes are rejected. The accepted byte limit follows the active algorithm: bcrypt accepts at most 72 bytes; Argon2id accepts at most 4096 bytes. Length is measured in bytes, not characters. Invalid login values return the normal rejected-credentials result; password creation rejects them before storage or token consumption. Password length, breached-password checks, and other account policy remain the application's responsibility.

Do not pre-hash passwords in application code. Existing bcrypt hashes cannot reveal whether the original password was longer than 72 bytes; if a consumer previously accepted longer passwords, require affected users to reset them rather than assuming the stored hash represents the complete password. New bcrypt hashes through this verifier never accept input that bcrypt would silently truncate.

The session contains only `subject`, `identifier`, `context`, and `version`; password hashes and full user records are never stored there. Identity state is passed per request; the library has no shared static current-user state. Do not serialize authentication configuration or include identity objects, credentials, token values, or exception traces in public responses or unredacted logs.

### Middleware and CSRF

Register Session middleware outside the routes that use authentication. Apply `AuthenticationMiddleware` only to protected routes. Its existing five-argument constructor remains valid. By default, a missing or stale session receives a `303` redirect to the fixed local path `/login`; the redirect does not reflect the requested URL and does not send an HTTP authentication challenge. Pass an optional sixth `AuthenticationFailureResponderInterface` argument to configure another safe local login path with `SessionLoginRedirectResponder`.

For a route protected by an HTTP challenge mechanism configured by the host application, pass `WwwAuthenticateResponder` with that mechanism's scheme and challenge parameters. It returns a generic `401` with `WWW-Authenticate`. Authentication remains session-backed and does not parse `Authorization` request credentials; do not configure a challenge unless a matching mechanism actually authenticates the request. A 401 without a challenge is rejected as a misconfiguration and becomes a generic `503`. Custom responders may return only a `401` with a challenge or a `302`/`303` to a safe local path. The middleware replaces their body and discards unrelated headers; invalid responses fail closed with a generic `503`. Real authentication-service failures also remain generic `503` responses. Every failure response uses `Cache-Control: no-store`.

Example for an application that has actually configured an HTTP Basic mechanism on the protected API route:

```php
use GouveaTech\Authentication\Http\WwwAuthenticateResponder;

$apiFailureResponder = new WwwAuthenticateResponder(
    $responseFactory,
    $streamFactory,
    'Basic',
    ['realm' => 'private-api'],
);
$authenticationMiddleware = new AuthenticationMiddleware(
    $container,
    $responseFactory,
    $streamFactory,
    $sessionConfiguration,
    $contextResolver,
    $apiFailureResponder,
);
```

The example configures the challenge response only. The host application remains responsible for validating the matching HTTP credentials and establishing the trusted session identity; the library never invents a Bearer challenge for session-only routes.

Authentication does not enforce CSRF policy itself. Consumers must protect login, logout, recovery requests, and password-reset completion with `GouveaTech\Security\Csrf\CsrfProtector`; keep `GET` routes read-only. `GouveaTech\Session\Csrf\SessionCsrfTokenStore` is compatible with the native PHP session adapter. Applications using another Session store should provide a `CsrfTokenStoreInterface` adapter backed by that request's `SessionManagerInterface`.

### Password recovery

Bind `PasswordResetTokenStoreInterface` and `PasswordRecoveryDeliveryInterface` before resolving `PasswordRecoveryServiceInterface`.

- `request()` returns no account-existence result. Applications must also return the same public response for known and unknown identifiers.
- `PasswordResetTokenStoreInterface::issue()` must atomically replace/revoke all pending tokens for an account across credential versions so at most one remains valid. `findValid()` is a non-consuming lookup for identity-based rate limiting; `consume()` must atomically consume the still-valid digest once. `revokeToken()` removes only one failed delivery's digest, while `revokeFor()` removes tokens for the exact credential version. Use transactions or equivalent atomic storage operations.
- Tokens contain 32 random bytes, are delivered only to the consumer adapter, and the store receives only a SHA-256 digest.
- Delivery adapters must enqueue quickly and must never log, persist, or include the raw token in an exception message. Do not synchronously contact a remote mail server from the public recovery request; that can expose account existence through timing. Send recovery links only through a protected, trusted channel; do not put tokens in application logs.
- Storage or delivery failures for an existing account are reported internally while `request()` preserves the same public `void` result as an unknown account. The default `AuthenticationIncidentReporterInterface` writes only operation and exception class names to PHP's configured error log. A custom reporter must use a restricted diagnostic channel and must not log exception messages, traces, passwords, identifiers, tokens, or whole identity objects. If both the configured reporter and `error_log` fail, the public result remains uniform but internal diagnostic delivery cannot be guaranteed.
- Password replacement advances the provider's credential version. Revalidation then revokes all sessions carrying an older version.

The default recovery lifetime is one hour and may be configured between 60 seconds and seven days. There is no built-in email, database, or token-store implementation.

### Rate limiting

`AuthenticationRateLimiterInterface::acquire()` must atomically enforce a bounded attempt policy. Login first acquires a bucket for the submitted identifier, then another for the resolved identity (`subject`, canonical identifier, and context); successful login resets both. Recovery requests acquire an input bucket before lookup and a resolved-identity bucket after lookup. Reset completion acquires a token-input bucket and, after non-consuming token lookup, an identity bucket. Unknown or invalid identities use a shared unresolved bucket within the purpose and context. These operations close alias-based bypasses but require limiter storage to be atomic across application nodes.

Keys are HMAC-SHA-256 pseudonyms derived from the configured secret and purpose/context/identity, not raw identifiers or recovery tokens. Raw input normalization trims Unicode whitespace and applies NFKC and Unicode case folding when the relevant PHP extensions are available; resolved-identity buckets remain the alias control when those extensions are absent. The key must be at least 32 random bytes, kept outside source control, excluded from logs, and rotated through an application-specific process. Ordinary dumps redact it and it cannot be serialized or cloned. This does not protect against reflection, process-memory inspection, or debuggers with runtime-internal access.

The package intentionally has no permissive no-op limiter. Use shared atomic storage for multiple application nodes; an unavailable limiter fails authentication closed. The consumer remains responsible for deriving client IP only from trusted proxy configuration and for adding any separate IP or tenant quotas.

## Compatibility and limitations

- PHP `>=8.1 <8.6`; CI targets PHP 8.1–8.5 on Ubuntu and Windows.
- Adapter calls use direct, typed helpers; passwords, hashes, identifiers, buckets, token digests, tokens, identities, and recovery inputs are not captured by call closures. Operational failures retain their original causes in `AuthenticationServiceUnavailableException` for restricted diagnostics, except a failure while writing the authenticated identity to Session. Session v0.1.0 includes the value passed to `SessionManager::set()` in its exception trace, so Authentication replaces that exception with a sanitized error containing only its class name and does not retain it as `previous` or a cause. The login remains fail-closed and invalidates the session. Do not expose or log exception chains, messages, traces, or objects containing authentication data.
- PHP 8.2+ redacts parameters marked `#[\SensitiveParameter]` in stack traces; PHP 8.1 ignores the attribute and provides no runtime argument redaction. Apply the attribute to sensitive parameters in concrete user, limiter, token-store, reporter, and delivery adapters too. Configure `zend.exception_ignore_args=On` on PHP 8.1 anywhere exception traces might be captured, and keep diagnostic channels restricted.
- Authorization, roles, permissions, OAuth, social login, MFA, password policy, account schema, persistence adapters, email delivery, and rate-limiter storage are outside this package.
- Tenant isolation depends on the consumer's provider and storage adapters honoring the context on every lookup and write. A context string is an identifier, not proof of tenant access.
- Session invalidation after password change depends on the provider atomically advancing the credential version and on each request revalidating it.
- A failed persistence operation may leave an outcome unknown to the caller. Keep recovery stores transactional, make token consumption atomic, and surface only generic public errors.
- Distributed deployments need shared, atomic rate-limit and recovery-token stores. The Session package's native PHP handler also inherits PHP's process/session-handler concurrency limits.
- CSRF validation must be configured by the consumer as described above.

## Development

```sh
composer install
composer check
composer demo
```

`composer check` runs strict Composer validation, PHP lint, PHPUnit, PHPStan, the locked dependency audit, and the integration demo. GitHub Actions covers PHP 8.1–8.5 on Ubuntu and Windows, plus the GouveaTech Code Audit.

See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), and [LICENSE](LICENSE).

## License

Versions `0.2.0` and `0.2.1` are source-available under the MIT License, Commons Clause 1.0
and GouveaTech Commercial Integration and Attribution Addendum 1.0. It permits
free use, study, modification, redistribution and integration into commercial
software and paid SaaS products with substantial independent functionality,
including where Authentication contributes substantially to product value.
Selling or hosting Authentication itself, or a substantially equivalent
renamed or mechanically modified package, remains restricted. Preserve
original notices and identify authorship accurately. The published `v0.1.0`
and `v0.1.1` releases remain under their original MIT terms. This is not an
OSI-approved Open Source license. See [LICENSE](LICENSE).
