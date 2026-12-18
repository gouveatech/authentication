# GouveaTech Authentication

Session-backed authentication and password recovery for the GouveaTech PHP Framework.

- PHP `>=8.1 <8.6`, Composer and PSR-4.
- Immutable request identity, credential verification and rehashing.
- Session login/logout with identifier regeneration and per-request user revalidation.
- PSR-15 middleware for protected routes.
- Extensible one-use password recovery tokens and an atomic rate-limiter contract.
- Core service provider; application-owned user and persistence adapters.
- MIT license.

This repository contains the `v0.1.0` implementation candidate. It has not been tagged or released.

## Installation

After the stable version is published, install it from Packagist:

```sh
composer require gouveatech/authentication:^0.1.0
```

The package uses the stable `gouveatech/core`, `gouveatech/session`, and `gouveatech/security` `^0.1.0` contracts, plus PSR HTTP message, factory, and middleware interfaces. The published Session package requires `ext-session` even when an application supplies a custom store.

## Quick Start

The application supplies its own user provider and a shared, atomic rate limiter. Neither a user table nor an in-memory production fallback is imposed by this package.

```php
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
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
        : $responses->text('Invalid credentials.', 401);
};
```

On successful login the service regenerates the session ID before storing a small scalar identity record. `currentIdentity()` and `currentUser()` reload the user and compare subject, identifier, context, enabled state, and credential version. `logout()` invalidates the whole session. The protected-route middleware checks for the configured Session cookie before opening a lazy session and adds only the immutable identity to the PSR-7 request.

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
);
$router->get('/account', static function (ServerRequestInterface $request) use ($responses) {
    $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
    return $responses->text(
        $identity instanceof AuthenticatedIdentity ? 'Account access granted.' : 'Unauthenticated.',
        $identity instanceof AuthenticatedIdentity ? 200 : 401,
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

The package does not define a user schema, database adapter, canonical login field, or account-state policy beyond the `authenticationEnabled()` contract. A consumer must use parameterized queries and apply tenant ownership in every read and write.

### Passwords and session identity

The default verifier adapts `GouveaTech\Security\Password\PasswordHasher` and `TokenGenerator`. It uses the runtime's `PASSWORD_DEFAULT`, verifies a dummy hash for unknown accounts, and checks for rehash only after a correct password. Empty passwords and values above 4096 bytes are rejected by the default hasher adapter. Password length, breached-password checks, and other account policy remain the application's responsibility.

The session contains only `subject`, `identifier`, `context`, and `version`; password hashes and full user records are never stored there. Identity state is passed per request; the library has no shared static current-user state. Do not serialize authentication configuration or include identity objects, credentials, token values, or exception traces in public responses or unredacted logs.

### Middleware and CSRF

Register Session middleware outside the routes that use authentication. Apply `AuthenticationMiddleware` only to protected routes. It returns a generic `401` for missing/stale identities and a generic `503` for unavailable authentication services; both responses use `Cache-Control: no-store`.

Authentication does not enforce CSRF policy itself. Consumers must protect login, logout, recovery requests, and password-reset completion with `GouveaTech\Security\Csrf\CsrfProtector`; keep `GET` routes read-only. `GouveaTech\Session\Csrf\SessionCsrfTokenStore` is compatible with the native PHP session adapter. Applications using another Session store should provide a `CsrfTokenStoreInterface` adapter backed by that request's `SessionManagerInterface`.

### Password recovery

Bind `PasswordResetTokenStoreInterface` and `PasswordRecoveryDeliveryInterface` before resolving `PasswordRecoveryServiceInterface`.

- `request()` returns no account-existence result. Applications must also return the same public response for known and unknown identifiers.
- Tokens contain 32 random bytes, are delivered only to the consumer adapter, and the store receives only a SHA-256 digest.
- The token store must atomically consume a digest only once and only while `expiresAt > now`; it must enforce the requested context and support revocation by identity.
- Delivery adapters must enqueue quickly and must never log, persist, or include the raw token in an exception message. Do not synchronously contact a remote mail server from the public recovery request; that can expose account existence through timing. Send recovery links only through a protected, trusted channel; do not put tokens in application logs.
- Password replacement advances the provider's credential version. Revalidation then revokes all sessions carrying an older version.

The default recovery lifetime is one hour and may be configured between 60 seconds and seven days. There is no built-in email, database, or token-store implementation.

### Rate limiting

`AuthenticationRateLimiterInterface::acquire()` must atomically enforce a bounded attempt policy; `reset()` clears the bucket after successful login. Keys are HMAC-SHA-256 pseudonyms derived from the configured secret and purpose/context/input, not raw identifiers or recovery tokens. The secret must be at least 32 random bytes, kept outside source control, excluded from logs, and rotated through an application-specific process.

The package intentionally has no permissive no-op limiter. Use shared atomic storage for multiple application nodes; an unavailable limiter fails authentication closed. The consumer remains responsible for deriving client IP only from trusted proxy configuration and for adding any separate IP or tenant quotas.

## Compatibility and limitations

- PHP `>=8.1 <8.6`; CI targets PHP 8.1–8.5 on Ubuntu and Windows.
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
