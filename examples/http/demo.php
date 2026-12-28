<?php

declare(strict_types=1);

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\AuthenticatableInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Provider\AuthenticationServiceProvider;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Container\Container;
use GouveaTech\Core\Container\DisposableInterface;
use GouveaTech\Http\Factory\ResponseFactory;
use GouveaTech\Http\Provider\HttpServiceProvider;
use GouveaTech\Http\Routing\Router;
use GouveaTech\Security\Csrf\CsrfProtector;
use GouveaTech\Security\Csrf\CsrfTokenStoreInterface;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use GouveaTech\Session\Contract\SessionStoreInterface;
use GouveaTech\Session\Http\SessionMiddleware;
use GouveaTech\Session\Provider\SessionServiceProvider;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;

$autoload = dirname(__DIR__, 2) . '/vendor/autoload.php';
if (!is_file($autoload)) {
    $autoload = dirname(__DIR__, 4) . '/autoload.php';
}
if (!is_file($autoload)) {
    throw new RuntimeException('The Composer autoloader for this demo was not found.');
}
require $autoload;

/** Demo-only in-memory user provider. Production applications should use their own tenant-aware repository. */
final class DemoUser implements AuthenticatableInterface
{
    public function __construct(private readonly string $hash)
    {
    }

    public function authenticationSubject(): string
    {
        return 'user';
    }

    public function authenticationIdentifier(): string
    {
        return 'demo-user-1';
    }

    public function authenticationContext(): string
    {
        return 'default';
    }

    public function authenticationPasswordHash(): string
    {
        return $this->hash;
    }

    public function authenticationVersion(): string
    {
        return '1';
    }

    public function authenticationEnabled(): bool
    {
        return true;
    }
}

/** Demo-only limiter. Use a shared atomic store and expiry policy in production. */
final class DemoRateLimiter implements AuthenticationRateLimiterInterface
{
    /** @var array<string, int> */
    private array $attempts = [];

    public function acquire(#[\SensitiveParameter] string $bucket): bool
    {
        $current = $this->attempts[$bucket] ?? 0;
        if ($current >= 5) {
            return false;
        }
        $this->attempts[$bucket] = $current + 1;
        return true;
    }

    public function reset(#[\SensitiveParameter] string $bucket): void
    {
        unset($this->attempts[$bucket]);
    }
}

/** Demo-only single-process storage. Replace it with a persistent atomic store in production. */
final class DemoSessionStorage
{
    /** @var array<string, array<string, mixed>> */
    public array $records = [];
}

/** Minimal custom session store that exercises the published Session contract without global PHP session state. */
final class DemoSessionStore implements SessionStoreInterface
{
    /** @var array<string, mixed> */
    private array $working = [];

    private ?string $sessionId = null;

    private bool $active = false;

    public function __construct(private readonly DemoSessionStorage $storage)
    {
    }

    public function start(SessionConfiguration $configuration, ?string $requestedSessionId = null): void
    {
        if ($this->active) {
            throw new RuntimeException('The demo session store is already active.');
        }
        if ($requestedSessionId !== null && isset($this->storage->records[$requestedSessionId])) {
            $this->sessionId = $requestedSessionId;
            $this->working = $this->storage->records[$requestedSessionId];
        } else {
            $this->sessionId = bin2hex(random_bytes(16));
            $this->working = [];
        }
        $this->active = true;
    }

    public function isActive(): bool
    {
        return $this->active;
    }

    public function id(): string
    {
        $this->assertActive();
        return $this->sessionId ?? throw new RuntimeException('The demo session ID is missing.');
    }

    public function has(string $key): bool
    {
        $this->assertActive();
        return array_key_exists($key, $this->working);
    }

    public function get(string $key): mixed
    {
        $this->assertActive();
        return $this->working[$key] ?? null;
    }

    public function set(string $key, mixed $value): void
    {
        $this->assertActive();
        $this->working[$key] = $value;
    }

    public function remove(string $key): void
    {
        $this->assertActive();
        unset($this->working[$key]);
    }

    public function clear(): void
    {
        $this->assertActive();
        $this->working = [];
    }

    public function regenerate(): void
    {
        $this->assertActive();
        $oldId = $this->sessionId;
        $this->sessionId = bin2hex(random_bytes(16));
        if ($oldId !== null) {
            unset($this->storage->records[$oldId]);
        }
    }

    public function destroy(): void
    {
        $this->assertActive();
        if ($this->sessionId !== null) {
            unset($this->storage->records[$this->sessionId]);
        }
        $this->working = [];
        $this->sessionId = null;
        $this->active = false;
    }

    public function abort(): void
    {
        $this->working = [];
        $this->sessionId = null;
        $this->active = false;
    }

    public function close(): void
    {
        if ($this->active && $this->sessionId !== null) {
            $this->storage->records[$this->sessionId] = $this->working;
        }
        $this->working = [];
        $this->sessionId = null;
        $this->active = false;
    }

    public function dispose(): void
    {
        $this->close();
    }

    private function assertActive(): void
    {
        if (!$this->active) {
            throw new RuntimeException('The demo session store is not active.');
        }
    }

}

/** Demo adapter for Security CSRF tokens stored through the configured PSR session store. */
final class DemoSessionCsrfTokenStore implements CsrfTokenStoreInterface
{
    private const KEY = 'demo.csrf.tokens';

    public function __construct(private readonly SessionManagerInterface $session)
    {
    }

    public function all(): array
    {
        $this->startSession();
        $stored = $this->session->get(self::KEY, []);
        if (!is_array($stored)) {
            return [];
        }
        $tokens = [];
        foreach ($stored as $token => $expiresAt) {
            if (is_string($token) && is_int($expiresAt)) {
                $tokens[$token] = $expiresAt;
            }
        }
        return $tokens;
    }

    public function add(string $token, int $expiresAt, int $now, int $maximum): void
    {
        $tokens = array_filter($this->all(), static fn (int $expiry): bool => $expiry > $now);
        asort($tokens, SORT_NUMERIC);
        while (count($tokens) >= $maximum) {
            $oldest = array_key_first($tokens);
            if ($oldest === null) {
                break;
            }
            unset($tokens[$oldest]);
        }
        $tokens[$token] = $expiresAt;
        $this->session->set(self::KEY, $tokens);
    }

    public function clear(): void
    {
        $this->startSession();
        $this->session->remove(self::KEY);
    }

    private function startSession(): void
    {
        if (!$this->session->isStarted()) {
            $this->session->start();
        }
    }
}

/** Demo-only in-memory adapter; replace it with a transactional, tenant-aware provider. */
final class DemoUserProvider implements UserProviderInterface
{
    public function __construct(private readonly DemoUser $user)
    {
    }

    public function retrieveByCredentials(#[\SensitiveParameter] string $identifier, string $context): ?AuthenticatableInterface
    {
        return $identifier === 'demo@example.test' && $context === 'default' ? $this->user : null;
    }

    public function retrieveByIdentity(AuthenticatedIdentity $identity): ?AuthenticatableInterface
    {
        return $identity->matches($this->user) ? $this->user : null;
    }

    public function updatePasswordHash(
        AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool
    {
        // This demo user is immutable; production providers persist the new hash.
        return false;
    }

    public function replacePassword(
        AuthenticatableInterface $user,
        #[\SensitiveParameter] string $passwordHash,
        #[\SensitiveParameter] string $expectedVersion,
    ): bool
    {
        // This demo user is immutable; production providers atomically update the hash and version.
        return false;
    }
}

/** A single-context demo resolves from application configuration, never from request headers. */
final class DemoAuthenticationContextResolver implements AuthenticationContextResolverInterface
{
    public function resolveContext(ServerRequestInterface $request): string
    {
        return 'default';
    }
}

$sessionConfiguration = new SessionConfiguration(secure: false);
$sharedSessionStorage = new DemoSessionStorage();
$passwordHasher = new PasswordHasher();
$demoUser = new DemoUser($passwordHasher->hash('demo-password-please-change'));
$application = new Application();
$container = $application->container();
$container->instance(UserProviderInterface::class, new DemoUserProvider($demoUser));
$container->instance(AuthenticationRateLimiterInterface::class, new DemoRateLimiter());

$httpProvider = new HttpServiceProvider(
    configureRoutes: static function (Router $router, Container $container) use ($sessionConfiguration): void {
        $responses = $container->get(ResponseFactory::class);
        $responseFactory = $container->get(ResponseFactoryInterface::class);
        $streamFactory = $container->get(StreamFactoryInterface::class);
        if (!$responses instanceof ResponseFactory
            || !$responseFactory instanceof ResponseFactoryInterface
            || !$streamFactory instanceof StreamFactoryInterface
        ) {
            throw new RuntimeException('The configured PSR-17 factories are unavailable.');
        }
        $authentication = new AuthenticationMiddleware(
            $container,
            $responseFactory,
            $streamFactory,
            $sessionConfiguration,
            new DemoAuthenticationContextResolver(),
        );

        $router->get('/csrf', static function (ServerRequestInterface $request) use ($responses) {
            $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
            if (!$session instanceof SessionManagerInterface) {
                return $responses->text('Session unavailable.', 503);
            }
            $csrf = new CsrfProtector(new DemoSessionCsrfTokenStore($session));
            return $responses->text($csrf->issueToken());
        });

        $router->post('/login', static function (ServerRequestInterface $request) use ($container, $responses) {
            $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
            if (!$session instanceof SessionManagerInterface) {
                return $responses->text('Session unavailable.', 503);
            }
            $csrf = new CsrfProtector(new DemoSessionCsrfTokenStore($session));
            if (!$csrf->verify($request->getHeaderLine('X-CSRF-Token'))) {
                return $responses->text('Invalid CSRF token.', 403);
            }
            $service = $container->get(AuthenticationServiceInterface::class);
            if (!$service instanceof AuthenticationServiceInterface) {
                return $responses->text('Authentication unavailable.', 503);
            }
            $identity = $service->authenticate('demo@example.test', 'demo-password-please-change', $session);
            return $responses->text($identity === null ? 'Login rejected.' : 'Login accepted.');
        });

        $router->get('/private', static function (ServerRequestInterface $request) use ($responses) {
            $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
            return $responses->text($identity instanceof AuthenticatedIdentity
                ? 'Authenticated subject: ' . $identity->subject
                : 'Identity unavailable.', $identity instanceof AuthenticatedIdentity ? 200 : 500);
        })->middleware($authentication);

        $router->post('/logout', static function (ServerRequestInterface $request) use ($container, $responses) {
            $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
            if (!$session instanceof SessionManagerInterface) {
                return $responses->text('Session unavailable.', 503);
            }
            $csrf = new CsrfProtector(new DemoSessionCsrfTokenStore($session));
            if (!$csrf->verify($request->getHeaderLine('X-CSRF-Token'))) {
                return $responses->text('Invalid CSRF token.', 403);
            }
            $service = $container->get(AuthenticationServiceInterface::class);
            if (!$service instanceof AuthenticationServiceInterface) {
                return $responses->text('Authentication unavailable.', 503);
            }
            $service->logout($session);
            return $responses->text('Logged out.');
        })->middleware($authentication);
    },
    middleware: [new SessionMiddleware($container)],
);

$application->registerProvider(new SessionServiceProvider(
    $sessionConfiguration,
    static fn (): DemoSessionStore => new DemoSessionStore($sharedSessionStorage),
));
$application->registerProvider(new AuthenticationServiceProvider(
    new AuthenticationConfiguration(str_repeat('demo-only-key-', 3)),
));
$application->registerProvider($httpProvider);
$application->boot();

try {
    $factory = new \Nyholm\Psr7\Factory\Psr17Factory();
    $kernel = $httpProvider->kernel();
    $csrfResponse = $kernel->handle($factory->createServerRequest('GET', 'http://localhost/csrf'));
    $csrfToken = (string) $csrfResponse->getBody();
    $setCookie = $csrfResponse->getHeaderLine('Set-Cookie');
    if ($csrfResponse->getStatusCode() !== 200
        || preg_match('/(?:^|;\s*)GOUVEATECHSESSID=([^;]*)/', $setCookie, $match) !== 1
    ) {
        throw new RuntimeException(sprintf(
            'The CSRF route did not issue a session cookie and token (status %d, cookie header %s).',
            $csrfResponse->getStatusCode(),
            $setCookie === '' ? 'missing' : 'present',
        ));
    }
    $sessionId = rawurldecode($match[1]);

    $rejectedLogin = $kernel->handle(
        $factory->createServerRequest('POST', 'http://localhost/login')
            ->withCookieParams(['GOUVEATECHSESSID' => $sessionId]),
    );
    if ($rejectedLogin->getStatusCode() !== 403) {
        throw new RuntimeException('The login route did not reject a missing CSRF token.');
    }

    $login = $kernel->handle(
        $factory->createServerRequest('POST', 'http://localhost/login')
            ->withCookieParams(['GOUVEATECHSESSID' => $sessionId])
            ->withHeader('X-CSRF-Token', $csrfToken),
    );
    $setCookie = $login->getHeaderLine('Set-Cookie');
    if ($login->getStatusCode() !== 200
        || preg_match('/(?:^|;\s*)GOUVEATECHSESSID=([^;]*)/', $setCookie, $match) !== 1
    ) {
        throw new RuntimeException('The login route did not accept credentials and rotate the session cookie.');
    }
    $sessionId = rawurldecode($match[1]);

    $private = $kernel->handle(
        $factory->createServerRequest('GET', 'http://localhost/private')
            ->withCookieParams(['GOUVEATECHSESSID' => $sessionId]),
    );
    if ($private->getStatusCode() !== 200 || (string) $private->getBody() !== 'Authenticated subject: user') {
        throw new RuntimeException('The protected route did not resolve the public session identity.');
    }

    $logout = $kernel->handle(
        $factory->createServerRequest('POST', 'http://localhost/logout')
            ->withCookieParams(['GOUVEATECHSESSID' => $sessionId])
            ->withHeader('X-CSRF-Token', $csrfToken),
    );
    if ($logout->getStatusCode() !== 200 || !str_contains($logout->getHeaderLine('Set-Cookie'), 'Max-Age=0')) {
        throw new RuntimeException('The logout route did not invalidate the session cookie.');
    }

    fwrite(STDOUT, "Core + HTTP + Session + Security authentication demo passed.\n");
} finally {
    $application->shutdown();
}
