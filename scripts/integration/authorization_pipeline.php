<?php

declare(strict_types=1);

use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Tests\Support\FixedAuthenticationContextResolver;
use GouveaTech\Authentication\Tests\Support\TestIncidentReporter;
use GouveaTech\Authentication\Tests\Support\TestRateLimiter;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Authentication\Tests\Support\TestUser;
use GouveaTech\Authentication\Tests\Support\TestUserProvider;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Lifecycle\WorkUnitType;
use GouveaTech\Authorization\Authorization\AuthorizationManager;
use GouveaTech\Authorization\Authorization\AuthorizationTenantMode;
use GouveaTech\Authorization\Context\AuthorizationContext;
use GouveaTech\Authorization\Context\TenantReference;
use GouveaTech\Authorization\Contract\AuthorizationContextResolverInterface;
use GouveaTech\Authorization\Contract\BatchPermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
use GouveaTech\Authorization\Contract\TenantMembershipProviderInterface;
use GouveaTech\Authorization\Identity\AuthorizationPrincipal;
use GouveaTech\Authorization\Role\RoleName;
use GouveaTech\Authorization\Contract\RoleAssignmentProviderInterface;
use GouveaTech\Authorization\Decision\AuthorizationVote;
use GouveaTech\Authorization\Http\AuthenticationAuthorizationRequestResolver;
use GouveaTech\Authorization\Http\AuthorizationMiddleware;
use GouveaTech\Authorization\Http\SessionLoginRedirectResponder;
use GouveaTech\Authorization\Permission\PermissionName;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use GouveaTech\Session\Http\SessionMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

$root = dirname(__DIR__, 2);
$authorizationRoot = getenv('GOUVEATECH_AUTHORIZATION_ROOT');
if (!is_string($authorizationRoot) || !is_file($authorizationRoot . '/vendor/autoload.php')) {
    throw new RuntimeException('The Authorization integration checkout is unavailable.');
}

/** @var \Composer\Autoload\ClassLoader $authenticationLoader */
$authenticationLoader = require $root . '/vendor/autoload.php';
require $authorizationRoot . '/vendor/autoload.php';
$authenticationLoader->unregister();
$authenticationLoader->register(true);
require_once $root . '/tests/Support/TestDoubles.php';

$middlewarePath = (new ReflectionClass(AuthenticationMiddleware::class))->getFileName();
if (!is_string($middlewarePath) || realpath($middlewarePath) !== realpath($root . '/src/Http/AuthenticationMiddleware.php')) {
    throw new RuntimeException('The integration did not load the Authentication checkout under test.');
}

function ensure(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function authenticationService(): AuthenticationManager
{
    $hasher = new PasswordHasher();
    $users = new TestUserProvider();
    $users->add(new TestUser('account-integration', $hasher->hash('test-password-only'), 'default'), 'user@example.test');

    return new AuthenticationManager(
        $users,
        new SecurityPasswordCredentialVerifier($hasher, new TokenGenerator()),
        new TestRateLimiter(),
        new AuthenticationConfiguration(str_repeat('integration-only-secret-', 2)),
        new TestIncidentReporter(),
    );
}

/**
 * @param callable(ServerRequestInterface): ServerRequestInterface|null $mutate
 * @return array{ResponseInterface, RecordingHandler, TestSession}
 */
function runPipeline(
    bool $includeCookie,
    TestSession $session,
    AuthenticationManager $authentication,
    AuthorizationManager $manager,
    ?AuthorizationContextResolverInterface $contextResolver = null,
    ?callable $mutate = null,
): array {
    $factory = new Psr17Factory();
    $sessionConfiguration = new SessionConfiguration(secure: false);
    $application = new Application();
    $container = $application->container();
    $container->instance(SessionConfiguration::class, $sessionConfiguration);
    $container->instance(SessionManagerInterface::class, $session);
    $container->instance(AuthenticationServiceInterface::class, $authentication);
    $application->boot();

    $authorization = new AuthorizationMiddleware(
        $manager,
        new AuthenticationAuthorizationRequestResolver($contextResolver),
        new PermissionName('documents.read'),
        $factory,
        $factory,
        new SessionLoginRedirectResponder($factory, '/login'),
    );
    $handler = new RecordingHandler($factory);
    $authenticationMiddleware = new AuthenticationMiddleware(
        $container,
        $factory,
        $factory,
        $sessionConfiguration,
        new FixedAuthenticationContextResolver('default'),
    );
    $authorizationHandler = new class($authorization, $handler) implements RequestHandlerInterface {
        public function __construct(
            private readonly AuthorizationMiddleware $middleware,
            private readonly RecordingHandler $next,
        ) {
        }

        public function handle(ServerRequestInterface $request): ResponseInterface
        {
            return $this->middleware->process($request, $this->next);
        }
    };
    $protectedHandler = new class($authenticationMiddleware, $authorizationHandler) implements RequestHandlerInterface {
        public function __construct(
            private readonly AuthenticationMiddleware $middleware,
            private readonly RequestHandlerInterface $next,
        ) {
        }

        public function handle(ServerRequestInterface $request): ResponseInterface
        {
            return $this->middleware->process($request, $this->next);
        }
    };

    $request = $factory->createServerRequest('GET', '/documents');
    if ($includeCookie) {
        $request = $request->withCookieParams([$sessionConfiguration->name => 'integration-session-id']);
    }
    if ($mutate !== null) {
        $request = $mutate($request);
    }

    try {
        $response = $application->run(
            WorkUnitType::HTTP_REQUEST,
            static fn () => (new SessionMiddleware($container))->process($request, $protectedHandler),
            'authentication-authorization-integration',
        );
    } finally {
        $application->shutdown();
    }

    return [$response, $handler, $session];
}

/** Direct permission provider returning fixed votes; optionally a batch provider with a configurable answer. */
class FixedPermissions implements PermissionAssignmentProviderInterface
{
    /** @param list<AuthorizationVote> $votes */
    public function __construct(protected readonly array $votes, protected readonly bool $fail = false)
    {
    }

    public function directVotesFor(AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        if ($this->fail) {
            throw new RuntimeException('permission backend unavailable');
        }

        return $this->votes;
    }

    public function roleVotesFor(RoleName $role, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): iterable
    {
        return [];
    }
}

final class BatchPermissions extends FixedPermissions implements BatchPermissionAssignmentProviderInterface
{
    /** @param array<string, list<AuthorizationVote>> $answer */
    public function __construct(private readonly array $answer)
    {
        parent::__construct([]);
    }

    public function roleVotesForRoles(array $roles, AuthorizationPrincipal $principal, PermissionName $permission, AuthorizationContext $context): array
    {
        return $this->answer;
    }
}

final class TwoRoles implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return [new RoleName('editor'), new RoleName('viewer')];
    }
}

final class NoRoles implements RoleAssignmentProviderInterface
{
    public function rolesFor(AuthorizationPrincipal $principal, AuthorizationContext $context): iterable
    {
        return [];
    }
}

function singleTenant(PermissionAssignmentProviderInterface $permissions, ?RoleAssignmentProviderInterface $roles = null): AuthorizationManager
{
    return new AuthorizationManager($roles ?? new NoRoles(), $permissions, AuthorizationTenantMode::SINGLE_TENANT);
}

final class RecordingHandler implements RequestHandlerInterface
{
    public bool $called = false;
    public bool $receivedIdentity = false;
    public ?string $identifier = null;

    public function __construct(private readonly Psr17Factory $factory)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->called = true;
        $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
        $this->receivedIdentity = $identity instanceof AuthenticatedIdentity;
        $this->identifier = $identity instanceof AuthenticatedIdentity ? $identity->identifier : null;

        return $this->factory->createResponse($this->receivedIdentity ? 200 : 500);
    }
}

$authentication = authenticationService();
$grant = static fn (): AuthorizationManager => singleTenant(new FixedPermissions([AuthorizationVote::GRANT]));

function login(AuthenticationManager $authentication): TestSession
{
    $session = new TestSession();
    $identity = $authentication->authenticate('user@example.test', 'test-password-only', $session);
    ensure($identity instanceof AuthenticatedIdentity, 'The integration identity could not be authenticated.');

    return $session;
}

// 1. Missing session cookie and invalid session: redirect, handler untouched, no lazy session for a missing cookie.
$anonymousSession = new TestSession();
[$response, $handler] = runPipeline(false, $anonymousSession, $authentication, $grant());
ensure($response->getStatusCode() === 303 && $response->getHeaderLine('Location') === '/login', 'Missing session must redirect to the local login page.');
ensure($response->getHeader('WWW-Authenticate') === [] && $response->getHeaderLine('Cache-Control') === 'no-store', 'Session mode must not invent a challenge and must not be cacheable.');
ensure(!$handler->called && !$anonymousSession->started, 'Missing session must not reach the handler or open a session.');

[$response, $handler] = runPipeline(true, new TestSession(), $authentication, $grant());
ensure($response->getStatusCode() === 303 && !$handler->called, 'An invalid session must redirect and stay out of the handler.');

// 2. Forged identity: an attribute planted before Authentication never stands in for a session identity,
//    and never survives a successful login (the trusted identity replaces it).
$forged = new AuthenticatedIdentity('user', 'mallory', 'default', 'v1');
$plant = static fn (ServerRequestInterface $request): ServerRequestInterface => $request->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, $forged);
[$response, $handler] = runPipeline(false, new TestSession(), $authentication, $grant(), null, $plant);
ensure($response->getStatusCode() === 303 && !$handler->called, 'A forged identity without a session must be redirected.');
[$response, $handler] = runPipeline(true, new TestSession(), $authentication, $grant(), null, $plant);
ensure($response->getStatusCode() === 303 && !$handler->called, 'A forged identity with an invalid session must be redirected.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $grant(), null, $plant);
ensure($response->getStatusCode() === 200 && $handler->identifier !== null && $handler->identifier !== 'mallory', 'The handler must receive the session identity, never the forged one.');

// 3. Authenticated session: grant, explicit deny, default deny, and unavailable authorization.
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $grant());
ensure($response->getStatusCode() === 200 && $handler->called && $handler->receivedIdentity, 'A grant must reach the handler with the trusted identity.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, singleTenant(new FixedPermissions([AuthorizationVote::DENY])));
ensure($response->getStatusCode() === 403 && !$handler->called, 'An explicit denial must return 403 without the handler.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, singleTenant(new FixedPermissions([])));
ensure($response->getStatusCode() === 403 && !$handler->called, 'No vote must default to 403.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, singleTenant(new FixedPermissions([], true)));
ensure($response->getStatusCode() === 503 && !$handler->called, 'An unavailable permission backend must return 503 without the handler.');
ensure($response->getHeaderLine('Cache-Control') === 'no-store' && !str_contains((string) $response->getBody(), 'backend'), 'The 503 must be generic and uncacheable.');

// 4. Strict multitenancy: the tenant comes from trusted application code, membership is proved per request.
$tenantContext = new class implements AuthorizationContextResolverInterface {
    public function resolve(ServerRequestInterface $request, AuthorizationPrincipal $principal): AuthorizationContext
    {
        $tenant = $request->getHeaderLine('X-Tenant') === 'b' ? 'b' : 'a';

        return new AuthorizationContext(new TenantReference('text', $tenant));
    }
};
$membership = new class implements TenantMembershipProviderInterface {
    public function belongsTo(AuthorizationPrincipal $principal, TenantReference $tenant): bool
    {
        return $tenant->value === 'a';
    }
};
$strict = static fn (): AuthorizationManager => new AuthorizationManager(
    new NoRoles(),
    new FixedPermissions([AuthorizationVote::GRANT]),
    AuthorizationTenantMode::STRICT_MULTITENANT,
    $membership,
);
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $strict(), $tenantContext);
ensure($response->getStatusCode() === 200 && $handler->called, 'A member of the context tenant must be granted.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $strict(), $tenantContext, static fn (ServerRequestInterface $request): ServerRequestInterface => $request->withHeader('X-Tenant', 'b'));
ensure($response->getStatusCode() === 403 && !$handler->called, 'A non-member of the chosen tenant must be denied.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $strict());
ensure($response->getStatusCode() === 403 && !$handler->called, 'Strict mode without a trusted tenant must be denied.');

// 5. Batch provider coverage: complete answers decide, incomplete answers are unavailable, deny still wins.
$batch = static fn (array $answer): AuthorizationManager => singleTenant(new BatchPermissions($answer), new TwoRoles());
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $batch(['editor' => [AuthorizationVote::GRANT], 'viewer' => []]));
ensure($response->getStatusCode() === 200 && $handler->called, 'A complete batch answer with a grant must reach the handler.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $batch(['editor' => [AuthorizationVote::GRANT]]));
ensure($response->getStatusCode() === 503 && !$handler->called, 'A batch answer that omits a requested role must be unavailable.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $batch(['editor' => [AuthorizationVote::GRANT], 'viewer' => [], 'admin' => []]));
ensure($response->getStatusCode() === 503 && !$handler->called, 'A batch answer with an unrequested role must be unavailable.');
[$response, $handler] = runPipeline(true, login($authentication), $authentication, $batch(['editor' => [AuthorizationVote::GRANT], 'viewer' => [AuthorizationVote::DENY]]));
ensure($response->getStatusCode() === 403 && !$handler->called, 'A deny on any covered role must win.');

echo "Session -> Authentication -> Authorization integration passed (missing/invalid session 303, forged identity, grant 200, deny/default 403, unavailable 503, strict tenancy, batch coverage).\n";
