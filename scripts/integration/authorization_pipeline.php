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
use GouveaTech\Authorization\Contract\PermissionAssignmentProviderInterface;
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

/** @return array{ResponseInterface, RecordingHandler, TestSession} */
function runPipeline(bool $includeCookie, TestSession $session, AuthenticationManager $authentication, AuthorizationVote $vote): array
{
    $factory = new Psr17Factory();
    $sessionConfiguration = new SessionConfiguration(secure: false);
    $application = new Application();
    $container = $application->container();
    $container->instance(SessionConfiguration::class, $sessionConfiguration);
    $container->instance(SessionManagerInterface::class, $session);
    $container->instance(AuthenticationServiceInterface::class, $authentication);
    $application->boot();

    $permissionAssignments = new class($vote) implements PermissionAssignmentProviderInterface {
        public function __construct(private readonly AuthorizationVote $vote)
        {
        }

        public function directVotesFor(
            \GouveaTech\Authorization\Identity\AuthorizationPrincipal $principal,
            PermissionName $permission,
            \GouveaTech\Authorization\Context\AuthorizationContext $context,
        ): iterable {
            return [$this->vote];
        }

        public function roleVotesFor(
            \GouveaTech\Authorization\Role\RoleName $role,
            \GouveaTech\Authorization\Identity\AuthorizationPrincipal $principal,
            PermissionName $permission,
            \GouveaTech\Authorization\Context\AuthorizationContext $context,
        ): iterable {
            return [];
        }
    };
    $roleAssignments = new class implements RoleAssignmentProviderInterface {
        public function rolesFor(
            \GouveaTech\Authorization\Identity\AuthorizationPrincipal $principal,
            \GouveaTech\Authorization\Context\AuthorizationContext $context,
        ): iterable {
            return [];
        }
    };
    $authorization = new AuthorizationMiddleware(
        new AuthorizationManager($roleAssignments, $permissionAssignments, AuthorizationTenantMode::SINGLE_TENANT),
        new AuthenticationAuthorizationRequestResolver(),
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

final class RecordingHandler implements RequestHandlerInterface
{
    public bool $called = false;
    public bool $receivedIdentity = false;

    public function __construct(private readonly Psr17Factory $factory)
    {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->called = true;
        $this->receivedIdentity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE) instanceof AuthenticatedIdentity;

        return $this->factory->createResponse($this->receivedIdentity ? 200 : 500);
    }
}

$authentication = authenticationService();
$anonymousSession = new TestSession();
[$anonymousResponse, $anonymousHandler] = runPipeline(false, $anonymousSession, $authentication, AuthorizationVote::GRANT);
ensure($anonymousResponse->getStatusCode() === 303, 'Missing session must redirect to the local login page.');
ensure($anonymousResponse->getHeaderLine('Location') === '/login', 'Missing session must use the configured local login path.');
ensure($anonymousResponse->getHeader('WWW-Authenticate') === [], 'Session mode must not invent an HTTP challenge.');
ensure(!$anonymousHandler->called, 'Missing session must not reach the protected handler.');
ensure(!$anonymousSession->started, 'A missing cookie must not open a lazy session.');

$invalidSession = new TestSession();
[$invalidResponse, $invalidHandler] = runPipeline(true, $invalidSession, $authentication, AuthorizationVote::GRANT);
ensure($invalidResponse->getStatusCode() === 303, 'An invalid session must redirect to the local login page.');
ensure(!$invalidHandler->called, 'An invalid session must not reach the protected handler.');

$validSession = new TestSession();
$identity = $authentication->authenticate('user@example.test', 'test-password-only', $validSession);
ensure($identity instanceof AuthenticatedIdentity, 'The integration identity could not be authenticated.');
[$grantedResponse, $grantedHandler] = runPipeline(true, $validSession, $authentication, AuthorizationVote::GRANT);
ensure($grantedResponse->getStatusCode() === 200, 'A valid session with an explicit authorization grant must reach the handler.');
ensure($grantedHandler->called && $grantedHandler->receivedIdentity, 'The protected handler must receive the trusted identity.');

$deniedSession = new TestSession();
$identity = $authentication->authenticate('user@example.test', 'test-password-only', $deniedSession);
ensure($identity instanceof AuthenticatedIdentity, 'The denied-path integration identity could not be authenticated.');
[$deniedResponse, $deniedHandler] = runPipeline(true, $deniedSession, $authentication, AuthorizationVote::DENY);
ensure($deniedResponse->getStatusCode() === 403, 'An explicit authorization denial must return 403.');
ensure(!$deniedHandler->called, 'An authorization denial must not reach the protected handler.');

echo "Session -> Authentication -> Authorization integration passed (anonymous 303, invalid session 303, grant 200, deny 403).\n";
