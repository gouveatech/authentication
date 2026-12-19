<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Http;

use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\AuthenticationFailureResponderInterface;
use GouveaTech\Authentication\Tests\Support\FixedAuthenticationContextResolver;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
use GouveaTech\Authentication\Http\WwwAuthenticateResponder;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Authentication\Tests\Support\TestFixture;
use GouveaTech\Authentication\Tests\Support\TestSession;
use GouveaTech\Core\Container\Container;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class AuthenticationMiddlewareTest extends TestFixture
{
    public function testMissingCookieIsRejectedWithoutResolvingOrStartingAuthentication(): void
    {
        $factory = new Psr17Factory();
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $session = new TestSession();
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $called = false;

            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->called = true;
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/login', $response->getHeaderLine('Location'));
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertFalse($handler->called);
        self::assertFalse($session->started);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testHttpChallengeResponderReturnsConfiguredChallengeAndSanitizedResponse(): void
    {
        $factory = new Psr17Factory();
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            new WwwAuthenticateResponder($factory, $factory, 'Basic', ['realm' => 'private "area"']),
        );
        $session = new TestSession();
        $request = $factory->createServerRequest('GET', '/api/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class implements RequestHandlerInterface {
            public bool $called = false;

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->called = true;
                return (new Psr17Factory())->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Basic realm="private \\"area\\""', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('Unauthenticated.', (string) $response->getBody());
        self::assertFalse($handler->called);
        self::assertFalse($session->started);
    }

    public function testChallengeLess401FromCustomResponderFailsClosedAs503(): void
    {
        $factory = new Psr17Factory();
        $responder = new class($factory) implements AuthenticationFailureResponderInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function respond(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(401)
                    ->withBody($this->factory->createStream('private token detail'));
            }
        };
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            $responder,
        );
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());
        $handler = new class implements RequestHandlerInterface {
            public bool $called = false;

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->called = true;
                return (new Psr17Factory())->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('Authentication is temporarily unavailable.', (string) $response->getBody());
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertFalse($handler->called);
    }

    public function testValidChallengeResponderCannotLeakItsBodyOrUnrelatedHeaders(): void
    {
        $factory = new Psr17Factory();
        $responder = new class($factory) implements AuthenticationFailureResponderInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function respond(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(401)
                    ->withHeader('WWW-Authenticate', 'Basic realm="private-api"')
                    ->withHeader('Set-Cookie', 'session=secret-token')
                    ->withHeader('X-Internal-ID', 'private-id')
                    ->withBody($this->factory->createStream('password and token details'));
            }
        };
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            $responder,
        );
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());
        $handler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new Psr17Factory())->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Basic realm="private-api"', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame([], $response->getHeader('Set-Cookie'));
        self::assertSame([], $response->getHeader('X-Internal-ID'));
        self::assertSame('Unauthenticated.', (string) $response->getBody());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testCustomFailureResponderCannotRedirectToAnExternalLocation(): void
    {
        $factory = new Psr17Factory();
        $responder = new class($factory) implements AuthenticationFailureResponderInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function respond(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(303)->withHeader('Location', '//attacker.example/login');
            }
        };
        $middleware = new AuthenticationMiddleware(
            new Container(),
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
            $responder,
        );
        $request = $factory->createServerRequest('GET', '/private')
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, new TestSession());
        $handler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return (new Psr17Factory())->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(503, $response->getStatusCode());
        self::assertSame([], $response->getHeader('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testInvalidSessionIsRejectedBeforeProtectedHandler(): void
    {
        $factory = new Psr17Factory();
        $container = new Container();
        $container->instance(AuthenticationServiceInterface::class, $this->authentication);
        $middleware = new AuthenticationMiddleware(
            $container,
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $session = new TestSession();
        $request = $factory->createServerRequest('GET', '/private')
            ->withCookieParams(['GOUVEATECHSESSID' => 'valid-session-id'])
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class implements RequestHandlerInterface {
            public bool $called = false;

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->called = true;
                return (new Psr17Factory())->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/login', $response->getHeaderLine('Location'));
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertTrue($session->started);
        self::assertFalse($handler->called);
    }

    public function testAuthenticatedRequestReceivesOnlyIdentityAttribute(): void
    {
        $factory = new Psr17Factory();
        $container = new Container();
        $container->instance(AuthenticationServiceInterface::class, $this->authentication);
        $middleware = new AuthenticationMiddleware(
            $container,
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $session = new TestSession();
        $this->authentication->authenticate('ada@example.test', 'correct horse battery staple', $session);
        $request = $factory->createServerRequest('GET', '/private')
            ->withCookieParams(['GOUVEATECHSESSID' => 'valid-session-id'])
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class($factory) implements RequestHandlerInterface {
            public bool $receivedIdentity = false;

            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $identity = $request->getAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE);
                $this->receivedIdentity = $identity instanceof AuthenticatedIdentity;
                return $this->factory->createResponse($this->receivedIdentity ? 200 : 500);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->receivedIdentity);
    }

    public function testServiceFailureReturnsGenericUnavailableResponse(): void
    {
        $factory = new Psr17Factory();
        $container = new Container();
        $this->users->fail = true;
        $container->instance(AuthenticationServiceInterface::class, $this->authentication);
        $middleware = new AuthenticationMiddleware(
            $container,
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver(),
        );
        $session = new TestSession();
        $session->values[$this->configuration->identitySessionKey] = AuthenticatedIdentity::fromUser($this->user)->toSessionValue();
        $request = $factory->createServerRequest('GET', '/private')
            ->withCookieParams(['GOUVEATECHSESSID' => 'valid-session-id'])
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class($factory) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(503, $response->getStatusCode());
        self::assertSame('Authentication is temporarily unavailable.', (string) $response->getBody());
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testMiddlewareRejectsDifferentTenantContextBeforeProviderLookup(): void
    {
        $factory = new Psr17Factory();
        $container = new Container();
        $container->instance(AuthenticationServiceInterface::class, $this->authentication);
        $middleware = new AuthenticationMiddleware(
            $container,
            $factory,
            $factory,
            new SessionConfiguration(secure: false),
            new FixedAuthenticationContextResolver('tenantB'),
        );
        $tenantUser = new \GouveaTech\Authentication\Tests\Support\TestUser(
            'tenant-user',
            $this->hasher->hash('tenant-password'),
            'tenantA',
        );
        $session = new TestSession();
        $session->values[$this->configuration->identitySessionKey] = AuthenticatedIdentity::fromUser($tenantUser)->toSessionValue();
        $request = $factory->createServerRequest('GET', '/private')
            ->withHeader('X-Tenant-ID', 'tenantA')
            ->withCookieParams(['GOUVEATECHSESSID' => 'valid-session-id'])
            ->withAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE, $session);
        $handler = new class($factory) implements RequestHandlerInterface {
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(303, $response->getStatusCode());
        self::assertSame('/login', $response->getHeaderLine('Location'));
        self::assertSame([], $response->getHeader('WWW-Authenticate'));
        self::assertTrue($session->invalidated);
        self::assertSame(0, $this->users->identityLookups);
    }
}
