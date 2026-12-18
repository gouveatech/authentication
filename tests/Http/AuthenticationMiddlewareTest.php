<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Http;

use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Tests\Support\FixedAuthenticationContextResolver;
use GouveaTech\Authentication\Http\AuthenticationMiddleware;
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
            public function __construct(private readonly Psr17Factory $factory)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return $this->factory->createResponse(200);
            }
        };

        $response = $middleware->process($request, $handler);

        self::assertSame(401, $response->getStatusCode());
        self::assertFalse($session->started);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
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

        self::assertSame(401, $response->getStatusCode());
        self::assertTrue($session->invalidated);
        self::assertSame(0, $this->users->identityLookups);
    }
}
