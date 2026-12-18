<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http;

use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Identity\AuthenticatedIdentity;
use GouveaTech\Core\Container\Container;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Contract\SessionManagerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

/** Protects a PSR-15 route and exposes only the immutable identity on its request. */
final class AuthenticationMiddleware implements MiddlewareInterface
{
    public function __construct(
        private readonly Container $container,
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        private readonly SessionConfiguration $sessionConfiguration,
        private readonly AuthenticationContextResolverInterface $contextResolver,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
        if (!$session instanceof SessionManagerInterface) {
            return $this->response(503, 'Authentication is temporarily unavailable.');
        }

        $cookie = $request->getCookieParams()[$this->sessionConfiguration->name] ?? null;
        if (!is_string($cookie) || $cookie === '') {
            return $this->response(401, 'Unauthenticated.');
        }

        try {
            $authentication = $this->container->get(AuthenticationServiceInterface::class);
            if (!$authentication instanceof AuthenticationServiceInterface) {
                return $this->response(503, 'Authentication is temporarily unavailable.');
            }
            $expectedContext = $this->contextResolver->resolveContext($request);
            $identity = $authentication->currentIdentity($session, $expectedContext);
        } catch (AuthenticationServiceUnavailableException) {
            return $this->response(503, 'Authentication is temporarily unavailable.');
        } catch (Throwable) {
            return $this->response(503, 'Authentication is temporarily unavailable.');
        }

        if (!$identity instanceof AuthenticatedIdentity) {
            return $this->response(401, 'Unauthenticated.');
        }

        return $handler->handle($request->withAttribute(AuthenticatedIdentity::REQUEST_ATTRIBUTE, $identity));
    }

    private function response(int $status, string $message): ResponseInterface
    {
        return $this->responses->createResponse($status)
            ->withHeader('Content-Type', 'text/plain; charset=utf-8')
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streams->createStream($message));
    }
}
