<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http;

use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\AuthenticationContextResolverInterface;
use GouveaTech\Authentication\Contract\AuthenticationFailureResponderInterface;
use GouveaTech\Authentication\Exception\AuthenticationServiceUnavailableException;
use GouveaTech\Authentication\Http\Internal\LocalLoginPath;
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
    private readonly AuthenticationFailureResponderInterface $failureResponder;

    public function __construct(
        private readonly Container $container,
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        private readonly SessionConfiguration $sessionConfiguration,
        private readonly AuthenticationContextResolverInterface $contextResolver,
        ?AuthenticationFailureResponderInterface $failureResponder = null,
    ) {
        $this->failureResponder = $failureResponder ?? new SessionLoginRedirectResponder($responses);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $session = $request->getAttribute(SessionManagerInterface::REQUEST_ATTRIBUTE);
        if (!$session instanceof SessionManagerInterface) {
            return $this->response(503, 'Authentication is temporarily unavailable.');
        }

        $cookie = $request->getCookieParams()[$this->sessionConfiguration->name] ?? null;
        if (!is_string($cookie) || $cookie === '') {
            return $this->unauthenticatedResponse($request);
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
            return $this->unauthenticatedResponse($request);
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

    private function unauthenticatedResponse(ServerRequestInterface $request): ResponseInterface
    {
        try {
            $response = $this->failureResponder->respond($request);
        } catch (Throwable) {
            return $this->response(503, 'Authentication is temporarily unavailable.');
        }

        if ($response->getStatusCode() === 401) {
            $challenges = array_values($response->getHeader('WWW-Authenticate'));
            if ($challenges === [] || !$this->hasValidChallenges($challenges)) {
                return $this->response(503, 'Authentication is temporarily unavailable.');
            }

            return $this->responses->createResponse(401)
                ->withHeader('WWW-Authenticate', $challenges)
                ->withHeader('Content-Type', 'text/plain; charset=utf-8')
                ->withHeader('Cache-Control', 'no-store')
                ->withBody($this->streams->createStream('Unauthenticated.'));
        }

        if (in_array($response->getStatusCode(), [302, 303], true)) {
            $location = $response->getHeaderLine('Location');
            if (!LocalLoginPath::isValid($location)) {
                return $this->response(503, 'Authentication is temporarily unavailable.');
            }

            return $this->responses->createResponse($response->getStatusCode())
                ->withHeader('Location', $location)
                ->withHeader('Cache-Control', 'no-store');
        }

        return $this->response(503, 'Authentication is temporarily unavailable.');
    }

    /** @param list<string> $challenges */
    private function hasValidChallenges(array $challenges): bool
    {
        foreach ($challenges as $challenge) {
            if (strlen($challenge) > 8192
                || preg_match('/[\x00-\x1f\x7f]/', $challenge) === 1
                || preg_match('/\A[!#$%&\'*+.^_`|~0-9A-Za-z-]+(?:[ \t]+[\x20-\x7e]+)?\z/D', $challenge) !== 1
            ) {
                return false;
            }
        }

        return $challenges !== [];
    }
}
