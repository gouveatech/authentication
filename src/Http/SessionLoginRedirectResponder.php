<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Http;

use GouveaTech\Authentication\Contract\AuthenticationFailureResponderInterface;
use GouveaTech\Authentication\Http\Internal\LocalLoginPath;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/** Redirects a session-authenticated browser to one configured, local login path. */
final class SessionLoginRedirectResponder implements AuthenticationFailureResponderInterface
{
    public function __construct(
        private readonly ResponseFactoryInterface $responses,
        private readonly string $loginPath = '/login',
    ) {
        if (!LocalLoginPath::isValid($loginPath)) {
            throw new InvalidArgumentException('The session login path must be a safe local path.');
        }
    }

    public function respond(ServerRequestInterface $request): ResponseInterface
    {
        return $this->responses->createResponse(303)
            ->withHeader('Location', $this->loginPath)
            ->withHeader('Cache-Control', 'no-store');
    }
}
