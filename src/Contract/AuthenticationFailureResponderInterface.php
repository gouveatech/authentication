<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Chooses the HTTP representation for an unauthenticated protected request.
 *
 * Implementations may return a 401 only with a valid WWW-Authenticate challenge
 * for an HTTP authentication mechanism actually configured by the application,
 * or a 302/303 redirect to a local login path. The middleware drops other
 * response headers and bodies and rejects every other status.
 */
interface AuthenticationFailureResponderInterface
{
    public function respond(ServerRequestInterface $request): ResponseInterface;
}
