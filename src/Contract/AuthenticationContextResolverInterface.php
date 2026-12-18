<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

use Psr\Http\Message\ServerRequestInterface;

/** Resolves tenant/application context from consumer-controlled trusted request state. */
interface AuthenticationContextResolverInterface
{
    /** Return the active context (use "default" for a single-context application). */
    public function resolveContext(ServerRequestInterface $request): string;
}
