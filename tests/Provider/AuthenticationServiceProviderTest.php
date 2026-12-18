<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Provider;

use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Provider\AuthenticationServiceProvider;
use GouveaTech\Authentication\Tests\Support\TestFixture;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Lifecycle\WorkUnitType;
use GouveaTech\Session\Config\SessionConfiguration;
use GouveaTech\Session\Provider\SessionServiceProvider;

final class AuthenticationServiceProviderTest extends TestFixture
{
    public function testCoreProviderRegistersScopedAuthenticationAfterSession(): void
    {
        $application = new Application();
        $container = $application->container();
        $container->instance(UserProviderInterface::class, $this->users);
        $container->instance(AuthenticationRateLimiterInterface::class, $this->limiter);
        $application->registerProvider(new AuthenticationServiceProvider($this->configuration));
        $application->registerProvider(new SessionServiceProvider(new SessionConfiguration(secure: false)));
        $application->boot();

        try {
            $results = $application->run(
                WorkUnitType::HTTP_REQUEST,
                fn (): array => [
                    $container->get(AuthenticationServiceInterface::class),
                    $container->get(AuthenticationServiceInterface::class),
                ],
                'authentication.provider-test',
            );
            if (!is_array($results)
                || !isset($results[0], $results[1])
                || !$results[0] instanceof AuthenticationServiceInterface
                || !$results[1] instanceof AuthenticationServiceInterface
            ) {
                self::fail('The provider did not register a scoped authentication service.');
            }
            self::assertSame($results[0], $results[1]);
        } finally {
            $application->shutdown();
        }
    }
}
