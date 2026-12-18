<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Provider;

use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Contract\AuthenticationRateLimiterInterface;
use GouveaTech\Authentication\Contract\AuthenticationIncidentReporterInterface;
use GouveaTech\Authentication\Contract\AuthenticationServiceInterface;
use GouveaTech\Authentication\Contract\CredentialVerifierInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryDeliveryInterface;
use GouveaTech\Authentication\Contract\PasswordRecoveryServiceInterface;
use GouveaTech\Authentication\Contract\PasswordResetTokenStoreInterface;
use GouveaTech\Authentication\Contract\UserProviderInterface;
use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Authentication\Diagnostics\ErrorLogAuthenticationIncidentReporter;
use GouveaTech\Authentication\Recovery\PasswordRecoveryManager;
use GouveaTech\Core\Application\Application;
use GouveaTech\Core\Config\ConfigRepository;
use GouveaTech\Core\Container\Container;
use GouveaTech\Core\Container\Lifetime;
use GouveaTech\Core\Provider\ServiceProvider;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use GouveaTech\Session\Clock\SystemClock;
use GouveaTech\Session\Contract\ClockInterface;
use RuntimeException;

/** Registers framework-owned services while leaving user and token persistence to the consumer. */
final class AuthenticationServiceProvider implements ServiceProvider
{
    public function __construct(private readonly AuthenticationConfiguration $configuration)
    {
    }

    public function id(): string
    {
        return 'gouveatech.authentication';
    }

    /** @return list<string> */
    public function dependencies(): array
    {
        return ['gouveatech.session'];
    }

    public function register(Container $container, ConfigRepository $configuration): void
    {
        if ($container->has(AuthenticationConfiguration::class)) {
            throw new RuntimeException('Authentication configuration is already registered.');
        }
        $container->instance(AuthenticationConfiguration::class, $this->configuration);

        if (!$container->has(CredentialVerifierInterface::class)) {
            $container->factory(
                CredentialVerifierInterface::class,
                static fn (): CredentialVerifierInterface => new SecurityPasswordCredentialVerifier(
                    new PasswordHasher(),
                    new TokenGenerator(),
                ),
                Lifetime::SINGLETON,
            );
        }

        if (!$container->has(AuthenticationIncidentReporterInterface::class)) {
            $container->factory(
                AuthenticationIncidentReporterInterface::class,
                static fn (): AuthenticationIncidentReporterInterface => new ErrorLogAuthenticationIncidentReporter(),
                Lifetime::SINGLETON,
            );
        }

        if (!$container->has(AuthenticationServiceInterface::class)) {
            $container->factory(
                AuthenticationServiceInterface::class,
                static function (Container $container): AuthenticationServiceInterface {
                    $users = $container->get(UserProviderInterface::class);
                    $credentials = $container->get(CredentialVerifierInterface::class);
                    $limiter = $container->get(AuthenticationRateLimiterInterface::class);
                    $incidents = $container->get(AuthenticationIncidentReporterInterface::class);
                    $settings = $container->get(AuthenticationConfiguration::class);
                    if (!$users instanceof UserProviderInterface
                        || !$credentials instanceof CredentialVerifierInterface
                        || !$limiter instanceof AuthenticationRateLimiterInterface
                        || !$incidents instanceof AuthenticationIncidentReporterInterface
                        || !$settings instanceof AuthenticationConfiguration
                    ) {
                        throw new RuntimeException('Authentication adapters are not configured.');
                    }

                    return new AuthenticationManager($users, $credentials, $limiter, $settings, $incidents);
                },
                Lifetime::SCOPED,
            );
        }

        if (!$container->has(PasswordRecoveryServiceInterface::class)) {
            $container->factory(
                PasswordRecoveryServiceInterface::class,
                static function (Container $container): PasswordRecoveryServiceInterface {
                    $users = $container->get(UserProviderInterface::class);
                    $credentials = $container->get(CredentialVerifierInterface::class);
                    $limiter = $container->get(AuthenticationRateLimiterInterface::class);
                    $tokens = $container->get(PasswordResetTokenStoreInterface::class);
                    $delivery = $container->get(PasswordRecoveryDeliveryInterface::class);
                    $incidents = $container->get(AuthenticationIncidentReporterInterface::class);
                    $generator = new TokenGenerator();
                    $settings = $container->get(AuthenticationConfiguration::class);
                    $clock = $container->has(ClockInterface::class)
                        ? $container->get(ClockInterface::class)
                        : new SystemClock();
                    if (!$users instanceof UserProviderInterface
                        || !$credentials instanceof CredentialVerifierInterface
                        || !$limiter instanceof AuthenticationRateLimiterInterface
                        || !$tokens instanceof PasswordResetTokenStoreInterface
                        || !$delivery instanceof PasswordRecoveryDeliveryInterface
                        || !$incidents instanceof AuthenticationIncidentReporterInterface
                        || !$settings instanceof AuthenticationConfiguration
                        || !$clock instanceof ClockInterface
                    ) {
                        throw new RuntimeException('Password recovery adapters are not configured.');
                    }

                    return new PasswordRecoveryManager(
                        $users,
                        $credentials,
                        $limiter,
                        $tokens,
                        $delivery,
                        $generator,
                        $clock,
                        $settings,
                        $incidents,
                    );
                },
                Lifetime::SCOPED,
            );
        }
    }

    public function boot(Application $application): void
    {
    }

    public function shutdown(Application $application): void
    {
    }
}
