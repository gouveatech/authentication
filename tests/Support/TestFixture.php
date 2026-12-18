<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Tests\Support;

use GouveaTech\Authentication\Authentication\AuthenticationManager;
use GouveaTech\Authentication\Config\AuthenticationConfiguration;
use GouveaTech\Authentication\Credential\SecurityPasswordCredentialVerifier;
use GouveaTech\Authentication\Recovery\PasswordRecoveryManager;
use GouveaTech\Security\Password\PasswordHasher;
use GouveaTech\Security\Token\TokenGenerator;
use PHPUnit\Framework\TestCase;

abstract class TestFixture extends TestCase
{
    protected PasswordHasher $hasher;

    protected SecurityPasswordCredentialVerifier $credentials;

    protected TestUserProvider $users;

    protected TestRateLimiter $limiter;

    protected TestSession $session;

    protected TestUser $user;

    protected AuthenticationConfiguration $configuration;

    protected TestClock $clock;

    protected TestResetStore $resetStore;

    protected TestDelivery $delivery;

    protected TestIncidentReporter $incidents;

    protected AuthenticationManager $authentication;

    protected PasswordRecoveryManager $recovery;

    public function __construct(string $name)
    {
        parent::__construct($name);
        $this->hasher = new PasswordHasher();
        $this->credentials = new SecurityPasswordCredentialVerifier($this->hasher, new TokenGenerator());
        $this->users = new TestUserProvider();
        $this->limiter = new TestRateLimiter();
        $this->session = new TestSession();
        $this->configuration = new AuthenticationConfiguration(str_repeat('test-secret-', 3));
        $this->clock = new TestClock();
        $this->resetStore = new TestResetStore();
        $this->delivery = new TestDelivery();
        $this->incidents = new TestIncidentReporter();
        $this->user = new TestUser('account-123', $this->hasher->hash('correct horse battery staple'));
        $this->users->add($this->user, 'ada@example.test');
        $this->authentication = new AuthenticationManager(
            $this->users,
            $this->credentials,
            $this->limiter,
            $this->configuration,
            $this->incidents,
        );
        $this->recovery = new PasswordRecoveryManager(
            $this->users,
            $this->credentials,
            $this->limiter,
            $this->resetStore,
            $this->delivery,
            new TokenGenerator(),
            $this->clock,
            $this->configuration,
            $this->incidents,
        );
    }
}
