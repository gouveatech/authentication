<?php

declare(strict_types=1);

namespace GouveaTech\Authentication\Contract;

/** Consumer adapter that enqueues reset delivery without logging or retaining the token in plaintext. */
interface PasswordRecoveryDeliveryInterface
{
    /** Enqueue quickly; do not perform a synchronous remote send that exposes account existence through timing. */
    public function enqueue(
        #[\SensitiveParameter] AuthenticatableInterface $user,
        #[\SensitiveParameter] string $token,
        int $expiresAt,
    ): void;
}
