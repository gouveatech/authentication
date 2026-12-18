# GT-FRAMEWORK-006-FIX — Correção dos achados AUTH-01 a AUTH-08

> **Retomada — feito e provado:** correções AUTH-01..AUTH-08 aprovadas localmente e commit funcional `5503f87` passou em CI 11/11.
> **Decisões fechadas:** alterações restritas à biblioteca Authentication; CAS, revogação por versão e contexto confiável aplicados.
> **Bloqueio atual:** CI do commit documental ainda não foi executada.
> **Próximo passo:** publicar somente este relatório e aguardar sua CI integral.

## Identificação

- Repositório: `https://github.com/gouveatech/authentication`
- Candidato funcional reprovado pela reauditoria: `cdac15d68a772d010cc6449d471d4ee4e26fc580`
- Commit do relatório independente: `907802c5ed4160c030979e9872d6e96f5462ed97`
- Base local da correção: `1390ccb2c61bd660211b0ad6b63d2028e4905983`
- Candidato corrigido / commit funcional: `5503f87f9270695620b75d8c4b199f448e397c55`
- Plataforma local: PHP **8.5.13**, Windows
- CI: **aprovada, 11/11 jobs** — [workflow run 50414037597](https://github.com/gouveatech/authentication/actions/runs/50414037597)
- Publicação: nenhuma tag, GitHub Release ou versão Packagist criada nesta missão.

## Correções e evidências

| Achado | Causa reproduzida antes | Correção implementada | Regressão e evidência posterior | Situação |
|---|---|---|---|---|
| AUTH-01 | O candidato aceitava um sufixo diferente após os primeiros 72 bytes com bcrypt; senhas distintas verificavam contra o mesmo prefixo. | O verificador identifica o algoritmo efetivo e rejeita senha vazia, NUL e valores acima de 72 bytes em bcrypt ou 4096 bytes em Argon2id. `verify()` e `verifyUnknown()` mantêm resultado seguro; `hash()` rejeita entrada inválida. | `SecurityPasswordCredentialVerifierTest::testBcryptRejectsLongerPasswordsByByteLengthWithoutPrefixCollisions`, cobertura multibyte e Argon2id quando disponível; `PasswordRecoveryManagerTest::testInvalidPasswordDoesNotConsumeValidRecoveryToken`. | Corrigido; regressões locais aprovadas; CI aprovada (11/11). |
| AUTH-02 | Uma senha com NUL causava falha de hash convertida em 503 e consumia o token de recuperação. | `complete()` valida a senha antes de consultar/consumir o token e só calcula hash após a validação. | `PasswordRecoveryManagerTest::testInvalidPasswordDoesNotConsumeValidRecoveryToken`: NUL e senha acima do limite retornam `false`, preservam digest e versão; a mesma token continua utilizável com senha válida. | Corrigido; regressões locais aprovadas; CI aprovada (11/11). |
| AUTH-03 | `issue()` permitia tokens pendentes simultâneos e `replacePassword()` não exigia a versão observada; duas conclusões concorrentes podiam vencer, inclusive a antiga. | `issue()` exige substituição atômica de tokens pendentes; `findValid()` permite limitar por identidade sem consumo; troca de senha e rehash usam CAS pela versão. Revogação por identidade é delimitada à versão exata; falha de entrega revoga apenas seu digest. Conflito não grava hash e retorna falha segura. | `PasswordRecoveryManagerTest::testIssuingAnotherTokenAtomicallyReplacesThePendingToken`, `testCompareAndSwapRejectsTheOlderConcurrentTokenSnapshot`, `testOlderCompletionDoesNotRevokeTokenIssuedForNewCredentialVersion` com Fibers e `AuthenticationManagerTest::testCredentialRehashCannotOverwriteAConcurrentPasswordReset`. | Corrigido; regressões locais aprovadas; CI aprovada (11/11). |
| AUTH-04 | `currentIdentity()` não recebia contexto esperado e aceitava sessão de outro tenant antes de validar o provider. | `currentIdentity()`/`currentUser()` exigem contexto; o middleware resolve contexto por `AuthenticationContextResolverInterface`. Divergência invalida a sessão antes de consultar o provider. Cabeçalhos não são fonte confiável implícita. | `AuthenticationManagerTest::testTenantContextMismatchInvalidatesBeforeProviderLookup` e regressões do middleware para resolver confiável e ignorar cabeçalho de tenant fornecido pelo cliente. | Corrigido; regressões locais aprovadas; CI aprovada (11/11). |
| AUTH-05 | Senha submetida aparecia em trace de exceção de adapter; interfaces e implementações não marcavam todas as entradas secretas. | `#[SensitiveParameter]` aplicado em contratos, implementação, provider, limiter, token store, entrega e reporter. Exceções da dependência Security são sanitizadas sem preservar trace externo que possa conter credenciais. | `SensitiveParameterTest` verifica contratos e adapters concretos; teste de stack trace para senha e `PasswordRecoveryManagerTest::testRecoveryTokenIsRedactedFromDeliveryFailureTraceOnPhp82AndLater`. | Corrigido em PHP 8.2+; regressões locais aprovadas; em PHP 8.1 a mitigação depende de `zend.exception_ignore_args=On`. |
| AUTH-06 | Closure capturava chave HMAC e `(array) $configuration` expunha o segredo. | Chave movida a `SensitiveKey`, objeto apoiado por resource com redaction em dump e bloqueio de serialização, clonagem e exportação. | `AuthenticationConfigurationTest::testRateLimitKeyIsNotExposedByCommonDumpsCastsOrExport` verifica dump direto, cast, `print_r`, `var_export`, serialize e clone. | Corrigido contra exposição acidental comum; regressões locais aprovadas. Reflexão e inspeção de memória permanecem fora da proteção do PHP. |
| AUTH-07 | Buckets derivados apenas de `strtolower(trim())` divergiam para aliases, whitespace Unicode e representações Unicode equivalentes. | Limite por entrada é mantido antes do lookup; após resolução, login e recovery adquirem bucket HMAC por subject, identificador canônico e contexto. NFKC/case-folding são aplicados quando extensões estão disponíveis; bucket resolvido continua unificando aliases sem elas. Sucesso de login limpa ambos os buckets. | `AuthenticationConfigurationTest::testInputBucketsNormalizeUnicodeWhitespaceAndAvailableCanonicalForms`, `AuthenticationManagerTest::testResolvedIdentityBucketUnifiesAliasesAndUnicodeVariants` e `PasswordRecoveryManagerTest::testIdentityRateLimitBucketUnifiesAliasesInRecoveryRequests`. | Corrigido; regressões locais aprovadas; política e armazenamento atômico do limiter continuam responsabilidade do consumidor. |
| AUTH-08 | Falha de entrega para conta conhecida propagava 503 enquanto conta inexistente retornava normalmente. | Falhas de provider, store, clock e entrega no pedido de recuperação são reportadas por canal interno e não alteram o resultado público `void`; somente o digest cuja entrega falhou é revogado. Reporter padrão grava operação e classes de exceção; há fallback de log seguro. | `PasswordRecoveryManagerTest::testDeliveryFailureHasTheSamePublicOutcomeAsUnknownAccount`, `testTokenStoreFailureIsReportedWithoutExposingAccountExistence`, `testDiagnosticFailureFallsBackToSafeErrorLogAndKeepsPublicOutcomeUniform` e `ErrorLogAuthenticationIncidentReporterTest::testDefaultReporterLogsOnlyOperationAndExceptionClasses`. | Corrigido; regressões locais aprovadas. Se reporter e `error_log` falharem, a resposta permanece uniforme, mas não há garantia de entrega do diagnóstico. |

## Qualidade e homologação

- `composer check` (Windows, PHP 8.5.13): **aprovado**.
- `composer validate --strict`: **aprovado** dentro do `composer check`.
- `composer audit --locked`: **aprovado; nenhum advisory reportado**.
- PHPUnit: **49 testes, 221 assertions aprovadas**.
- PHPStan: **sem erros**.
- PHP lint: **aprovado**.
- Demo Core/HTTP/Session/Security/CSRF: **aprovada**.
- GouveaTech Code Audit (`scan --changed`): **31 arquivos, zero achados**.
- Auditoria de autoria Git do commit funcional: **zero achados**.
- CI Ubuntu e Windows, PHP 8.1–8.5: **11/11 jobs aprovados**, incluindo Code Audit/metadados.
- Dependências e bibliotecas irmãs: sem alteração planejada.

## Limitações e responsabilidades remanescentes

- PHP 8.1 não aplica redaction de `#[SensitiveParameter]`; produção deve configurar `zend.exception_ignore_args=On`. Adapters concretos de consumidores também devem marcar parâmetros sensíveis.
- Hash bcrypt legado não permite inferir se a senha original excedia 72 bytes. Consumidores que aceitaram entradas maiores devem exigir reset das credenciais afetadas.
- Limitação atômica distribuída, schema tenant-aware, compare-and-swap, persistência dos tokens, entrega rápida e canal de diagnóstico protegido dependem dos adapters da aplicação.
- A biblioteca não implementa Authorization/RBAC, OAuth, login social ou MFA.

## Encerramento

O candidato está pronto para reauditoria independente focada em AUTH-01 a AUTH-08 e respectivas regressões. Nenhuma tag, GitHub Release ou publicação Packagist foi criada nesta missão. O SHA funcional e as evidências da CI deste candidato estão registrados acima; a CI deste commit documental e a limpeza final do repositório serão confirmadas no encerramento.
