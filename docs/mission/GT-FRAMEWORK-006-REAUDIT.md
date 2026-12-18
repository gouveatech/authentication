# GT-FRAMEWORK-006-REAUDIT — Auditoria independente de `gouveatech/authentication`

> **Retomada — feito e provado:** implementação real auditada; testes, PHPStan, `composer audit` e demo reexecutados; 8 achados reproduzidos com scripts temporários.
> **Decisões fechadas:** parecer **REPROVADO**; nenhum código alterado nesta missão.
> **Bloqueio:** defeitos corrigíveis abertos (seção 4); release proibida até correção e nova reauditoria.
> **Próximo passo:** Capivara corrige AUTH-01..AUTH-08 em uma única rodada, com testes de regressão, e solicita REAUDIT-002.

## 1. Parecer

**REPROVADO.**

Os controles centrais estão bem construídos (fail-closed, rotação de sessão, resposta uniforme a credenciais inválidas, token de recuperação só como digest, consumo contextual, revalidação por versão). Mesmo assim, foram reproduzidos defeitos corrigíveis de segurança e de contrato. A Política de Correção Integral (protocolo 6A) impede aprovar a release com qualquer defeito corrigível aberto, independentemente da severidade.

- Candidato auditado: funcional `cdac15d68a772d010cc6449d471d4ee4e26fc580`; documental `907802c5ed4160c030979e9872d6e96f5462ed97`.
- Auditor: Claudinho (Claude Code). Data: 18/12/2026.
- Nenhuma tag, release ou publicação no Packagist foi criada. `src/`, `tests/`, `composer.json`, workflows e exemplos não foram alterados.

## 2. Método e escopo

Foram lidos integralmente `src/` (15 arquivos), `tests/Support/` e o relatório do desenvolvedor. Os contratos públicos de Session (`SessionManager`, `LazySessionManager`, `NativePhpSessionStore`), Security (`PasswordHasher`, `TokenGenerator`) e Core (`Container`, escopos) foram consultados em `vendor/` nas versões estáveis `v0.1.0` fixadas no `composer.lock`. Os cenários de auditoria ficaram fora do repositório, em diretório temporário, e usam o código real da biblioteca com os doubles de teste do próprio pacote, Fibers para simular intercalação e `SessionManager` real com store em memória.

## 3. Testes realizados

| Verificação | Resultado |
|---|---|
| `composer test` (PHP 8.5.13, Windows) | 28 testes, 90 assertions, OK (reexecutado) |
| `composer analyse` (PHPStan) | Sem erros (reexecutado) |
| `composer audit --locked` | Nenhum advisory (reexecutado) |
| `composer demo` | Aprovada (reexecutado) |
| CI remota (API pública do GitHub) | `cdac15d` e `907802c`: `completed / success`. Matriz PHP 8.1–8.5 não reexecutada localmente; aceita a evidência da CI |
| Cenários de auditoria independentes | 8 defeitos reproduzidos (seção 4); comportamentos aprovados na seção 5 |

## 4. Defeitos corrigíveis (bloqueiam a release)

### AUTH-01 — Senhas acima de 72 bytes são truncadas silenciosamente (bcrypt) — alta

- **Arquivos:** `src/Credential/SecurityPasswordCredentialVerifier.php` (`usablePassword`, limite de 4096 bytes), `src/Authentication/AuthenticationManager.php`, `src/Recovery/PasswordRecoveryManager.php`.
- **Reprodução:** conta criada com `str_repeat('A',72).'SECRET-TAIL-1'`; login com `str_repeat('A',72).'DIFFERENT'` **autenticou com sucesso**. O algoritmo efetivo é `bcrypt` (`PASSWORD_DEFAULT`, único aceito além de argon2id).
- **Impacto:** o contrato aceita até 4096 bytes e dá a impressão de que todos contam; só os 72 primeiros contam. Frases-senha longas têm entropia real menor e senhas distintas colidem.
- **Correção necessária:** recusar (como senha inválida, sem exceção) qualquer senha acima do limite efetivo do algoritmo em uso, ou aplicar pré-hash seguro documentado/compatível, ou preferir `argon2id` quando disponível. Documentar o limite e cobrir com teste de regressão em `hash`, `verify` e `complete`.

### AUTH-02 — Byte NUL na nova senha causa 503 e consome o token de recuperação — média

- **Arquivos:** `SecurityPasswordCredentialVerifier::usablePassword`, `PasswordRecoveryManager::complete`.
- **Reprodução:** `request()` seguido de `complete($token, "new\0pass")` lançou `AuthenticationServiceUnavailableException`; o armazenamento ficou com 0 tokens (token consumido, senha não trocada).
- **Impacto:** entrada inválida do usuário vira falha de infraestrutura e queima o token único. No login, a mesma entrada retorna `null` (comportamento inconsistente).
- **Correção necessária:** validar a senha (NUL, limite efetivo, política mínima de bytes) **antes** de `tokens->consume`, retornando `false` sem consumir o token. Teste de regressão: token continua válido após senha rejeitada por forma.

### AUTH-03 — Troca de senha sem exigência de comparação-e-troca (CAS) permite que um token antigo vença a corrida — alta

- **Arquivos:** `src/Contract/UserProviderInterface.php` (`replacePassword`), `src/Contract/PasswordResetTokenStoreInterface.php` (`issue`), `PasswordRecoveryManager::request/complete`.
- **Reprodução:** duas chamadas a `request()` deixam **2 tokens válidos simultâneos** (nada é revogado na emissão). Com `complete(t1)` e `complete(t2)` intercaladas (Fibers; cada leitura devolve snapshot, como num banco real), **ambas retornaram `true`** e a senha final foi a do detentor do token mais antigo; versão final 3 (duas trocas).
- **Impacto:** quem possui um token antigo vazado (e-mail comprometido, log, caixa compartilhada) consegue sobrescrever a senha escolhida pelo titular com o token mais novo; o contrato só pede "atomicamente substituir e avançar a versão", sem amarrar a versão observada.
- **Correção necessária:** (a) o contrato de `replacePassword` deve exigir CAS pela versão observada (assinatura com `expectedVersion` ou exigência explícita e testada no adapter de referência) e falhar sem efeito quando divergir; (b) `PasswordResetTokenStoreInterface::issue` deve substituir/revogar atomicamente tokens pendentes da mesma identidade (um token pendente por identidade) ou o contrato deve provar o consumo mútuo-exclusivo; (c) `complete` deve tratar falha do CAS como `false`. Incluir teste de intercalação como regressão.

### AUTH-04 — `currentIdentity`/middleware não aplicam o contexto (tenant) ativo — média

- **Arquivos:** `src/Contract/AuthenticationServiceInterface.php`, `AuthenticationManager::currentIdentity/resolveCurrent`, `src/Http/AuthenticationMiddleware.php`.
- **Reprodução:** a assinatura é `currentIdentity(SessionManagerInterface $session)`; não há parâmetro de contexto esperado. Uma sessão autenticada no contexto `tenantA` é aceita por qualquer chamada, e a verificação do tenant ativo depende integralmente de `retrieveByIdentity` do consumidor (que o contrato apenas documenta em comentário).
- **Impacto:** com cookie de sessão compartilhado entre tenants (domínio pai) ou erro de adaptador, uma identidade de um tenant é aceita em outro. O pacote declara isolamento por contexto mas não consegue impô-lo.
- **Correção necessária:** aceitar o contexto esperado em `currentIdentity/currentUser` e no middleware (obrigatório quando o app é multi-tenant), comparar com `identity->context` antes de consultar o provider e invalidar/recusar em divergência. Teste de regressão com sessão de `tenantA` apresentada em `tenantB`.

### AUTH-05 — Senhas e tokens podem aparecer em stack traces — média

- **Arquivos:** `AuthenticationManager::authenticate`, `PasswordRecoveryManager::complete`, `SecurityPasswordCredentialVerifier::{hash,verify,verifyUnknown}`, `CredentialVerifierInterface`, `PasswordRecoveryDeliveryInterface::enqueue`.
- **Reprodução:** com provider que lança exceção, `causes()[0]->getTraceAsString()` contém o prefixo da senha digitada (`SuperSecretPw1…`) com `zend.exception_ignore_args` no padrão do CLI. `AuthenticationServiceUnavailableException` preserva toda a cadeia de causas e `getPrevious()`, que é exatamente o que registradores de log imprimem.
- **Impacto:** vazamento parcial de credenciais e tokens de recuperação em logs de erro. A mitigação por `php.ini` é responsabilidade do consumidor, mas a biblioteca tem remédio padrão e barato.
- **Correção necessária:** marcar com `#[\SensitiveParameter]` todos os parâmetros de senha, token e hash nas classes e interfaces (o atributo é ignorado em PHP 8.1 e efetivo a partir do 8.2) e documentar que `causes()` é apenas para diagnóstico protegido. Teste de regressão (PHP ≥ 8.2) verificando que o traço não contém a senha.

### AUTH-06 — A chave HMAC do limitador vaza por `(array)` e por dumpers que expõem closures — baixa

- **Arquivo:** `src/Config/AuthenticationConfiguration.php` (`$bucketSigner` captura `$rateLimitKey`).
- **Reprodução:** `var_dump((array) $configuration)` exibiu o valor da chave; `var_dump`, `print_r` e `var_export` direto não. Dumpers que serializam propriedades privadas (`dump()`/`dd()` de ferramentas de depuração) enxergam a closure e suas variáveis capturadas.
- **Impacto:** exposição do segredo que pseudonimiza os buckets de limitação em telas/logs de depuração.
- **Correção necessária:** não manter o segredo em closure: guardá-lo em objeto interno com `__debugInfo`/`__serialize`/`__clone` bloqueados (ou usar `#[\SensitiveParameter]` no construtor e um valor-objeto de segredo cujo estado não seja enumerável). Teste de regressão por `(array)` e `var_export`.

### AUTH-07 — Limitação por tentativa não cobre variantes do mesmo identificador — média

- **Arquivo:** `AuthenticationConfiguration::rateLimitBucket`, `AuthenticationManager::authenticate`, `PasswordRecoveryManager::request`.
- **Reprodução:** o bucket normaliza só com `strtolower(trim())`. Os pares `ÉLIO`/`élio`, `e + U+0301`/`U+00E9` (NFD/NFC) e `ada`/`ada\u00a0 (espaço sem quebra)` produzem **buckets distintos**, embora collations `*_ci`/`*_ai` e normalizações comuns de provedores os resolvam para a mesma conta.
- **Impacto:** um atacante contorna o limite por conta variando a forma do identificador (`bucket` novo a cada variante), ampliando a força bruta e o envio de e-mails de recuperação.
- **Correção necessária:** além do bucket por identificador informado, adquirir também um bucket por **identidade resolvida** (`subject`+`identifier`+`context`) após `retrieveByCredentials` (login e recuperação), e normalizar identificadores com `Normalizer` NFKC + case folding Unicode quando a extensão estiver disponível. O `reset` deve cobrir ambos os buckets. Teste de regressão com as variantes acima.

### AUTH-08 — Resposta de recuperação diferencia conta existente de inexistente em falha de infraestrutura — baixa

- **Arquivo:** `PasswordRecoveryManager::request`.
- **Reprodução:** com `delivery->fail = true`, `request('ada@x')` (existente) lança `AuthenticationServiceUnavailableException` (503) e `request('nobody@x')` retorna `void`.
- **Impacto:** quando entrega ou armazenamento falham, o status HTTP revela a existência da conta (oráculo de enumeração; também por tempo, já que só o caminho existente emite token e enfileira).
- **Correção necessária:** na falha de entrega/armazenamento no caminho de conta existente, registrar o incidente por canal protegido (`causes()`/hook) e **retornar sem exceção** para o chamador público, mantendo a resposta idêntica; ou documentar contratualmente uma API separada que não seja exposta publicamente. Teste de regressão de paridade de resultado.

## 5. Comportamentos verificados e aprovados

- Login: hash fictício para conta inexistente, desabilitada ou de contexto errado; rehash só após senha correta; limiter adquirido antes de qualquer consulta; falha do limiter ou do `reset` bloqueia (fail-closed) e invalida a sessão.
- Sessão: `regenerate()` antes de registrar a identidade; com `SessionManager` real o ID é rotacionado e o ID antigo some do store; falha de gravação invalida e aborta.
- Revalidação: troca de versão ou conta desabilitada invalida a sessão no pedido seguinte (verificado com store real).
- Middleware PSR-15: sem cookie, 401 sem abrir sessão; falha de serviço, 503 genérico sem cache; só a identidade imutável entra no request.
- Recuperação: token de 32 bytes URL-safe, apenas SHA-256 persistido, expiração e contexto verificados, consumo único com store atômico, versão do token invalida o token após troca de senha.
- Container/escopos: serviços `SCOPED` resolvidos pelo container raiz dentro de escopo ativo; sem estado mutável compartilhado entre requisições.
- Mensagens públicas e `AuthenticationServiceUnavailableException` não carregam texto interno (a cadeia fica em `causes()`).
- Dependências: `composer audit --locked` limpo; versões estáveis `v0.1.0` fixadas.

## 6. Observações que não são defeitos

- **Responsabilidade do consumidor:** schema e adapters de usuário/limiter/token store/entrega, política de senha, CSRF, limite por IP, resposta pública uniforme em toda a camada HTTP, `zend.exception_ignore_args=On` em produção, store de sessão compartilhado e atômico, enfileiramento assíncrono da entrega.
- **Limitação do ambiente:** a chamada repetida de `currentIdentity` após invalidação na mesma requisição lança `AuthenticationServiceUnavailableException`, porque o `SessionManager` fecha a sessão em `invalidate()`; o mesmo vale para logout duplo. É comportamento herdado do contrato de Session, não defeito da biblioteca; recomenda-se apenas documentar.
- **Fora de escopo:** RBAC/Authorization, OAuth, MFA, login social.
- **Sugestões de evolução (não bloqueiam):** pacote de contrato de testes de referência para adapters (CAS, atomicidade do token, tenant); `argon2id` como padrão onde disponível.

## 7. Riscos e responsabilidades do consumidor

Mesmo após as correções, cada aplicação deve implementar adapters tenant-aware e transacionais, limitar por IP além do identificador, validar a política de senha, proteger as rotas de login/logout/recuperação com CSRF e nunca registrar tokens em texto puro.

## 8. Próximo passo recomendado

1. Capivara corrige AUTH-01..AUTH-08 em **uma única rodada**, com testes de regressão para cada achado (incluindo teste de intercalação para AUTH-03 e variantes Unicode para AUTH-07).
2. Atualizar `docs/mission/GT-FRAMEWORK-006.md`, README e SECURITY.md com os contratos alterados.
3. Rodar CI completa (PHP 8.1–8.5) e abrir `GT-FRAMEWORK-006-REAUDIT-002` com o novo SHA.
4. Somente após parecer APROVADO: tag `v0.1.0`, GitHub Release e Packagist, mediante autorização do proprietário.

## 9. Encerramento

Relatório publicado em commit isolado. Nenhum arquivo de `src/`, `tests/`, `composer.json`, workflows ou exemplos foi modificado. Reserva de governança liberada ao final.
