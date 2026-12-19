# GT-FRAMEWORK-006-REAUDIT-003 — Reauditoria final do GT Authentication

> **Retomada — feito e provado:** REAUDIT2-01 está corrigido para todos os adapters (59 de 60 cenários limpos, contra 50 de 60 vazando no SHA anterior). Um único resíduo corrigível foi reproduzido: a identidade gravada na sessão aparece no trace quando `SessionManager::set()` falha (REAUDIT3-01).
> **Decisões fechadas:** os sete achados anteriores seguem resolvidos; contratos, CAS, tenant, rate limit e fail-closed preservados; a limitação do PHP 8.1 está documentada corretamente.
> **Bloqueio atual:** parecer REPROVADO por REAUDIT3-01 (baixa), correção pequena e localizada.
> **Próximo passo:** o Capivara corrige REAUDIT3-01 com teste de regressão e solicita a REAUDIT-004, restrita a esse ponto. Sem tag, Release nem Packagist antes de APROVADO.

## 1. Parecer

**REPROVADO.** O defeito REAUDIT2-01 foi corrigido e não há vazamento de senha, nova senha, identificador de login, hash, token ou digest em nenhum dos 60 cenários de falha. Resta uma exposição corrigível causada pelo próprio pacote, de gravidade baixa: quando a gravação da identidade na sessão falha durante `authenticate()`, o trace da exceção preservada como causa carrega o array da identidade (identificador da conta, contexto/tenant e versão da credencial) no frame de `SessionManager::set()`.

Pela Política de Correção Integral, a gravidade não autoriza adiar a correção. A correção é pequena e está inteira dentro do pacote.

## 2. SHAs auditados

| Item | SHA |
|---|---|
| Candidato funcional | `66d0d2bf13c39058cdd2e5afced175fb436d7263` |
| Correção de código | `6706d77e575e120071be39e2d5987950ee774a61` |
| Commit documental da correção | `3a234d9f565bacb08168687c5d8d209ce532760b` (igual a `origin/main` no início da missão) |
| Baseline reprovado, usado na comparação | `5503f87f9270695620b75d8c4b199f448e397c55` |

Escopo: `git diff 5503f87 66d0d2b` (17 arquivos). Examinei `AuthenticationManager.php`, `PasswordRecoveryManager.php`, `src/Contract/`, `src/Identity/`, `src/Exception/`, `phpunit.xml.dist` e os testes novos de `tests/Security/`. Nenhum contrato mudou de assinatura: as interfaces só ganharam `#[\SensitiveParameter]`. Nenhum código funcional foi alterado nesta missão.

## 3. Reprodução independente, antes e depois

### 3.1 Método

Escrevi um harness temporário fora do repositório, sem reaproveitar os testes do Capivara. Ele extrai o SHA `5503f87` e o `66d0d2b` com `git archive` em pastas separadas, cada uma com seu `vendor/`, e roda exatamente o mesmo cenário nos dois.

- PHP 8.5.13 iniciado com `zend.exception_ignore_args=0`.
- Adapters de teste próprios e conformes: todos os parâmetros sensíveis marcados com `#[\SensitiveParameter]`. Assim, qualquer vazamento restante é do pacote, não do consumidor.
- Sentinelas distintas: identificador de login `ID-SENT-9f3a@x.test`, senha `PW-SENT-7c1d-correct`, nova senha `NEWPW-SENT-5b2e-zz`, hash armazenado, hash novo (capturado do `hash()`), token (capturado da entrega), digest SHA-256 do token, contexto `ctx-SENT-tenant`, versão `41-VER-SENT` e identificador da conta `acc-SENT-1`.
- 60 cenários de falha injetada, um adapter por vez, nos fluxos `authenticate()` (inclusive identificador desconhecido), `currentIdentity()`, `request()` e `complete()`. Pontos de falha:
  - limiter (`acquire`, segunda chamada de `acquire`, `reset`);
  - verificador (`isValidPassword`, `verify`, `needsRehash`, `hash`, `verifyUnknown`);
  - provider (`retrieveByCredentials`, `retrieveByIdentity`, `updatePasswordHash`, `replacePassword`);
  - métodos do usuário (`context`, `hash`, `enabled`, `subject`, `identifier`, `version`);
  - token store (`issue`, `findValid`, `consume`, `revokeToken`, `revokeFor`);
  - relógio, entrega, reporter e sessão (`regenerate`, `set`, `invalidate`, `abort`, `has`, `get`);
  - falha dupla de entrega e revogação.
- Varredura de cada `Throwable` que escapou e de cada `Throwable` entregue ao reporter. Percorri recursivamente `getPrevious()`, `causes()` e os argumentos de todos os frames de `getTrace()`, inclusive arrays aninhados, objetos e variáveis estáticas de `Closure`. Procurei as sentinelas em `getMessage()`, `getTraceAsString()`, `print_r()`, `var_dump()` e `var_export()` do trace, em `print_r()` da exceção inteira e no arquivo de `error_log`.

### 3.2 Resultado

| Sentinela | SHA 5503f87 (casos vazando) | Candidato 66d0d2b |
|---|---|---|
| senha | 5 | 0 |
| nova senha | 2 | 0 |
| identificador de login | 2 | 0 |
| token | 11 | 0 |
| digest | 9 | 0 |
| hash armazenado | 42 | 0 |
| hash novo | 9 | 0 |
| contexto | 50 | 1 (REAUDIT3-01) |
| versão da credencial | 46 | 1 (REAUDIT3-01) |
| identificador da conta | 20 | 1 (REAUDIT3-01) |
| **Cenários com algum vazamento** | **50 de 60** | **1 de 60** |

No SHA `5503f87` o vazamento por closures está confirmado: `Closure` com senha, identificador, token, digest e hash nos args dos frames e, via o `$this` do closure, o grafo inteiro de objetos. No candidato, os frames mostram `SensitiveParameterValue` e os closures desapareceram. As causas originais continuam acessíveis em `getPrevious()` e `causes()` para diagnóstico protegido.

Um primeiro resultado do harness acusava vazamento em "todos" os casos. Era falso positivo meu: os closures de teste recebiam o ambiente como argumento e apareciam como frames chamadores, o que corresponde à responsabilidade do consumidor. Corrigi o harness para chamar os fluxos sem argumentos e repeti as duas versões.

## 4. Defeito encontrado

### REAUDIT3-01 — identidade gravada na sessão exposta no trace quando `Session::set()` falha (baixa, corrigível)

- **Arquivo:** `src/Authentication/AuthenticationManager.php:93-110` (`authenticate()`, bloco `session->regenerate()` e `session->set()`).
- **Reprodução:** `SessionManager` real da biblioteca Session v0.1.0, com um store cuja gravação do array de identidade lança exceção, `zend.exception_ignore_args=0`, PHP 8.5. A falha sobe como `AuthenticationServiceUnavailableException` e a causa preservada é `SessionStorageException`. Seu trace tem este frame:

  ```text
  #0 GouveaTech\Session\SessionManager->set args=["gouveatech.authentication.identity",
     array{"subject":"user","identifier":"acc-SENT-1","context":"ctx-SENT-tenant","version":"41-VER-SENT"}]
  ```

  O mesmo ocorre no baseline `5503f87`. A varredura confirma identificador da conta, contexto e versão em `print_r`, `var_dump` e `var_export` do trace.
- **Causa:** o pacote passa o array da identidade a `SessionManagerInterface::set()`. A implementação sibling não marca `$value` com `#[\SensitiveParameter]` e, por ser a v0.1.0 estável, não pode ser alterada aqui. O pacote guarda `$failure` bruto em `causes` e como `previous`. O próprio pacote reconhece a mesma situação para a biblioteca Security: `SecurityPasswordCredentialVerifier` captura a falha do hasher e relança uma exceção com a classe apenas, justamente porque "Security v0.1.0 does not redact this parameter in its own stack frame".
- **Impacto:** o pacote trata `subject`, `identifier`, `context` e `version` como sensíveis (o construtor de `AuthenticatedIdentity` os marca; `SECURITY.md` pede o mesmo aos adapters). Mesmo assim, uma falha do armazenamento de sessão no login coloca esses valores no trace da exceção, o que atinge qualquer log ou ferramenta de erro que serialize a cadeia. O contrato descreve o identificador como "opaco", e por isso a gravidade é baixa. A versão da credencial pode ser derivada do estado da senha, a critério do consumidor.
- **Correção necessária:** gravar a identidade por um helper privado com `#[\SensitiveParameter]`, no mesmo padrão dos demais helpers. O helper captura `Throwable` da chamada `$session->set(...)` e relança uma exceção só com a classe (por exemplo `RuntimeException('Session write failed (' . $failure::class . ').')`), sem `previous`, como já é feito em `SecurityPasswordCredentialVerifier`. Manter o `invalidate()` e o `abort()` de limpeza e o fail-closed. Atualizar o texto de `SECURITY.md` e do README, que hoje afirmam que as causas originais são preservadas, para registrar a exceção do caminho de gravação da sessão.
- **Teste de regressão exigido:** em `tests/Security/AdapterFailureTraceRedactionTest.php`, usar um store de sessão que falha ao gravar a identidade e percorrer `getPrevious()`, `causes()` e os args de todos os frames, procurando identificador da conta, contexto e versão. O teste deve usar o `SessionManager` real, porque os doubles atuais não reproduzem o frame com o valor.
- **Lacuna de cobertura:** os 15 testes do Capivara não incluem falha da sessão. Por isso a suíte passou com o resíduo.

## 5. Preservação de comportamento

Reexecutei os cenários independentes das auditorias anteriores (`b1` a `b4`) contra o candidato e contra o baseline. As falhas listadas abaixo são idênticas nos dois SHAs e são artefatos dos meus scripts ou responsabilidade do consumidor, não regressões. O baseline tinha ainda três falhas de redaction (login, `complete()` e entrega), que desapareceram no candidato.

| Item | Resultado |
|---|---|
| AUTH-01 bcrypt 72 bytes, multibyte, Argon2id, rehash | preservado (cenários passam) |
| AUTH-02 senha inválida não consome o token, reuso depois | preservado |
| AUTH-03 CAS: só uma troca prevalece, tokens antigos revogados, rehash contra reset | preservado |
| AUTH-04 tenantA em tenantB recusado antes do lookup, sessão invalidada | preservado |
| AUTH-06 chave HMAC fora de dumps; `serialize` e `clone` bloqueados | preservado |
| AUTH-07 buckets por entrada e por identidade; aliases limitados | preservado |
| AUTH-08 paridade de resposta para conta existente e inexistente; reporter falhando | preservado; falha dupla de entrega e revogação limpa |
| Fail-closed | limiter fora do ar nega o login com 503; falha de sessão invalida e aborta |
| Revogação | o reset revoga todas as sessões e os tokens da versão |
| Causas para diagnóstico protegido | `getPrevious()` e `causes()` seguem preenchidos |

Falhas que persistem nos dois SHAs e não são defeito do pacote:

- `07 NFC=NFD` e `07 success resets both buckets`, no script `b1`: expectativas minhas. Sem a extensão `intl` neste PHP, o NFC/NFD é coberto pelo bucket da identidade resolvida, o que já foi verificado.
- `05 ... delivery failure ... contains no token`, no script `b2`: o adapter de entrega daquele script não marca `$token`. É responsabilidade do consumidor, documentada. O mesmo cenário, com o adapter conforme, está limpo no harness novo.
- `invalid login ctx rejected`, no script `b4`: meu teste procurava a letra "x" dentro da mensagem "context".

## 6. Testes e compatibilidade

| Verificação | Resultado |
|---|---|
| `composer test` (PHPUnit local) | OK, 64 testes, 1.844 assertions |
| PHPStan (`vendor/bin/phpstan analyse`) | sem erros |
| `php scripts/lint.php` | aprovado |
| `composer validate --strict` | válido |
| `composer demo` | aprovada |
| Code Audit `scan . --fail-on low` | 50 arquivos, 0 achados |
| CI `50424465048` (`66d0d2b`) | 11/11 jobs com sucesso (API pública do GitHub) |
| CI `50425195356` (`3a234d9`) | 11/11 jobs com sucesso |
| PHP 8.1–8.5 em Ubuntu e Windows | evidência da CI; localmente só 8.5.13, sem `intl` |

`composer audit --locked` não foi repetido localmente: a CI o executa com rede. `phpunit.xml.dist` define `zend.exception_ignore_args=0` e o teste falha explicitamente se o valor não estiver desligado, o que mantém a regressão válida independentemente do padrão do runner.

## 7. Limitações tecnológicas e responsabilidades do consumidor

- **PHP 8.1:** o atributo `#[\SensitiveParameter]` é aceito e ignorado, e não há redaction em runtime. `README.md` e `SECURITY.md` declaram isso corretamente e orientam `zend.exception_ignore_args=On` onde traces possam ser capturados. Não exijo do 8.1 o que a linguagem não oferece. Mas a correção de REAUDIT3-01 (exceção só com classe) vale também no 8.1, porque ela remove o valor do trace independentemente do atributo.
- **Adapters do consumidor:** provider, limiter, token store, entrega, relógio e reporter precisam marcar seus próprios parâmetros sensíveis, e o consumidor não deve registrar a cadeia de exceções em canais abertos. Está documentado.
- **Frames do próprio consumidor** (controllers, middlewares da aplicação) e mensagens de exceção de adapters próprios ficam fora do alcance do pacote.
- **Biblioteca Session v0.1.0:** não marca `$value` em `set()`. É limitação de um sibling já publicado, mas o pacote consegue contê-la (REAUDIT3-01).

## 8. Condições objetivas para a release

1. Corrigir REAUDIT3-01 conforme a seção 4, sem alterar contratos públicos, com teste de regressão que use o `SessionManager` real.
2. Atualizar `README.md` e `SECURITY.md` para refletir que a falha de gravação da sessão não preserva o trace bruto.
3. CI completa 11/11, PHPStan, lint, demo e Code Audit limpos no novo candidato.
4. Nova reauditoria curta (`GT-FRAMEWORK-006-REAUDIT-004`), restrita a REAUDIT3-01 e a regressões de `AuthenticationManager::authenticate()`.
5. Só com parecer APROVADO: missão separada de publicação v0.1.0, com autorização do proprietário para tag, GitHub Release e Packagist.

## 9. Escopo desta missão

Nenhum arquivo de `src/`, `tests/`, `examples/`, `composer.json` ou workflows foi alterado. Não houve tag, GitHub Release nem publicação no Packagist. Os scripts temporários ficaram fora do repositório e não são versionados.
