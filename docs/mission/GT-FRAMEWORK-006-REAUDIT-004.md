# GT-FRAMEWORK-006-REAUDIT-004 — Reauditoria de fechamento do GT Authentication

> **Retomada — feito e provado:** REAUDIT3-01 corrigido e comprovado de forma independente com o `SessionManager` real (Session v0.1.0): vazamento reproduzido no candidato anterior, ausente no corrigido; 60 de 60 cenários de falha limpos.
> **Decisões fechadas:** os achados AUTH-01 a AUTH-08, REAUDIT2-01 e REAUDIT3-01 estão resolvidos; nenhum defeito novo.
> **Bloqueio atual:** nenhum.
> **Próximo passo:** missão separada de publicação v0.1.0 (tag, GitHub Release e Packagist), com autorização do proprietário.

## 1. Parecer

**APROVADO.** REAUDIT3-01 está integralmente corrigido, não há vazamento residual reproduzível, o comportamento fail-closed foi preservado e não encontrei defeito novo corrigível. O pacote está tecnicamente apto à missão de publicação v0.1.0.

## 2. SHAs auditados

| Item | SHA |
|---|---|
| Candidato anterior (reprovado) | `66d0d2bf13c39058cdd2e5afced175fb436d7263` |
| Candidato funcional corrigido | `a1ad82bb1a36935fbf54fffff5e4b2f9ef128dc4` |
| Commit documental da correção | `6032e49ca9ddc64860d6d7d68cb73ab0592869eb` (igual a `origin/main` no início) |

Diff examinado: `git diff 66d0d2b a1ad82b`, com `AuthenticationManager.php` (+14/-1), README, SECURITY e testes. Nenhum contrato público mudou.

## 3. Implementação

`AuthenticationManager::writeIdentityToSession()` é um helper privado com `#[\SensitiveParameter]` em `$session` e `$identity`. Ele chama `$session->set(...)` e, em qualquer `Throwable`, lança `RuntimeException('Session identity write failed (' . $failure::class . ').')` sem `previous`. O `authenticate()` continua capturando a falha, invalidando a sessão e abortando. `session->set` era a única chamada do pacote a uma fronteira de Session com dado de identidade como argumento. As demais (`regenerate`, `has`, `get`, `remove`, `invalidate`, `abort`) não recebem identidade.

## 4. Evidência independente, antes e depois

Cenário temporário fora do repositório (PHP 8.5.13, `zend.exception_ignore_args=0`), com o `SessionManager` real da Session v0.1.0 sobre um store que falha ao gravar o array da identidade. Sentinelas distintas para identificador de login, identificador da conta, tenant, versão da credencial, senha e hash armazenado.

| | Candidato `66d0d2b` | Candidato `a1ad82b` |
|---|---|---|
| Causa preservada | `SessionStorageException` | `RuntimeException` com a mensagem `Session identity write failed (...SessionStorageException).` |
| Frame `SessionManager->set` com o array da identidade | presente | ausente |
| Identificador da conta, tenant e versão em `print_r`, `var_dump`, `var_export` do trace e da exceção | vazam | nenhum |

Varredura recursiva de `getTrace()`, `getTraceAsString()`, `getPrevious()`, `causes()`, argumentos de todos os frames (inclusive arrays, objetos e `Closure`), `print_r()`, `var_dump()` e `var_export()`: **0 ocorrências** no corrigido. A causa mantém só a classe da exceção original, e a causa não tem `previous`.

Teste adicional: um `SessionManagerInterface` cujo `set()` lança exceção com **a identidade na própria mensagem**. A mensagem original não é retida em nenhum ponto da cadeia, o que confirma a sanitização total e não apenas a dos args.

Matriz completa de 60 cenários de falha (os mesmos de REAUDIT-003, agora incluindo as sentinelas de sessão): **60 de 60 limpos** no `a1ad82b`, contra 59 de 60 no `66d0d2b`. Nenhuma regressão dos achados anteriores.

## 5. Comportamento funcional após falha de gravação

Com o `SessionManager` real e store defeituoso:

- Não autentica: `authenticate()` lança `AuthenticationServiceUnavailableException`, sem retornar identidade.
- Sem identidade parcial: a chave da identidade não existe no store.
- A sessão é invalidada e o `abort()` é executado. Com um session manager instrumentado, a sequência foi `regenerate, set, invalidate, abort`.
- A sessão não pode ser reutilizada: `get()` posterior lança `SessionStateException`.
- `currentIdentity()` posterior não devolve identidade (lança 503 sobre sessão fechada, fail-closed).
- Isolamento por tenant intacto: identidade de um tenant apresentada em outro devolve `null`.
- O diagnóstico operacional segue útil: a causa indica a classe do erro de armazenamento da sessão.

## 6. Testes e qualidade

| Verificação | Resultado |
|---|---|
| PHPUnit local | OK, 65 testes, 1.958 assertions |
| PHPStan | sem erros |
| `php scripts/lint.php` | aprovado |
| `composer validate --strict` | válido |
| `composer demo` | aprovada |
| Code Audit `scan . --fail-on low` | 53 arquivos, 0 achados |
| CI funcional `50432523659` (`a1ad82b`) | concluída com sucesso (API do GitHub; 11/11 conforme a missão) |
| CI documental `50433034616` (`6032e49`) | concluída com sucesso |

O teste novo do Capivara (`testRealSessionManagerIdentityWriteFailureIsSanitizedAndFailsClosed`) usa o `SessionManager` real, sentinelas distintas e confere sanitização, `previous` nulo, sessão invalidada e identidade não persistida, de forma coerente com o que reproduzi. Só rodei PHP 8.5 localmente; 8.1–8.4 ficam com a evidência da CI.

## 7. Documentação

`README.md` e `SECURITY.md` descrevem corretamente a exceção: causas preservadas, salvo na gravação da identidade na sessão; exceção sanitizada só com a classe; login fail-closed com sessão invalidada. A orientação sobre PHP 8.1 (atributo ignorado, `zend.exception_ignore_args=On`) permanece correta. Para consumidores, a correção também protege o PHP 8.1, porque remove o valor do trace independentemente do atributo.

## 8. Limitações e responsabilidades

- PHP 8.1 não redige argumentos marcados: limitação da plataforma, documentada.
- Adapters do consumidor devem marcar seus parâmetros sensíveis e o consumidor não deve registrar cadeias de exceção em canais abertos: documentado.
- A Session v0.1.0 não marca o valor de `set()`: limitação de outra biblioteca já publicada, contida neste pacote.

## 9. Condições para a release

Atendidas as condições técnicas. A publicação v0.1.0 (tag, GitHub Release e verificação pelo Packagist) deve ser tratada em missão separada, com autorização do proprietário. Nesta missão não foram alterados `src/`, `tests/`, exemplos, `composer.json` ou workflows, e não houve tag, Release nem Packagist.
