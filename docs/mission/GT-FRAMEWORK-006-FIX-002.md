# GT-FRAMEWORK-006-FIX-002 — Adapter exception trace redaction

> **Retomada — feito e provado:** REAUDIT2-01 corrigido; testes focados aprovados com `zend.exception_ignore_args=Off`; CI completa 11/11 aprovada no candidato `66d0d2bf13c39058cdd2e5afced175fb436d7263`.
> **Decisões fechadas:** chamadas diretas a adapters em helpers tipados com `#[\SensitiveParameter]`; causas originais preservadas para diagnóstico restrito; limitação de redaction do PHP 8.1 documentada.
> **Bloqueio atual:** nenhum bloqueio técnico para encaminhar o candidato à reauditoria independente.
> **Próximo passo:** GT-FRAMEWORK-006-REAUDIT-003 focada em REAUDIT2-01 e nas regressões relacionadas; sem publicação nesta missão.

## 1. Escopo e resultado

Esta missão corrigiu exclusivamente o vazamento de argumentos sensíveis por closures em chamadas aos adapters de autenticação e recuperação de senha. As sete correções aprovadas na reauditoria anterior foram preservadas. Não houve alteração em bibliotecas irmãs, produtos, tags, releases ou cadastro no Packagist.

- SHA funcional informado para início da missão: `5503f87f9270695620b75d8c4b199f448e397c55`.
- SHA da reauditoria de referência: `85a9484e40d1116b3eed93c538bd72a720532176`.
- Commit com a correção de código, contratos, testes e documentação: `6706d77e575e120071be39e2d5987950ee774a61`.
- Commit de configuração da suíte para executar com argumentos de exceção habilitados: `66d0d2bf13c39058cdd2e5afced175fb436d7263`.
- Candidato integral aprovado pela CI: `66d0d2bf13c39058cdd2e5afced175fb436d7263`.

## 2. Causa raiz e correção

A reauditoria `docs/mission/GT-FRAMEWORK-006-REAUDIT-002.md` reproduziu que closures usados para invocar adapters capturavam valores como senha, identificador, nova senha, hash e digest. O objeto `Closure` era incluído nos argumentos dos frames de `Throwable::getTrace()`. A representação por `getTraceAsString()` não expunha os valores, mas a inspeção dos argumentos do trace e a serialização de diagnósticos podiam expô-los.

Os managers agora chamam os adapters diretamente por helpers privados tipados, sem transportar segredos em closures. Os parâmetros sensíveis dos helpers, contratos, identidade e exceções receberam `#[\SensitiveParameter]` onde aplicável. Falhas continuam encapsuladas em `AuthenticationServiceUnavailableException` com as causas originais preservadas para diagnósticos internos protegidos; mensagens públicas permanecem sem dados sensíveis e o comportamento fail-closed foi mantido.

Arquivos funcionais alterados no commit `6706d77`:

- `src/Authentication/AuthenticationManager.php`
- `src/Recovery/PasswordRecoveryManager.php`
- Contratos de autenticação, provider, entrega de recuperação e token store em `src/Contract/`
- `src/Identity/AuthenticatedIdentity.php`
- `src/Exception/AuthenticationServiceUnavailableException.php`
- `tests/Security/AdapterFailureTraceRedactionTest.php`
- `tests/Security/SensitiveParameterTest.php`
- `tests/Support/TestDoubles.php`
- `README.md` e `SECURITY.md`

O commit `66d0d2b` também atualiza `phpunit.xml.dist` para definir `zend.exception_ignore_args=0`, de modo que a regressão exercite a redaction do PHP 8.2+ independentemente do padrão do runner. O teste falha explicitamente se o valor não estiver desligado.

## 3. Regressões e evidências

### Antes da correção

O relatório independente REAUDIT-002 registra a reprodução no candidato `5503f87`: os traces continham closures com senha em texto puro; o provider também expunha o identificador capturado, e os caminhos de `complete()` capturavam nova senha, hash e digest. O relatório registra a inspeção recursiva de `getPrevious()`, `causes()` e argumentos dos frames. Essa é a evidência do comportamento anterior usada nesta correção.

### Depois da correção

`tests/Security/AdapterFailureTraceRedactionTest.php` contém 15 regressões cobrindo falhas de provider, verificador, limiter, rehash, token store, relógio, entrega, reporter e substituição de senha nos fluxos `authenticate`, `request` e `complete`. Cada cenário usa sentinelas distintas e percorre a cadeia de exceções, incluindo `getPrevious()`, `causes()`, argumentos de todos os frames de `getTrace()`, `getTraceAsString()`, `print_r()`, `var_dump()` e `var_export()`. As verificações confirmam também que as causas originais continuam acessíveis para diagnóstico restrito.

`tests/Security/SensitiveParameterTest.php` verifica os atributos nos contratos e implementações do pacote. O teste focado foi executado localmente com o processo iniciado em `zend.exception_ignore_args=On`; a configuração PHPUnit alterou o valor para `Off`, e os testes passaram: **18 testes, 1.575 assertions**.

## 4. Compatibilidade e limitações

PHP 8.2 ou posterior redige argumentos de parâmetros marcados com `#[\SensitiveParameter]`. PHP 8.1 aceita o código, mas ignora esse atributo e não oferece essa redaction em runtime. README e SECURITY orientam consumidores a manter `zend.exception_ignore_args=On` onde traces possam ser capturados, marcar parâmetros sensíveis nos próprios adapters e manter canais de diagnóstico restritos em todas as versões suportadas.

Essa diferença é uma limitação comprovada da plataforma; não resta defeito corrigível identificado nesta missão. A biblioteca não consegue controlar a configuração de logging, os traces ou os adapters definidos pela aplicação consumidora.

## 5. Validação

- `composer validate --strict`: aprovado localmente.
- PHP lint (`php scripts/lint.php`): aprovado localmente.
- PHPUnit por `composer check`: **64 testes, 1.844 assertions**, aprovados localmente.
- PHPStan: sem erros.
- Demo Core + HTTP + Session + Security: aprovada localmente.
- Code Audit local (`scan . --fail-on low`): 50 arquivos, zero achados; o job remoto de Code Audit e metadados passou na CI integral.
- `composer check` local chegou ao `composer audit --locked`, mas o sandbox não conseguiu conectar ao Packagist. O audit e o check completo foram executados pela CI pública com rede disponível.
- CI GitHub do commit `66d0d2bf13c39058cdd2e5afced175fb436d7263`: **11/11 jobs aprovados**, incluindo PHP 8.1–8.5 em Ubuntu e Windows e GouveaTech Code Audit. [Execução 50424465048](https://github.com/gouveatech/authentication/actions/runs/50424465048).

## 6. Estado final

O candidato `66d0d2bf13c39058cdd2e5afced175fb436d7263` está publicado em `main`, com CI integral aprovada. Antes da criação deste relatório, o working tree do candidato estava limpo; este arquivo é a única alteração documental pendente. O commit funcional `6706d77` preserva as correções aprovadas e contém as alterações de implementação; `66d0d2b` fixa a configuração de regressão usada pela matriz. Nenhuma tag, GitHub Release ou versão Packagist foi criada.

Encaminhar o candidato à auditoria independente GT-FRAMEWORK-006-REAUDIT-003, restrita à redaction dos traces e às regressões relacionadas.
