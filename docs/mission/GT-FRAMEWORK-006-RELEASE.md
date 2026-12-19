# GT-FRAMEWORK-006-RELEASE — Authentication v0.1.0

> **Retomada — feito e provado:** Packagist `v0.1.0` instalado em consumidor independente; demo e 65 testes/1.958 assertions passaram.
> **Decisões fechadas:** dependências resolvidas somente pelo Packagist; tag anotada continua no commit `7c8694c113f2103db945d46a47a84f09cea687a9`.
> **Bloqueio atual:** nenhum; falta publicar este relatório documental e confirmar a CI do commit de fechamento.
> **Próximo passo:** push normal do relatório, confirmar CI completa e encerrar a missão.

## 1. Situação

**HOMOLOGADA.** A versão estável `v0.1.0` está publicada no GitHub e Packagist. A instalação independente baixou a versão pública do Packagist, suas referências correspondem ao commit da tag e os cenários funcionais do pacote passaram.

## 2. Identificação e integridade

| Item | Referência |
|---|---|
| Pacote / repositório | `gouveatech/authentication` — <https://github.com/gouveatech/authentication> |
| Candidato funcional aprovado | `a1ad82bb1a36935fbf54fffff5e4b2f9ef128dc4` |
| Aprovação independente | `1cb08c6f0cfd8abc8346bf8b9a21700500ca647a` (`GT-FRAMEWORK-006-REAUDIT-004.md`) |
| Commit de preparação documental | `7c8694c113f2103db945d46a47a84f09cea687a9` |
| Tag anotada — objeto Git | `3fbaa2982e89ab76ec1d539ec357aa62f0487f0d` |
| Commit apontado pela tag | `7c8694c113f2103db945d46a47a84f09cea687a9` |

A árvore de `src/`, `tests/`, `composer.json`, `composer.lock` e `.github/` no commit da tag permanece idêntica ao candidato funcional aprovado (`git diff --quiet a1ad82b v0.1.0`). O commit de preparação alterou somente `README.md`, `CHANGELOG.md` e `SECURITY.md`; não houve atualização de dependências nem alteração funcional.

Metadados verificados em `composer.json`: pacote `gouveatech/authentication`, namespace PSR-4 `GouveaTech\Authentication\`, licença MIT e PHP `>=8.1 <8.6`. Dependências de produção declaradas: Core, Security e Session `^0.1.0`; PSR HTTP Message `^2.0`, HTTP Factory `^1.1` e HTTP Server Middleware `^1.0`. O lock local aponta Core, Security e Session `v0.1.0`, PSR HTTP Message `2.0`, HTTP Factory `1.1.0` e HTTP Server Middleware `1.0.2`.

## 3. Documentação e conteúdo da versão

`README.md` e `SECURITY.md` identificam `v0.1.0` como a primeira versão estável e mantêm a instrução `composer require gouveatech/authentication:^0.1.0`. `CHANGELOG.md` registra a versão em 2026-12-19 e lista as funcionalidades entregues. A documentação pública continua em inglês.

As notas da Release descrevem `AuthenticationManager`, identidade autenticada, middleware PSR-15, integração com Core/Session/Security, recuperação com tokens expirados e de uso único, contrato de rate limiting, contexto confiável/isolamento por tenant, tratamento fail-closed e requisitos. Não foram anunciadas funcionalidades fora do pacote.

## 4. Validação pré-release

`composer check` passou em PHP 8.5.13: lint, **65 testes / 1.958 assertions**, PHPStan sem erros, `composer audit --locked` sem advisories e demo `Core + HTTP + Session + Security` aprovada. `composer validate --strict` também passou. O executável Composer 2.9.5 exibiu aviso de que sua versão estava desatualizada; nenhuma dependência do projeto foi atualizada.

GouveaTech Code Audit `scan --changed`: 3 arquivos documentais examinados, 0 achados. `git-meta` do commit de preparação: 1 commit examinado, 0 achados. Os três resultados anteriores de CI foram confirmados como `success`: runs `50432523659`, `50433034616` e `50489639203`.

## 5. GitHub

- Tag anotada `v0.1.0` publicada por push normal. O objeto remoto é `3fbaa2982e89ab76ec1d539ec357aa62f0487f0d` e aponta para `7c8694c113f2103db945d46a47a84f09cea687a9`.
- Release: <https://github.com/gouveatech/authentication/releases/tag/v0.1.0>.
- A Release está publicada, não é draft nem prerelease, e aparece em `/releases/latest`.
- CI do commit da tag: run `50492320805`, conclusão `success`, **11/11 jobs**; matriz PHP 8.1–8.5 em Ubuntu e Windows e job GouveaTech Code Audit/Git metadata aprovados.

## 6. Packagist

O endpoint público do Packagist lista `gouveatech/authentication` v`0.1.0` (`0.1.0.0`), MIT, PHP `>=8.1 <8.6`, PSR-4 `GouveaTech\Authentication\` e as dependências declaradas no `composer.json`:

| Referência | Valor público |
|---|---|
| Repository canônico | <https://github.com/gouveatech/authentication> |
| `source.url` | `https://github.com/gouveatech/authentication.git` |
| `source.reference` | `7c8694c113f2103db945d46a47a84f09cea687a9` |
| `dist.type` | `zip` |
| `dist.url` | `https://api.github.com/repos/gouveatech/authentication/zipball/7c8694c113f2103db945d46a47a84f09cea687a9` |
| `dist.reference` | `7c8694c113f2103db945d46a47a84f09cea687a9` |

O webhook do repositório está ativo como `web`, com evento `push` e destino no host `packagist.org`. A confirmação foi somente de leitura; nenhum webhook ou segredo foi alterado.

## 7. Consumidor independente e instalação

Consumidor isolado: `%TEMP%/gouveatech-authentication-public-consumer-20261219`, fora do repositório. Composer instalou `gouveatech/authentication:^0.1.0` diretamente do Packagist; `composer.lock` registra `v0.1.0`, e `composer show` confirma a instalação. O `composer.json` do consumidor não define `repositories`, path repositories ou symlinks. Nenhuma dependência `dev-main` ou substituição local foi usada.

As referências `source` e `dist` de Authentication no lock são ambas `7c8694c113f2103db945d46a47a84f09cea687a9`; o `dist` é um ZIP baixado do GitHub pela resolução normal do Packagist. `class_exists()` confirmou o autoload PSR-4 de `AuthenticatedIdentity`, `AuthenticationManager` e `AuthenticationMiddleware`.

Dependências resolvidas no consumidor:

| Uso | Pacotes e versões |
|---|---|
| Production requeridos por Authentication | Core `v0.1.0`, Security `v0.1.0`, Session `v0.1.0`, `psr/http-factory` `1.1.0`, `psr/http-message` `2.0`, `psr/http-server-middleware` `1.0.2` |
| Integração HTTP solicitada | HTTP `v0.1.0`, `nyholm/psr7` `1.8.3`, `nyholm/psr7-server` `1.1.0` |
| Dependências transitivas relevantes | `psr/container` `2.0.2`, `psr/http-server-handler` `1.0.2` |
| Ferramenta de teste temporária (`require-dev` do consumidor) | PHPUnit `10.5.67` |

`composer validate --strict` passou. `composer audit --locked` no lock final do consumidor não encontrou advisories.

## 8. Homologação funcional pública

A demo HTTP distribuída passou: `Core + HTTP + Session + Security authentication demo passed`. Para respeitar o bootstrap relativo do exemplo, o arquivo público `examples/http/demo.php` foi colocado no caminho correspondente do consumidor; o SHA-256 do original em `vendor` e do arquivo executado é idêntico (`EBE02A289DA2FEDDD8C70F3E905E5C519D8E6648ACEC182FBA189B689C910FD7`). O autoload e todas as classes da biblioteca foram carregados de `vendor` instalado pelo Composer; nenhum arquivo de `vendor` foi alterado.

A suíte PHPUnit distribuída junto ao ZIP público foi executada com `zend.exception_ignore_args=0`: **65 testes, 1.958 assertions, todos aprovados**, em PHP 8.5.13. A suíte cobre autenticação válida e inválida, revalidação da identidade, logout, isolamento de estado entre requisições, recuperação segura e tokens de uso único/expiração, rate limiting, contexto/tenant, middleware, falhas fail-closed e redaction de traces.

O teste de sanitização de gravação executa `GouveaTech\Session\SessionManager` real da Session `v0.1.0` com um store de teste que falha. Confirmou que a identidade não é persistida parcialmente, a sessão é invalidada/destruída, a autenticação falha fechada e sentinelas não aparecem nos traces ou em `print_r`, `var_dump` e `var_export`.

## 9. Auditoria, CI e encerramento

GouveaTech Code Audit da preparação da Release: 3 arquivos documentais, 0 achados; `git-meta`: 1 commit, 0 achados. A CI do commit alvo da tag (`50492320805`) concluiu em `success`, 11/11 jobs, incluindo PHP 8.1–8.5 em Ubuntu/Windows e GouveaTech Code Audit/Git metadata. As CI anteriores da implementação e reauditoria também passaram (`50432523659`, `50433034616`, `50489639203`).

GouveaTech Code Audit `scan --changed` deste relatório: 1 arquivo, 0 achados. O resultado da CI do commit documental final é registrado junto ao SHA desse commit no encerramento da missão. Nenhum defeito foi identificado na homologação pública. Permanecem as responsabilidades documentadas do consumidor: adapters tenant-aware, CSRF nas rotas mutáveis, armazenamento atômico compartilhado para recuperação/rate limit e logging restrito; em PHP 8.1, `#[SensitiveParameter]` não redige argumentos e o ambiente deve usar `zend.exception_ignore_args=On` onde traces possam ser capturados. Nenhuma biblioteca irmã foi modificada e Authorization não foi iniciada.
