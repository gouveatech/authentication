# GT-FRAMEWORK-006-RELEASE — Authentication v0.1.0

> **Retomada — feito e provado:** tag anotada `v0.1.0` e GitHub Release estável publicadas; CI do commit de preparação aprovada em 11/11 jobs.
> **Decisões fechadas:** nenhuma alteração funcional foi feita; a tag aponta para o commit documental `7c8694c113f2103db945d46a47a84f09cea687a9`.
> **Bloqueio atual:** Packagist responde 404 e o consumidor público não encontra `gouveatech/authentication`.
> **Próximo passo:** o proprietário cadastra o repositório no Packagist; então repetir a instalação independente e concluir a homologação.

## 1. Situação

**Publicação parcial; homologação pública pendente de cadastro no Packagist.** A versão estável `v0.1.0` está publicada no GitHub. O pacote ainda não está disponível no Packagist, portanto não foi possível validar a instalação pública, as referências `source`/`dist` do Packagist ou as integrações carregadas a partir dela.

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

## 6. Packagist e instalação pública

O endpoint público `https://repo.packagist.org/p2/gouveatech/authentication.json` respondeu HTTP 404. A instalação solicitada foi tentada em um consumidor temporário novo, fora do repositório e sem path repository, symlink, cópia local ou dependência `dev-main`:

```sh
composer require gouveatech/authentication:^0.1.0
```

Composer retornou que `gouveatech/authentication` “could not be found in any version” e removeu o `composer.json` temporário. Nenhuma versão foi baixada; não foi possível confirmar source/dist, dependências do consumidor, autoload ou executar os cenários funcionais com o pacote público. Composer Audit do consumidor também não pôde ser executado.

**Ação necessária do proprietário:** cadastrar `https://github.com/gouveatech/authentication` em <https://packagist.org/packages/submit> e ativar/verificar a atualização automática do GitHub, se oferecida. Após a indexação, repetir `composer require gouveatech/authentication:^0.1.0`, validar a referência exata `v0.1.0` e concluir a homologação de autenticação válida/inválida, revalidação, logout, recuperação, rate limiting, contexto/tenant e falha sanitizada de gravação da sessão.

## 7. Limitações e encerramento

O bloqueio remanescente é de registro/publicação no serviço Packagist, não um defeito identificado no candidato. Até a instalação independente passar, a missão permanece **incompleta** e a homologação da distribuição pública não deve ser declarada. Nenhum componente Authorization foi iniciado e nenhuma biblioteca irmã foi modificada.
