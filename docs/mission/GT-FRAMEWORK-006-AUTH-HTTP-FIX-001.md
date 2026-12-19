# GT-FRAMEWORK-006-AUTH-HTTP-FIX-001

> **Retomada — feito e provado:** respostas HTTP corrigidas; suíte local, integração real Session → Authentication → Authorization e CI 12/12 passaram; commit `7e6183e282a63596a1d01d7979400299ba19e37d` publicado.
> **Decisões fechadas:** sessão usa redirect local 303 por padrão; 401 só é emitido com challenge HTTP configurado; indisponibilidade permanece 503 genérico.
> **Bloqueio atual:** nenhum.
> **Próximo passo:** publicar este relatório e liberar a reserva de governança.

## Causa-raiz

`AuthenticationMiddleware` era exclusivamente baseado em cookie de sessão, mas devolvia `401 Unauthorized` sem `WWW-Authenticate` quando o cookie faltava ou a sessão não continha identidade válida. O contrato HTTP exige pelo menos um challenge aplicável em toda resposta 401. O fluxo de sessão não tem um challenge HTTP próprio; anunciar Bearer ou outro esquema não configurado seria incorreto.

O Quick Start também ilustrava `401` sem challenge para credenciais inválidas em login por sessão. Esse exemplo agora retorna ao caminho local de login com 303. Um estado impossível dentro do handler protegido usa 500 em vez de um segundo 401 sem challenge.

## Contratos e comportamento corrigidos

- O construtor antigo de cinco argumentos de `AuthenticationMiddleware` continua válido. Um sexto argumento opcional, `AuthenticationFailureResponderInterface`, permite configurar a resposta para identidade ausente ou inválida.
- Sem responder configurado, sessão ausente ou inválida resulta em `303 Location: /login`, sem refletir a URL recebida e sem `WWW-Authenticate`.
- `SessionLoginRedirectResponder` permite configurar outro caminho local; rejeita destinos absolutos, host-relative, barras invertidas, segmentos de travessia e escapes ambíguos.
- `WwwAuthenticateResponder` produz `401` com challenge explícito e parâmetros escapados. O esquema Basic exige `realm`. A aplicação só deve configurá-lo quando um mecanismo correspondente validar as credenciais e estabelecer a identidade confiável.
- A biblioteca continua baseada em sessão e não interpreta `Authorization` nem valida Basic/Bearer. O responder configura a semântica da falha; a autenticação do mecanismo HTTP permanece no adapter da aplicação.
- O middleware aceita somente `401` com `WWW-Authenticate` presente ou redirect 302/303 para caminho local seguro. Outras respostas do responder, falhas de responder e challenges ausentes convertem-se em 503 genérico. O corpo é genérico e cookies, IDs e cabeçalhos alheios ao contrato são descartados.
- Falhas operacionais do serviço continuam em `503` genérico. Falhas HTTP do middleware recebem `Cache-Control: no-store`.

As regras seguem [RFC 9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2), que exige challenge em respostas 401, e [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617.html#section-2), que exige `realm` no challenge Basic.

## Testes e homologação

`composer check` passou em PHP 8.5.13 no Windows:

- Composer validate (`--strict`): válido.
- PHP lint: passou.
- PHPUnit: **74 testes, 2.000 assertions**, sem testes arriscados.
- PHPStan nível máximo: sem erros.
- Composer audit (`--locked`): nenhum advisory encontrado.
- Demo Core + HTTP + Session + Security: passou.

A integração local executou os middlewares reais de Session, Authentication e Authorization, com dados e providers sintéticos: sessão ausente e sessão inválida não chegaram ao handler (303); sessão autenticada com grant chegou ao handler com `AuthenticatedIdentity` (200); deny encerrou antes do handler (403). A integração não usa credenciais ou dados de clientes.

O workflow ampliado verifica também essa cadeia com o commit de integração de Authorization `3ef6b7abbfed1c94b64b7a892f97d60b8139ec2f`, sem editar o checkout de Authorization. A matriz existente executa a suíte completa e demo em PHP 8.1–8.5, Ubuntu e Windows.

## Auditoria e CI

- GouveaTech Code Audit 1.1.0 no diff: 11 arquivos examinados, zero achados; nenhum arquivo foi registrado como ignorado.
- Git metadata audit: um commit examinado, zero achados de autoria ou mensagem.
- Execução GitHub Actions: [CI `50549942319`](https://github.com/gouveatech/authentication/actions/runs/50549942319), conclusão **success**, 12/12 jobs.
- Matriz: PHP 8.1–8.5 em `ubuntu-latest` e `windows-latest`, 10/10 jobs aprovados.
- Integração Session → Authentication → Authorization: aprovada no job dedicado.
- Code Audit e Git metadata audit da CI: aprovados.

## Compatibilidade e publicação

Não foram removidos métodos nem alterada a assinatura existente; o novo argumento é opcional. O comportamento anônimo padrão muda para redirect local 303 para eliminar o 401 inválido no fluxo de sessão. Aplicações que usam challenge HTTP devem configurá-lo explicitamente. Nenhuma dependência foi adicionada.

O código está em `main`, commit `7e6183e282a63596a1d01d7979400299ba19e37d`. O push fast-forward foi confirmado e o SHA remoto coincide. A tag `v0.1.0` continua em `7c8694c113f2103db945d46a47a84f09cea687a9`; não foi recriada ou movida. Nenhuma release estável foi publicada.

## Arquivos do código

- `.github/workflows/ci.yml`
- `CHANGELOG.md`
- `README.md`
- `scripts/integration/authorization_pipeline.php`
- `src/Contract/AuthenticationFailureResponderInterface.php`
- `src/Http/AuthenticationMiddleware.php`
- `src/Http/Internal/LocalLoginPath.php`
- `src/Http/SessionLoginRedirectResponder.php`
- `src/Http/WwwAuthenticateResponder.php`
- `tests/Http/AuthenticationFailureResponderTest.php`
- `tests/Http/AuthenticationMiddlewareTest.php`

## Limitações técnicas

Esta biblioteca não fornece validação de credenciais HTTP Basic/Bearer: isso não faz parte do contrato session-backed atual. Ela fornece o responder HTTP para um esquema configurado pelo host; o adapter da aplicação precisa validar esse esquema e fornecer a identidade confiável. O teste integrado usa middlewares reais e providers em memória, não um servidor web ou mecanismo Basic/Bearer de produção.
