# GT-FRAMEWORK-006-AUTH-HTTP-REAUDIT-001

## Retomada
- Feito e provado: auditoria independente de `7e6183e`; 2 defeitos reais corrigidos em `57c903d`; integração definitiva Session → Authentication → Authorization contra `def46f8`; CI 12/12.
- Decisões fechadas: 303 padrão mantido; tag `v0.1.0` intocada; repositório Authorization não modificado.
- Bloqueio: nenhum. Decisão do proprietário: número da versão corretiva (ver "Compatibilidade").
- Próximo passo: publicar a versão corretiva quando o proprietário decidir.

## Veredito independente

**APROVADO** para publicação como versão corretiva, no SHA `57c903dd686094b77db8f4c42ae1b795208446d3`. O SHA funcional original (`7e6183e`) não era aprovável como entregue, por dois defeitos de conformidade HTTP descritos abaixo.

## Defeitos encontrados e corrigidos

| # | Severidade | Defeito | Prova (antes) | Correção |
|---|---|---|---|---|
| 1 | Média (disponibilidade e conformidade) | O `WwwAuthenticateResponder` aceitava um `realm` com caracteres não ASCII (por exemplo `Área privada`), mas a validação do middleware só aceitava `\x20-\x7e`. A configuração era aceita no construtor e **todo** pedido anônimo recebia 503. | `Failed asserting that 503 is identical to 401` com realm acentuado, via responder embutido e via responder customizado. | O middleware passou a validar a gramática RFC 9110 de forma estrita, em que `obs-text` (bytes 0x80–0xFF) é válido em `quoted-string`. O responder e o middleware agora concordam sobre todo realm aceito. |
| 2 | Média (conformidade RFC 7617 e 9110) | Um responder customizado podia devolver 401 com `Basic` sem `realm`, `Basic` só com `charset`, `Basic` com token68, `realm` duplicado, aspas abertas ou fechadas a mais, `\` pendente, `Bearer my realm="a"`. O middleware aceitava e repassava o challenge ao cliente. A única checagem era uma regex permissiva (`[\x20-\x7e]+`). | 11 casos malformados passando como 401. | Novo `Http\Internal\HttpChallenge` (`@internal`): analisador de uma lista de challenges conforme RFC 9110 §11.1 (esquema, token68, auth-param, quoted-string e quoted-pair, elementos separados por vírgula) e exigência de exatamente um `realm` em todo challenge Basic (RFC 7617 §2). Malformado: 503 genérico. |

Defeitos que **não** existiam, verificados: injeção de cabeçalhos (CR/LF/NUL/`%0d%0a`), open redirect (`//`, `\`, `%2f`, `%5c`, `%2e%2e`, `a/../b`, `javascript:`, URL absoluta, query, fragmento, espaço, 2.048+ bytes), status de responder não suportado (200, 403, 307, 308), `Location` ausente, vazamento de corpo e cabeçalhos alheios (`Set-Cookie`, `X-Debug`), exceções (`RuntimeException`, `TypeError`, `Error`) sem vazar a mensagem, reflexo da URL pedida ou de `Host`/`X-Forwarded-Host`, identidade falsificada.

## Testes adversariais

`tests/Http/AuthenticationHttpAuditTest.php`: **52 testes** (com conjuntos de dados): 10 challenges válidos (inclui realm com acento, duas linhas de cabeçalho, duas challenges em um valor, token68 com `==`), 13 malformados, 22 formatos de redirect, concordância entre responder e middleware para 6 realms, construtor original de cinco argumentos, sem reflexo da URL, falhas do responder e identidade falsificada. Suíte: **74 → 126 testes, 2.000 → 2.251 asserções**.

## Compatibilidade

- **Construtor de cinco argumentos:** continua válido e testado (`testDefaultConstructionKeepsTheOriginalFiveArgumentContract`). O sexto argumento é opcional.
- **Impacto comportamental:** a v0.1.0 respondia 401 **sem** `WWW-Authenticate`, o que o RFC 9110 §11.6.1 não permite (todo 401 deve trazer um challenge aplicável). O padrão passou a `303 /login` com `no-store`. Navegadores continuam funcionando. Clientes de API que tratavam o 401 sem challenge como sinal passarão a seguir um redirect para a página de login (normalmente um 200 HTML) e podem falhar de forma silenciosa. Eles precisam configurar `WwwAuthenticateResponder` como sexto argumento.
- **Adequação como versão corretiva:** tecnicamente é uma correção de não conformidade, mas é uma mudança observável de comportamento. Sendo a v0.1.0 de 19/12 e sem consumidor externo conhecido, **0.1.1 é defensável**; **0.2.0 é a opção conservadora** e o único modo de impedir que `^0.1.0` leve a mudança sem aviso. A escolha é do proprietário; recomendo 0.1.1 somente com o aviso destacado já escrito no `CHANGELOG.md` ("Behavior change for v0.1.0 consumers"). O Authorization (`^0.1.0` de Authentication) não depende do comportamento antigo.
- Tag `v0.1.0` não foi alterada (continua em `3fbaa29`, mesmo objeto de antes).

## RFC 9110, RFC 7617 e configuração versus validação

Conformidade verificada por teste: 401 só com `WWW-Authenticate` válido; 303/302 só com `Location` local; Basic exige `realm`; challenges múltiplos aceitos em linhas separadas ou em uma lista. O `WwwAuthenticateResponder` **só configura a resposta**: o pacote não lê `Authorization`, não valida Basic nem Bearer, e a identidade continua vindo exclusivamente da sessão. Configurar um challenge não autentica ninguém; a documentação já avisa para só configurá-lo quando um mecanismo equivalente valida as credenciais.

## Integração definitiva

`scripts/integration/authorization_pipeline.php` agora roda a cadeia real **Session → Authentication → Authorization → handler**, com o Authorization em `def46f8613296e9463f894baea951e6e9eef150c` (checkout limpo; o repositório Authorization não foi modificado), tanto localmente quanto no job dedicado da CI (ref atualizada de `3ef6b7a`).

| Cenário | Resultado |
|---|---|
| Sessão ausente | 303 `/login`, sem `WWW-Authenticate`, `no-store`, handler não chamado, sessão não aberta |
| Sessão inválida | 303, handler não chamado |
| Identidade falsificada (atributo plantado) sem sessão e com sessão inválida | 303, handler não chamado |
| Identidade falsificada com sessão válida | 200, e o handler recebe a identidade **da sessão**, nunca `mallory` |
| Autenticado com grant | 200 com identidade confiável |
| Autenticado com deny explícito / sem voto | 403, handler não chamado |
| Authorization `UNAVAILABLE` (backend fora) | 503 genérico, `no-store`, sem a mensagem, handler não chamado |
| Multitenancy estrita: membro / não membro do tenant escolhido / sem tenant confiável | 200 / 403 / 403 |
| Lote com cobertura completa | 200 |
| Lote omitindo um papel / com papel não solicitado | 503, handler não chamado |
| Lote com deny em um papel coberto | 403 |

Nenhum caminho levou ao handler protegido sem grant.

## Homologação

| Verificação | Resultado |
|---|---|
| `composer check` (validate, lint, PHPUnit, PHPStan máximo sem ignores, audit, demo) | Passou |
| Code Audit `scan --changed` e git-meta `origin/main..HEAD` | 0 achados |
| CI de `57c903d` (run 50554403080) | **12/12 verdes**: PHP 8.1–8.5 em Ubuntu e Windows, job Session/Authentication/Authorization, Code Audit/Git metadata |

Nenhuma tag nem release foi criada.

## Limitações

- O RFC 9110 permite elementos vazios em listas (`,,`); o validador os recusa (mais estrito, falha segura).
- Nomes de esquema desconhecidos só têm a sintaxe validada.
- O 303 padrão não distingue clientes de API; quem precisa de 401 configura o responder.
- O workflow de integração ainda faz checkout do Authorization por SHA fixo; ao publicar uma nova versão dele, o SHA precisa ser atualizado.

## Arquivos

`src/Http/AuthenticationMiddleware.php`, `src/Http/Internal/HttpChallenge.php` (novo), `tests/Http/AuthenticationHttpAuditTest.php` (novo), `scripts/integration/authorization_pipeline.php`, `.github/workflows/ci.yml`, `CHANGELOG.md` e este relatório.
