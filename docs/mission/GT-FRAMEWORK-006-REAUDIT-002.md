# GT-FRAMEWORK-006-REAUDIT-002 — Segunda auditoria independente de `gouveatech/authentication`

> **Retomada — feito e provado:** AUTH-01, 02, 03, 04, 06, 07 e 08 comprovados como corrigidos por cenários independentes; AUTH-05 corrigido em parte; 1 defeito residual reproduzido (REAUDIT2-01).
> **Decisões fechadas:** parecer **REPROVADO**; nenhum código alterado; CI 11/11 no SHA funcional e no documental reaproveitada.
> **Bloqueio:** REAUDIT2-01 (segredos capturados por closures aparecem nos argumentos do stack trace mesmo com `#[\SensitiveParameter]`).
> **Próximo passo:** Capivara corrige REAUDIT2-01 com regressão e solicita `GT-FRAMEWORK-006-REAUDIT-003`.

## 1. Parecer

**REPROVADO.**

Sete dos oito achados originais estão resolvidos e a lógica de segurança central (CAS, tenant, limitação por identidade resolvida, não enumeração, segredo da chave HMAC) foi comprovada por testes próprios. O AUTH-05 não está plenamente resolvido: o atributo `#[\SensitiveParameter]` protege os parâmetros, mas os closures usados para chamar os adapters capturam senha, identificador e nova senha por valor, e esses closures aparecem como argumentos dos frames do stack trace. Pela Política de Correção Integral (protocolo 6A), um defeito corrigível aberto impede a aprovação, qualquer que seja a severidade.

- SHA funcional auditado: `5503f87f9270695620b75d8c4b199f448e397c55`.
- SHA documental auditado: `3bc9b34c74f2d6514856351a93f73deac08d38d8`.
- Auditor: Claudinho (Claude Code), 18/12/2026.
- Não foram alterados `src/`, `tests/`, `examples/`, `composer.json` nem workflows. Nenhuma tag, release ou publicação no Packagist foi criada.

## 2. Método

Leitura direta do diff `1390ccb..3bc9b34` (31 arquivos) e das classes `AuthenticationManager`, `PasswordRecoveryManager`, `SecurityPasswordCredentialVerifier`, `AuthenticationConfiguration`, `SensitiveKey`, `AuthenticationMiddleware`, `ErrorLogAuthenticationIncidentReporter`, contratos e provider. Não aceitei o relatório `GT-FRAMEWORK-006-FIX.md` como prova. Os cenários foram escritos do zero, fora do repositório, com adapters próprios (provider com linhas e snapshots, CAS por versão, limiter contador, token store, entrega, reporter, sessão em memória), Fibers para intercalação e os pacotes estáveis `v0.1.0` de Core, Session e Security. O provider de teste resolve aliases (caixa, espaços, largura total, espaço ideográfico) e devolve clones, como faria um banco.

## 3. Testes realizados

| Verificação | Resultado |
|---|---|
| `composer test` (PHP 8.5.13, Windows) | 49 testes, 221 assertions, OK |
| `composer analyse` (PHPStan) | Sem erros |
| `composer validate --strict` | Válido |
| `composer audit --locked` | Nenhum advisory |
| `php scripts/lint.php` | Aprovado |
| `composer demo` / quickstart | Aprovada |
| Code Audit (`scan .`, 47 arquivos) | 0 achados |
| CI remota (API pública do GitHub) | `5503f87` e `3bc9b34`: success; run do documental com 11 jobs (PHP 8.1–8.5 em Ubuntu e Windows + Code Audit) todos success |
| Cenários independentes | ~70 verificações; 1 defeito real (seção 5) |

PHP 8.1–8.4 não foram reexecutados localmente (apenas 8.5.13 disponível); a evidência é a CI. O comportamento de `#[\SensitiveParameter]` em 8.1 (atributo ignorado) foi tratado por inspeção do código e da documentação, não por execução.

## 4. Revalidação dos oito achados

| Achado | Resultado | Evidência independente |
|---|---|---|
| AUTH-01 bcrypt 72 bytes | **Resolvido** | Login com 72 bytes OK; mesmo prefixo de 72 bytes com sufixo diferente é rejeitado; `hash()` de 73 bytes lança `InvalidArgumentException`; multibyte 36×2 bytes aceito e 37×2 (74 bytes) rejeitado; `complete()` com 73 bytes devolve `false`; Argon2id (disponível nesta build) aceita 500 bytes, distingue sufixos e rejeita 4097; rehash de hash com custo 4 grava hash mais forte sem trocar a versão. |
| AUTH-02 validação de senha | **Resolvido** | NUL, vazia e 73 bytes devolvem `false` sem exceção e sem consumir o token; o mesmo token funcionou depois com senha válida e foi recusado numa segunda tentativa; a senha antiga deixou de valer. |
| AUTH-03 CAS e concorrência | **Resolvido** | `issue` substitui o token pendente (um token por conta). Com um store não conforme que mantém os dois tokens e Fibers com snapshots, exatamente uma troca prevaleceu (`[false,true]`) e a versão avançou uma vez. Token ligado a versão anterior é recusado; token emitido após a troca funciona. Rehash intercalado com reset: o login é negado e a senha do reset é preservada (CAS de `updatePasswordHash`). A troca de senha revogou duas sessões ativas no pedido seguinte. |
| AUTH-04 tenant | **Resolvido** | Identidade de `tenantA` apresentada em `tenantB` é recusada antes de qualquer lookup do provider (contador de consultas inalterado) e a sessão é invalidada; contexto igual é aceito; contextos vazio, de 256 bytes, com NUL, com quebra de linha e UTF-8 inválido lançam falha segura; o middleware exige `AuthenticationContextResolverInterface` no construtor (sem tenant resolvido não há middleware) e o resolver que falha vira 503. A origem confiável do contexto é responsabilidade do consumidor e está documentada. |
| AUTH-05 segredos em exceções | **Parcial; defeito residual REAUDIT2-01** | Sem vazamento nos parâmetros protegidos nem nas mensagens; `RuntimeException` do verificador não preserva a exceção do hasher; reporter padrão registra só nomes de classe. Mas os closures capturam segredos (seção 5). |
| AUTH-06 chave HMAC | **Resolvido** | `var_dump`, `print_r`, `(array)`, `var_export`, `json_encode` e `get_object_vars` não expõem a chave; `serialize`, `clone` e `unserialize` de payload forjado são bloqueados ou falham; 200 configurações criadas e destruídas sem erro; bucket estável através de suspensão de Fiber; chaves diferentes são independentes; o HMAC confere com a referência `hash_hmac`. |
| AUTH-07 limitação | **Resolvido** | 40 logins errados alternando sete aliases (caixa, espaço, largura total, espaço ideográfico) esgotam o bucket da identidade resolvida e a senha correta passa a ser negada; recuperação com os sete aliases gerou no máximo 3 entregas; aliases NFC/NFD resolvidos para a mesma conta ficam limitados pelo bucket de identidade mesmo sem a extensão `intl` (que não está carregada aqui); buckets distintos por contexto, finalidade e identidade; o bucket de identidade independe da versão; falha do limiter bloqueia (503); sucesso zera o bucket da identidade. |
| AUTH-08 enumeração | **Resolvido** | `request()` para conta existente e inexistente devolve `void` nas falhas de emissão, de entrega, do provider, e quando o reporter também falha; a entrega que falha revoga o token e gera incidente; se o reporter falha, o fallback de `error_log` registra apenas classes, sem mensagem de adapter, e-mail ou segredo. Falha do limiter continua 503 para os dois casos (uniforme). Login errado devolve `null` nos dois casos. |

## 5. Defeito corrigível encontrado

### REAUDIT2-01 — Closures de chamada aos adapters capturam senha, identificador e nova senha e os expõem nos argumentos do stack trace — média

- **Arquivos:** `src/Authentication/AuthenticationManager.php` (`authenticate`, `call*`), `src/Recovery/PasswordRecoveryManager.php` (`request`, `complete`, `call*`), `src/Credential/SecurityPasswordCredentialVerifier.php` não é afetado.
- **Reprodução (PHP 8.5.13, `zend.exception_ignore_args` padrão do CLI):**
  1. `authenticate('ada@x.test', 'SuperSecretPw1234567', ...)` com um verificador cujo `hash()` lança exceção (adapter com `#[\SensitiveParameter]` em todos os parâmetros). Percorri `AuthenticationServiceUnavailableException`, `getPrevious()` e `causes()` e inspecionei `getTrace()[n]['args']` com `print_r`: os frames `AuthenticationManager->call` e `->callString` contêm o objeto `Closure` com a variável capturada `password` em texto puro (`[password] => SuperSecretPw1234567`).
  2. Mesmo resultado para o identificador (`ada@x.test`) quando o provider lança em `retrieveByCredentials` (frames `call` e `callUser`).
  3. Em `complete()`, os closures de `isValidPassword`, `hash`, `findValid`, `consume` e `replacePassword` capturam `$newPassword`, `$newHash` e `$digest` e aparecem nos frames `call`, `callBoolean`, `callString` e `callIdentity`.
- **Impacto:** o atributo `#[\SensitiveParameter]` só redige parâmetros. Variáveis capturadas por closures permanecem em `Throwable::getTrace()` e em `var_dump`, `print_r` e coletores de erros que serializam argumentos. `getTraceAsString()` mostra apenas `Object(Closure)`, e `zend.exception_ignore_args=On` (padrão de produção) elimina os argumentos. O risco existe em desenvolvimento, em coletores de exceção configurados para capturar argumentos e em ambientes sem esse ajuste. É uma exposição de credenciais e tokens evitável pela biblioteca, e o relatório anterior (AUTH-05) previa proteção "em stack traces" a partir do PHP 8.2.
- **Correção necessária:** não passar segredos por closures. Chamar cada adapter diretamente dentro de um `try/catch` em métodos privados cujos parâmetros sensíveis tenham `#[\SensitiveParameter]` (por exemplo `verifyPassword(#[\SensitiveParameter] string $password, ...)`), ou capturar apenas valores não sensíveis (resultados, `$this`, contexto) e passar os segredos como argumentos redigíveis. Ao embrulhar falhas, construir `AuthenticationServiceUnavailableException` a partir de exceções cujo trace não carregue closures com segredos.
- **Teste de regressão exigido (PHP ≥ 8.2):** para cada operação (`authenticate`, `request`, `complete`) e para cada adapter que falha (provider, verificador, limiter, store, entrega, relógio), percorrer toda a cadeia (`getPrevious`, `causes()`) e fazer `print_r`/`var_export` dos argumentos de todos os frames, afirmando a ausência da senha, da nova senha, do identificador, do token e do digest. Os testes de `SensitiveParameterTest` atuais só verificam `getTraceAsString`, o que não detecta este caso.

## 6. Outros pontos auditados sem defeito

- **Fail-closed:** primeiro `acquire` com falha lança 503; falhas do bucket de identidade resultam em negação e incidente, sem diferença observável entre conta existente e inexistente; reset com falha invalida a sessão e aborta.
- **Estado após falha parcial:** `complete()` valida e gera o hash antes de consumir o token (falha de hash é repetível); depois do consumo, `revokeFor` e CAS decidem; CAS perdido devolve `false` (o usuário solicita novo token). Sem senha trocada sem versão avançada.
- **Rehash:** só após senha correta; CAS por versão; se a linha mudou, o login é negado.
- **Sessão:** regeneração antes de registrar a identidade; identidade e conta revalidadas por versão e estado; tenant revalidado antes do provider.
- **Middleware:** sem cookie não abre sessão; resposta genérica 401/503 com `no-store`.
- **Container e escopos:** serviços de autenticação continuam `SCOPED`; nenhum estado mutável compartilhado entre requisições.
- **PHP 8.1:** código sem recursos de PHP 8.2+ (CI verde em 8.1); README e SECURITY documentam que o atributo é ignorado em 8.1 e orientam `zend.exception_ignore_args=On` e os atributos nos adapters do consumidor.
- **Contratos versus implementação:** `UserProviderInterface` (CAS por `expectedVersion`), `PasswordResetTokenStoreInterface` (`findValid`, `revokeToken`, um token pendente por conta), `AuthenticationServiceInterface` (`expectedContext`) e `AuthenticationIncidentReporterInterface` correspondem ao comportamento observado.

## 7. Classificação

- **Defeito corrigível:** REAUDIT2-01.
- **Limitações tecnológicas:** `#[\SensitiveParameter]` não existe no PHP 8.1 (mitigação documentada); sem a extensão `intl` a normalização NFKC não é aplicada ao bucket de entrada (a identidade resolvida cobre os aliases que o provider resolve); `SessionManager::invalidate()` fecha a sessão, então chamadas posteriores na mesma requisição falham de forma segura.
- **Responsabilidades do consumidor:** schema e adapters tenant-aware, atomicidade real do CAS e do token store, limiter atômico e distribuído, limite por IP, política de senha, CSRF, resolução confiável do tenant (nunca por cabeçalho bruto), cookies de sessão por tenant, entrega assíncrona, atributos `#[\SensitiveParameter]` e canal de diagnóstico restrito nos próprios adapters, `zend.exception_ignore_args=On` em produção, redefinição de senhas longas já gravadas em bcrypt.
- **Fora de escopo:** RBAC, OAuth, MFA e login social.
- **Observação sem exigência de correção:** na recuperação, tentativas com senha inválida contam no bucket do token; limites muito baixos podem impedir o usuário de tentar de novo, mas é política do limiter do consumidor.

## 8. Condições objetivas para publicação

1. Corrigir REAUDIT2-01 e incluir a regressão descrita, com a CI integral (PHP 8.1–8.5) aprovada.
2. Abrir `GT-FRAMEWORK-006-REAUDIT-003` com o novo SHA; a auditoria verificará REAUDIT2-01 e regressões, sem repetir a matriz já comprovada.
3. Somente com parecer APROVADO: tag `v0.1.0`, GitHub Release e Packagist, em missão separada autorizada pelo proprietário.

## 9. Encerramento

Relatório publicado em commit isolado. Nenhum arquivo de `src/`, `tests/`, `examples/`, `composer.json` ou workflows foi alterado. Reserva de governança liberada ao final.
