# GT-FRAMEWORK-006 — Authentication

> **Retomada — feito e provado:** autenticação, sessão, middleware, recuperação e demo; CI do candidato aprovada em 11/11 jobs.
> **Decisões:** adapters de usuário, rate limit, reset e entrega pertencem ao consumidor; sem schema compartilhado.
> **Bloqueio:** nenhum para entregar o candidato à auditoria independente; esta missão não inclui release nem Packagist.
> **Próximo passo:** publicar esta atualização documental, aguardar sua CI e liberar a reserva.

## Escopo

Biblioteca candidata `gouveatech/authentication`, namespace `GouveaTech\Authentication`, MIT, PHP `>=8.1 <8.6`. Esta missão não criou tag, GitHub Release ou cadastro no Packagist.

## Contratos e implementação

- `AuthenticatableInterface` e `AuthenticatedIdentity` representam uma identidade mínima por subject, identificador, contexto e versão de credencial. A sessão contém apenas esses escalares.
- `UserProviderInterface` delega ao consumidor lookup, rehash e troca de senha. O provider deve aplicar o contexto de tenant em cada consulta; `replacePassword()` deve atualizar senha e versão de autenticação atomicamente.
- `CredentialVerifierInterface` usa `GouveaTech\Security\Password\PasswordHasher` e `TokenGenerator` por meio do adapter padrão. A verificação de contas inexistentes executa um hash fictício; rehash só acontece após senha correta.
- `AuthenticationManager` regenera o ID antes de registrar a identidade, revalida usuário/estado/contexto/versão em cada consulta e invalida a sessão no logout. Falhas de sessão após login invalidam e abortam a operação.
- `AuthenticationMiddleware` implementa PSR-15, consulta apenas rotas protegidas, retorna respostas genéricas `401`/`503` sem cache e acrescenta somente a identidade imutável ao request. Sem cookie de sessão, não abre uma sessão lazy.
- `PasswordRecoveryManager` emite tokens URL-safe de 32 bytes, persiste somente SHA-256, aplica expiração e exige consumo atômico único/contextual. A troca incrementa a versão de credencial e revoga tokens paralelos.
- `AuthenticationRateLimiterInterface` é obrigatório. Chaves HMAC-SHA-256 pseudonimizadas são separadas por operação/contexto. Falha do limiter bloqueia autenticação.
- `AuthenticationServiceProvider` registra serviços no Core e depende do provider Session. Nenhum schema ou adapter de banco foi introduzido.
- `composer demo` exercita Core, HTTP, Session, Security, CSRF, login, rotação de sessão, rota protegida e logout com dados e adapters exclusivamente demonstrativos.

## Dependências estáveis homologadas

Composer instalou as releases públicas `v0.1.0`:

| Pacote | SHA de source resolvido |
|---|---|
| `gouveatech/core` | `e03116a64232126ba6fedffca6709a9e9142c47c` |
| `gouveatech/session` | `c2fd21ed317b77849e05bbe272de7785e6257d74` |
| `gouveatech/security` | `03b1fa97fb6dc588788d54a9c5d97d795dc11da4` |
| `gouveatech/http` (desenvolvimento/demo) | `caa27f3def185970f5f816efff54e8eaab0c6091` |

O `composer.lock` fixa as dependências resolvidas para PHP 8.1 e inclui os pacotes públicos estáveis, PHPUnit e PHPStan.

## Validação local

Ambiente executado: Windows, PHP 8.5.13, Composer 2.9.5.

| Verificação | Resultado |
|---|---|
| `composer validate --strict` | Aprovado |
| PHP lint | Aprovado |
| PHPUnit | 28 testes, 90 assertions aprovadas |
| PHPStan | Sem erros |
| `composer audit --locked` | Nenhum advisory reportado |
| Demo Core + HTTP + Session + Security + CSRF | Aprovada |
| GouveaTech Code Audit 1.1.0 (`scan --changed`) | 39 arquivos, 0 achados |
| CI remota do candidato | 11/11 jobs aprovados; PHP 8.1–8.5 em Ubuntu e Windows, mais Code Audit |

## Limitações e responsabilidades do consumidor

- O pacote não inclui schema/adapter de usuário, limiter, armazenamento de reset ou envio de mensagens. Implementações de produção precisam ser tenant-aware, transacionais e atômicas onde os contratos exigem.
- A aplicação define política adicional de senha, CSRF e respostas públicas. Login, logout e recuperação precisam de CSRF; as rotas `GET` devem permanecer somente leitura. O adapter CSRF de Session baseado em PHP nativo não serve para stores customizados sem adapter próprio.
- O adapter de entrega de recuperação deve apenas enfileirar, não fazer envio remoto síncrono, e nunca registrar token em texto puro. A aplicação deve responder de forma idêntica para contas existentes e inexistentes.
- Providers devem incrementar a versão de autenticação em troca/reset de senha. Stores distribuídos de limite e reset precisam de operações compartilhadas/atômicas.
- Não foram implementados Authorization/RBAC, OAuth, login social, MFA, esquema de usuário ou adapters de produtos.

## Publicação e CI

- SHA funcional: `cdac15d68a772d010cc6449d471d4ee4e26fc580`.
- Push normal para `main`: concluído.
- CI completa do candidato: aprovada, 11/11 jobs; [execução 50397442914](https://github.com/gouveatech/authentication/actions/runs/50397442914).
- Nenhuma tag, release ou publicação Packagist será criada nesta missão.

## Estado

Candidato funcional publicado em `main`, com verificações locais e CI integral aprovadas; pronto para auditoria independente. Esta atualização documental ainda será publicada e validada pela CI.
