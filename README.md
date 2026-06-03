# Auth Service

Microsserviço de autenticação e autorização construído com Java 21 e Spring Boot 3, projetado para ser o primeiro serviço de uma plataforma de e-commerce. Implementa registro, login, rotação de refresh tokens e reautenticação — com segurança de nível produtivo desde o início.

## Arquitetura

```mermaid
graph TB
    Cliente -->|POST /auth/*| AuthController
    AuthController --> AuthService
    AuthService --> JwtService
    AuthService --> UserRepository
    AuthService --> RefreshTokenRepository
    AuthService --> CpfValidator
    AuthService --> CnpjValidator
    AuthService --> PasswordEncoder
    JwtAuthenticationFilter -->|Valida JWT em requisições protegidas| SecurityConfig
    SecurityConfig -->|Stateless + RBAC| AuthController

    subgraph Camada de Segurança
        JwtService
        JwtAuthenticationFilter
        SecurityConfig
        CustomAuthenticationEntryPoint
    end

    subgraph Camada de Negócio
        AuthService
        CpfValidator
        CnpjValidator
        BusinessException
    end

    subgraph Camada de Persistência
        UserRepository
        RefreshTokenRepository
        Flyway[V1–V4 Migrations]
    end

    subgraph Infraestrutura
        PostgreSQL[(PostgreSQL)]
        Docker[Docker Multi-stage]
        OpenAPI[SpringDoc OpenAPI]
        Spotless[Spotless + Checkstyle]
    end

    UserRepository --> PostgreSQL
    RefreshTokenRepository --> PostgreSQL
    Flyway --> PostgreSQL
```

## Decisões Técnicas

| Decisão | Implementação | Por quê |
|---|---|---|
| Criptografia assimétrica RSA | JWT assinado com RS256 (chave pública/privada) | Tokens não podem ser forjados sem a chave privada — mais seguro que HMAC simétrico |
| Hash de refresh tokens | SHA-256 antes de persistir no banco | Se o banco vazar, tokens em plaintext não são expostos |
| Constraint VARCHAR(64) | Flyway V4 aperta token_hash para 64 chars | Impede regressão acidental a plaintext no nível do banco — SHA-256 hex sempre tem 64 caracteres |
| BCrypt strength 12 | Hash de senhas com cost 12 | Equilíbrio entre segurança e performance em hardware atual |
| Stateless sessions | SessionCreationPolicy.STATELESS | Sem estado no servidor — pronto para escalabilidade horizontal |
| CPF/CNPJ validation | Validadores dedicados com algoritmo de dígitos verificadores | Rejeita documentos inválidos antes de chegar na persistência |
| BusinessException | Exceção semântica com código, mensagem e status HTTP | Padroniza respostas de erro — GlobalExceptionHandler converte automaticamente em JSON |
| Optional no repository | `findByTokenHash` retorna `Optional<RefreshToken>` | Segue idiomas do Spring Data JPA — previne NPEs |

## Endpoints

| Método | Endpoint | Descrição | Autorização |
|---|---|---|---|
| `POST` | `/auth/register` | Cria conta (PF com CPF ou PJ com CNPJ) e retorna tokens | Pública |
| `POST` | `/auth/login` | Autentica credenciais e retorna access + refresh tokens | Pública |
| `POST` | `/auth/refresh` | Troca refresh token válido por novos tokens (rotação) | Pública |
| `POST` | `/auth/reauthenticate` | Requer access token válido + senha — retorna token de curta duração | Autenticada |

### Fluxo de Registro

```
Cliente → POST /auth/register
         ↓
   Validar CPF/CNPJ (dígitos verificadores)
         ↓
   Verificar unicidade (email + documento)
         ↓
   Hash da senha (BCrypt 12)
         ↓
   Persistir usuário
         ↓
   Gerar access token (RS256) + refresh token (RS256)
         ↓
   Hash SHA-256 do refresh token → persistir no banco
         ↓
   Retornar tokens ao cliente
```

### Fluxo de Refresh (Rotação)

```
Cliente → POST /auth/refresh { refreshToken }
         ↓
   Validar JWT (assinatura RSA + expiração)
         ↓
   Hash SHA-256 do token → buscar no banco
         ↓
   Verificar se não está revogado
         ↓
   Revogar token antigo
         ↓
   Gerar novo access + refresh tokens
         ↓
   Hash SHA-256 do novo refresh → persistir
         ↓
   Retornar novos tokens ao cliente
```

## Stack Tecnológica

| Categoria | Tecnologia | Versão |
|---|---|---|
| Linguagem | Java | 21 (LTS) |
| Framework | Spring Boot | 3.3.0 |
| Segurança | Spring Security + JJWT | 0.12.5 |
| Persistência | Spring Data JPA + Hibernate | — |
| Banco de Dados | PostgreSQL | — |
| Migrations | Flyway | V1–V4 |
| Validação | Bean Validation | — |
| Documentação | SpringDoc OpenAPI | 2.5.0 |
| Testes | JUnit 5 + Mockito | — |
| Testes de Integração | Testcontainers (PostgreSQL) | 1.19.7 |
| Formatação | Spotless (Google AOSP) + Checkstyle | 2.43.0 |
| Containerização | Docker (multi-stage Alpine) | — |
| Build | Maven | — |

## Estrutura do Projeto

```
auth-service/
├── config/                  # JwtProperties, SecurityConfig, SpringDocConfig
├── controller/              # AuthController, GlobalExceptionHandler
├── dto/                     # RegisterRequest, LoginRequest, RefreshRequest, ReauthenticateRequest...
├── exception/               # BusinessException (código + mensagem + status)
├── model/                   # User (com Roles, Status, DocumentType), RefreshToken
├── repository/              # UserRepository, RefreshTokenRepository
├── security/                # JwtService, JwtAuthenticationFilter, CustomAuthenticationEntryPoint
├── service/                 # AuthService (lógica de negócio)
├── validator/               # CpfValidator, CnpjValidator
└── resources/
    └── db/migration/        # V1–V4 (DDL + constraints de segurança)
```

## Migrações Flyway

| Versão | Descrição |
|---|---|
| V1 | Cria tabela `users` com indexes (email, document, role, status) e CHECK constraints |
| V2 | Cria tabela `refresh_tokens` com FK para `users` |
| V3 | Alarga `token_hash` de VARCHAR(255) para VARCHAR(2048) — JWTs RS256 excedem 255 chars |
| V4 | Aperta `token_hash` para VARCHAR(64) — SHA-256 hex sempre tem 64 chars (constraint anti-regressão) |

## Testes

```bash
./mvnw test                                        # Testes unitários
./mvnw verify                                      # Unitários + integração
```

| Camada | Tipo | O que cobre |
|---|---|---|
| `AuthServiceTest` | Unitário (AAA pattern) | Registro, login, refresh, reautenticação, validação CPF/CNPJ |
| `JwtServiceTest` | Unitário | Geração e validação de tokens RS256 |
| `CpfValidatorTest` | Unitário | Dígitos verificadores, formatação, casos inválidos (null, vazio, letras, tamanho) |
| `CnpjValidatorTest` | Unitário | Dígitos verificadores, formatação, casos inválidos |
| `JwtAuthenticationFilterTest` | Unitário | Extração de roles, tokens ausentes/inválidos |
| `AuthControllerIntegrationTest` | Integração (H2) | Fluxo completo register → login → refresh → reauthenticate |
| `DtoAndExceptionTest` | Unitário | Contratos de DTOs e BusinessException |
| `RefreshTokenEntityTest` | Unitário | Entidade e builder do RefreshToken |
| `UserEntityTest` | Unitário | Entidade, builder e enums do User |

## Como Rodar

### Pré-requisitos

- Java 21+
- Maven 3.9+
- PostgreSQL 15+
- Docker (opcional)

### Configuração

1. Gere o par de chaves RSA:

```bash
openssl genrsa -out private_key.pem 2048
openssl rsa -in private_key.pem -pubout -out public_key.pem
```

2. Configure as variáveis de ambiente ou `application.properties`:

```properties
jwt.private-key=<conteúdo-do-private_key.pem>
jwt.public-key=<conteúdo-do-public_key.pem>
jwt.access-token-expiration=900
jwt.refresh-token-expiration=86400
jwt.reauth-token-expiration=300

spring.datasource.url=jdbc:postgresql://localhost:5432/auth_db
spring.datasource.username=seu_usuario
spring.datasource.password=sua_senha
```

3. Suba o banco com Docker:

```bash
docker run -d --name auth-db \
  -e POSTGRES_DB=auth_db \
  -e POSTGRES_USER=seu_usuario \
  -e POSTGRES_PASSWORD=sua_senha \
  -p 5432:5432 \
  postgres:15-alpine
```

### Execução

```bash
# Desenvolvimento
./mvnw spring-boot:run

# Docker (produção)
docker build -t auth-service .
docker run -p 8081:8081 auth-service
```

### Documentação da API

Após iniciar a aplicação, acesse:

- **Swagger UI:** http://localhost:8081/swagger-ui.html
- **OpenAPI JSON:** http://localhost:8081/v3/api-docs

## Controle de Qualidade

- **Spotless** — Formatação automática (Google AOSP) — falha o build se o código não está formatado
- **Checkstyle** — Verifica conformidade com Google Java Style — falha o build em violações
- **Conventional Commits** — Histórico semântico (feat, fix, refactor, docs, test, chore)
- **Issue Tracking** — Cada melhoria é rastreada com prioridade e classificação (H/M/L + P0-P3)

## Roadmap

Veja as [Issues](https://github.com/Ivictors/auth-service/issues) para o progresso completo. Principais itens em andamento:

- [ ] Integration tests com Testcontainers PostgreSQL (substituir H2)
- [ ] Endpoint de logout/revogar todas as sessões
- [ ] Corrigir integration test de token expirado com keypair incorreto

## Contribuições Open-Source do Autor

Este projeto foi construído com aprendizados aplicados de contribuições open-source:

| Projeto | PR | Descrição |
|---|---|---|
| [quarkiverse/quarkus-roq](https://github.com/quarkiverse/quarkus-roq) | [#904](https://github.com/quarkiverse/quarkus-roq/pull/904) | Otimização de imagens — conversão para WebP, redução de URLs Unsplash. Economia: ~27MB+ em imagens + ~4.5MB em WebPs re-otimizados |
| [quarkiverse/quarkus-roq](https://github.com/quarkiverse/quarkus-roq) | [#905](https://github.com/quarkiverse/quarkus-roq/pull/905) | Alias `roq dev` para o comando CLI `roq start` |
| [quarkusio/pt.quarkus.io](https://github.com/quarkusio/pt.quarkus.io) | [#293](https://github.com/quarkusio/pt.quarkus.io/pull/293) | Tradução pt-BR da documentação de configuração OIDC |
| [quarkusio/pt.quarkus.io](https://github.com/quarkusio/pt.quarkus.io) | [#298](https://github.com/quarkusio/pt.quarkus.io/pull/298) | Tradução pt-BR da documentação de virtual threads |

## Licença

Este projeto é de uso pessoal e portfólio.