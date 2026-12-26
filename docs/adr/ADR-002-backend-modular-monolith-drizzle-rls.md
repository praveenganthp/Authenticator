# ADR-002: Backend Architecture (NestJS Modular Monolith + PostgreSQL RLS + Drizzle ORM + Redis)

- **Status:** APPROVED
- **Date:** 2026-12-26
- **Deciders:** Project Owner & Architecture Team

## Context
The SecureAuth backend exclusively serves integrated Push Authentication relying parties and (optionally) user-opted-in E2EE cloud backup blob storage. It must enforce strict multi-tenant isolation, transactional challenge consumption, anti-replay protection, and minimal operational complexity.

## Decision
Adopt a **modular monolith** architecture using:
- **Runtime & Framework:** Node.js LTS + TypeScript (`strict: true`) + **NestJS**.
- **Primary Database:** **PostgreSQL** with explicit **SQL migrations** and **database-enforced Row-Level Security (RLS)** (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`).
- **ORM:** **Drizzle ORM** (type-safe parameterized SQL with transparent control over migrations, transactions, and RLS session context).
- **Ephemeral State:** **Redis** for rate limiting, MFA-fatigue sliding windows, cooldowns, and fast-path replay guards.

## Security Rationale
- RLS enforced at the PostgreSQL engine layer using **transaction-local** tenant context (`SELECT set_config('app.current_tenant_id', $1, true)`) with a non-superuser DB role lacking `BYPASSRLS` ensures application-layer bugs **fail closed** (zero rows returned when context is unset).
- Modular monolith guarantees ACID transactions across atomic challenge consumption and hash-chained audit logging.
- Drizzle ORM avoids opaque magic around SQL queries and pairs cleanly with hand-reviewed SQL RLS migration files.

## Consequences
- All tenant-scoped repository tests MUST include explicit cross-tenant negative security tests (Tenant A → Tenant B access denied, unset context returns zero rows).
- Future extraction of high-throughput modules (`push`, `challenges`) remains straightforward through strict NestJS module boundaries.
